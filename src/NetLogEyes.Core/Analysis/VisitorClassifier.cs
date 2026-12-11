using Microsoft.Data.Sqlite;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Analysis;

/// <summary>
/// Labels each visitor (one IP + one user agent) as Person, Unsure, Likely
/// bot or Known bot, with a reason, and splits their requests into visits.
/// </summary>
internal sealed class VisitorClassifier
{
    /// <summary>A new visit starts after this much silence (REQUIREMENTS 3).</summary>
    public const long VisitGapSeconds = 30 * 60;

    /// <summary>This many non-asset requests inside BurstWindowSeconds is machine speed.</summary>
    public const int BurstRequests = 20;
    public const long BurstWindowSeconds = 10;

    private readonly LogStore _store;

    public VisitorClassifier(LogStore store) => _store = store;

    internal sealed record Req(long Id, long Ts, string Method, int Status, bool Page, bool Asset, bool Probe,
        long UriId, long? RefId, string Uri);

    internal sealed record Agent(AgentKind Kind, string Browser, string Version, string? Bot);

    public int Reclassify(IReadOnlyCollection<long> visitorIds)
    {
        using var tx = _store.Connection.BeginTransaction();
        _store.Exec("CREATE TEMP TABLE IF NOT EXISTS touched(id INTEGER PRIMARY KEY)", tx);
        _store.Exec("DELETE FROM touched", tx);
        using (var ins = _store.Cmd("INSERT INTO touched(id) VALUES (@id)", tx, ("@id", 0L)))
        {
            ins.Prepare();
            foreach (var id in visitorIds)
            {
                ins.Parameters["@id"].Value = id;
                ins.ExecuteNonQuery();
            }
        }

        var agents = new Dictionary<long, Agent>();
        var overrides = new Dictionary<long, int>();
        using (var cmd = _store.Cmd("""
            SELECT v.id, a.kind, a.browser, a.browser_version, a.bot_name, v.override_label
            FROM visitors v JOIN agents a ON a.id = v.agent_id
            WHERE v.id IN (SELECT id FROM touched)
            """, tx))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                agents[r.GetInt64(0)] = new Agent((AgentKind)r.GetInt32(1), r.GetString(2), r.GetString(3),
                    r.IsDBNull(4) ? null : r.GetString(4));
                if (!r.IsDBNull(5)) overrides[r.GetInt64(0)] = r.GetInt32(5);
            }

        _store.Exec("DELETE FROM visits WHERE visitor_id IN (SELECT id FROM touched)", tx);

        using var updVisitor = _store.Cmd("""
            UPDATE visitors SET label = @l, reason = @r, requests = @n, pages = @p, assets = @a,
                first_ts = @f, last_ts = @t WHERE id = @id
            """, tx, ("@l", 0), ("@r", ""), ("@n", 0), ("@p", 0), ("@a", 0), ("@f", 0L), ("@t", 0L), ("@id", 0L));
        using var insVisit = _store.Cmd("""
            INSERT INTO visits(id, visitor_id, start_ts, end_ts, requests, pages, entry_uri_id, entry_referer_id, exit_uri_id)
            VALUES (@id, @v, @s, @e, @n, @p, @u, @rf, @x)
            """, tx, ("@id", 0L), ("@v", 0L), ("@s", 0L), ("@e", 0L), ("@n", 0), ("@p", 0), ("@u", null), ("@rf", null), ("@x", null));
        // The visitor's effective label is copied onto its requests in the
        // same statement that marks their visit: no extra pass.
        using var updReq = _store.Cmd("""
            UPDATE requests SET visit_id = @visit, label = @lb WHERE visitor_id = @v AND ts BETWEEN @s AND @e
            """, tx, ("@visit", 0L), ("@lb", 0), ("@v", 0L), ("@s", 0L), ("@e", 0L));
        using var read = _store.Cmd("""
            SELECT r.id, r.ts, r.method, r.status, r.is_page, r.is_asset, r.is_probe, r.uri_id, r.referer_id, u.text
            FROM requests r JOIN uris u ON u.id = r.uri_id
            WHERE r.visitor_id = @v ORDER BY r.ts, r.id
            """, tx, ("@v", 0L));
        read.Prepare();

        // One visitor at a time: the rows are fully read before any of them
        // are updated, which SQLite requires for well-defined results.
        int count = 0;
        var reqs = new List<Req>();
        foreach (var current in visitorIds)
        {
            reqs.Clear();
            read.Parameters["@v"].Value = current;
            using (var rd = read.ExecuteReader())
                while (rd.Read())
                    reqs.Add(new Req(rd.GetInt64(0), rd.GetInt64(1), rd.GetString(2), rd.GetInt32(3),
                        rd.GetInt64(4) == 1, rd.GetInt64(5) == 1, rd.GetInt64(6) == 1, rd.GetInt64(7),
                        rd.IsDBNull(8) ? null : rd.GetInt64(8), rd.GetString(9)));
            if (reqs.Count == 0) continue;
            var agent = agents.GetValueOrDefault(current) ?? new Agent(AgentKind.Unknown, "Other", "", null);
            var (label, reason) = Label(agent, reqs);
            updVisitor.Parameters["@l"].Value = (int)label;
            updVisitor.Parameters["@r"].Value = reason;
            updVisitor.Parameters["@n"].Value = reqs.Count;
            updVisitor.Parameters["@p"].Value = reqs.Count(x => x.Page);
            updVisitor.Parameters["@a"].Value = reqs.Count(x => x.Asset);
            updVisitor.Parameters["@f"].Value = reqs[0].Ts;
            updVisitor.Parameters["@t"].Value = reqs[^1].Ts;
            updVisitor.Parameters["@id"].Value = current;
            updVisitor.ExecuteNonQuery();
            updReq.Parameters["@lb"].Value = overrides.TryGetValue(current, out var o) ? o : (int)label;
            WriteVisits(current, reqs, insVisit, updReq);
            count++;
        }
        tx.Commit();
        return count;
    }

    private static void WriteVisits(long visitor, List<Req> reqs, SqliteCommand ins, SqliteCommand upd)
    {
        int start = 0;
        for (int i = 1; i <= reqs.Count; i++)
        {
            if (i < reqs.Count && reqs[i].Ts - reqs[i - 1].Ts <= VisitGapSeconds) continue;
            var visit = reqs.GetRange(start, i - start);
            var entry = visit.FirstOrDefault(x => x.Page) ?? visit[0];
            var exit = visit.LastOrDefault(x => x.Page); // none if no page was viewed
            long id = visit[0].Id;
            ins.Parameters["@id"].Value = id;
            ins.Parameters["@v"].Value = visitor;
            ins.Parameters["@s"].Value = visit[0].Ts;
            ins.Parameters["@e"].Value = visit[^1].Ts;
            ins.Parameters["@n"].Value = visit.Count;
            ins.Parameters["@p"].Value = visit.Count(x => x.Page);
            ins.Parameters["@u"].Value = entry.UriId;
            ins.Parameters["@rf"].Value = (object?)entry.RefId ?? DBNull.Value;
            ins.Parameters["@x"].Value = exit is null ? DBNull.Value : exit.UriId;
            ins.ExecuteNonQuery();
            upd.Parameters["@visit"].Value = id;
            upd.Parameters["@v"].Value = visitor;
            upd.Parameters["@s"].Value = visit[0].Ts;
            upd.Parameters["@e"].Value = visit[^1].Ts;
            upd.ExecuteNonQuery();
            start = i;
        }
    }

    /// <summary>The rules, in order. The first that fits decides the label.</summary>
    internal static (VisitorLabel, string) Label(Agent agent, IReadOnlyList<Req> reqs)
    {
        switch (agent.Kind)
        {
            case AgentKind.NamedBot:
                return (VisitorLabel.KnownBot, $"Agent says {agent.Bot ?? agent.Browser}");
            case AgentKind.Script:
                return (VisitorLabel.LikelyBot, $"Agent is {agent.Browser}, a script or tool, not a browser");
            case AgentKind.Empty:
                return (VisitorLabel.LikelyBot, "No user agent at all");
            case AgentKind.Unknown:
                return (VisitorLabel.LikelyBot, $"Agent \"{agent.Browser}\" isn't a web browser");
            case AgentKind.Partial:
                return (VisitorLabel.LikelyBot, "Agent starts like a browser's but names no browser");
        }

        var probe = reqs.FirstOrDefault(r => r.Probe);
        if (probe is not null)
            return (VisitorLabel.LikelyBot, $"Asked for {probe.Uri}, which scanners probe for");

        int burst = MaxBurst(reqs);
        if (burst >= BurstRequests)
            return (VisitorLabel.LikelyBot, $"{burst} page requests within {BurstWindowSeconds} s");

        if (reqs.Any(r => r.Uri.Equals("/robots.txt", StringComparison.OrdinalIgnoreCase)))
            return (VisitorLabel.LikelyBot, "Fetched robots.txt, which browsers don't do");

        int pages = reqs.Count(r => r.Page), assets = reqs.Count(r => r.Asset);
        if (assets > 0)
            return (VisitorLabel.Person, "Browser agent; loads CSS, scripts or images like a browser");

        var first = DateTimeOffset.FromUnixTimeSeconds(reqs[0].Ts).UtcDateTime;
        if (BrowserAge.IsStale(agent.Browser, agent.Version, first))
            return (VisitorLabel.LikelyBot,
                $"Claims {agent.Browser} {agent.Version}, which was over 8 months out of date on {first:yyyy-MM-dd}, and loaded no CSS or images");

        if (!reqs.Any(r => r.Method == "GET"))
            return (VisitorLabel.LikelyBot, $"Only {string.Join("/", reqs.Select(r => r.Method).Distinct())} requests; browsers fetch pages with GET");

        if (pages > 2)
            return (VisitorLabel.LikelyBot, $"Fetched {pages} pages but never CSS or images");

        if (pages == 0 && reqs.All(r => r.Status >= 400))
            return (VisitorLabel.LikelyBot, "Every request failed and no page was viewed");

        return (VisitorLabel.Unsure, pages == 0
            ? "Browser agent, but no page loaded"
            : $"Browser agent, but only {pages} page{(pages == 1 ? "" : "s")} and nothing else loaded");
    }

    // Counts only non-asset requests: a browser legitimately fetches a page
    // and dozens of CSS, script and image files within a second or two.
    private static int MaxBurst(IReadOnlyList<Req> reqs)
    {
        var ts = reqs.Where(r => !r.Asset).Select(r => r.Ts).ToList();
        int best = 0, lo = 0;
        for (int hi = 0; hi < ts.Count; hi++)
        {
            while (ts[hi] - ts[lo] >= BurstWindowSeconds) lo++;
            best = Math.Max(best, hi - lo + 1);
        }
        return best;
    }
}
