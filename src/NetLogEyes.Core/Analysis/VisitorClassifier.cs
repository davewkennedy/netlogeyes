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

    // Loads the visitors' agents, hand-set labels and sites, by way of a
    // temp table of their ids.
    private (Dictionary<long, Agent> Agents, Dictionary<long, int> Overrides, Dictionary<long, long> Sites)
        Load(IReadOnlyCollection<long> visitorIds, SqliteTransaction tx)
    {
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
        var sites = new Dictionary<long, long>();
        using (var cmd = _store.Cmd("""
            SELECT v.id, a.kind, a.browser, a.browser_version, a.bot_name, v.override_label, v.site_id
            FROM visitors v JOIN agents a ON a.id = v.agent_id
            WHERE v.id IN (SELECT id FROM touched)
            """, tx))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                agents[r.GetInt64(0)] = new Agent((AgentKind)r.GetInt32(1), r.GetString(2), r.GetString(3),
                    r.IsDBNull(4) ? null : r.GetString(4));
                if (!r.IsDBNull(5)) overrides[r.GetInt64(0)] = r.GetInt32(5);
                sites[r.GetInt64(0)] = r.GetInt64(6);
            }

        return (agents, overrides, sites);
    }

    public int Reclassify(IReadOnlyCollection<long> visitorIds)
    {
        using var tx = _store.Connection.BeginTransaction();
        var (agents, overrides, sites) = Load(visitorIds, tx);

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
        using var read = _store.Cmd(ReadSql, tx, ("@v", 0L));
        read.Prepare();

        // One visitor at a time: the rows are fully read before any of them
        // are updated, which SQLite requires for well-defined results.
        int count = 0;
        var reqs = new List<Req>();
        foreach (var current in visitorIds)
        {
            Read(read, current, reqs);
            if (reqs.Count == 0) continue;
            var agent = agents.GetValueOrDefault(current) ?? new Agent(AgentKind.Unknown, "Other", "", null);
            var traps = sites.TryGetValue(current, out var site) ? Traps(site, tx) : [];
            var (label, reason) = Label(agent, reqs, traps);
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

    private const string ReadSql = """
        SELECT r.id, r.ts, r.method, r.status, r.is_page, r.is_asset, r.is_probe, r.uri_id, r.referer_id, u.text
        FROM requests r JOIN uris u ON u.id = r.uri_id
        WHERE r.visitor_id = @v ORDER BY r.ts, r.id
        """;

    private static void Read(SqliteCommand read, long visitor, List<Req> reqs)
    {
        reqs.Clear();
        read.Parameters["@v"].Value = visitor;
        using var rd = read.ExecuteReader();
        while (rd.Read())
            reqs.Add(new Req(rd.GetInt64(0), rd.GetInt64(1), rd.GetString(2), rd.GetInt32(3),
                rd.GetInt64(4) == 1, rd.GetInt64(5) == 1, rd.GetInt64(6) == 1, rd.GetInt64(7),
                rd.IsDBNull(8) ? null : rd.GetInt64(8), rd.GetString(9)));
    }

    /// <summary>
    /// Labels the visitors again without touching their visits: for a rule
    /// change that can only move labels (trap paths, REQUIREMENTS 7.7.3).
    /// Writes only where the label or reason changed, so a visitor whose
    /// answer is the same costs a read. Returns how many changed.
    /// </summary>
    public int Relabel(IReadOnlyCollection<long> visitorIds)
    {
        // One transaction for all of them: a visitor's requests are spread
        // over the whole table, so per-visitor updates (or batches) would
        // write the same pages again and again. The new labels go in a
        // temp table and the requests are updated in one pass, in table
        // order, so each page is written once.
        using var tx = _store.Connection.BeginTransaction();
        var (agents, overrides, sites) = Load(visitorIds, tx);
        var old = new Dictionary<long, (int, string?)>();
        using (var cmd = _store.Cmd("SELECT id, label, reason FROM visitors WHERE id IN (SELECT id FROM touched)", tx))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) old[r.GetInt64(0)] = (r.GetInt32(1), r.IsDBNull(2) ? null : r.GetString(2));
        _store.Exec("CREATE TEMP TABLE IF NOT EXISTS relabel(visitor_id INTEGER PRIMARY KEY, label INTEGER NOT NULL)", tx);
        _store.Exec("DELETE FROM relabel", tx);
        using var updVisitor = _store.Cmd("UPDATE visitors SET label = @l, reason = @r WHERE id = @id", tx,
            ("@l", 0), ("@r", ""), ("@id", 0L));
        using var insLabel = _store.Cmd("INSERT INTO relabel(visitor_id, label) VALUES (@v, @l)", tx, ("@v", 0L), ("@l", 0));
        using var read = _store.Cmd(ReadSql, tx, ("@v", 0L));
        read.Prepare();
        int changed = 0, moved = 0;
        var reqs = new List<Req>();
        foreach (var current in visitorIds)
        {
            Read(read, current, reqs);
            if (reqs.Count == 0) continue;
            var agent = agents.GetValueOrDefault(current) ?? new Agent(AgentKind.Unknown, "Other", "", null);
            var traps = sites.TryGetValue(current, out var site) ? Traps(site, tx) : [];
            var (label, reason) = Label(agent, reqs, traps);
            var was = old.TryGetValue(current, out var w) ? w : (-1, null);
            if (was == ((int)label, reason)) continue;
            updVisitor.Parameters["@l"].Value = (int)label;
            updVisitor.Parameters["@r"].Value = reason;
            updVisitor.Parameters["@id"].Value = current;
            updVisitor.ExecuteNonQuery();
            changed++;
            // Same label with a new reason, or a label set by hand: the
            // requests keep theirs.
            if (was.Item1 == (int)label || overrides.ContainsKey(current)) continue;
            insLabel.Parameters["@v"].Value = current;
            insLabel.Parameters["@l"].Value = (int)label;
            insLabel.ExecuteNonQuery();
            moved++;
        }
        // "+visitor_id" keeps SQLite off the visitor index, which would
        // visit the rows in random order; a scan goes in table order.
        if (moved > 0)
            _store.Exec("""
                UPDATE requests SET label = (SELECT c.label FROM relabel c WHERE c.visitor_id = requests.visitor_id)
                WHERE +visitor_id IN (SELECT visitor_id FROM relabel)
                """, tx);
        tx.Commit();
        return changed;
    }

    // Each site's trap paths, read once per classifier.
    private readonly Dictionary<long, IReadOnlyList<string>> _traps = new();

    private IReadOnlyList<string> Traps(long site, SqliteTransaction tx)
    {
        if (!_traps.TryGetValue(site, out var list)) _traps[site] = list = _store.ReadTrapPaths(site, tx);
        return list;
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
    internal static (VisitorLabel, string) Label(Agent agent, IReadOnlyList<Req> reqs, IReadOnlyList<string>? traps = null)
    {
        // A bot that names itself stays Known, trap or not.
        if (agent.Kind == AgentKind.NamedBot)
            return (VisitorLabel.KnownBot, $"Agent says {agent.Bot ?? agent.Browser}");

        // A trap is the plainest evidence there is, so it is named first
        // (REQUIREMENTS 7.7): only someone who read robots.txt and went
        // looking asks for a path that is linked nowhere.
        if (traps is { Count: > 0 })
            foreach (var r in reqs)
                if (TrapPaths.Match(r.Uri, traps) is { } trap)
                    return (VisitorLabel.LikelyBot, TrapPaths.Reason(trap));

        switch (agent.Kind)
        {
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
