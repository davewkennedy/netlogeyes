using System.Diagnostics;
using NetLogEyes.Core.Analysis;

namespace NetLogEyes.Core.Storage;

public sealed record RecheckProgress(string Step, long Done, long Total);
public sealed record RecheckResult(long RequestsChanged, int AgentsChanged, int VisitorsRechecked, TimeSpan Elapsed)
{
    /// <summary>Something the user should know (for now: not enough disk
    /// space to rebuild the tables after an upgrade), or null.</summary>
    public string? Warning { get; init; }
}

// Bringing stored data up to the current rules. What a request is (page,
// asset, probe), what an agent is, and who is a bot are all decided at
// import and stored. When those rules change, data imported earlier keeps
// the old answers until it is rechecked; Recheck does that from what is
// already in the database, without reading the log files again.
public sealed partial class LogStore
{
    /// <summary>
    /// The version of the rules that decide what is stored at import:
    /// RequestKinds (IsAsset, IsProbe, IsPageView), UserAgentParser,
    /// BrowserAge and VisitorClassifier. Bump it whenever any of them
    /// changes meaning; every site is then rechecked on its next start.
    /// </summary>
    /// <remarks>1 = milestone 1; 2 = probes by path segment (Peggy's review).</remarks>
    public const int RulesVersion = 3; // 3: requests.label and visits.exit_uri_id filled

    private static string RulesKey(long siteId) => $"rules:{siteId}";

    /// <summary>
    /// True if the site has data classified under other rules than the
    /// current ones, or an import that didn't finish. A site with no data
    /// never needs it.
    /// </summary>
    public bool NeedsRecheck(long siteId)
    {
        using (var any = Cmd("SELECT EXISTS (SELECT 1 FROM requests WHERE site_id = @s)", ("@s", siteId)))
            if ((long)any.ExecuteScalar()! == 0) return false;
        // No stamp at all: imported before stamps existed, i.e. version 1.
        using var cmd = Cmd("SELECT value FROM meta WHERE key = @k", ("@k", RulesKey(siteId)));
        return cmd.ExecuteScalar() is not string v || v != RulesVersion.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    internal void SetRulesVersion(long siteId, int version) =>
        Exec("INSERT OR REPLACE INTO meta(key, value) VALUES (@k, @v)",
            ("@k", RulesKey(siteId)), ("@v", version.ToString(System.Globalization.CultureInfo.InvariantCulture)));

    /// <summary>
    /// Applies the current rules to everything stored for the site: request
    /// kinds, parsed agents, labels, visits and the site's own hosts. Label
    /// overrides are kept. Each step commits in batches; if it is cancelled
    /// or fails, the site still needs a recheck and the next one starts over.
    /// </summary>
    public RecheckResult Recheck(long siteId, IProgress<RecheckProgress>? progress = null, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        // Marked unchecked first, so a stop part-way is never taken as done.
        SetRulesVersion(siteId, 0);

        string? warning = RebuildTables(progress, ct);
        int agents = RecheckAgents(progress, ct);
        long requests = RecheckRequests(siteId, progress, ct);
        int visitors = RecheckVisitors(siteId, progress, ct);

        ct.ThrowIfCancellationRequested();
        progress?.Report(new RecheckProgress("Finding the site's own addresses", 0, 1));
        DetectOwnHosts(siteId);
        SetRulesVersion(siteId, RulesVersion);
        progress?.Report(new RecheckProgress("Done", 1, 1));
        return new RecheckResult(requests, agents, visitors, sw.Elapsed) { Warning = warning };
    }

    // Agents are shared by all sites; there are few of them (thousands, not
    // millions), so they are parsed again in C# and only changes written.
    private int RecheckAgents(IProgress<RecheckProgress>? progress, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var rows = new List<(long Id, string Text, AgentInfo Old)>();
        using (var cmd = Cmd("SELECT id, text, browser, browser_version, os, device, kind, bot_name FROM agents"))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                rows.Add((r.GetInt64(0), r.GetString(1), new AgentInfo(r.GetString(2), r.GetString(3), r.GetString(4),
                    r.GetString(5), (AgentKind)r.GetInt32(6), r.IsDBNull(7) ? null : r.GetString(7))));
        progress?.Report(new RecheckProgress("Reading user agents again", 0, rows.Count));

        int changed = 0;
        using var tx = _db.BeginTransaction();
        using var upd = Cmd("""
            UPDATE agents SET browser = @b, browser_version = @v, os = @o, device = @d, kind = @k, bot_name = @n
            WHERE id = @id
            """, tx, ("@b", ""), ("@v", ""), ("@o", ""), ("@d", ""), ("@k", 0), ("@n", null), ("@id", 0L));
        foreach (var (id, text, old) in rows)
        {
            var now = UserAgentParser.Parse(text);
            if (now == old) continue;
            upd.Parameters["@b"].Value = now.Browser;
            upd.Parameters["@v"].Value = now.BrowserVersion;
            upd.Parameters["@o"].Value = now.Os;
            upd.Parameters["@d"].Value = now.Device;
            upd.Parameters["@k"].Value = (int)now.Kind;
            upd.Parameters["@n"].Value = (object?)now.BotName ?? DBNull.Value;
            upd.Parameters["@id"].Value = id;
            upd.ExecuteNonQuery();
            changed++;
        }
        tx.Commit();
        progress?.Report(new RecheckProgress("Reading user agents again", rows.Count, rows.Count));
        return changed;
    }

    private const long RequestBatch = 250_000;

    // The kind of a request depends only on its URL, method and status. The
    // URL rules run once per distinct URL in C#; the rest is one UPDATE per
    // batch of request ids, written only where something changed.
    private long RecheckRequests(long siteId, IProgress<RecheckProgress>? progress, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        using (var tx = _db.BeginTransaction())
        {
            Exec("CREATE TEMP TABLE IF NOT EXISTS uri_kind(id INTEGER PRIMARY KEY, asset INTEGER, probe INTEGER, pageable INTEGER)", tx);
            Exec("DELETE FROM uri_kind", tx);
            using var ins = Cmd("INSERT INTO uri_kind(id, asset, probe, pageable) VALUES (@id, @a, @p, @g)", tx,
                ("@id", 0L), ("@a", 0), ("@p", 0), ("@g", 0));
            ins.Prepare();
            var uris = new List<(long, string)>();
            using (var cmd = Cmd("SELECT id, text FROM uris", tx))
            using (var r = cmd.ExecuteReader())
                while (r.Read()) uris.Add((r.GetInt64(0), r.GetString(1)));
            foreach (var (id, text) in uris)
            {
                ins.Parameters["@id"].Value = id;
                ins.Parameters["@a"].Value = RequestKinds.IsAsset(text) ? 1 : 0;
                ins.Parameters["@p"].Value = RequestKinds.IsProbe(text) ? 1 : 0;
                ins.Parameters["@g"].Value = RequestKinds.IsPageUri(text) ? 1 : 0;
                ins.ExecuteNonQuery();
            }
            tx.Commit();
        }

        long lo, hi;
        using (var cmd = Cmd("SELECT MIN(id), MAX(id) FROM requests WHERE site_id = @s", ("@s", siteId)))
        using (var r = cmd.ExecuteReader())
        {
            r.Read();
            if (r.IsDBNull(0)) return 0;
            lo = r.GetInt64(0);
            hi = r.GetInt64(1);
        }
        long total = hi - lo + 1, changed = 0;
        const string page = "(requests.method = 'GET' AND requests.status < 400 AND k.pageable)";
        for (long from = lo; from <= hi; from += RequestBatch)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report(new RecheckProgress("Sorting pages, files and probes", from - lo, total));
            using var tx = _db.BeginTransaction();
            changed += Exec($"""
                UPDATE requests SET is_asset = k.asset, is_probe = k.probe, is_page = {page}
                FROM uri_kind k
                WHERE k.id = requests.uri_id AND requests.site_id = @s AND requests.id >= @lo AND requests.id < @hi
                  AND (requests.is_asset != k.asset OR requests.is_probe != k.probe OR requests.is_page != {page})
                """, tx, ("@s", siteId), ("@lo", from), ("@hi", from + RequestBatch));
            tx.Commit();
        }
        progress?.Report(new RecheckProgress("Sorting pages, files and probes", total, total));
        return changed;
    }

    private const int VisitorBatch = 5_000;

    private int RecheckVisitors(long siteId, IProgress<RecheckProgress>? progress, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var ids = new List<long>();
        using (var cmd = Cmd("SELECT id FROM visitors WHERE site_id = @s ORDER BY id", ("@s", siteId)))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) ids.Add(r.GetInt64(0));

        var classifier = new VisitorClassifier(this);
        int done = 0;
        for (int i = 0; i < ids.Count; i += VisitorBatch)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report(new RecheckProgress("Sorting people from bots", i, ids.Count));
            done += classifier.Reclassify(ids.GetRange(i, Math.Min(VisitorBatch, ids.Count - i)));
        }
        // Visitors with no requests left (removed before removal cleaned
        // up after itself) would never come from a fresh import.
        using (var tx = _db.BeginTransaction())
        {
            const string empty = "SELECT id FROM visitors v WHERE v.site_id = @s " +
                                 "AND NOT EXISTS (SELECT 1 FROM requests r WHERE r.visitor_id = v.id)";
            Exec($"DELETE FROM visits WHERE visitor_id IN ({empty})", tx, ("@s", siteId));
            Exec($"DELETE FROM visitors WHERE id IN ({empty})", tx, ("@s", siteId));
            tx.Commit();
        }
        progress?.Report(new RecheckProgress("Sorting people from bots", ids.Count, ids.Count));
        return done;
    }
}
