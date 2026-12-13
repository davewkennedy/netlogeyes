using Microsoft.Data.Sqlite;
using NetLogEyes.Core.Signatures;

namespace NetLogEyes.Core.Storage;

// CVE attribution (REQUIREMENTS 10.13). What a request matches depends only
// on its path, query and method, so it is kept once per distinct combination
// that matches something (cve_targets), not on every line: a site with 1.3 M
// lines has a few thousand. A request's CVEs are a lookup by primary key.
public sealed partial class LogStore
{
    private const string CveKey = "cve_signatures";
    private CveMatcher? _ownCves;

    /// <summary>
    /// The signatures lines are matched against: the installed ones, unless
    /// set. When they change, every stored line is matched again the next
    /// time the CVEs are asked for.
    /// </summary>
    public CveMatcher Cves
    {
        get => _ownCves ?? CveSignatures.Current;
        set => _ownCves = value;
    }

    // The stamp the stored matches are known to have.
    private string? _cvesStamp;

    /// <summary>True if the stored matches are from other signatures (or none): EnsureCves will take a moment.</summary>
    public bool NeedsCves
    {
        get
        {
            if (_cvesStamp == Cves.Stamp) return false;
            using var cmd = Cmd("SELECT value FROM meta WHERE key = @k", ("@k", CveKey));
            _cvesStamp = cmd.ExecuteScalar() as string;
            return _cvesStamp != Cves.Stamp;
        }
    }

    /// <summary>
    /// Matches the stored lines, if that hasn't been done with these
    /// signatures. Lines added by an import are matched as they come in.
    /// </summary>
    public void EnsureCves(CancellationToken ct = default)
    {
        if (!NeedsCves) return;
        var matcher = Cves;
        var candidates = new Dictionary<long, CveMatcher.Candidates>();
        using (var cmd = Cmd("SELECT id, text FROM uris"))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                ct.ThrowIfCancellationRequested();
                if (matcher.For(r.GetString(1)) is { } c) candidates[r.GetInt64(0)] = c;
            }

        using var tx = _db.BeginTransaction();
        Exec("DELETE FROM cve_targets", tx);
        Exec("DROP TABLE IF EXISTS temp.cve_uris", tx);
        Exec("CREATE TEMP TABLE cve_uris(id INTEGER PRIMARY KEY)", tx);
        foreach (var id in candidates.Keys) Exec("INSERT INTO temp.cve_uris(id) VALUES (@id)", tx, ("@id", id));
        var asked = new List<(long Uri, long? Query, string Method, string? Text)>();
        // One pass over the requests; only the few paths with a signature go further.
        using (var cmd = Cmd("""
            SELECT g.uri_id, g.query_id, g.method, q.text FROM (
                SELECT DISTINCT r.uri_id, r.query_id, r.method FROM requests r WHERE r.uri_id IN (SELECT id FROM temp.cve_uris)
            ) g LEFT JOIN queries q ON q.id = g.query_id
            """, tx))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                asked.Add((r.GetInt64(0), r.IsDBNull(1) ? null : r.GetInt64(1), r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3)));
        foreach (var (uri, query, method, text) in asked)
        {
            ct.ThrowIfCancellationRequested();
            AddCveTarget(candidates[uri], uri, query, method, text, tx);
        }
        Exec("DROP TABLE temp.cve_uris", tx);
        Exec("INSERT OR REPLACE INTO meta(key, value) VALUES (@k, @v)", tx, ("@k", CveKey), ("@v", matcher.Stamp));
        tx.Commit();
        _cvesStamp = matcher.Stamp;
    }

    private void AddCveTarget(CveMatcher.Candidates c, long uri, long? query, string method, string? text, SqliteTransaction tx)
    {
        var found = c.Match(method, text);
        if (found.Count == 0) return;
        Exec("INSERT OR REPLACE INTO cve_targets(uri_id, query_id, method, cves, severity) VALUES (@u, @q, @m, @c, @s)", tx,
            ("@u", uri), ("@q", query ?? 0), ("@m", method), ("@c", CveMatcher.CveText(found)), ("@s", CveMatcher.WorstSeverity(found)));
    }

    /// <summary>Matches lines as an import adds them, each distinct request once.</summary>
    private sealed class CveImport
    {
        private readonly LogStore _s;
        private readonly Dictionary<long, CveMatcher.Candidates?> _byUri = new();
        private readonly HashSet<(long, long?, string)> _done = new();

        public CveImport(LogStore s) => _s = s;

        public void Add(long uri, string path, long? query, string? text, string method, SqliteTransaction tx)
        {
            if (!_byUri.TryGetValue(uri, out var c)) _byUri[uri] = c = _s.Cves.For(path);
            if (c is not null && _done.Add((uri, query, method))) _s.AddCveTarget(c, uri, query, method, text, tx);
        }
    }
}
