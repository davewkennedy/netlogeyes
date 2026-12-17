using NetLogEyes.Core.Signatures;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Analysis;

/// <summary>
/// One CVE on the Attacks screen (REQUIREMENTS 15): the lines that look like
/// its published probe. Name and severity are its signature's (the worst one
/// if several name it).
/// </summary>
/// <param name="Answered">Lines the server answered with a 2xx.</param>
/// <param name="Cells">
/// The CVE column's values that hold this CVE, as the raw log shows and
/// filters them: "CVE-2021-41773" and "CVE-2021-41773, CVE-2021-42013".
/// </param>
public sealed record CveAttack(string Cve, string Name, string Severity, long Requests, long Addresses,
    long Answered, DateTime FirstUtc, DateTime LastUtc, IReadOnlyList<string> Cells)
{
    /// <summary>0 for Critical, 1 for High... as CveMatcher.Severities lists them: for sorting.</summary>
    public int SeverityRank => CveMatcher.Rank(Severity);
}

/// <summary>Lines with a threat (ThreatSignals) and no CVE, for one threat.</summary>
public sealed record ThreatAttack(string Threat, long Requests, long Addresses, long Answered,
    DateTime FirstUtc, DateTime LastUtc);

/// <summary>The Attacks screen.</summary>
/// <param name="CveRequests">Lines with a CVE; one with several counts once here, and under each of them.</param>
/// <param name="SeveralCves">Lines that match more than one CVE.</param>
/// <param name="ThreatRequests">Lines with a threat and no CVE.</param>
/// <param name="Hidden">Attack lines that People only or Bots only leaves out; 0 for everyone.</param>
public sealed record AttackSummary(IReadOnlyList<CveAttack> Cves, IReadOnlyList<ThreatAttack> Threats,
    long CveRequests, long SeveralCves, long ThreatRequests, long Hidden);

public sealed partial class Analytics
{
    /// <summary>
    /// The CVEs probed for in a scope, busiest first, and the lines with a
    /// threat but no CVE by threat. A line that matches several CVEs counts
    /// toward each. <paramref name="cves"/> is the scope of the CVE list,
    /// <paramref name="threats"/> that of the threat list: the screen leaves
    /// out its own field's Show only filters, so the other rows stay to
    /// click. Found through the attack index: well under a second on a
    /// large database.
    /// </summary>
    public AttackSummary Attacks(QueryScope cves, QueryScope threats)
    {
        _store.EnsureCves();
        _store.EnsureThreat();
        // One FilterSql for every clause: its temp tables are numbered, so
        // the clauses' own id tables never take each other's names.
        var sql = new FilterSql(_store);
        bool indexed = sql.AttackIndex;

        // Every target (path, query string, method) with a CVE, and each
        // CVE of each: a cell can name several.
        var targets = sql.CveTargets();
        var each = sql.Temp("(tid INTEGER NOT NULL, cve TEXT NOT NULL, PRIMARY KEY (tid, cve)) WITHOUT ROWID");
        var cells = new Dictionary<long, string>();
        using (var cmd = _store.Cmd($"SELECT tid, cves FROM {targets}"))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) cells[r.GetInt64(0)] = r.GetString(1);
        using (var tx = _store.Connection.BeginTransaction(deferred: true))
        {
            using (var ins = _store.Cmd($"INSERT OR IGNORE INTO {each} VALUES (@t, @c)", tx, ("@t", 0L), ("@c", "")))
            {
                ins.Prepare();
                foreach (var (tid, text) in cells)
                    foreach (var cve in Split(text))
                    {
                        ins.Parameters["@t"].Value = tid;
                        ins.Parameters["@c"].Value = cve;
                        ins.ExecuteNonQuery();
                    }
            }
            tx.Commit();
        }

        // The CVE lines in a scope: a lookup in the attack index per target,
        // or, without it, a pass over the scope's lines.
        string CveFrom(QueryScope q, List<(string, object?)> args)
        {
            var (where, a) = sql.Where(q);
            args.AddRange(a);
            const string match = "r.query_id IS t.q AND r.uri_id = t.uri_id AND r.method = t.method";
            return indexed
                ? FilterSql.Driven(where, $"{targets} t CROSS JOIN {FilterSql.ByAttackIndex}", match)
                : FilterSql.Driven(where, $"requests r CROSS JOIN {targets} t", match);
        }
        var lines = sql.Temp("(id INTEGER PRIMARY KEY, tid INTEGER NOT NULL, ip INTEGER NOT NULL, ok INTEGER NOT NULL, ts INTEGER NOT NULL)");
        var cveArgs = new List<(string, object?)>();
        var cveFrom = CveFrom(cves, cveArgs);
        Run($"INSERT OR IGNORE INTO {lines} SELECT r.id, t.tid, r.ip_id, r.status BETWEEN 200 AND 299, r.ts {cveFrom}", cveArgs);

        var signatures = Worst(_store.Cves);
        var cellsOf = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        using (var cmd = _store.Cmd($"SELECT DISTINCT e.cve, t.cves FROM {lines} l JOIN {each} e ON e.tid = l.tid JOIN {targets} t ON t.tid = l.tid"))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                if (!cellsOf.TryGetValue(r.GetString(0), out var c)) cellsOf[r.GetString(0)] = c = new List<string>();
                c.Add(r.GetString(1));
            }
        var list = new List<CveAttack>();
        using (var cmd = _store.Cmd($"""
            SELECT e.cve, COUNT(*), COUNT(DISTINCT l.ip), SUM(l.ok), MIN(l.ts), MAX(l.ts)
            FROM {lines} l JOIN {each} e ON e.tid = l.tid GROUP BY e.cve
            """))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                var cve = r.GetString(0);
                signatures.TryGetValue(cve, out var sig);
                list.Add(new CveAttack(cve, sig?.Name ?? "", sig?.Severity ?? "Unknown", r.GetInt64(1), r.GetInt64(2),
                    r.GetInt64(3), Utc(r.GetInt64(4)), Utc(r.GetInt64(5)),
                    cellsOf.TryGetValue(cve, out var c) ? c.Order(StringComparer.Ordinal).ToList() : new List<string>()));
            }
        long cveLines = Scalar($"SELECT COUNT(*) FROM {lines}");
        long several = Scalar($"SELECT COUNT(*) FROM {lines} l JOIN {targets} t ON t.tid = l.tid WHERE t.cves LIKE '%,%'");

        // The lines with a threat and no CVE: from the threats' lines, found
        // by lookup, or, without the index, a pass over the scope's lines.
        var threatLines = indexed ? sql.ThreatLineIds(sql.StoredThreats()) : null;
        (string Threat, string From) ThreatFrom(QueryScope q, List<(string, object?)> args)
        {
            var (where, a) = sql.Where(q);
            args.AddRange(a);
            const string noCve = "NOT EXISTS (SELECT 1 FROM cve_targets c WHERE c.uri_id = r.uri_id " +
                                 "AND c.query_id = COALESCE(r.query_id, 0) AND c.method = r.method)";
            return threatLines is not null
                ? ("x.threat", FilterSql.Driven(where, $"{threatLines} x CROSS JOIN requests r", $"r.id = x.id AND {noCve}"))
                : (FilterSql.ThreatExprSql, $"{where} AND {FilterSql.ThreatExprSql} <> '' AND {noCve}");
        }
        var threatArgs = new List<(string, object?)>();
        var (threat, threatFrom) = ThreatFrom(threats, threatArgs);
        var threatList = new List<ThreatAttack>();
        using (var cmd = _store.Cmd($"""
            SELECT {threat}, COUNT(*), COUNT(DISTINCT r.ip_id), SUM(r.status BETWEEN 200 AND 299), MIN(r.ts), MAX(r.ts)
            {threatFrom} GROUP BY 1
            """))
        {
            FilterSql.Bind(cmd, threatArgs);
            using var r = cmd.ExecuteReader();
            while (r.Read())
                threatList.Add(new ThreatAttack(r.GetString(0), r.GetInt64(1), r.GetInt64(2), r.GetInt64(3),
                    Utc(r.GetInt64(4)), Utc(r.GetInt64(5))));
        }
        long threatCount = threatList.Sum(t => t.Requests);

        // With one group shown: the attack lines of the other.
        long hidden = 0;
        if (cves.Group != VisitorGroup.All)
        {
            var args = new List<(string, object?)>();
            var clause = CveFrom(cves.With(group: VisitorGroup.All), args);
            hidden += Scalar($"SELECT COUNT(*) {clause}", args) - cveLines;
        }
        if (threats.Group != VisitorGroup.All)
        {
            var args = new List<(string, object?)>();
            var (_, clause) = ThreatFrom(threats.With(group: VisitorGroup.All), args);
            hidden += Scalar($"SELECT COUNT(*) {clause}", args) - threatCount;
        }

        return new AttackSummary(
            list.OrderByDescending(c => c.Requests).ThenBy(c => c.Cve, StringComparer.OrdinalIgnoreCase).ToList(),
            threatList.OrderByDescending(t => t.Requests).ThenBy(t => t.Threat, StringComparer.OrdinalIgnoreCase).ToList(),
            cveLines, several, threatCount, hidden);
    }

    private void Run(string sql, List<(string, object?)> args)
    {
        using var cmd = _store.Cmd(sql);
        FilterSql.Bind(cmd, args);
        cmd.ExecuteNonQuery();
    }

    private long Scalar(string sql, List<(string, object?)>? args = null)
    {
        using var cmd = _store.Cmd(sql);
        if (args is not null) FilterSql.Bind(cmd, args);
        return Convert.ToInt64(cmd.ExecuteScalar() ?? 0L);
    }


    // "CVE-2021-41773, CVE-2021-42013" as its CVEs.
    internal static IEnumerable<string> Split(string cell) =>
        cell.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    // Each CVE's signature: the worst one that names it, then the first.
    private static Dictionary<string, CveSignature> Worst(CveMatcher matcher)
    {
        var names = new Dictionary<string, CveSignature>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in matcher.Signatures)
            foreach (var cve in s.Cves)
                if (!names.TryGetValue(cve, out var had) || CveMatcher.Rank(s.Severity) < CveMatcher.Rank(had.Severity))
                    names[cve] = s;
        return names;
    }
}
