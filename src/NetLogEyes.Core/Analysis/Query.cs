using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Analysis;

/// <summary>What the screens are asking about.</summary>
public sealed class QueryScope
{
    /// <summary>The site; with several shown together, the one picked last (REQUIREMENTS 16).</summary>
    public long SiteId { get; init; }

    /// <summary>
    /// Every site the screens show together (REQUIREMENTS 16.3), SiteId
    /// among them: their lines are counted as one. Empty: SiteId alone.
    /// </summary>
    public IReadOnlyList<long> SiteIds { get; init; } = Array.Empty<long>();

    /// <summary>The sites asked about: SiteIds, or SiteId alone. Never empty.</summary>
    public IReadOnlyList<long> Sites => SiteIds.Count > 0 ? SiteIds : new[] { SiteId };

    public DateTime FromUtc { get; init; } = DateTime.MinValue;
    public DateTime ToUtc { get; init; } = DateTime.MaxValue;

    /// <summary>Everyone, people only, or bots only (Unsure counts as a bot).</summary>
    public VisitorGroup Group { get; init; }

    /// <summary>Active filters. Disabled ones and the wrong scope are ignored.</summary>
    public IReadOnlyList<FilterDefinition> Filters { get; init; } = Array.Empty<FilterDefinition>();

    /// <summary>True when the raw log is asking, so Raw-log-only filters apply.</summary>
    public bool ForRawLog { get; init; }

    /// <summary>
    /// The display time zone (REQUIREMENTS 11.4). Dates and times typed in
    /// a query filter (time >= '2026-11-01') are read in it.
    /// </summary>
    public TimeZoneInfo TimeZone { get; init; } = TimeZoneInfo.Local;

    /// <summary>The same scope with some settings changed.</summary>
    internal QueryScope With(VisitorGroup? group = null, bool? forRawLog = null,
        IReadOnlyList<FilterDefinition>? filters = null, DateTime? fromUtc = null, DateTime? toUtc = null) => new()
    {
        SiteId = SiteId, SiteIds = SiteIds, FromUtc = fromUtc ?? FromUtc, ToUtc = toUtc ?? ToUtc,
        Group = group ?? Group,
        ForRawLog = forRawLog ?? ForRawLog,
        Filters = filters ?? Filters,
        TimeZone = TimeZone,
    };
}

/// <summary>
/// Turns a <see cref="QueryScope"/> into SQL. Filters on dictionary columns
/// (IP, page, agent...) are resolved in C# against the distinct values and
/// loaded into temporary id tables, so any matching rule (CIDR, wildcards)
/// works without SQL tricks.
/// </summary>
internal sealed partial class FilterSql
{
    private readonly LogStore _store;
    private int _tmp;
    private QueryScope _scope = new();

    public FilterSql(LogStore store) => _store = store;

    /// <summary>The two visitor groups, as conditions on a request r (VisitorLabels.IsPeople).</summary>
    public const string IsPerson = "r.label = 0", IsBot = "r.label >= 1";

    /// <summary>
    /// Builds "FROM ... WHERE ..." for the requests table aliased r. Returns
    /// the clause and its parameters. Labels come from r.label (the
    /// visitor's effective label, stored on each request), so visitors is
    /// not joined: a query that needs other visitor columns joins it itself
    /// (InsertJoins with VisitorJoin).
    /// </summary>
    public (string Sql, List<(string, object?)> Args) Where(QueryScope q)
    {
        var (sites, siteArgs) = SitesIn(q.Sites, "r.site_id", "@site");
        var args = new List<(string, object?)>(siteArgs)
        {
            ("@from", q.FromUtc == DateTime.MinValue ? long.MinValue : new DateTimeOffset(DateTime.SpecifyKind(q.FromUtc, DateTimeKind.Utc)).ToUnixTimeSeconds()),
            ("@to", q.ToUtc == DateTime.MaxValue ? long.MaxValue : new DateTimeOffset(DateTime.SpecifyKind(q.ToUtc, DateTimeKind.Utc)).ToUnixTimeSeconds()),
        };
        // The site comes first: Head, and the joins put in before WHERE, rely on it.
        var sb = new StringBuilder($" FROM requests r WHERE {sites} AND r.ts >= @from AND r.ts < @to");
        if (q.Group == VisitorGroup.People) sb.Append(" AND " + IsPerson);
        else if (q.Group == VisitorGroup.Bots) sb.Append(" AND " + IsBot);

        var active = q.Filters.Where(f => f.Enabled && (q.ForRawLog || f.Scope == FilterScope.Everywhere)).ToList();
        // Show-only filters on the same field widen each other (OR); different
        // fields narrow (AND). Hide filters always narrow.
        _scope = q;
        bool byIds = false;
        foreach (var group in active.Where(f => f.Action == FilterAction.ShowOnly)
                     .GroupBy(f => f.Field == FilterField.RawQuery ? (object)f : f.Field)) // queries each narrow
        {
            var conditions = group.Select(f => Condition(f, args)).ToList();
            // CVE and Threat filters are sets of line ids (AttackSql.cs): a
            // group of them is one set, and the lines are read by their ids.
            if (LineIdSets(conditions) is { } ids)
            {
                sb.Append($" AND r.id IN (SELECT id FROM {ids})");
                byIds = true;
            }
            else sb.Append(" AND (").Append(string.Join(" OR ", conditions)).Append(')');
        }
        foreach (var f in active.Where(f => f.Action == FilterAction.Hide))
            sb.Append(" AND NOT (").Append(Condition(f, args)).Append(')');
        return (byIds ? ReadByIds(sb.ToString()) : sb.ToString(), args);
    }

    private string Condition(FilterDefinition f, List<(string, object?)> args)
    {
        string P(object? v)
        {
            var name = "@f" + args.Count;
            args.Add((name, v));
            return name;
        }
        // Every text field takes the same values: exact text (any case) or a
        // pattern with '*', the raw log's "all N matches" box being "*text*".
        var match = Matcher(f);
        switch (f.Field)
        {
            case FilterField.Status:
            {
                var v = f.Value.Trim().ToLowerInvariant();
                if (v.Length == 3 && v.EndsWith("xx") && char.IsDigit(v[0]))
                {
                    int lo = (v[0] - '0') * 100;
                    return $"r.status BETWEEN {lo} AND {lo + 99}";
                }
                if (v.Contains('*'))
                {
                    // Matched against the code as text: "40*" is 400-409.
                    var codes = Enumerable.Range(0, 1000)
                        .Where(c => match(c.ToString(System.Globalization.CultureInfo.InvariantCulture))).ToList();
                    return codes.Count == 0 ? "0" : $"r.status IN ({string.Join(',', codes)})";
                }
                return int.TryParse(v, out var code) ? $"r.status = {code}" : "0";
            }
            case FilterField.Method:
                // Methods aren't in a dictionary table, so the pattern goes to
                // SQL as LIKE; methods are ASCII, where LIKE ignores case too.
                return $"r.method LIKE {P(Like(f.Value.Trim()))} ESCAPE '\\'";
            case FilterField.Label:
            {
                var labels = Enum.GetValues<VisitorLabel>()
                    .Where(l => match(VisitorLabels.Display(l)) || match(l.ToString())).Select(l => (int)l).ToList();
                return labels.Count == 0 ? "0" : $"r.label IN ({string.Join(',', labels)})";
            }
            case FilterField.Ip:
                return $"r.ip_id IN (SELECT id FROM {IdTable("ips", match)})";
            case FilterField.Page:
                return $"r.uri_id IN (SELECT id FROM {IdTable("uris", match)})";
            // Worked out per address (ips.country); not worked out yet counts as none.
            case FilterField.Country:
                return $"r.ip_id IN (SELECT id FROM {IdTable("ips", match, "COALESCE(country, '')")})";
            // Worked out per distinct path (uris.type), like Page.
            case FilterField.Type:
                _store.EnsureUriTypes();
                return $"r.uri_id IN (SELECT id FROM {IdTable("uris", match, "type")})";
            case FilterField.Threat:
            {
                _store.EnsureThreat();
                // Match the effective threat (the path's, or the query's if the
                // path is clean) against the picked categories; '' is included,
                // so a filter can pick the clean lines too.
                var cats = ThreatSignals.All.Append("").Where(match).ToList();
                if (cats.Count == 0) return "0";
                if (AttackIndex) return ThreatIdSql(cats);   // the same lines, found by lookup (AttackSql.cs)
                return $"{ThreatExprSql} COLLATE NOCASE IN ({string.Join(", ", cats.Select(P))})";
            }
            case FilterField.Cve:
                return CveSql("cves", match, P);
            case FilterField.CveSeverity:
                return CveSql("severity", match, P);
            case FilterField.Query:
                return Nullable("r.query_id", "queries", match);
            case FilterField.Referrer:
                return Nullable("r.referer_id", "referers", match);
            case FilterField.Agent:
                return $"r.agent_id IN (SELECT id FROM {IdTable("agents", match)})";
            // Source and referrer site describe how a VISIT arrived (its first
            // page's referrer), so they match every request of such visits.
            // Links from the site's own pages count as "Direct / none".
            case FilterField.ReferrerHost:
                return $"r.visit_id IN (SELECT vi.id FROM visits vi " +
                       $"WHERE vi.entry_referer_id IN (SELECT id FROM {IdTable("referers", match, "host")}))";
            case FilterField.ReferrerGroup:
            {
                // The groups are the referrer categories plus "Direct / none".
                var groups = new List<string> { "Direct / none" };
                using (var cmd = _store.Cmd("SELECT DISTINCT category FROM referers"))
                using (var r = cmd.ExecuteReader())
                    while (r.Read()) groups.Add(r.GetString(0));
                var picked = groups.Distinct().Where(match).Select(g => P(g)).ToList();
                if (picked.Count == 0) return "0";
                return $"r.visit_id IN (SELECT vi.id FROM visits vi JOIN visitors vv ON vv.id = vi.visitor_id " +
                       "JOIN sites s ON s.id = vv.site_id LEFT JOIN referers rf ON rf.id = vi.entry_referer_id " +
                       "WHERE (CASE WHEN vi.entry_referer_id IS NULL THEN 'Direct / none' " +
                       "WHEN instr(',' || COALESCE(s.own_hosts, '') || ',', ',' || rf.host || ',') > 0 THEN 'Direct / none' " +
                       $"ELSE rf.category END) IN ({string.Join(", ", picked)}))";
            }
            case FilterField.Browser:
                return $"r.agent_id IN (SELECT id FROM {IdTable("agents", match, "browser")})";
            case FilterField.Os:
                return $"r.agent_id IN (SELECT id FROM {IdTable("agents", match, "os")})";
            case FilterField.Device:
                return $"r.agent_id IN (SELECT id FROM {IdTable("agents", match, "device")})";
            case FilterField.RawQuery:
            {
                // A query that doesn't parse matches nothing (FilterFile and
                // the query box keep such queries out; this is the backstop).
                var parse = RawQuery.Parse(f.Value);
                return parse.Query is null ? "0" : QuerySql(parse.Query, args);
            }
            default:
                return "1";
        }
    }

    // A line with no query or referrer stores NULL, which "x IN (...)" turns
    // into NULL rather than false, so "Hide referrer X" also hid every line
    // with no referrer. A missing value is matched as empty text instead,
    // which is also how the raw log's value lists show it.
    private string Nullable(string column, string table, Func<string, bool> match) =>
        match("")
            ? $"({column} IS NULL OR {column} IN (SELECT id FROM {IdTable(table, match)}))"
            : $"({column} IS NOT NULL AND {column} IN (SELECT id FROM {IdTable(table, match)}))";

    /// <summary>Adds joins to a clause from <see cref="Where"/>, before its WHERE.</summary>
    /// <summary>For InsertJoins: the visitor of each request, as v.</summary>
    internal const string VisitorJoin = "JOIN visitors v ON v.id = r.visitor_id";

    // A request's effective threat (ThreatSignals): its path's category, or
    // its query's if the path is clean, '' if neither. Correlated subqueries,
    // so it needs no join and can drop into any clause over requests r.
    internal const string ThreatExprSql =
        "COALESCE(NULLIF((SELECT threat FROM uris WHERE id = r.uri_id), ''), " +
        "NULLIF((SELECT threat FROM queries WHERE id = r.query_id), ''), '')";

    /// <summary>A column of the request's cve_targets row, '' if it matches no CVE.</summary>
    internal static string CveExprSql(string column) =>
        $"COALESCE((SELECT {column} FROM cve_targets WHERE uri_id = r.uri_id AND query_id = COALESCE(r.query_id, 0) AND method = r.method), '')";

    // Tested in C# over the distinct values stored (a few hundred at most).
    private string CveSql(string column, Func<string, bool> test, Func<string, string> param)
    {
        _store.EnsureCves();
        var values = new List<string> { "" };
        using (var cmd = _store.Cmd($"SELECT DISTINCT {column} FROM cve_targets"))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) values.Add(r.GetString(0));
        var picked = values.Distinct().Where(test).ToList();
        if (picked.Count == 0) return "0";
        if (AttackIndex) return CveIdSql(column, values, picked);   // the same lines, found by lookup (AttackSql.cs)
        return $"{CveExprSql(column)} IN ({string.Join(", ", picked.Select(param))})";
    }

    internal static string InsertJoins(string where, string joins)
    {
        const string anchor = " WHERE r.site_id";
        int at = where.IndexOf(anchor, StringComparison.Ordinal);
        return where[..at] + " " + joins + where[at..];
    }

    internal static Func<string, bool> Matcher(FilterDefinition f)
    {
        var value = f.Value.Trim();
        if (f.Field == FilterField.Ip && IpRange.TryParse(value, out var range))
            return range.Contains;
        if (value.Contains('*'))
        {
            var rx = new Regex("^" + Regex.Escape(value).Replace("\\*", ".*") + "$",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            return rx.IsMatch;
        }
        return s => string.Equals(s, value, StringComparison.OrdinalIgnoreCase);
    }

    // A '*' pattern as a LIKE pattern, with LIKE's own wildcards escaped.
    internal static string Like(string value) =>
        value.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_").Replace('*', '%');

    private string IdTable(string table, Func<string, bool> match, string column = "text")
    {
        var name = $"temp.fids{_tmp++}";
        _store.Exec($"DROP TABLE IF EXISTS {name}");
        _store.Exec($"CREATE TEMP TABLE {name[5..]}(id INTEGER PRIMARY KEY)");
        var ids = new List<long>();
        using (var cmd = _store.Cmd($"SELECT id, {column} FROM {table}"))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                if (!r.IsDBNull(1) && match(r.GetString(1))) ids.Add(r.GetInt64(0));
        // Deferred: it only fills a temporary table, so it needs no write
        // lock and works on a read-only connection (RawLogValues).
        using var tx = _store.Connection.BeginTransaction(deferred: true);
        using (var ins = _store.Cmd($"INSERT INTO {name}(id) VALUES (@id)", tx, ("@id", 0L)))
        {
            ins.Prepare();
            foreach (var id in ids)
            {
                ins.Parameters["@id"].Value = id;
                ins.ExecuteNonQuery();
            }
        }
        tx.Commit();
        return name;
    }

    internal static void Bind(SqliteCommand cmd, List<(string, object?)> args)
    {
        foreach (var (n, v) in args)
            if (!cmd.Parameters.Contains(n)) cmd.Parameters.AddWithValue(n, v ?? DBNull.Value);
    }

    /// <summary>
    /// "column = @s" for one site, as it always was, or "column IN (@s,
    /// @s1, ...)" for several shown together (REQUIREMENTS 16.3), with the
    /// parameters to bind. Either way the (site_id, ts) index serves it,
    /// newest first, a page at a time.
    /// </summary>
    internal static (string Sql, (string, object?)[] Args) SitesIn(IReadOnlyList<long> sites, string column, string name)
    {
        if (sites.Count == 0) throw new ArgumentException("No site.", nameof(sites));
        var args = sites.Select((s, i) => (i == 0 ? name : name + i, (object?)s)).ToArray();
        return (sites.Count == 1 ? $"{column} = {name}" : $"{column} IN ({string.Join(", ", args.Select(a => a.Item1))})", args);
    }

    /// <summary>
    /// The scope's sites as a condition on another table's site_id (alias.site_id),
    /// for a query that also uses <see cref="Where"/>, which binds them.
    /// </summary>
    internal static string SiteCondition(QueryScope q, string alias) => SitesIn(q.Sites, alias + ".site_id", "@site").Sql;
}
