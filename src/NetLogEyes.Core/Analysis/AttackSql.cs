using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Analysis;

// The CVE and Threat filters, and the Attacks screen, as sets of line ids.
// What a line's CVE or threat is depends only on its path, query string and
// method, so its lines are found by lookups in the attack index
// (Schema.AttackIndex): a few thousand index rows instead of a lookup for
// each of millions of lines. On a copy of a large real database a CVE
// filter's count went from about 3 s to 1 s, a Threat filter's from 5 s to
// under 1 s. Without the index (a database not upgraded yet) the conditions
// stay lookups per line.
internal sealed partial class FilterSql
{
    private bool? _attackIndex;

    /// <summary>The attack index is there; asked once per FilterSql.</summary>
    internal bool AttackIndex => _attackIndex ??= _store.HasAttackIndex;

    /// <summary>
    /// requests r read through the attack index. Named: left to itself, the
    /// planner reads the site's whole date range in ix_requests_site_ts and
    /// looks each line up instead (minutes on a large database).
    /// </summary>
    internal const string ByAttackIndex = "requests r INDEXED BY " + Schema.AttackIndexName;

    /// <summary>
    /// A clause from <see cref="Where"/> with other tables first:
    /// " FROM {from} WHERE {on} AND (the scope's conditions)".
    /// </summary>
    internal static string Driven(string where, string from, string on)
    {
        foreach (var head in new[] { Head, ByIdsHead })
            if (where.StartsWith(head, StringComparison.Ordinal))
                return $" FROM {from} WHERE {on} AND {where[head.Length..]}";
        throw new InvalidOperationException("Not a clause from FilterSql.Where.");
    }

    private const string Head = " FROM requests r WHERE ";
    private const string ByIdsHead = " FROM requests r NOT INDEXED WHERE ";

    // Conditions that are "these lines": the id table of each.
    private readonly Dictionary<string, string> _lineIds = new(StringComparer.Ordinal);

    private string LinesIn(string ids)
    {
        var condition = $"r.id IN (SELECT id FROM {ids})";
        _lineIds[condition] = ids;
        return condition;
    }

    /// <summary>
    /// One id table for a Show only group whose conditions are all line id
    /// sets (several CVE cells, say), or null.
    /// </summary>
    private string? LineIdSets(IReadOnlyList<string> conditions)
    {
        var sets = new List<string>();
        foreach (var c in conditions)
        {
            if (!_lineIds.TryGetValue(c, out var ids)) return null;
            sets.Add(ids);
        }
        if (sets.Count == 1) return sets[0];
        var union = Temp("(id INTEGER PRIMARY KEY)");
        _store.Exec($"INSERT OR IGNORE INTO {union} " + string.Join(" UNION ALL ", sets.Select(s => $"SELECT id FROM {s}")));
        return union;
    }

    // With a set of lines to show, the lines are read by id: left to
    // itself, the planner reads the site's whole date range in the site
    // index and tests each line against the set (about a second on a large
    // site, against hundredths). No other index on requests r is then used,
    // which is right: the set is the few lines that hold an attack.
    private static string ReadByIds(string where) =>
        where.StartsWith(Head, StringComparison.Ordinal) ? ByIdsHead + where[Head.Length..] : where;

    /// <summary>A new temporary table, named like the filters' id tables; an older one of that name goes.</summary>
    internal string Temp(string columns)
    {
        var name = $"temp.fids{_tmp++}";
        _store.Exec($"DROP TABLE IF EXISTS {name}");
        _store.Exec($"CREATE TEMP TABLE {name[5..]}{columns}");
        return name;
    }

    // Picked values as parameters: "@a0, @a1". The values are few (the
    // distinct cells of cve_targets, the threat categories).
    private static string In(IEnumerable<string> values, List<(string, object?)> args)
    {
        var names = new List<string>();
        foreach (var v in values)
        {
            var n = "@a" + args.Count;
            args.Add((n, v));
            names.Add(n);
        }
        return names.Count == 0 ? "NULL" : string.Join(", ", names);
    }

    /// <summary>
    /// The cve_targets rows whose <paramref name="column"/> (cves or severity)
    /// is one of <paramref name="values"/>, or every row when there is no
    /// column, as (tid, uri_id, q, method, cves) with q the query id or
    /// NULL, ready to drive the attack index.
    /// </summary>
    internal string CveTargets(string? column = null, IEnumerable<string>? values = null)
    {
        _store.EnsureCves();
        var name = Temp("(tid INTEGER PRIMARY KEY, uri_id INTEGER NOT NULL, q INTEGER, method TEXT NOT NULL, " +
                        "cves TEXT NOT NULL, UNIQUE (uri_id, q, method))");
        var args = new List<(string, object?)>();
        _store.Exec($"""
            INSERT INTO {name}(uri_id, q, method, cves)
            SELECT uri_id, NULLIF(query_id, 0), method, cves FROM cve_targets
            {(column is null ? "" : $"WHERE {column} IN ({In(values ?? Array.Empty<string>(), args)})")}
            """, args.ToArray());
        return name;
    }

    /// <summary>The ids of the lines of some cve_targets rows (from <see cref="CveTargets"/>).</summary>
    private string CveLineIds(string targets)
    {
        var ids = Temp("(id INTEGER PRIMARY KEY)");
        _store.Exec($"""
            INSERT OR IGNORE INTO {ids}(id) SELECT r.id FROM {targets} t CROSS JOIN {ByAttackIndex}
            WHERE r.query_id IS t.q AND r.uri_id = t.uri_id AND r.method = t.method
            """);
        return ids;
    }

    /// <summary>
    /// The ids of the lines whose threat (the path's, or the query string's
    /// when the path is clean) is one of <paramref name="threats"/>, with it:
    /// (id, threat).
    /// </summary>
    internal string ThreatLineIds(IReadOnlyCollection<string> threats)
    {
        _store.EnsureThreat();
        var ids = Temp("(id INTEGER PRIMARY KEY, threat TEXT NOT NULL)");
        if (threats.Count == 0) return ids;
        // Every path with a threat: a clean path is what lets a query's count.
        var paths = Temp("(id INTEGER PRIMARY KEY, threat TEXT NOT NULL)");
        _store.Exec($"INSERT INTO {paths} SELECT id, threat FROM uris WHERE threat <> ''");
        var args = new List<(string, object?)>();
        var picked = In(threats, args);
        var a = args.ToArray();
        // A picked path's lines with no query string: one lookup per path.
        _store.Exec($"""
            INSERT OR IGNORE INTO {ids} SELECT r.id, u.threat FROM {paths} u CROSS JOIN {ByAttackIndex}
            WHERE u.threat IN ({picked}) AND r.query_id IS NULL AND r.uri_id = u.id
            """, a);
        // Its lines with one: a pass over the query strings' part of the
        // index alone (a tenth of the lines, read from the index only).
        _store.Exec($"""
            INSERT OR IGNORE INTO {ids} SELECT r.id, (SELECT threat FROM {paths} WHERE id = r.uri_id) FROM {ByAttackIndex}
            WHERE r.query_id > 0 AND r.uri_id IN (SELECT id FROM {paths} WHERE threat IN ({picked}))
            """, a);
        // A picked query string's lines whose path is clean: one lookup per query.
        _store.Exec($"""
            INSERT OR IGNORE INTO {ids} SELECT r.id, q.threat FROM queries q CROSS JOIN {ByAttackIndex}
            WHERE q.threat <> '' AND q.threat IN ({picked}) AND r.query_id = q.id
                AND r.uri_id NOT IN (SELECT id FROM {paths})
            """, a);
        return ids;
    }

    /// <summary>The threats stored now (a handful of categories).</summary>
    internal List<string> StoredThreats()
    {
        _store.EnsureThreat();
        var list = new List<string>();
        using var cmd = _store.Cmd("SELECT threat FROM uris WHERE threat <> '' UNION SELECT threat FROM queries WHERE threat <> ''");
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(r.GetString(0));
        return list;
    }

    // The Threat filter through the index: the lines of the picked threats,
    // or, when "" (no threat) is picked, every line but the other threats'.
    private string ThreatIdSql(IReadOnlyCollection<string> cats)
    {
        bool clean = cats.Contains("");
        bool Picked(string t) => cats.Contains(t, StringComparer.OrdinalIgnoreCase);
        var ids = ThreatLineIds(StoredThreats().Where(t => clean ? !Picked(t) : Picked(t)).ToList());
        return clean ? $"r.id NOT IN (SELECT id FROM {ids})" : LinesIn(ids);
    }

    // The same for a CVE column: values are its whole cells, "" = no CVE.
    private string CveIdSql(string column, IReadOnlyCollection<string> values, IReadOnlyCollection<string> picked)
    {
        bool none = picked.Contains("");
        var ids = CveLineIds(CveTargets(column,
            values.Where(v => v.Length > 0 && (none ? !picked.Contains(v) : picked.Contains(v)))));
        return none ? $"r.id NOT IN (SELECT id FROM {ids})" : LinesIn(ids);
    }
}
