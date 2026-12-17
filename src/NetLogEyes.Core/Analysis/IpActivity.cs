using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Analysis;

// CONTRACT for the IP Addresses screen (REQUIREMENTS 14). Most of an entry's
// overview reuses the existing queries on IpList.ScopeFor(entry, ...):
// Totals, VisitsPerDay, VisitsByHour, TopPages, ReferrerHosts,
// AgentBreakdown, StatusBreakdown, ErrorsPerDay, Errors, LabelBreakdown,
// Reasons, and RawLog for the lines. Only these are new.
//
// Entries are matched against the ips dictionary, never per request: the
// addresses are read once, sorted by sort_key, and each entry finds its
// ids by lookup (single address), by binary search on the text (prefix) or
// on the sort key (CIDR range). The requests are then read in one pass
// against a temp table of the matched address ids. First and last seen
// come from the visitors table, which keeps them per visitor.
public sealed partial class Analytics
{
    /// <summary>
    /// List columns for every entry in one pass (14.9): first and last seen
    /// over all time (ignoring the range), requests and visits in
    /// <paramref name="range"/> (its site and dates only; filters ignored),
    /// the label of the busiest visitor, and how many distinct addresses
    /// matched (1 for a single IP). Returned in the order of <paramref name="entries"/>.
    /// </summary>
    /// <remarks>
    /// The busiest visitor is the one with the most requests in the range;
    /// with none in the range, the one with the most of all time. Label is
    /// null for an entry never seen. Addresses counts the distinct addresses
    /// with requests in the range (a single IP always counts 1).
    /// </remarks>
    public IReadOnlyList<IpSummary> IpSummaries(QueryScope range, IReadOnlyList<IpEntry> entries)
    {
        var table = EntryIds(entries);
        var acc = new Acc[entries.Count];
        for (int i = 0; i < acc.Length; i++) acc[i] = new Acc();

        // All time, from visitors: first and last seen, and the fallback label.
        // A visitor is one site's (16.3): shown together, each site's count.
        var (visitorSites, visitorArgs) = FilterSql.SitesIn(range.Sites, "v.site_id", "@s");
        using (var cmd = _store.Cmd($"""
            SELECT e.entry, MIN(v.first_ts), MAX(v.last_ts), v.requests, COALESCE(v.override_label, v.label)
            FROM {table} e JOIN visitors v ON v.ip_id = e.ip_id AND {visitorSites}
            GROUP BY e.entry, v.id
            """, visitorArgs))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                var a = acc[r.GetInt32(0)];
                if (!r.IsDBNull(1)) a.First = Math.Min(a.First ?? long.MaxValue, r.GetInt64(1));
                if (!r.IsDBNull(2)) a.Last = Math.Max(a.Last ?? long.MinValue, r.GetInt64(2));
                long n = r.GetInt64(3);
                if (n > a.AllTimeBusiest) { a.AllTimeBusiest = n; a.AllTimeLabel = (VisitorLabel)r.GetInt32(4); }
            }

        // The range, in one pass over its requests, per visitor (a visitor
        // is one address, and its visits are its own); then each visitor
        // counts for every entry its address is in, in C#. Grouping by
        // entry in SQL instead multiplied the rows by the overlaps.
        var (from, to) = Bounds(range);
        var entriesOf = new Dictionary<long, List<int>>();
        using (var cmd = _store.Cmd($"SELECT ip_id, entry FROM {table}"))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                if (!entriesOf.TryGetValue(r.GetInt64(0), out var l)) entriesOf[r.GetInt64(0)] = l = new List<int>();
                l.Add(r.GetInt32(1));
            }
        var (lineSites, lineArgs) = FilterSql.SitesIn(range.Sites, "r.site_id", "@s");
        using (var cmd = _store.Cmd($"""
            SELECT r.visitor_id, MIN(r.ip_id), COUNT(*), COUNT(DISTINCT r.visit_id), MIN(r.label)
            FROM requests r
            WHERE {lineSites} AND r.ts >= @from AND r.ts < @to AND r.ip_id IN (SELECT ip_id FROM {table})
            GROUP BY r.visitor_id
            """, [.. lineArgs, ("@from", from), ("@to", to)]))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                long ip = r.GetInt64(1), n = r.GetInt64(2), visits = r.GetInt64(3);
                var label = (VisitorLabel)r.GetInt32(4);
                foreach (var e in entriesOf[ip])
                {
                    var a = acc[e];
                    a.Requests += n;
                    a.Visits += visits;
                    a.Ips.Add(ip);
                    if (n > a.Busiest) { a.Busiest = n; a.Label = label; }
                }
            }

        var list = new List<IpSummary>(entries.Count);
        for (int i = 0; i < entries.Count; i++)
        {
            var a = acc[i];
            bool single = IsSingle(entries[i]);
            list.Add(new IpSummary(entries[i].Address, UtcOrNull(a.First), UtcOrNull(a.Last), a.Requests, a.Visits,
                a.Busiest > 0 ? a.Label : a.AllTimeBusiest > 0 ? a.AllTimeLabel : null,
                single ? 1 : a.Ips.Count));
        }
        return list;
    }

    private sealed class Acc
    {
        public long? First, Last;
        public long Requests, Visits, Busiest, AllTimeBusiest;
        public VisitorLabel Label, AllTimeLabel;
        public readonly HashSet<long> Ips = new();
    }

    /// <summary>
    /// The addresses inside a prefix or range entry that appear in
    /// <paramref name="scope"/>, busiest first (14.12). For a single IP,
    /// one row.
    /// </summary>
    /// <remarks>
    /// The scope applies in full (as IpList.ScopeFor makes it). An
    /// address's label is its busiest visitor's in the scope.
    /// </remarks>
    public IReadOnlyList<IpMember> IpMembers(QueryScope scope, IpEntry entry, int limit)
    {
        var table = EntryIds(new[] { entry });
        var (where, args) = new FilterSql(_store).Where(scope);
        using var cmd = _store.Cmd($"""
            SELECT MIN(r.ip_id), r.visitor_id, MIN(r.ts), MAX(r.ts), COUNT(*), MIN(r.label)
            {where} AND r.ip_id IN (SELECT ip_id FROM {table})
            GROUP BY r.visitor_id
            """);
        FilterSql.Bind(cmd, args);
        var byIp = new Dictionary<long, (long First, long Last, long Requests, long Busiest, VisitorLabel Label)>();
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                long ip = r.GetInt64(0), n = r.GetInt64(4);
                var m = byIp.TryGetValue(ip, out var x) ? x : (First: long.MaxValue, Last: long.MinValue, Requests: 0L, Busiest: 0L, Label: VisitorLabel.Unsure);
                m.First = Math.Min(m.First, r.GetInt64(2));
                m.Last = Math.Max(m.Last, r.GetInt64(3));
                m.Requests += n;
                if (n > m.Busiest) { m.Busiest = n; m.Label = (VisitorLabel)r.GetInt32(5); }
                byIp[ip] = m;
            }
        var top = byIp.OrderByDescending(p => p.Value.Requests).ThenByDescending(p => p.Value.Last).Take(limit).ToList();
        var text = new Dictionary<long, string>();
        using (var names = _store.Cmd($"SELECT i.id, i.text FROM ips i JOIN {table} e ON e.ip_id = i.id"))
        using (var r = names.ExecuteReader())
            while (r.Read()) text[r.GetInt64(0)] = r.GetString(1);
        return top.Select(p => new IpMember(text[p.Key], Utc(p.Value.First), Utc(p.Value.Last),
                p.Value.Requests, p.Value.Label))
            .ToList();
    }

    /// <summary>True if the entry has any request after <paramref name="sinceUtc"/> (14.11), all time.</summary>
    public bool IpActiveSince(long siteId, IpEntry entry, DateTime sinceUtc) => IpActiveSince(new[] { siteId }, entry, sinceUtc);

    /// <summary>The same, on any of several sites shown together (16.3).</summary>
    public bool IpActiveSince(IReadOnlyList<long> siteIds, IpEntry entry, DateTime sinceUtc)
    {
        // Asked once per entry: the ids go in as one JSON parameter rather
        // than through the temp table, which costs a write each time.
        var ids = "[" + string.Join(",", EntryPairs(new[] { entry }).Select(p => p.Ip)) + "]";
        var (sites, siteArgs) = FilterSql.SitesIn(siteIds, "v.site_id", "@s");
        using var cmd = _store.Cmd($"""
            SELECT EXISTS (SELECT 1 FROM visitors v
                           WHERE {sites} AND v.ip_id IN (SELECT value FROM json_each(@ids)) AND v.last_ts > @t)
            """, [.. siteArgs, ("@ids", ids),
            ("@t", new DateTimeOffset(DateTime.SpecifyKind(sinceUtc, DateTimeKind.Utc)).ToUnixTimeSeconds())]);
        return (long)cmd.ExecuteScalar()! == 1;
    }

    private static bool IsSingle(IpEntry e) =>
        IpRange.TryParse(e.Address, out var r) && r.Exact is not null;

    private static DateTime? UtcOrNull(long? seconds) =>
        seconds is long s ? DateTimeOffset.FromUnixTimeSeconds(s).UtcDateTime : null;

    private static (long From, long To) Bounds(QueryScope q) => (
        q.FromUtc == DateTime.MinValue ? long.MinValue : new DateTimeOffset(DateTime.SpecifyKind(q.FromUtc, DateTimeKind.Utc)).ToUnixTimeSeconds(),
        q.ToUtc == DateTime.MaxValue ? long.MaxValue : new DateTimeOffset(DateTime.SpecifyKind(q.ToUtc, DateTimeKind.Utc)).ToUnixTimeSeconds());

    // Fills temp.ip_entries with (address id, index of the entry) for every
    // address each entry covers, and returns its name.
    private string EntryIds(IReadOnlyList<IpEntry> entries)
    {
        const string name = "temp.ip_entries";
        _store.Exec("CREATE TEMP TABLE IF NOT EXISTS ip_entries(ip_id INTEGER NOT NULL, entry INTEGER NOT NULL, PRIMARY KEY (ip_id, entry)) WITHOUT ROWID");
        _store.Exec($"DELETE FROM {name}");
        var pairs = EntryPairs(entries);
        using var tx = _store.Connection.BeginTransaction();
        using (var ins = _store.Cmd($"INSERT OR IGNORE INTO {name}(ip_id, entry) VALUES (@ip, @e)", tx, ("@ip", 0L), ("@e", 0)))
        {
            ins.Prepare();
            foreach (var (ip, entry) in pairs)
            {
                ins.Parameters["@ip"].Value = ip;
                ins.Parameters["@e"].Value = entry;
                ins.ExecuteNonQuery();
            }
        }
        tx.Commit();
        return name;
    }

    // (address id, index of the entry) for every address each entry covers.
    private List<(long Ip, int Entry)> EntryPairs(IReadOnlyList<IpEntry> entries)
    {
        var (byKey, byText, exact) = Addresses();
        List<(long Id, string Text, byte[] Key)>? mapped = null;

        var pairs = new List<(long Ip, int Entry)>();
        for (int i = 0; i < entries.Count; i++)
        {
            if (!IpRange.TryParse(entries[i].Address, out var range)) continue; // matches nothing
            if (range.Exact is { } single)
            {
                if (exact.TryGetValue(single, out var ids)) pairs.AddRange(ids.Select(id => (id, i)));
            }
            else if (range.Prefix is { } prefix)
            {
                // Texts starting with the prefix sit together in text order.
                int at = LowerBound(byText, x => string.Compare(x.Text, prefix, StringComparison.OrdinalIgnoreCase) >= 0);
                for (; at < byText.Count && byText[at].Text.StartsWith(prefix, StringComparison.OrdinalIgnoreCase); at++)
                    pairs.Add((byText[at].Id, i));
            }
            else if (range.KeyRange is { } keys)
            {
                int at = LowerBound(byKey, x => IpRange.CompareKeys(x.Key, keys.Lo) >= 0);
                for (; at < byKey.Count && IpRange.CompareKeys(byKey[at].Key, keys.Hi) <= 0; at++)
                    pairs.Add((byKey[at].Id, i));
                // Addresses written as IPv4 inside IPv6 (::ffff:a.b.c.d)
                // count for an IPv4 range, as IpRange.Contains has it.
                if (keys.Lo[0] == 4)
                {
                    mapped ??= byKey.Where(x => x.Key[0] == 6 && x.Text.Contains('.')).ToList();
                    foreach (var x in mapped.Where(x => range.Contains(x.Text))) pairs.Add((x.Id, i));
                }
            }
        }
        return pairs;
    }

    private sealed record AddressIndex((long, int) Stamp,
        List<(long Id, string Text, byte[] Key)> ByKey, List<(long Id, string Text, byte[] Key)> ByText,
        Dictionary<string, List<long>> Exact);

    private AddressIndex? _addresses;

    // Every stored address, sorted by sort key and by text, and by exact
    // text. Kept between calls (the screen asks once per entry for "new"
    // marks) until an import adds addresses, which the largest id tells, or
    // a site is removed (others can get the same ids later).
    private (List<(long Id, string Text, byte[] Key)>, List<(long Id, string Text, byte[] Key)>, Dictionary<string, List<long>>) Addresses()
    {
        (long, int) stamp;
        using (var cmd = _store.Cmd("SELECT COALESCE(MAX(id), 0) * 4294967296 + COUNT(*) FROM ips"))
            stamp = ((long)cmd.ExecuteScalar()!, _store.TextsRemoved);
        if (_addresses is not { } index || index.Stamp != stamp)
        {
            var ips = new List<(long Id, string Text, byte[] Key)>();
            using (var cmd = _store.Cmd("SELECT id, text, sort_key FROM ips"))
            using (var r = cmd.ExecuteReader())
                while (r.Read())
                {
                    var text = r.GetString(1);
                    ips.Add((r.GetInt64(0), text, r.IsDBNull(2) ? IpRange.SortKey(text) : (byte[])r.GetValue(2)));
                }
            var exact = new Dictionary<string, List<long>>(StringComparer.OrdinalIgnoreCase);
            foreach (var (id, text, _) in ips)
            {
                if (!exact.TryGetValue(text, out var l)) exact[text] = l = new List<long>();
                l.Add(id);
            }
            _addresses = index = new AddressIndex(stamp,
                ips.OrderBy(x => x.Key, Comparer<byte[]>.Create(IpRange.CompareKeys)).ToList(),
                ips.OrderBy(x => x.Text, StringComparer.OrdinalIgnoreCase).ToList(), exact);
        }
        return (index.ByKey, index.ByText, index.Exact);
    }

    // The first index where the (monotonic) test holds.
    private static int LowerBound<T>(List<T> list, Func<T, bool> atOrAfter)
    {
        int lo = 0, hi = list.Count;
        while (lo < hi)
        {
            int mid = (lo + hi) / 2;
            if (atOrAfter(list[mid])) hi = mid; else lo = mid + 1;
        }
        return lo;
    }
}
