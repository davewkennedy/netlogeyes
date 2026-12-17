using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Analysis;

// Queries for the "Pages & referrers" and "Errors" screens (concept mockup
// 01). Every method honours the QueryScope (dates, filters, people-only)
// like the rest of Analytics.

/// <summary>One page close up: how it is reached and how it answers.</summary>
public sealed record PageStats(
    string Page,
    /// <summary>Page views (GET, status under 400).</summary>
    long Views,
    /// <summary>Every request for it, errors included.</summary>
    long Requests,
    long Visitors,
    /// <summary>Referrers of requests for it, own pages included; "(none)" = no referrer.</summary>
    IReadOnlyList<Ranked> TopReferrers,
    /// <summary>Requests by status code, as text ("200", "404"), most first.</summary>
    IReadOnlyList<Ranked> Statuses);

/// <summary>Requests with one status code. Class is "2xx", "4xx"...; FromBots counts Likely and Known bots.</summary>
public sealed record StatusCount(int Status, string Class, long Requests, long FromBots);

/// <summary>Error requests on one local day, split by people (Person) and bots (the other labels).</summary>
public sealed record ErrorDay(DateOnly Day, long People4xx, long Bots4xx, long People5xx, long Bots5xx);

/// <summary>A link on the site to a page that isn't there: the missing page and the page linking to it.</summary>
public sealed record BrokenLink(string Page, string FromPage, long Count, DateTime LastSeenUtc)
{
    /// <summary>The page also answered with 2xx or 3xx in the scope: a
    /// one-off 404, not a broken link (only listed with includeFlaky).</summary>
    public bool Flaky { get; init; }
}

/// <summary>5xx answers for one page.</summary>
public sealed record ServerErrorRow(
    string Page, long Count, DateTime LastSeenUtc, int CommonStatus, string TopAgent, VisitorLabel TopLabel);

/// <summary>A missing page people asked for. TopReferrer is null when most came with none.</summary>
public sealed record NotFoundRow(string Page, long Hits, long Visitors, DateTime LastSeenUtc, string? TopReferrer);

public sealed partial class Analytics
{
    // "The referrer's host is one of the site's own hosts", for a query
    // that joins sites and referers under the given aliases.
    private static string OwnHostOf(string sites, string referers) =>
        $"instr(',' || COALESCE({sites}.own_hosts, '') || ',', ',' || {referers}.host || ',') > 0";
    private static readonly string OwnHost = OwnHostOf("s", "rf");

    private static DateTime Utc(long ts) => DateTimeOffset.FromUnixTimeSeconds(ts).UtcDateTime;

    /// <summary>The last page of each visit.</summary>
    /// <remarks>
    /// Like LandingPages, it looks at the whole of each visit in scope: a
    /// visit that touches the scope counts once, under its last page view.
    /// Visits that viewed no page have none.
    /// </remarks>
    public IReadOnlyList<Ranked> ExitPages(QueryScope q, int limit)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        // visits.exit_uri_id is worked out when visits are built.
        using var cmd = _store.Cmd($"""
            SELECT u.text, COUNT(*) AS n FROM visits vi JOIN uris u ON u.id = vi.exit_uri_id
            WHERE vi.id IN (SELECT DISTINCT r.visit_id {where}) AND vi.pages > 0
            GROUP BY u.text ORDER BY n DESC, u.text LIMIT @limit
            """, ("@limit", limit));
        FilterSql.Bind(cmd, args);
        return ReadRanked(cmd);
    }

    /// <summary>Full referrer URLs visits came from, other sites only.</summary>
    public IReadOnlyList<Ranked> ReferrerUrls(QueryScope q, int limit) => VisitRank(q, limit,
        $"CASE WHEN vi.entry_referer_id IS NULL OR rf.host IS NULL OR {OwnHost} THEN NULL ELSE rf.text END");

    /// <summary>The words that the main search engines, where they still pass them on, say were searched for.</summary>
    /// <remarks>
    /// Read from the q=, p=, query= or text= parameter of external
    /// referrers that start a visit. Most engines no longer send the terms,
    /// so this is often empty. Terms are lower-cased and trimmed; counts
    /// are visits.
    /// </remarks>
    public IReadOnlyList<Ranked> SearchTerms(QueryScope q, int limit)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        using var cmd = _store.Cmd($"""
            SELECT rf.text, COUNT(*) FROM visits vi
            JOIN visitors v ON v.id = vi.visitor_id JOIN sites s ON s.id = v.site_id
            JOIN referers rf ON rf.id = vi.entry_referer_id
            WHERE vi.id IN (SELECT DISTINCT r.visit_id {where}) AND rf.host IS NOT NULL AND NOT {OwnHost}
                AND instr(rf.text, '?') > 0
            GROUP BY rf.id
            """);
        FilterSql.Bind(cmd, args);
        var terms = new Dictionary<string, long>();
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                if (SearchTerm(r.GetString(0)) is { } t) terms[t] = terms.GetValueOrDefault(t) + r.GetInt64(1);
        return terms.OrderByDescending(t => t.Value).ThenBy(t => t.Key, StringComparer.Ordinal)
            .Take(Math.Max(0, limit)).Select(t => new Ranked(t.Key, t.Value)).ToList();
    }

    private static readonly string[] TermParams = { "q", "p", "query", "text" };

    /// <summary>The search words in a referrer URL, or null.</summary>
    internal static string? SearchTerm(string url)
    {
        int qm = url.IndexOf('?');
        if (qm < 0) return null;
        var query = url[(qm + 1)..];
        int hash = query.IndexOf('#');
        if (hash >= 0) query = query[..hash];
        var pairs = query.Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => p.Split('=', 2)).Where(p => p.Length == 2).ToList();
        foreach (var name in TermParams)
            foreach (var p in pairs)
                if (string.Equals(p[0], name, StringComparison.OrdinalIgnoreCase))
                {
                    string text;
                    try { text = Uri.UnescapeDataString(p[1].Replace('+', ' ')); }
                    catch (UriFormatException) { text = p[1]; }
                    text = string.Join(' ', text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).ToLowerInvariant();
                    if (text.Length > 0) return text;
                }
        return null;
    }

    /// <summary>One page's numbers, or null if the page was never requested.</summary>
    public PageStats? PageDetail(QueryScope q, string page, int referrerLimit = 10)
    {
        long? uri;
        using (var find = _store.Cmd("SELECT id FROM uris WHERE text = @t", ("@t", page)))
            uri = find.ExecuteScalar() as long?;
        if (uri is null) return null;

        // One pass over the scope (the expensive part), grouped finely
        // enough that C# can add up every number from it.
        var (where, args) = new FilterSql(_store).Where(q);
        using var cmd = _store.Cmd($"""
            SELECT r.referer_id, r.status, r.visitor_id, COUNT(*), SUM(r.is_page)
            {where} AND r.uri_id = @pg GROUP BY 1, 2, 3
            """, ("@pg", uri));
        FilterSql.Bind(cmd, args);
        long views = 0, requests = 0;
        var visitorSet = new HashSet<long>();
        var byReferrer = new Dictionary<long, long>(); // 0 = none
        var byStatus = new Dictionary<int, long>();
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                long refId = r.IsDBNull(0) ? 0 : r.GetInt64(0), n = r.GetInt64(3);
                int st = r.GetInt32(1);
                visitorSet.Add(r.GetInt64(2));
                requests += n;
                views += r.GetInt64(4);
                byReferrer[refId] = byReferrer.GetValueOrDefault(refId) + n;
                byStatus[st] = byStatus.GetValueOrDefault(st) + n;
            }
        long visitors = visitorSet.Count;
        var topRefs = byReferrer.OrderByDescending(x => x.Value).ThenBy(x => x.Key).Take(Math.Max(0, referrerLimit)).ToList();
        var refText = new Dictionary<long, string>();
        foreach (var (id, _) in topRefs.Where(x => x.Key != 0))
        {
            using var c = _store.Cmd("SELECT text FROM referers WHERE id = @id", ("@id", id));
            refText[id] = (string)c.ExecuteScalar()!;
        }
        IReadOnlyList<Ranked> referrers = topRefs.Select(x => new Ranked(x.Key == 0 ? "(none)" : refText[x.Key], x.Value))
            .OrderByDescending(x => x.Count).ThenBy(x => x.Name, StringComparer.Ordinal).ToList();
        IReadOnlyList<Ranked> statuses = byStatus.OrderByDescending(x => x.Value).ThenBy(x => x.Key)
            .Select(x => new Ranked(x.Key.ToString(System.Globalization.CultureInfo.InvariantCulture), x.Value)).ToList();
        return new PageStats(page, views, requests, visitors, referrers, statuses);
    }

    /// <summary>Requests per status code, lowest code first.</summary>
    public IReadOnlyList<StatusCount> StatusBreakdown(QueryScope q)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        using var cmd = _store.Cmd($"SELECT r.status, COUNT(*), SUM({FilterSql.IsBot}) {where} GROUP BY r.status ORDER BY r.status");
        FilterSql.Bind(cmd, args);
        var list = new List<StatusCount>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            int st = r.GetInt32(0);
            list.Add(new StatusCount(st, st is >= 100 and <= 599 ? $"{st / 100}xx" : "Other", r.GetInt64(1), r.GetInt64(2)));
        }
        return list;
    }

    /// <summary>4xx and 5xx requests per local day in <paramref name="zone"/>, people and bots apart.</summary>
    /// <remarks>
    /// Counted in 15-minute steps in SQL, then put on local days in C#, so
    /// every zone's offset (daylight saving, half and quarter hours) is right.
    /// </remarks>
    public IReadOnlyList<ErrorDay> ErrorsPerDay(QueryScope q, TimeZoneInfo zone, DateOnly firstDay, DateOnly lastDay)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        using var cmd = _store.Cmd($"""
            SELECT r.ts / 900, r.status >= 500, {FilterSql.IsBot}, COUNT(*)
            {where} AND r.status >= 400 AND r.status < 600
            GROUP BY 1, 2, 3
            """);
        FilterSql.Bind(cmd, args);
        var days = new Dictionary<DateOnly, long[]>();
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                var local = TimeZoneInfo.ConvertTime(DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(0) * 900), zone);
                var day = DateOnly.FromDateTime(local.DateTime);
                if (!days.TryGetValue(day, out var n)) days[day] = n = new long[4];
                n[(r.GetInt64(1) == 1 ? 2 : 0) + (r.GetInt64(2) == 1 ? 1 : 0)] += r.GetInt64(3);
            }
        var list = new List<ErrorDay>();
        for (var day = firstDay; day <= lastDay; day = day.AddDays(1))
        {
            var n = days.GetValueOrDefault(day) ?? new long[4];
            list.Add(new ErrorDay(day, n[0], n[1], n[2], n[3]));
        }
        return list;
    }

    /// <summary>
    /// 404s that came from a link on the site itself (the referrer is one of
    /// its own hosts), by missing page and the page linking to it: the broken
    /// links worth fixing. A page that also answered with 2xx or 3xx in the
    /// scope's dates isn't missing, so its 404s are one-offs and are left
    /// out, unless includeFlaky (then they are listed with Flaky set).
    /// </summary>
    /// <remarks>
    /// "Answered" ignores the scope's filters (people only, hidden pages and
    /// so on): a page that bots fetched fine still exists.
    /// </remarks>
    public IReadOnlyList<BrokenLink> BrokenLinks(QueryScope q, int limit, bool includeFlaky = false)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        where = FilterSql.InsertJoins(where, "JOIN sites bs ON bs.id = r.site_id JOIN referers brf ON brf.id = r.referer_id");
        using var cmd = _store.Cmd($"""
            WITH g AS (
                SELECT r.uri_id AS k, r.referer_id AS ref, COUNT(*) AS n, MAX(r.ts) AS last
                {where} AND r.status = 404 AND {OwnHostOf("bs", "brf")}
                GROUP BY k, ref),
            ok AS (
                SELECT DISTINCT o.uri_id AS k FROM requests o
                WHERE {FilterSql.SiteCondition(q, "o")} AND o.ts >= @from AND o.ts < @to
                  AND o.status BETWEEN 200 AND 399 AND o.uri_id IN (SELECT k FROM g))
            SELECT u.text, rr.text, g.n, g.last, g.k IN (SELECT k FROM ok) AS flaky
            FROM g JOIN uris u ON u.id = g.k JOIN referers rr ON rr.id = g.ref
            WHERE @flaky OR g.k NOT IN (SELECT k FROM ok)
            ORDER BY g.n DESC, g.last DESC, u.text LIMIT @limit
            """, ("@limit", limit), ("@flaky", includeFlaky ? 1 : 0));
        FilterSql.Bind(cmd, args);
        var list = new List<BrokenLink>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new BrokenLink(r.GetString(0), r.GetString(1), r.GetInt64(2), Utc(r.GetInt64(3))) { Flaky = r.GetInt64(4) == 1 });
        return list;
    }

    /// <summary>5xx answers by page, most first, with who was asking.</summary>
    /// <remarks>TopAgent is the full agent text of the most frequent asker; TopLabel the most frequent label.</remarks>
    public IReadOnlyList<ServerErrorRow> ServerErrors(QueryScope q, int limit)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        // 5xx lines are few, so they are grouped finely here and summed in C#.
        using var cmd = _store.Cmd($"""
            SELECT u.text, g.st, a.text, g.lb, g.n, g.last FROM (
                SELECT r.uri_id AS k, r.status AS st, r.agent_id AS ag, {RequestLabel} AS lb,
                    COUNT(*) AS n, MAX(r.ts) AS last
                {where} AND r.status >= 500 AND r.status < 600
                GROUP BY 1, 2, 3, 4
            ) g JOIN uris u ON u.id = g.k JOIN agents a ON a.id = g.ag
            """);
        FilterSql.Bind(cmd, args);
        var rows = new List<(string Page, int St, string Agent, int Label, long N, long Last)>();
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                rows.Add((r.GetString(0), r.GetInt32(1), r.GetString(2), r.GetInt32(3), r.GetInt64(4), r.GetInt64(5)));
        static T Top<T>(IEnumerable<(T Key, long N)> xs) where T : notnull =>
            xs.GroupBy(x => x.Key).OrderByDescending(g => g.Sum(x => x.N)).ThenBy(g => g.Key.ToString(), StringComparer.Ordinal).First().Key;
        return rows.GroupBy(x => x.Page)
            .Select(g => new ServerErrorRow(g.Key, g.Sum(x => x.N), Utc(g.Max(x => x.Last)),
                Top(g.Select(x => (x.St, x.N))), Top(g.Select(x => (x.Agent, x.N))), (VisitorLabel)Top(g.Select(x => (x.Label, x.N)))))
            .OrderByDescending(x => x.Count).ThenByDescending(x => x.LastSeenUtc).ThenBy(x => x.Page, StringComparer.Ordinal)
            .Take(Math.Max(0, limit)).ToList();
    }

    /// <summary>
    /// 404s asked for by people (label Person, whatever visitor group is
    /// shown), probe URLs left out: missing pages real visitors hit, not
    /// scanner noise.
    /// </summary>
    public IReadOnlyList<NotFoundRow> NotFoundByPeople(QueryScope q, int limit)
    {
        var (where, args) = new FilterSql(_store).Where(q.With(group: VisitorGroup.All));
        // One pass; these lines are few, so the rest is done in C#.
        using var cmd = _store.Cmd($"""
            SELECT u.text, g.ref, g.vid, g.n, g.last FROM (
                SELECT r.uri_id AS k, r.referer_id AS ref, r.visitor_id AS vid, COUNT(*) AS n, MAX(r.ts) AS last
                {where} AND r.status = 404 AND r.is_probe = 0 AND {FilterSql.IsPerson}
                GROUP BY 1, 2, 3
            ) g JOIN uris u ON u.id = g.k
            """);
        FilterSql.Bind(cmd, args);
        var rows = new List<(string Page, long? Ref, long Visitor, long N, long Last)>();
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                rows.Add((r.GetString(0), r.IsDBNull(1) ? null : r.GetInt64(1), r.GetInt64(2), r.GetInt64(3), r.GetInt64(4)));

        var pages = rows.GroupBy(x => x.Page).Select(g =>
        {
            var top = g.GroupBy(x => x.Ref).Select(rg => (Ref: rg.Key, N: rg.Sum(x => x.N)))
                .OrderByDescending(x => x.N).ThenBy(x => x.Ref ?? 0).First();
            return (Page: g.Key, Hits: g.Sum(x => x.N), Visitors: (long)g.Select(x => x.Visitor).Distinct().Count(),
                Last: g.Max(x => x.Last), TopRef: top.Ref);
        }).OrderByDescending(x => x.Hits).ThenByDescending(x => x.Last).ThenBy(x => x.Page, StringComparer.Ordinal)
            .Take(Math.Max(0, limit)).ToList();

        var refText = new Dictionary<long, string>();
        foreach (var id in pages.Where(p => p.TopRef is not null).Select(p => p.TopRef!.Value).Distinct())
        {
            using var c = _store.Cmd("SELECT text FROM referers WHERE id = @id", ("@id", id));
            refText[id] = (string)c.ExecuteScalar()!;
        }
        return pages.Select(p => new NotFoundRow(p.Page, p.Hits, p.Visitors, Utc(p.Last),
            p.TopRef is { } id ? refText[id] : null)).ToList();
    }
}