using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Analysis;

public sealed record Totals(
    long Requests, long PageViews, long UniqueIps, long Visitors, long Visits, long PeopleVisits,
    long Errors, long ProbeErrors, long BotRequests, long HiddenRequests = 0)
{
    public double ErrorRate => Requests == 0 ? 0 : (double)Errors / Requests;
    /// <summary>
    /// Share of all requests made by bots, whichever group is shown.
    /// HiddenRequests are the other group's, when only one is.
    /// </summary>
    public double BotShare => Requests + HiddenRequests is var all && all > 0 ? (double)BotRequests / all : 0;
}

public sealed record DayCount(DateOnly Day, long People, long Bots);
public sealed record Ranked(string Name, long Count);

/// <summary>The numbers behind each panel. All of them honour the same scope.</summary>
public sealed partial class Analytics
{
    private readonly LogStore _store;

    public Analytics(LogStore store) => _store = store;

    public Totals Totals(QueryScope q)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        using var cmd = _store.Cmd($"""
            SELECT COUNT(*), COALESCE(SUM(r.is_page), 0), COUNT(DISTINCT r.ip_id), COUNT(DISTINCT r.visitor_id),
                COUNT(DISTINCT r.visit_id),
                COUNT(DISTINCT CASE WHEN {FilterSql.IsPerson} THEN r.visit_id END),
                COALESCE(SUM(r.status >= 400), 0),
                COALESCE(SUM(r.status >= 400 AND (r.is_probe = 1 OR {FilterSql.IsBot})), 0),
                COALESCE(SUM({FilterSql.IsBot}), 0)
            {where}
            """);
        FilterSql.Bind(cmd, args);
        Totals t;
        // The reader must be closed before the call below: its filters reuse
        // the same temp table names, and SQLite won't drop a table in use.
        using (var r = cmd.ExecuteReader())
        {
            r.Read();
            t = new Totals(r.GetInt64(0), r.GetInt64(1), r.GetInt64(2), r.GetInt64(3), r.GetInt64(4), r.GetInt64(5),
                r.GetInt64(6), r.GetInt64(7), r.GetInt64(8));
        }
        if (q.Group != VisitorGroup.All)
        {
            // With one group shown, the bot share is still of all traffic.
            var all = Totals(q.With(group: VisitorGroup.All));
            t = t with { BotRequests = all.BotRequests, HiddenRequests = all.Requests - t.Requests };
        }
        return t;
    }

    /// <summary>
    /// Visits per local day, split into people and bots. A visit counts on the
    /// day it starts, in the given time zone (daylight saving included).
    /// </summary>
    public IReadOnlyList<DayCount> VisitsPerDay(QueryScope q, TimeZoneInfo zone, DateOnly firstDay, DateOnly lastDay)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        using var cmd = _store.Cmd($"""
            SELECT vi.start_ts, COALESCE(v.override_label, v.label)
            FROM visits vi JOIN visitors v ON v.id = vi.visitor_id
            WHERE vi.id IN (SELECT DISTINCT r.visit_id {where})
            """);
        FilterSql.Bind(cmd, args);
        var people = new Dictionary<DateOnly, long>();
        var bots = new Dictionary<DateOnly, long>();
        using (var r = cmd.ExecuteReader())
        {
            while (r.Read())
            {
                var local = TimeZoneInfo.ConvertTime(DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(0)), zone);
                var day = DateOnly.FromDateTime(local.DateTime);
                var d = VisitorLabels.IsPeople((VisitorLabel)r.GetInt64(1)) ? people : bots;
                d[day] = d.GetValueOrDefault(day) + 1;
            }
        }
        var list = new List<DayCount>();
        for (var day = firstDay; day <= lastDay; day = day.AddDays(1))
            list.Add(new DayCount(day, people.GetValueOrDefault(day), bots.GetValueOrDefault(day)));
        return list;
    }

    /// <summary>Most-viewed pages (page views only).</summary>
    public IReadOnlyList<Ranked> TopPages(QueryScope q, int limit) => Rank(q, limit, "u.text",
        "JOIN uris u ON u.id = r.uri_id", "r.is_page = 1", "COUNT(*)");

    /// <summary>Where visits came from, by the referrer of their first page.</summary>
    public IReadOnlyList<Ranked> Sources(QueryScope q, int limit) => VisitRank(q, limit,
        "CASE WHEN vi.entry_referer_id IS NULL THEN 'Direct / none' " +
        "WHEN instr(',' || COALESCE(s.own_hosts, '') || ',', ',' || rf.host || ',') > 0 THEN 'Direct / none' " +
        "ELSE rf.category END");

    /// <summary>Referring sites (hosts), excluding this site's own pages.</summary>
    public IReadOnlyList<Ranked> ReferrerHosts(QueryScope q, int limit) => VisitRank(q, limit,
        "CASE WHEN vi.entry_referer_id IS NULL OR rf.host IS NULL THEN NULL " +
        "WHEN instr(',' || COALESCE(s.own_hosts, '') || ',', ',' || rf.host || ',') > 0 THEN NULL ELSE rf.host END");

    /// <summary>Share of visits by browser, OS or device.</summary>
    public IReadOnlyList<Ranked> AgentBreakdown(QueryScope q, string column, int limit)
    {
        if (column is not ("browser" or "os" or "device")) throw new ArgumentException(column);
        var (where, args) = new FilterSql(_store).Where(q);
        using var cmd = _store.Cmd($"""
            SELECT a.{column}, COUNT(*) AS n FROM visits vi
            JOIN visitors v ON v.id = vi.visitor_id JOIN agents a ON a.id = v.agent_id
            WHERE vi.id IN (SELECT DISTINCT r.visit_id {where})
            GROUP BY a.{column} ORDER BY n DESC LIMIT {limit}
            """);
        FilterSql.Bind(cmd, args);
        return ReadRanked(cmd);
    }

    private IReadOnlyList<Ranked> VisitRank(QueryScope q, int limit, string expr)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        using var cmd = _store.Cmd($"""
            SELECT g, COUNT(*) AS n FROM (
                SELECT {expr} AS g FROM visits vi
                JOIN visitors v ON v.id = vi.visitor_id
                JOIN sites s ON s.id = v.site_id
                LEFT JOIN referers rf ON rf.id = vi.entry_referer_id
                WHERE vi.id IN (SELECT DISTINCT r.visit_id {where}) AND vi.pages > 0
            ) WHERE g IS NOT NULL GROUP BY g ORDER BY n DESC LIMIT {limit}
            """);
        FilterSql.Bind(cmd, args);
        return ReadRanked(cmd);
    }

    private IReadOnlyList<Ranked> Rank(QueryScope q, int limit, string nameExpr, string join, string cond, string countExpr)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        const string anchor = " WHERE r.site_id";
        int at = where.IndexOf(anchor, StringComparison.Ordinal);
        where = where[..at] + $" {join} WHERE {cond} AND r.site_id" + where[(at + anchor.Length)..];
        using var cmd = _store.Cmd($"SELECT {nameExpr}, {countExpr} AS n {where} GROUP BY {nameExpr} ORDER BY n DESC LIMIT {limit}");
        FilterSql.Bind(cmd, args);
        return ReadRanked(cmd);
    }

    private static IReadOnlyList<Ranked> ReadRanked(Microsoft.Data.Sqlite.SqliteCommand cmd)
    {
        var list = new List<Ranked>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(new Ranked(r.IsDBNull(0) ? "(none)" : r.GetString(0), r.GetInt64(1)));
        return list;
    }

    /// <summary>The time span the data covers, or null if there is none.</summary>
    public (DateTime First, DateTime Last)? DataRange(long siteId) => DataRange(new[] { siteId });

    /// <summary>
    /// The time span of several sites' data together (REQUIREMENTS 16.3),
    /// or null if none has any. Asked a site at a time: each is two steps
    /// along the (site_id, ts) index, where one query over them all would
    /// read their lines.
    /// </summary>
    public (DateTime First, DateTime Last)? DataRange(IReadOnlyList<long> siteIds)
    {
        long? first = null, last = null;
        using var cmd = _store.Cmd("SELECT MIN(ts), MAX(ts) FROM requests WHERE site_id = @s", ("@s", 0L));
        foreach (var id in siteIds.Distinct())
        {
            cmd.Parameters["@s"].Value = id;
            using var r = cmd.ExecuteReader();
            if (!r.Read() || r.IsDBNull(0)) continue;
            first = Math.Min(first ?? long.MaxValue, r.GetInt64(0));
            last = Math.Max(last ?? long.MinValue, r.GetInt64(1));
        }
        if (first is not { } f || last is not { } l) return null;
        return (DateTimeOffset.FromUnixTimeSeconds(f).UtcDateTime, DateTimeOffset.FromUnixTimeSeconds(l).UtcDateTime);
    }
}
