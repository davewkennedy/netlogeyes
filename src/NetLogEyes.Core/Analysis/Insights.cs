using System.Text.RegularExpressions;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Analysis;

// CONTRACT for milestone 2 (Bots and Audience screens, REQUIREMENTS 6-7).
// Written by Hank; implemented by the data builder; used by the UI builder.
// Every method honours the QueryScope like the rest of Analytics. Methods
// about bots ignore the visitor group (they'd be empty for People).

public sealed record LabelCount(VisitorLabel Label, long Visitors, long Requests);
public sealed record BotRow(string Name, VisitorLabel Label, long Visitors, long Requests, DateTime LastSeenUtc);
public sealed record VisitorRow(
    long VisitorId, string Ip, string Agent, string Browser, string Os,
    VisitorLabel Label, bool Overridden, string Reason,
    long Requests, long Pages, DateTime FirstUtc, DateTime LastUtc)
{
    /// <summary>The label is the user's, from a flag on the whole address (7.8.2).</summary>
    public bool FlaggedByIp { get; init; }
}
public sealed record ErrorRow(string Page, int Status, long Count, long FromBots);
public sealed record VersionRow(string Browser, string Version, long Visits);

/// <summary>A recent address that browsed the site like a person (for "Hide my IP", 8.8.2).</summary>
public sealed record RecentAddress(string Ip, DateTime LastSeenUtc, string Browser, string Os, long Requests);

public sealed partial class Analytics
{
    // The label the user sees: their own override if they set one.
    private const string EffectiveLabel = "COALESCE(v.override_label, v.label)";
    // The same, stored on each request: for conditions in a FilterSql WHERE.
    private const string RequestLabel = "r.label";

    /// <summary>Visitors and requests per label (Bots screen header).</summary>
    /// <remarks>Every label is listed, in order, even with no visitors.</remarks>
    public IReadOnlyList<LabelCount> LabelBreakdown(QueryScope q)
    {
        var (where, args) = new FilterSql(_store).Where(q.With(group: VisitorGroup.All));
        using var cmd = _store.Cmd($"SELECT {RequestLabel} AS l, COUNT(DISTINCT r.visitor_id), COUNT(*) {where} GROUP BY l");
        FilterSql.Bind(cmd, args);
        var found = new Dictionary<VisitorLabel, LabelCount>();
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                var l = (VisitorLabel)r.GetInt32(0);
                found[l] = new LabelCount(l, r.GetInt64(1), r.GetInt64(2));
            }
        return Enum.GetValues<VisitorLabel>().Select(l => found.GetValueOrDefault(l) ?? new LabelCount(l, 0, 0)).ToList();
    }

    /// <summary>
    /// Known bots by name, then likely bots grouped by agent family. Unsure
    /// visitors are left out: most claim an ordinary browser, so they would
    /// fill the list with "Chrome".
    /// </summary>
    public IReadOnlyList<BotRow> TopBots(QueryScope q, int limit)
    {
        var (where, args) = new FilterSql(_store).Where(q.With(group: VisitorGroup.All));
        // A bot's own name when its agent gives one; otherwise the agent's
        // family (the tool, or the browser it claims to be).
        using var cmd = _store.Cmd($"""
            SELECT CASE WHEN a.kind = {(int)AgentKind.Empty} THEN 'No user agent' ELSE COALESCE(a.bot_name, a.browser) END AS name,
                {EffectiveLabel} AS l, COUNT(*), SUM(g.n), MAX(g.last)
            FROM (
                SELECT r.visitor_id AS k, COUNT(*) AS n, MAX(r.ts) AS last {where} AND {RequestLabel} >= 2
                GROUP BY k
            ) g JOIN visitors v ON v.id = g.k JOIN agents a ON a.id = v.agent_id
            GROUP BY name, l ORDER BY l DESC, SUM(g.n) DESC, name LIMIT @limit
            """, ("@limit", limit));
        FilterSql.Bind(cmd, args);
        var list = new List<BotRow>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new BotRow(r.GetString(0), (VisitorLabel)r.GetInt32(1), r.GetInt64(2), r.GetInt64(3),
                DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(4)).UtcDateTime));
        return list;
    }

    /// <summary>Why visitors were labelled, grouped (probe URLs grouped as one reason each).</summary>
    /// <remarks>
    /// Counts visitors. Reasons that differ only in a number (how many
    /// pages, which version) are one reason. Visitors whose label was set
    /// by hand are grouped as "Label set by hand".
    /// </remarks>
    public IReadOnlyList<Ranked> Reasons(QueryScope q, VisitorLabel? label, int limit)
    {
        var (where, args) = new FilterSql(_store).Where(q.With(group: VisitorGroup.All));
        if (label is not null) where += $" AND {RequestLabel} = {(int)label}";
        using var cmd = _store.Cmd($"""
            SELECT v.reason, v.override_label IS NOT NULL, COUNT(*) FROM visitors v
            WHERE v.id IN (SELECT DISTINCT r.visitor_id {where})
            GROUP BY v.reason, v.override_label IS NOT NULL
            """);
        FilterSql.Bind(cmd, args);
        var groups = new Dictionary<string, long>();
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                var key = r.GetInt64(1) == 1 ? "Label set by hand" : ReasonGroup(r.IsDBNull(0) ? "" : r.GetString(0));
                groups[key] = groups.GetValueOrDefault(key) + r.GetInt64(2);
            }
        return groups.OrderByDescending(g => g.Value).ThenBy(g => g.Key, StringComparer.Ordinal)
            .Take(limit).Select(g => new Ranked(g.Key, g.Value)).ToList();
    }

    // The classifier's reasons that carry a count or a date, and the one
    // line each is listed under. Reasons naming a probe URL or a bot are
    // left as they are: each URL or bot is worth its own line.
    private static readonly (Regex Pattern, string Group)[] ReasonGroups =
    {
        (new(@"^\d+ page requests within \d+ s$"),
            $"{VisitorClassifier.BurstRequests}+ page requests within {VisitorClassifier.BurstWindowSeconds} s"),
        (new(@"^Fetched \d+ pages but never CSS or images$"), "Fetched 3+ pages but never CSS or images"),
        (new(@"^Claims (.+?) \S+, which was over 8 months out of date"), "Claims an out-of-date $1 and loaded no CSS or images"),
        (new(@"^Browser agent, but only \d+ pages? and nothing else loaded$"),
            "Browser agent, but only a page or two and nothing else loaded"),
    };

    internal static string ReasonGroup(string reason)
    {
        if (reason.Length == 0) return "(no reason)";
        foreach (var (pattern, group) in ReasonGroups)
        {
            var m = pattern.Match(reason);
            if (m.Success) return m.Result(group);
        }
        return reason;
    }

    /// <summary>Visitors seen in the scope, busiest first; label null = all.</summary>
    /// <remarks>
    /// Requests, pages, first and last are counted within the scope. When a
    /// label is asked for, the visitor group is ignored: the label says who.
    /// </remarks>
    public IReadOnlyList<VisitorRow> Visitors(QueryScope q, VisitorLabel? label, int offset, int limit)
    {
        var (where, args) = new FilterSql(_store).Where(label is null ? q : q.With(group: VisitorGroup.All));
        if (label is not null) where += $" AND {RequestLabel} = {(int)label}";
        using var cmd = _store.Cmd($"""
            SELECT v.id, i.text, a.text, a.browser, a.os, {EffectiveLabel}, v.override_label IS NOT NULL, v.reason,
                g.n, g.p, g.f, g.l,
                v.override_label IS NOT NULL AND NOT EXISTS (SELECT 1 FROM flags f WHERE f.ip_key = i.sort_key AND f.agent = a.text)
            FROM (
                SELECT r.visitor_id AS k, COUNT(*) AS n, SUM(r.is_page) AS p, MIN(r.ts) AS f, MAX(r.ts) AS l {where}
                GROUP BY k ORDER BY n DESC, k LIMIT @limit OFFSET @offset
            ) g JOIN visitors v ON v.id = g.k JOIN ips i ON i.id = v.ip_id JOIN agents a ON a.id = v.agent_id
            ORDER BY g.n DESC, g.k
            """, ("@limit", Math.Max(0, limit)), ("@offset", Math.Max(0, offset)));
        FilterSql.Bind(cmd, args);
        var list = new List<VisitorRow>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new VisitorRow(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4),
                (VisitorLabel)r.GetInt32(5), r.GetInt64(6) == 1, r.IsDBNull(7) ? "" : r.GetString(7),
                r.GetInt64(8), r.GetInt64(9),
                DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(10)).UtcDateTime,
                DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(11)).UtcDateTime) { FlaggedByIp = r.GetInt64(12) == 1 });
        return list;
    }

    /// <summary>4xx/5xx by page and status (6.6).</summary>
    /// <remarks>FromBots counts the same way as Totals.ProbeErrors: bots, or probe URLs.</remarks>
    public IReadOnlyList<ErrorRow> Errors(QueryScope q, int limit)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        using var cmd = _store.Cmd($"""
            SELECT u.text, g.st, g.n, g.b FROM (
                SELECT r.uri_id AS k, r.status AS st, COUNT(*) AS n,
                    SUM(r.is_probe = 1 OR {FilterSql.IsBot}) AS b {where} AND r.status >= 400
                GROUP BY k, st ORDER BY n DESC, k, st LIMIT @limit
            ) g JOIN uris u ON u.id = g.k
            ORDER BY g.n DESC, u.text, g.st
            """, ("@limit", limit));
        FilterSql.Bind(cmd, args);
        var list = new List<ErrorRow>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(new ErrorRow(r.GetString(0), r.GetInt32(1), r.GetInt64(2), r.GetInt64(3)));
        return list;
    }

    /// <summary>Visits per browser version (6.5).</summary>
    public IReadOnlyList<VersionRow> BrowserVersions(QueryScope q, int limit)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        using var cmd = _store.Cmd($"""
            SELECT a.browser, a.browser_version, COUNT(*) AS n FROM visits vi
            JOIN visitors v ON v.id = vi.visitor_id JOIN agents a ON a.id = v.agent_id
            WHERE vi.id IN (SELECT DISTINCT r.visit_id {where})
            GROUP BY a.browser, a.browser_version ORDER BY n DESC, a.browser, a.browser_version LIMIT @limit
            """, ("@limit", limit));
        FilterSql.Bind(cmd, args);
        var list = new List<VersionRow>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(new VersionRow(r.GetString(0), r.GetString(1), r.GetInt64(2)));
        return list;
    }

    /// <summary>Visits starting in each hour 0-23 of the given zone.</summary>
    public long[] VisitsByHour(QueryScope q, TimeZoneInfo zone)
    {
        var hours = new long[24];
        foreach (var local in VisitStarts(q, zone)) hours[local.Hour]++;
        return hours;
    }

    /// <summary>Visits starting on each weekday, Monday = 0, in the given zone.</summary>
    public long[] VisitsByWeekday(QueryScope q, TimeZoneInfo zone)
    {
        var days = new long[7];
        foreach (var local in VisitStarts(q, zone)) days[((int)local.DayOfWeek + 6) % 7]++;
        return days;
    }

    // Bucketed in C#, not SQL, so each start uses the offset in force at
    // that moment (daylight saving), like VisitsPerDay.
    private List<DateTimeOffset> VisitStarts(QueryScope q, TimeZoneInfo zone)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        using var cmd = _store.Cmd($"SELECT vi.start_ts FROM visits vi WHERE vi.id IN (SELECT DISTINCT r.visit_id {where})");
        FilterSql.Bind(cmd, args);
        var list = new List<DateTimeOffset>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(TimeZoneInfo.ConvertTime(DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(0)), zone));
        return list;
    }

    /// <summary>The page each visit started on.</summary>
    /// <remarks>Visits that viewed no page (only assets or errors) have no landing page.</remarks>
    public IReadOnlyList<Ranked> LandingPages(QueryScope q, int limit)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        using var cmd = _store.Cmd($"""
            SELECT u.text, COUNT(*) AS n FROM visits vi JOIN uris u ON u.id = vi.entry_uri_id
            WHERE vi.id IN (SELECT DISTINCT r.visit_id {where}) AND vi.pages > 0
            GROUP BY u.text ORDER BY n DESC, u.text LIMIT @limit
            """, ("@limit", limit));
        FilterSql.Bind(cmd, args);
        return ReadRanked(cmd);
    }

    /// <summary>Visits by visitors seen before the visit (returning) vs first-timers.</summary>
    /// <remarks>
    /// "Seen before" looks at all the data, not just the scope: a visitor
    /// whose first visit was last month is returning this month. The two
    /// add up to Totals.Visits for the same scope.
    /// </remarks>
    public (long New, long Returning) NewVsReturning(QueryScope q)
    {
        var (where, args) = new FilterSql(_store).Where(q);
        using var cmd = _store.Cmd($"""
            SELECT COALESCE(SUM(vi.start_ts <= v.first_ts), 0), COALESCE(SUM(vi.start_ts > v.first_ts), 0)
            FROM visits vi JOIN visitors v ON v.id = vi.visitor_id
            WHERE vi.id IN (SELECT DISTINCT r.visit_id {where})
            """);
        FilterSql.Bind(cmd, args);
        using var r = cmd.ExecuteReader();
        r.Read();
        return (r.GetInt64(0), r.GetInt64(1));
    }
}
