using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Analysis;

// CONTRACT for milestone 2 (Bots and Audience screens, REQUIREMENTS 6-7).
// Written by Hank; implemented by the data builder; used by the UI builder.
// Every method honours the QueryScope like the rest of Analytics. Methods
// about bots ignore PeopleOnly (they'd be empty otherwise).

public sealed record LabelCount(VisitorLabel Label, long Visitors, long Requests);
public sealed record BotRow(string Name, VisitorLabel Label, long Visitors, long Requests, DateTime LastSeenUtc);
public sealed record VisitorRow(
    long VisitorId, string Ip, string Agent, string Browser, string Os,
    VisitorLabel Label, bool Overridden, string Reason,
    long Requests, long Pages, DateTime FirstUtc, DateTime LastUtc);
public sealed record ErrorRow(string Page, int Status, long Count, long FromBots);
public sealed record VersionRow(string Browser, string Version, long Visits);

public sealed partial class Analytics
{
    /// <summary>Visitors and requests per label (Bots screen header).</summary>
    public IReadOnlyList<LabelCount> LabelBreakdown(QueryScope q) => throw new NotImplementedException();

    /// <summary>Known bots by name, then likely bots grouped by agent family.</summary>
    public IReadOnlyList<BotRow> TopBots(QueryScope q, int limit) => throw new NotImplementedException();

    /// <summary>Why visitors were labelled, grouped (probe URLs grouped as one reason each).</summary>
    public IReadOnlyList<Ranked> Reasons(QueryScope q, VisitorLabel? label, int limit) => throw new NotImplementedException();

    /// <summary>Visitors seen in the scope, busiest first; label null = all.</summary>
    public IReadOnlyList<VisitorRow> Visitors(QueryScope q, VisitorLabel? label, int offset, int limit) =>
        throw new NotImplementedException();

    /// <summary>4xx/5xx by page and status (6.6).</summary>
    public IReadOnlyList<ErrorRow> Errors(QueryScope q, int limit) => throw new NotImplementedException();

    /// <summary>Visits per browser version (6.5).</summary>
    public IReadOnlyList<VersionRow> BrowserVersions(QueryScope q, int limit) => throw new NotImplementedException();

    /// <summary>Visits starting in each hour 0-23 of the given zone.</summary>
    public long[] VisitsByHour(QueryScope q, TimeZoneInfo zone) => throw new NotImplementedException();

    /// <summary>Visits starting on each weekday, Monday = 0, in the given zone.</summary>
    public long[] VisitsByWeekday(QueryScope q, TimeZoneInfo zone) => throw new NotImplementedException();

    /// <summary>The page each visit started on.</summary>
    public IReadOnlyList<Ranked> LandingPages(QueryScope q, int limit) => throw new NotImplementedException();

    /// <summary>Visits by visitors seen before the visit (returning) vs first-timers.</summary>
    public (long New, long Returning) NewVsReturning(QueryScope q) => throw new NotImplementedException();
}
