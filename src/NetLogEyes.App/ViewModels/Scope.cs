using NetLogEyes.App.Services;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>
/// What every screen is looking at, captured on the UI thread: site,
/// filters, range, time zone, visitor group. Resolved into a
/// <see cref="ScopeInfo"/> on the data thread.
/// </summary>
public sealed record ScopeInputs(
    SiteInfo Site, IReadOnlyList<FilterDefinition> Filters, TimeZoneInfo Zone, int RangeDays, VisitorGroup Group)
{
    /// <summary>Every site shown when there are several (REQUIREMENTS 16.3), Site first; else empty.</summary>
    public IReadOnlyList<long> SiteIds { get; init; } = Array.Empty<long>();
}

/// <summary>The resolved scope: the query every panel runs with, and the days it covers.</summary>
public sealed record ScopeInfo(QueryScope Scope, TimeZoneInfo Zone, DateOnly FirstDay, DateOnly LastDay, string RangeText)
{
    /// <summary>The same scope as the raw log asks it (Raw-log-only filters apply).</summary>
    public QueryScope RawLog => With(forRawLog: true);

    /// <summary>The raw log scope for everyone: to count the lines People only or Bots only hides.</summary>
    public QueryScope RawLogEveryone => With(forRawLog: true, group: VisitorGroup.All);

    /// <summary>The same scope for everyone, people and bots (bot screens).</summary>
    public QueryScope Everyone => With(group: VisitorGroup.All);

    /// <summary>
    /// The scope for a panel that lists values of <paramref name="field"/>:
    /// Show-only filters on that field are left out, so the panel still lists
    /// the other values (to click instead, or Ctrl+click to add) with the
    /// shown-only ones marked selected. Hide filters still apply.
    /// </summary>
    public QueryScope Facet(FilterField field, VisitorGroup? group = null) => Facet(group, field);

    /// <summary>The same, for a panel whose rows filter on several fields.</summary>
    public QueryScope Facet(VisitorGroup? group, params FilterField[] fields) =>
        With(group: group, filters: Scope.Filters
            .Where(f => !(fields.Contains(f.Field) && f.Action == FilterAction.ShowOnly)).ToList());

    private QueryScope With(bool? forRawLog = null, VisitorGroup? group = null,
        IReadOnlyList<FilterDefinition>? filters = null) => new()
    {
        SiteId = Scope.SiteId,
        SiteIds = Scope.SiteIds,
        FromUtc = Scope.FromUtc,
        ToUtc = Scope.ToUtc,
        Group = group ?? Scope.Group,
        Filters = filters ?? Scope.Filters,
        ForRawLog = forRawLog ?? Scope.ForRawLog,
        TimeZone = Scope.TimeZone,
    };

    /// <summary>
    /// "UTC", or the local zone's name as it is now: "Pacific Daylight Time"
    /// in summer, not the standard name all year.
    /// </summary>
    public static string ZoneName(TimeZoneInfo zone) =>
        zone == TimeZoneInfo.Utc ? "UTC"
        : zone.IsDaylightSavingTime(DateTime.UtcNow) ? zone.DaylightName : zone.StandardName;

    /// <summary>
    /// The start of a local day in UTC. Where the clocks jump forward at
    /// midnight (some zones do), local midnight doesn't exist: the day starts
    /// at the first local time that does.
    /// </summary>
    public static DateTime MidnightUtc(DateOnly day, TimeZoneInfo zone)
    {
        var t = day.ToDateTime(TimeOnly.MinValue, DateTimeKind.Unspecified);
        for (int i = 0; i < 24 * 4 && zone.IsInvalidTime(t); i++) t = t.AddMinutes(15);
        return TimeZoneInfo.ConvertTimeToUtc(t, zone);
    }

    /// <summary>Turns the inputs into a query. Null if the sites shown have no data. Data thread only.</summary>
    public static ScopeInfo? Resolve(DataService d, ScopeInputs i)
    {
        // Several sites shown: their dates together, the range ending on the latest line of any.
        var sites = i.SiteIds.Count > 1 ? i.SiteIds : Array.Empty<long>();
        var range = sites.Count > 0 ? d.Analytics.DataRange(sites) : d.Analytics.DataRange(i.Site.Id);
        if (range is null) return null;
        var zone = i.Zone;
        var lastDay = DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(range.Value.Last, zone));
        var firstDay = i.RangeDays > 0
            ? lastDay.AddDays(-(i.RangeDays - 1))
            : DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(range.Value.First, zone));
        var fromUtc = MidnightUtc(firstDay, zone);
        var toUtc = MidnightUtc(lastDay.AddDays(1), zone);
        var q = new QueryScope
        {
            SiteId = i.Site.Id, SiteIds = sites, FromUtc = fromUtc, ToUtc = toUtc, Group = i.Group, Filters = i.Filters,
            TimeZone = zone,   // typed times in a query (Where time > ...) are in the app's zone
        };
        int span = lastDay.DayNumber - firstDay.DayNumber + 1;
        return new ScopeInfo(q, zone, firstDay, lastDay,
            $"{firstDay:MMM d, yyyy} to {lastDay:MMM d, yyyy} ({span:N0} days)");
    }
}

/// <summary>
/// Runs one panel's query. The data methods for milestone 2 may still be
/// stubs; a panel whose method isn't there yet says so instead of failing
/// the whole screen.
/// </summary>
public static class Panel
{
    public const string NotAvailable = "Not available yet.";

    public static T? Try<T>(Func<T> query) where T : class
    {
        try { return query(); }
        catch (NotImplementedException) { return null; }
    }

    public static T? TryValue<T>(Func<T> query) where T : struct
    {
        try { return query(); }
        catch (NotImplementedException) { return null; }
    }
}
