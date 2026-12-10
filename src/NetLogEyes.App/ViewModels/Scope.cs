using NetLogEyes.App.Services;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>
/// What every screen is looking at, captured on the UI thread: site,
/// filters, range, time zone, people only. Resolved into a
/// <see cref="ScopeInfo"/> on the data thread.
/// </summary>
public sealed record ScopeInputs(
    SiteInfo Site, IReadOnlyList<FilterDefinition> Filters, TimeZoneInfo Zone, int RangeDays, bool PeopleOnly);

/// <summary>The resolved scope: the query every panel runs with, and the days it covers.</summary>
public sealed record ScopeInfo(QueryScope Scope, TimeZoneInfo Zone, DateOnly FirstDay, DateOnly LastDay, string RangeText)
{
    /// <summary>The same scope as the raw log asks it (Raw-log-only filters apply).</summary>
    public QueryScope RawLog => With(forRawLog: true);

    /// <summary>The same scope with people-only switched off (bot screens).</summary>
    public QueryScope WithBots => With(people: false);

    /// <summary>
    /// The scope for a panel that lists values of <paramref name="field"/>:
    /// Show-only filters on that field are left out, so the panel still lists
    /// the other values (to click instead, or Ctrl+click to add) with the
    /// shown-only ones marked selected. Hide filters still apply.
    /// </summary>
    public QueryScope Facet(FilterField field, bool? people = null) =>
        With(people: people, filters: Scope.Filters
            .Where(f => !(f.Field == field && f.Action == FilterAction.ShowOnly)).ToList());

    private QueryScope With(bool? forRawLog = null, bool? people = null,
        IReadOnlyList<FilterDefinition>? filters = null) => new()
    {
        SiteId = Scope.SiteId,
        FromUtc = Scope.FromUtc,
        ToUtc = Scope.ToUtc,
        PeopleOnly = people ?? Scope.PeopleOnly,
        Filters = filters ?? Scope.Filters,
        ForRawLog = forRawLog ?? Scope.ForRawLog,
    };

    /// <summary>Turns the inputs into a query. Null if the site has no data. Data thread only.</summary>
    public static ScopeInfo? Resolve(DataService d, ScopeInputs i)
    {
        var range = d.Analytics.DataRange(i.Site.Id);
        if (range is null) return null;
        var zone = i.Zone;
        var lastDay = DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(range.Value.Last, zone));
        var firstDay = i.RangeDays > 0
            ? lastDay.AddDays(-(i.RangeDays - 1))
            : DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(range.Value.First, zone));
        var fromUtc = TimeZoneInfo.ConvertTimeToUtc(firstDay.ToDateTime(TimeOnly.MinValue), zone);
        var toUtc = TimeZoneInfo.ConvertTimeToUtc(lastDay.AddDays(1).ToDateTime(TimeOnly.MinValue), zone);
        var q = new QueryScope
        {
            SiteId = i.Site.Id, FromUtc = fromUtc, ToUtc = toUtc, PeopleOnly = i.PeopleOnly, Filters = i.Filters,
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
