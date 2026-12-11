using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using NetLogEyes.App.Services;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>A table on the Errors screen: its rows, or why there are none.</summary>
public sealed partial class TableState : ObservableObject
{
    private readonly string _emptyText;
    public TableState(string emptyText) => _emptyText = emptyText;

    [ObservableProperty] private IReadOnlyList<object> _items = Array.Empty<object>();
    /// <summary>Not filled yet: "Loading..." until the first Set.</summary>
    [ObservableProperty] private bool _loading = true;
    [ObservableProperty] private bool _unavailable;
    public bool IsEmpty => Items.Count == 0;
    public bool HasItems => Items.Count > 0;
    public string EmptyText => Loading ? "Loading..." : Unavailable ? Panel.NotAvailable : _emptyText;
    partial void OnItemsChanged(IReadOnlyList<object> value)
    {
        OnPropertyChanged(nameof(IsEmpty));
        OnPropertyChanged(nameof(HasItems));
    }
    partial void OnLoadingChanged(bool value) => OnPropertyChanged(nameof(EmptyText));
    partial void OnUnavailableChanged(bool value) => OnPropertyChanged(nameof(EmptyText));

    public void Set<T>(IReadOnlyList<T>? rows, Func<T, object> item)
    {
        Unavailable = rows is null;
        Items = (rows ?? Array.Empty<T>()).Select(item).ToList();
        Loading = false;
    }
}

/// <summary>One status code: click = show only it.</summary>
public sealed record StatusItem(string Status, string Class, long Requests, long FromBots, double BarWidth,
    RowFilter Filter) : IFilterableRow
{
    public string RequestsText => Requests.ToString("N0");
    public string BotsText => FromBots == 0 ? "" : Requests == FromBots ? "all bots" : $"{FromBots:N0} bots";
    public bool Is2xx => Class == "2xx";
    public bool Is3xx => Class == "3xx";
    public bool Is4xx => Class == "4xx";
    public bool Is5xx => Class == "5xx";
}

/// <summary>A link on the site to a missing page. Page and FromPage are as shown (masked when Mask IP addresses is on).</summary>
public sealed record BrokenLinkItem(string Page, string FromPage, long Count, string LastSeen, RowFilter Filter,
    bool Flaky = false) : IFilterableRow
{
    public string CountText => Count.ToString("N0");
}

/// <summary>5xx answers for one page.</summary>
public sealed record ServerErrorItem(string Page, long Count, string LastSeen, int CommonStatus, string TopAgent,
    string TopLabel, RowFilter Filter) : IFilterableRow
{
    public string CountText => Count.ToString("N0");
    public string StatusText => CommonStatus.ToString();
}

/// <summary>A missing page people asked for.</summary>
public sealed record NotFoundItem(string Page, long Hits, long Visitors, string LastSeen, string TopReferrer,
    RowFilter Filter) : IFilterableRow
{
    public string HitsText => Hits.ToString("N0");
    public string VisitorsText => Visitors.ToString("N0");
}

/// <summary>
/// The Errors screen (concept mockup 01's sidebar): status codes, errors per
/// day, broken links on the site, server errors, and missing pages people
/// asked for.
/// </summary>
public sealed partial class ErrorsViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    private readonly DataService _data;
    private int _version;

    public ErrorsViewModel(MainViewModel main, DataService data)
    {
        _main = main;
        _data = data;
    }

    public TableState Statuses { get; } = new("Nothing in this range.");
    public TableState BrokenLinks { get; } = new("No broken links on the site in this range.");

    /// <summary>
    /// Also list one-off 404s: pages that answered 404 from an own page but
    /// worked other times (Core's Flaky). Off by default: they aren't broken links.
    /// </summary>
    [ObservableProperty] private bool _showOneOff;
    partial void OnShowOneOffChanged(bool value) => _main.Refresh();
    public TableState ServerErrors { get; } = new("No server errors (5xx) in this range.");
    public TableState NotFound { get; } = new("No one asked for a missing page in this range.");

    /// <summary>Errors per day: "People" = 4xx, "Bots" = 5xx (the chart's two series).</summary>
    [ObservableProperty] private IReadOnlyList<DayCount>? _days;
    [ObservableProperty] private bool _daysUnavailable;
    [ObservableProperty] private string _daysNote = "";

    public async Task RefreshAsync(ScopeInfo info)
    {
        int version = ++_version;
        bool flaky = ShowOneOff;
        var q = info.Scope;
        var qPage = info.Facet(FilterField.Page);
        await Task.WhenAll(
            LoadAsync(version, d => Panel.Try(() => d.Analytics.StatusBreakdown(info.Facet(FilterField.Status))), ShowStatuses),
            LoadAsync(version, d => Panel.Try(() => d.Analytics.ErrorsPerDay(q, info.Zone, info.FirstDay, info.LastDay)), ShowDays),
            LoadAsync(version, d => Panel.Try(() => d.Analytics.BrokenLinks(qPage, 25, flaky)), r => BrokenLinks.Set(r, b =>
                new BrokenLinkItem(_main.Display(FilterField.Page, b.Page), _main.Display(FilterField.Page, b.FromPage), b.Count,
                    When(b.LastSeenUtc, info.Zone), _main.Row((FilterField.Page, b.Page)).WithSeeLines(_main), b.Flaky))),
            LoadAsync(version, d => Panel.Try(() => d.Analytics.ServerErrors(qPage, 25)), r => ServerErrors.Set(r, s =>
                new ServerErrorItem(_main.Display(FilterField.Page, s.Page), s.Count, When(s.LastSeenUtc, info.Zone),
                    s.CommonStatus, s.TopAgent, VisitorLabels.Display(s.TopLabel),
                    _main.Row((FilterField.Page, s.Page), (FilterField.Status, s.CommonStatus.ToString()))
                        .WithSeeLines(_main, s.TopLabel is VisitorLabel.KnownBot or VisitorLabel.LikelyBot)))),
            LoadAsync(version, d => Panel.Try(() => d.Analytics.NotFoundByPeople(qPage, 25)), r => NotFound.Set(r, n =>
                new NotFoundItem(_main.Display(FilterField.Page, n.Page), n.Hits, n.Visitors, When(n.LastSeenUtc, info.Zone),
                    n.TopReferrer is { } t ? _main.Display(FilterField.Referrer, t) : "(none)",
                    _main.Row((FilterField.Page, n.Page), (FilterField.Referrer, n.TopReferrer)).WithSeeLines(_main)))));
    }

    private async Task LoadAsync<T>(int version, Func<DataService, T> query, Action<T> show)
    {
        // A newer refresh started while this one waited its turn: skip the work.
        var (ran, result) = await _data.RunAsync(d => version != _version ? (false, default(T)!) : (true, query(d)));
        if (ran) await Dispatcher.UIThread.InvokeAsync(() => { if (version == _version) show(result); });
    }

    private void ShowStatuses(IReadOnlyList<StatusCount>? rows)
    {
        long max = rows is { Count: > 0 } ? rows.Max(r => r.Requests) : 0;
        Statuses.Set(rows, s => new StatusItem(s.Status.ToString(), s.Class, s.Requests, s.FromBots,
            max > 0 ? Math.Max(2, 160.0 * s.Requests / max) : 2,
            _main.Row((FilterField.Status, s.Status.ToString())).WithSeeLines(_main)));
    }

    private void ShowDays(IReadOnlyList<ErrorDay>? days)
    {
        DaysUnavailable = days is null;
        Days = days?.Select(d => new DayCount(d.Day, d.People4xx + d.Bots4xx, d.People5xx + d.Bots5xx)).ToList();
        long e4 = days?.Sum(d => d.People4xx + d.Bots4xx) ?? 0, e5 = days?.Sum(d => d.People5xx + d.Bots5xx) ?? 0;
        DaysNote = $"{e4:N0} 4xx · {e5:N0} 5xx";
    }

    internal static string When(DateTime utc, TimeZoneInfo zone) =>
        TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), zone).ToString("MMM d, HH:mm");
}
