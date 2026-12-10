using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using NetLogEyes.App.Services;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.App.ViewModels;

/// <summary>A row of the browser versions table (REQUIREMENTS 6.5).</summary>
public sealed record VersionItem(string Browser, string Version, long Visits, string Share, double BarWidth,
    RowFilter Filter) : IFilterableRow
{
    public string VisitsText => Visits.ToString("N0");
}

/// <summary>A row of the errors table (REQUIREMENTS 6.6). Click = that page. Page is as shown (masked when Mask IP addresses is on); the filter has the real one.</summary>
public sealed record ErrorItem(string Page, int Status, long Count, long FromBots, RowFilter Filter) : IFilterableRow
{
    public string StatusText => Status.ToString();
    public string CountText => Count.ToString("N0");
    public string BotsText => FromBots == 0 ? "" : Count == FromBots ? "all bots" : $"{FromBots:N0} bots";
    public bool Is4xx => Status is >= 400 and < 500;
    public bool Is5xx => Status >= 500;
}

/// <summary>The Audience screen (REQUIREMENTS 6): who visits, when, with what.</summary>
public sealed partial class AudienceViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    private readonly DataService _data;
    private int _version;

    public AudienceViewModel(MainViewModel main, DataService data)
    {
        _main = main;
        _data = data;
    }

    public RankedPanel Browsers { get; } = new("Browser", "share of visits", percent: true);
    public RankedPanel Systems { get; } = new("Operating system", "share of visits", percent: true);
    public RankedPanel Devices { get; } = new("Device", "share of visits", percent: true);
    public RankedPanel LandingPages { get; } = new("Landing pages", "visits");

    public static IReadOnlyList<string> HourLabels { get; } =
        Enumerable.Range(0, 24).Select(h => h.ToString("00")).ToList();
    public static IReadOnlyList<string> WeekdayLabels { get; } =
        new[] { "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun" };

    [ObservableProperty] private IReadOnlyList<long>? _hours;
    [ObservableProperty] private IReadOnlyList<long>? _weekdays;
    [ObservableProperty] private bool _hoursUnavailable;
    [ObservableProperty] private bool _weekdaysUnavailable;

    [ObservableProperty] private IReadOnlyList<long> _newReturning = Array.Empty<long>();
    [ObservableProperty] private bool _newReturningUnavailable;
    [ObservableProperty] private string _newText = "";
    [ObservableProperty] private string _returningText = "";
    [ObservableProperty] private string _newShare = "";
    [ObservableProperty] private string _returningShare = "";

    [ObservableProperty] private IReadOnlyList<VersionItem> _versions = Array.Empty<VersionItem>();
    [ObservableProperty] private bool _versionsUnavailable;
    [ObservableProperty] private IReadOnlyList<ErrorItem> _errors = Array.Empty<ErrorItem>();
    [ObservableProperty] private bool _errorsUnavailable;

    public string VersionsEmptyText => VersionsUnavailable ? Panel.NotAvailable : "Nothing in this range.";
    public string ErrorsEmptyText => ErrorsUnavailable ? Panel.NotAvailable : "No errors in this range.";
    public bool VersionsEmpty => Versions.Count == 0;
    public bool ErrorsEmpty => Errors.Count == 0;
    partial void OnVersionsChanged(IReadOnlyList<VersionItem> value) => OnPropertyChanged(nameof(VersionsEmpty));
    partial void OnErrorsChanged(IReadOnlyList<ErrorItem> value) => OnPropertyChanged(nameof(ErrorsEmpty));
    partial void OnVersionsUnavailableChanged(bool value) => OnPropertyChanged(nameof(VersionsEmptyText));
    partial void OnErrorsUnavailableChanged(bool value) => OnPropertyChanged(nameof(ErrorsEmptyText));

    private sealed record Snapshot(
        long[] Visits, IReadOnlyList<Ranked> Browsers, IReadOnlyList<Ranked> Systems, IReadOnlyList<Ranked> Devices,
        long[]? Hours, long[]? Weekdays, (long New, long Returning)? NewReturning,
        IReadOnlyList<Ranked>? Landing, IReadOnlyList<VersionRow>? Versions, IReadOnlyList<ErrorRow>? Errors);

    public async Task RefreshAsync(ScopeInfo info)
    {
        int version = ++_version;
        var snap = await _data.RunAsync(d =>
        {
            var q = info.Scope;
            var a = d.Analytics;
            // Lists of one field ignore Show-only filters on that field (ScopeInfo.Facet);
            // their shares are of the visits in that same scope.
            var qb = info.Facet(FilterField.Browser);
            var qo = info.Facet(FilterField.Os);
            var qd = info.Facet(FilterField.Device);
            var qp = info.Facet(FilterField.Page);
            return new Snapshot(
                new[] { a.Totals(qb).Visits, a.Totals(qo).Visits, a.Totals(qd).Visits },
                a.AgentBreakdown(qb, "browser", 6),
                a.AgentBreakdown(qo, "os", 6),
                a.AgentBreakdown(qd, "device", 4),
                Panel.Try(() => a.VisitsByHour(q, info.Zone)),
                Panel.Try(() => a.VisitsByWeekday(q, info.Zone)),
                Panel.TryValue(() => a.NewVsReturning(q)),
                Panel.Try(() => a.LandingPages(qp, 10)),
                Panel.Try(() => a.BrowserVersions(qb, 12)),
                Panel.Try(() => a.Errors(qp, 25)));
        });

        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (version != _version) return;
            var main = _main;
            Browsers.Set(snap.Browsers, FilterField.Browser, main, snap.Visits[0]);
            Systems.Set(snap.Systems, FilterField.Os, main, snap.Visits[1]);
            Devices.Set(snap.Devices, FilterField.Device, main, snap.Visits[2]);
            LandingPages.Set(snap.Landing, FilterField.Page, main);

            Hours = snap.Hours;
            HoursUnavailable = snap.Hours is null;
            Weekdays = snap.Weekdays;
            WeekdaysUnavailable = snap.Weekdays is null;

            NewReturningUnavailable = snap.NewReturning is null;
            var (n, r) = snap.NewReturning ?? (0, 0);
            long all = n + r;
            NewReturning = new[] { n, r };
            NewText = $"{n:N0} visits";
            ReturningText = $"{r:N0} visits";
            NewShare = all > 0 ? ((double)n / all).ToString("P0") : "";
            ReturningShare = all > 0 ? ((double)r / all).ToString("P0") : "";

            VersionsUnavailable = snap.Versions is null;
            var versions = snap.Versions ?? Array.Empty<VersionRow>();
            long vmax = versions.Count == 0 ? 0 : versions.Max(v => v.Visits);
            long vall = versions.Sum(v => v.Visits);
            Versions = versions.Select(v => new VersionItem(v.Browser, v.Version, v.Visits,
                vall > 0 ? ((double)v.Visits / vall).ToString("P0") : "",
                vmax > 0 ? Math.Max(2, 120.0 * v.Visits / vmax) : 2,
                main.Row((FilterField.Browser, v.Browser)))).ToList();

            ErrorsUnavailable = snap.Errors is null;
            Errors = (snap.Errors ?? Array.Empty<ErrorRow>()).Select(e => new ErrorItem(main.Display(FilterField.Page, e.Page), e.Status, e.Count,   // shown masked; the filter keeps the real page
                e.FromBots, main.Row((FilterField.Page, e.Page), (FilterField.Status, e.Status.ToString())))).ToList();
        });
    }
}
