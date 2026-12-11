using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using NetLogEyes.App.Services;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.App.ViewModels;

/// <summary>
/// The Pages and referrers screen (concept mockup 01's sidebar): which
/// pages are read, where visits start and end, where they come from, and
/// one page close up when a single page is shown only.
/// </summary>
public sealed partial class PagesViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    private readonly DataService _data;
    private int _version;

    public PagesViewModel(MainViewModel main, DataService data)
    {
        _main = main;
        _data = data;
    }

    public RankedPanel TopPages { get; } = new("Top pages", "views", seeLines: true);
    public RankedPanel LandingPages { get; } = new("Landing pages", "visits", seeLines: true);
    public RankedPanel ExitPages { get; } = new("Exit pages", "visits", seeLines: true);
    public RankedPanel ReferringSites { get; } = new("Referring sites", "visits", seeLines: true);
    public RankedPanel ReferrerUrls { get; } = new("Referring pages", "visits", seeLines: true);
    public RankedPanel SearchTerms { get; } = new("Search terms", "visits", emptyText:
        "None in this range. Most search engines no longer pass on what was searched for, so this is often empty.");

    // ---------------------------------------------------- one page close up

    /// <summary>The page shown close up: the one page shown only, else null.</summary>
    [ObservableProperty] private string? _detailPage;
    [ObservableProperty] private bool _detailLoading;
    [ObservableProperty] private string _detailViews = "";
    [ObservableProperty] private string _detailRequests = "";
    [ObservableProperty] private string _detailVisitors = "";
    public RankedPanel DetailReferrers { get; } = new("Comes from", "requests", seeLines: true);
    public RankedPanel DetailStatuses { get; } = new("Answered with", "requests", seeLines: true);

    public bool HasDetail => DetailPage is not null;
    /// <summary>The page as shown (masked when Mask IP addresses is on).</summary>
    public string DetailTitle => DetailPage is { } p ? _main.Display(FilterField.Page, p) : "";
    partial void OnDetailPageChanged(string? value)
    {
        OnPropertyChanged(nameof(HasDetail));
        OnPropertyChanged(nameof(DetailTitle));
    }

    /// <summary>
    /// The page to show close up: exactly one Show only page filter, on,
    /// without wildcards (a click on a page row makes one).
    /// </summary>
    public static string? SinglePage(QueryScope q)
    {
        var pages = q.Filters.Where(f => f.Enabled && f.Field == FilterField.Page
            && f.Action == FilterAction.ShowOnly && f.Scope == FilterScope.Everywhere).ToList();
        return pages.Count == 1 && !pages[0].Value.Contains('*') ? pages[0].Value : null;
    }

    public async Task RefreshAsync(ScopeInfo info)
    {
        int version = ++_version;
        var q = info.Scope;
        var page = SinglePage(q);
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (version != _version) return;
            DetailPage = page;
            DetailLoading = page is not null;
        });

        // One query at a time on the data thread, each panel shown as soon
        // as it is ready (the whole database can take a second a query).
        Task Load<T>(Func<DataService, T> query, Action<T> show) => LoadAsync(version, query, show);
        var qPage = info.Facet(FilterField.Page);
        await Task.WhenAll(
            Load(d => Panel.Try(() => d.Analytics.TopPages(qPage, 15)), r => TopPages.Set(r, FilterField.Page, _main)),
            Load(d => Panel.Try(() => d.Analytics.ReferrerHosts(info.Facet(FilterField.ReferrerHost), 12)),
                r => ReferringSites.Set(r, FilterField.ReferrerHost, _main)),
            Load(d => Panel.Try(() => d.Analytics.LandingPages(qPage, 10)), r => LandingPages.Set(r, FilterField.Page, _main)),
            Load(d => Panel.Try(() => d.Analytics.ExitPages(qPage, 10)), r => ExitPages.Set(r, FilterField.Page, _main)),
            Load(d => Panel.Try(() => d.Analytics.ReferrerUrls(info.Facet(FilterField.Referrer), 12)),
                r => ReferrerUrls.Set(r, FilterField.Referrer, _main)),
            Load(d => Panel.Try(() => d.Analytics.SearchTerms(q, 12)), r => SearchTerms.Set(r, null, _main)),
            Load(d => page is null ? null : Panel.Try<PageStats>(() => d.Analytics.PageDetail(q, page, 8)!), ShowDetail));
    }

    private async Task LoadAsync<T>(int version, Func<DataService, T> query, Action<T> show)
    {
        // A newer refresh started while this one waited its turn: skip the work.
        var (ran, result) = await _data.RunAsync(d => version != _version ? (false, default(T)!) : (true, query(d)));
        if (ran) await Dispatcher.UIThread.InvokeAsync(() => { if (version == _version) show(result); });
    }

    private void ShowDetail(PageStats? s)
    {
        DetailLoading = false;
        if (DetailPage is null) return;
        OnPropertyChanged(nameof(DetailTitle));   // Mask IP addresses may have changed
        DetailViews = s is null ? "0" : s.Views.ToString("N0");
        DetailRequests = s is null ? "0" : s.Requests.ToString("N0");
        DetailVisitors = s is null ? "0" : s.Visitors.ToString("N0");
        var refs = s?.TopReferrers ?? Array.Empty<Ranked>();
        long max = refs.Count == 0 ? 0 : refs.Max(r => r.Count);
        // "(none)" = came with no referrer: nothing to filter by.
        DetailReferrers.Rows = refs.Select((r, n) => new RankedRow(r.Name, r.Count, max,
            r.Name == "(none)" ? null : FilterField.Referrer, _main, 0, n, null, r.Name != "(none)")).ToList();
        DetailReferrers.Loading = false;
        DetailStatuses.Set(s?.Statuses ?? Array.Empty<Ranked>(), FilterField.Status, _main);
    }
}
