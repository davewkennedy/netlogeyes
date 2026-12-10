using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Styling;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Services;
using NetLogEyes.Core;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

public sealed record RangeOption(string Text, int Days);

public sealed partial class MainViewModel : ObservableObject
{
    private readonly DataService _data;
    private readonly AppSettings _settings;
    private int _refreshVersion;
    private bool _starting = true;

    public MainViewModel(DataService data, AppSettings settings)
    {
        _data = data;
        _settings = settings;
        _peopleOnly = settings.PeopleOnly;
        _useUtc = settings.UseUtc;
        _isLight = settings.Theme == "Light";
        _selectedRange = Ranges.FirstOrDefault(r => r.Days == settings.RangeDays) ?? Ranges[1];
        ApplyTheme();
    }

    // ---------------------------------------------------------------- pages

    [ObservableProperty] [NotifyPropertyChangedFor(nameof(IsOverview), nameof(IsSources))]
    private string _page = "Overview";
    public bool IsOverview => Page == "Overview";
    public bool IsSources => Page == "Sources";
    [RelayCommand] private void ShowOverview() => Page = "Overview";
    [RelayCommand] private void ShowSources() => Page = "Sources";

    // -------------------------------------------------------------- display

    public IReadOnlyList<RangeOption> Ranges { get; } = new RangeOption[]
    {
        new("Last 7 days", 7), new("Last 30 days", 30), new("Last 90 days", 90),
        new("Last 12 months", 365), new("All time", 0),
    };

    [ObservableProperty] private RangeOption _selectedRange;
    [ObservableProperty] private bool _peopleOnly;
    [ObservableProperty] private bool _useUtc;
    [ObservableProperty] private bool _isLight;

    partial void OnSelectedRangeChanged(RangeOption value) { _settings.RangeDays = value.Days; Refresh(); }
    partial void OnPeopleOnlyChanged(bool value) { _settings.PeopleOnly = value; Refresh(); }
    partial void OnUseUtcChanged(bool value) { _settings.UseUtc = value; Refresh(); }
    partial void OnIsLightChanged(bool value) { _settings.Theme = value ? "Light" : "Dark"; ApplyTheme(); }

    private void ApplyTheme()
    {
        if (Application.Current is { } app)
            app.RequestedThemeVariant = IsLight ? ThemeVariant.Light : ThemeVariant.Dark;
    }

    public string ZoneText => UseUtc ? "Times in UTC" : $"Times in {TimeZoneInfo.Local.StandardName}";
    private TimeZoneInfo Zone => UseUtc ? TimeZoneInfo.Utc : TimeZoneInfo.Local;

    // ---------------------------------------------------------------- sites

    public ObservableCollection<SiteInfo> Sites { get; } = new();
    [ObservableProperty] private SiteInfo? _selectedSite;
    partial void OnSelectedSiteChanged(SiteInfo? value)
    {
        _settings.Site = value?.Name;
        _ = LoadSourcesAsync();
        Refresh();
    }

    // -------------------------------------------------------------- results

    [ObservableProperty] private IReadOnlyList<Kpi> _kpis = Array.Empty<Kpi>();
    [ObservableProperty] private IReadOnlyList<DayCount> _days = Array.Empty<DayCount>();
    [ObservableProperty] private string _rangeText = "";
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private bool _busy;
    [ObservableProperty] private bool _hasData;
    [ObservableProperty] private string? _filterFileError;

    public RankedPanel TopPages { get; } = new("Top pages", "views");
    public RankedPanel SourcesPanel { get; } = new("Where visits come from", "visits");
    public RankedPanel Referrers { get; } = new("Referring sites", "visits");
    public RankedPanel Browsers { get; } = new("Browsers", "visits");
    public RankedPanel Systems { get; } = new("Operating systems", "visits");
    public RankedPanel Devices { get; } = new("Devices", "visits");

    // -------------------------------------------------------------- filters

    public ObservableCollection<FilterChip> Filters { get; } = new();
    public bool HasFilters => Filters.Count > 0;

    private void LoadFilterFile()
    {
        var load = FilterFile.Load(AppPaths.FilterFile);
        FilterFileError = load.Error;
        foreach (var f in load.Filters) Filters.Add(new FilterChip(f, this));
        OnPropertyChanged(nameof(HasFilters));
        OnPropertyChanged(nameof(ExcludedAddresses));
    }

    private void SaveFilterFile()
    {
        // Never overwrite a file we couldn't read (REQUIREMENTS 9.4).
        if (FilterFileError is not null) return;
        FilterFile.Save(AppPaths.FilterFile, Filters.Select(c => c.Filter));
    }

    /// <summary>Right-click "Show only this" / "Hide this" from any panel.</summary>
    public void AddFilter(FilterField field, string value, FilterAction action)
    {
        var f = new FilterDefinition { Field = field, Value = value, Action = action };
        var same = Filters.FirstOrDefault(c => c.Filter.SameTarget(f));
        if (same is not null)
        {
            // The opposite action on the same value replaces it.
            if (same.Filter.Action == action) { same.Enabled = true; return; }
            Filters.Remove(same);
        }
        Filters.Add(new FilterChip(f, this));
        FiltersChanged(saveFile: same?.IsSaved == true);
    }

    public void RemoveFilter(FilterChip chip)
    {
        Filters.Remove(chip);
        FiltersChanged(saveFile: chip.IsSaved);
    }

    public void SetLifetime(FilterChip chip, FilterLifetime lifetime)
    {
        var f = chip.Filter.Clone();
        f.Lifetime = lifetime;
        f.Enabled = chip.Enabled;
        int i = Filters.IndexOf(chip);
        Filters[i] = new FilterChip(f, this);
        FiltersChanged(saveFile: true);
    }

    [RelayCommand]
    private void ClearSessionFilters()
    {
        foreach (var c in Filters.Where(c => c.IsSession).ToList()) Filters.Remove(c);
        foreach (var c in Filters.Where(c => c.Filter.Lifetime == FilterLifetime.OnDemand)) c.Enabled = false;
        FiltersChanged(saveFile: false);
    }

    public void FiltersChanged(bool saveFile)
    {
        if (saveFile) SaveFilterFile();
        OnPropertyChanged(nameof(HasFilters));
        OnPropertyChanged(nameof(ExcludedAddresses));
        Refresh();
    }

    // ------------------------------------------------- excluded addresses

    [ObservableProperty] private string _newExcludedAddress = "";
    [ObservableProperty] private string? _excludedError;

    public IReadOnlyList<FilterChip> ExcludedAddresses =>
        Filters.Where(c => c.Filter.Field == FilterField.Ip && c.IsHide && c.IsSaved).ToList();

    [RelayCommand]
    private void AddExcludedAddress()
    {
        var text = NewExcludedAddress.Trim();
        if (!IpRange.TryParse(text, out _))
        {
            ExcludedError = "Enter an address (198.51.100.7), a range (198.51.100.0/24) or a prefix (198.51.100.).";
            return;
        }
        ExcludedError = null;
        var f = new FilterDefinition
        {
            Field = FilterField.Ip, Value = text, Action = FilterAction.Hide,
            Lifetime = FilterLifetime.AlwaysOn, Label = text,
        };
        if (Filters.Any(c => c.Filter.SameTarget(f))) return;
        Filters.Add(new FilterChip(f, this));
        NewExcludedAddress = "";
        FiltersChanged(saveFile: true);
    }

    // --------------------------------------------------------- log sources

    public ObservableCollection<SourceInfo> LogSources { get; } = new();
    [ObservableProperty] private string _newSiteName = "";
    [ObservableProperty] private string _importText = "";

    private async Task LoadSourcesAsync()
    {
        var site = SelectedSite;
        var list = site is null ? Array.Empty<SourceInfo>() : await _data.RunAsync(d => d.Store.Sources(site.Id));
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            LogSources.Clear();
            foreach (var s in list) LogSources.Add(s);
        });
    }

    /// <summary>Adds a folder of logs to the current site (creating the site if needed) and imports it.</summary>
    public async Task AddFolderAsync(string folder)
    {
        var siteName = SelectedSite?.Name ?? (string.IsNullOrWhiteSpace(NewSiteName) ? "My site" : NewSiteName.Trim());
        var site = await _data.RunAsync(d => d.Store.GetOrCreateSite(siteName));
        var source = await _data.RunAsync(d => d.Store.AddSource(site.Id, folder));
        await ReloadSitesAsync(site.Name);
        await ImportAsync(source.Id);
    }

    [RelayCommand]
    private async Task ImportAllAsync()
    {
        foreach (var s in LogSources.ToList()) await ImportAsync(s.Id);
    }

    [RelayCommand]
    private async Task RemoveSourceAsync(SourceInfo source)
    {
        await _data.RunAsync(d => { d.Store.RemoveSource(source.Id); return 0; });
        await LoadSourcesAsync();
        Refresh();
    }

    private async Task ImportAsync(long sourceId)
    {
        Busy = true;
        var progress = new Progress<ImportProgress>(p =>
            ImportText = $"Reading {p.File} ({p.FileIndex} of {p.FileCount}), {p.NewLines:N0} new lines");
        try
        {
            var r = await _data.RunAsync(d => d.Store.Import(sourceId, progress));
            ImportText = $"Imported {r.NewLines:N0} new lines from {r.FilesRead} files " +
                         $"({r.FilesSkipped} unchanged) in {r.Elapsed.TotalSeconds:N1} s" +
                         (r.SkippedLines > 0 ? $"; {r.SkippedLines:N0} lines couldn't be read" : "") + ".";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            ImportText = "Import stopped: " + e.Message;
        }
        finally
        {
            Busy = false;
        }
        await LoadSourcesAsync();
        Refresh();
    }

    private async Task ReloadSitesAsync(string? select)
    {
        var sites = await _data.RunAsync(d => d.Store.Sites());
        Sites.Clear();
        foreach (var s in sites) Sites.Add(s);
        SelectedSite = Sites.FirstOrDefault(s => s.Name == select) ?? Sites.FirstOrDefault();
    }

    // ------------------------------------------------------------ startup

    public async Task StartAsync()
    {
        LoadFilterFile();
        await ReloadSitesAsync(_settings.Site);
        _starting = false;
        if (SelectedSite is null) Page = "Sources";
        Refresh();
        // Pick up lines written since last time (REQUIREMENTS 5).
        if (LogSources.Count > 0) await ImportAllAsync();
    }

    // ------------------------------------------------------------ refresh

    [RelayCommand]
    private void Refresh()
    {
        if (_starting) return;
        OnPropertyChanged(nameof(ZoneText));
        _ = RefreshAsync(++_refreshVersion);
    }

    private sealed record Snapshot(string RangeText, IReadOnlyList<Kpi> Kpis, IReadOnlyList<DayCount> Days,
        IReadOnlyList<Ranked> Pages, IReadOnlyList<Ranked> Sources, IReadOnlyList<Ranked> Referrers,
        IReadOnlyList<Ranked> Browsers, IReadOnlyList<Ranked> Systems, IReadOnlyList<Ranked> Devices);

    private async Task RefreshAsync(int version)
    {
        var site = SelectedSite;
        if (site is null) { HasData = false; return; }
        var filters = Filters.Select(c => c.Filter.Clone()).ToList();
        var zone = Zone;
        int rangeDays = SelectedRange.Days;
        bool people = PeopleOnly;
        Status = "Working...";

        var snap = await _data.RunAsync(d =>
        {
            var range = d.Analytics.DataRange(site.Id);
            if (range is null) return null;
            var lastLocal = TimeZoneInfo.ConvertTimeFromUtc(range.Value.Last, zone);
            var lastDay = DateOnly.FromDateTime(lastLocal);
            var firstDay = rangeDays > 0
                ? lastDay.AddDays(-(rangeDays - 1))
                : DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(range.Value.First, zone));
            var fromUtc = TimeZoneInfo.ConvertTimeToUtc(firstDay.ToDateTime(TimeOnly.MinValue), zone);
            var toUtc = TimeZoneInfo.ConvertTimeToUtc(lastDay.AddDays(1).ToDateTime(TimeOnly.MinValue), zone);
            var q = new QueryScope { SiteId = site.Id, FromUtc = fromUtc, ToUtc = toUtc, PeopleOnly = people, Filters = filters };

            var t = d.Analytics.Totals(q);
            var kpis = new List<Kpi>
            {
                new(people ? "Visits by people" : "Visits", t.Visits.ToString("N0"),
                    people ? "Unsure visitors count as people" : $"{t.PeopleVisits:N0} by people"),
                new("Page views", t.PageViews.ToString("N0"), t.Visits > 0 ? $"{(double)t.PageViews / t.Visits:N1} per visit" : ""),
                new("Visitors", t.Visitors.ToString("N0"), $"{t.UniqueIps:N0} addresses"),
                new("Bot traffic", t.BotShare.ToString("P0"), people ? $"{t.BotRequests:N0} requests hidden" : $"{t.BotRequests:N0} requests"),
                new("Errors", t.ErrorRate.ToString("P1"), $"{t.Errors:N0} requests" + (t.ProbeErrors > 0 ? $", {t.ProbeErrors:N0} from bots" : "")),
            };
            int span = lastDay.DayNumber - firstDay.DayNumber + 1;
            return new Snapshot(
                $"{firstDay:MMM d, yyyy} to {lastDay:MMM d, yyyy} ({span:N0} days)",
                kpis,
                d.Analytics.VisitsPerDay(q, zone, firstDay, lastDay),
                d.Analytics.TopPages(q, 12),
                d.Analytics.Sources(q, 10),
                d.Analytics.ReferrerHosts(q, 10),
                d.Analytics.AgentBreakdown(q, "browser", 8),
                d.Analytics.AgentBreakdown(q, "os", 8),
                d.Analytics.AgentBreakdown(q, "device", 6));
        });

        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (version != _refreshVersion) return; // a newer refresh is on its way
            HasData = snap is not null;
            Status = "";
            if (snap is null) return;
            RangeText = snap.RangeText;
            Kpis = snap.Kpis;
            Days = snap.Days;
            TopPages.Rows = Rows(snap.Pages, FilterField.Page);
            SourcesPanel.Rows = Rows(snap.Sources, FilterField.ReferrerGroup);
            Referrers.Rows = Rows(snap.Referrers, FilterField.ReferrerHost);
            Browsers.Rows = Rows(snap.Browsers, FilterField.Browser);
            Systems.Rows = Rows(snap.Systems, FilterField.Os);
            Devices.Rows = Rows(snap.Devices, FilterField.Device);
        });
    }

    private IReadOnlyList<RankedRow> Rows(IReadOnlyList<Ranked> items, FilterField field)
    {
        long max = items.Count == 0 ? 0 : items.Max(i => i.Count);
        return items.Select(i => new RankedRow(i.Name, i.Count, max, field, AddFilter)).ToList();
    }
}
