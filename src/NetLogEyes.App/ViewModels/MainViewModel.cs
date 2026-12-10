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
    private int _batch;
    private bool _batchChanged, _batchSave;

    public MainViewModel(DataService data, AppSettings settings)
    {
        _data = data;
        _settings = settings;
        _peopleOnly = settings.PeopleOnly;
        _useUtc = settings.UseUtc;
        _isLight = settings.Theme == "Light";
        _selectedRange = Ranges.FirstOrDefault(r => r.Days == settings.RangeDays) ?? Ranges[1];
        Audience = new AudienceViewModel(this, data);
        Bots = new BotsViewModel(this, data);
        RawLog = new RawLogViewModel(this, data, settings);
        ApplyTheme();
    }

    public AudienceViewModel Audience { get; }
    public BotsViewModel Bots { get; }
    public RawLogViewModel RawLog { get; }

    // ---------------------------------------------------------------- pages

    public const string OverviewPage = "Overview", AudiencePage = "Audience", BotsPage = "Bots",
        RawLogPage = "Raw log", SourcesPage = "Sources";
    private static readonly string[] DataPages = { OverviewPage, AudiencePage, BotsPage, RawLogPage };
    private readonly HashSet<string> _stale = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsOverview), nameof(IsAudience), nameof(IsBots), nameof(IsRawLog),
        nameof(IsSources), nameof(IsDataPage))]
    private string _page = OverviewPage;

    public bool IsOverview => Page == OverviewPage;
    public bool IsAudience => Page == AudiencePage;
    public bool IsBots => Page == BotsPage;
    public bool IsRawLog => Page == RawLogPage;
    public bool IsSources => Page == SourcesPage;
    /// <summary>Pages that share the top bar and filter chips.</summary>
    public bool IsDataPage => !IsSources;

    [RelayCommand] private void ShowOverview() => Page = OverviewPage;
    [RelayCommand] private void ShowAudience() => Page = AudiencePage;
    [RelayCommand] private void ShowBots() => Page = BotsPage;
    [RelayCommand] private void ShowRawLog() => Page = RawLogPage;
    [RelayCommand] private void ShowSources() => Page = SourcesPage;

    partial void OnPageChanged(string value)
    {
        // Screens refresh when shown; ones changed while hidden catch up now.
        if (!_starting && _stale.Remove(value)) _ = RefreshPageAsync(value, _refreshVersion);
    }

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

    partial void OnSelectedRangeChanged(RangeOption value) { _settings.RangeDays = value.Days; RawLog?.FiltersChanged(); Refresh(); }
    partial void OnPeopleOnlyChanged(bool value) { _settings.PeopleOnly = value; Refresh(); }
    partial void OnUseUtcChanged(bool value) { _settings.UseUtc = value; Refresh(); }
    partial void OnIsLightChanged(bool value) { _settings.Theme = value ? "Light" : "Dark"; ApplyTheme(); }

    private void ApplyTheme()
    {
        if (Application.Current is { } app)
            app.RequestedThemeVariant = IsLight ? ThemeVariant.Light : ThemeVariant.Dark;
    }

    public string ZoneText => UseUtc ? "Times in UTC" : $"Times in {TimeZoneInfo.Local.StandardName}";
    public TimeZoneInfo Zone => UseUtc ? TimeZoneInfo.Utc : TimeZoneInfo.Local;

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
        OnPropertyChanged(nameof(HasClearable));
        OnPropertyChanged(nameof(ExcludedAddresses));
    }

    private void SaveFilterFile()
    {
        // Never overwrite a file we couldn't read (REQUIREMENTS 9.4).
        if (FilterFileError is not null) return;
        FilterFile.Save(AppPaths.FilterFile, Filters.Select(c => c.Filter));
    }

    /// <summary>Right-click "Show only this" / "Hide this" from any panel.</summary>
    public void AddFilter(FilterField field, string value, FilterAction action) =>
        AddFilter(field, value, action, FilterScope.Everywhere);

    /// <summary>Adds a This session filter with the given scope (REQUIREMENTS 8.6.1, 8.7).</summary>
    public void AddFilter(FilterField field, string value, FilterAction action, FilterScope scope)
    {
        var f = new FilterDefinition { Field = field, Value = value, Action = action, Scope = scope };
        var same = Filters.FirstOrDefault(c => c.Filter.SameTarget(f));
        if (same is not null)
        {
            // The opposite action on the same value replaces it.
            if (same.Filter.Action == action && same.Filter.Scope == scope) { same.Enabled = true; return; }
            Filters.Remove(same);
        }
        Filters.Add(new FilterChip(f, this));
        FiltersChanged(saveFile: same?.IsSaved == true);
    }

    /// <summary>
    /// Sets one field's filters to exactly <paramref name="wanted"/> (the raw
    /// log's autofilter). Matching filters are kept, other session filters on
    /// the field are removed, and saved ones are turned off for this session
    /// (the file isn't changed, REQUIREMENTS 8.6.5). New ones are This session.
    /// </summary>
    public void SetFieldFilters(FilterField field, IReadOnlyCollection<(string Value, FilterAction Action)> wanted,
        FilterScope scope)
    {
        var todo = wanted.ToList();
        BeginBatch();
        try
        {
            foreach (var chip in Filters.Where(c => c.Filter.Field == field).ToList())
            {
                int i = todo.FindIndex(w => w.Action == chip.Filter.Action
                    && string.Equals(w.Value, chip.Filter.Value, StringComparison.OrdinalIgnoreCase));
                if (i >= 0 && chip.Filter.Scope == scope)
                {
                    chip.Enabled = true;
                    todo.RemoveAt(i);
                }
                else if (chip.IsSession) Filters.Remove(chip);
                else chip.Enabled = false;
            }
            foreach (var (value, action) in todo)
                Filters.Add(new FilterChip(new FilterDefinition { Field = field, Value = value, Action = action, Scope = scope }, this));
            FiltersChanged(saveFile: false);
        }
        finally
        {
            EndBatch();
        }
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

    /// <summary>Everywhere or Raw log only (REQUIREMENTS 8.7.4).</summary>
    public void SetScope(FilterChip chip, FilterScope scope)
    {
        if (chip.Filter.Scope == scope) return;
        var f = chip.Filter.Clone();
        f.Scope = scope;
        f.Enabled = chip.Enabled;
        int i = Filters.IndexOf(chip);
        Filters[i] = new FilterChip(f, this);
        FiltersChanged(saveFile: chip.IsSaved);
    }

    // ------------------------------------------------ click to filter

    private static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private IEnumerable<FilterChip> On(FilterField field, string value) =>
        Filters.Where(c => c.Enabled && c.Filter.Field == field && Same(c.Filter.Value, value));

    /// <summary>The value is shown-only right now (the row looks selected).</summary>
    public bool IsShownOnly(FilterField field, string value) =>
        On(field, value).Any(c => c.Filter.Action == FilterAction.ShowOnly);

    /// <summary>Some active filter is on exactly this value.</summary>
    public bool IsFiltered(FilterField field, string value) => On(field, value).Any();

    /// <summary>
    /// What a row does when clicked: Show only the first value; the menu
    /// offers Clear this filter, Clear all filters, then Show only / Hide for
    /// each value.
    /// </summary>
    public RowFilter Row(params (FilterField Field, string? Value)[] items)
    {
        var values = items.Where(i => !string.IsNullOrEmpty(i.Value)).Select(i => (i.Field, Value: i.Value!)).ToList();
        if (values.Count == 0) return RowFilter.None;
        var menu = new List<MenuChoice>();
        foreach (var (f, v) in values.Where(i => IsFiltered(i.Field, i.Value)))
            menu.Add(new MenuChoice(FilterMenu.ClearText(f, v), new RelayCommand(() => ClearFilter(f, v))));
        menu.Add(new MenuChoice("Clear all filters", HasClearable ? new RelayCommand(ClearAllFilters) : null));
        foreach (var (f, v) in values)
        {
            menu.Add(new MenuChoice(FilterMenu.ShowOnlyText(f, v), new RelayCommand(() => AddFilter(f, v, FilterAction.ShowOnly))));
            menu.Add(new MenuChoice(FilterMenu.HideText(f, v), new RelayCommand(() => AddFilter(f, v, FilterAction.Hide))));
        }
        var (field, value) = values[0];
        return new RowFilter(menu, IsShownOnly(field, value), add => ClickFilter(field, value, add));
    }

    /// <summary>
    /// Left-click on a row: Show only that value. A different value on the
    /// same field replaces the session Show-only (Ctrl adds it instead, so
    /// they OR); the value that is already shown-only turns off. Saved
    /// filters are never removed, only turned off for this session.
    /// </summary>
    public void ClickFilter(FilterField field, string value, bool add)
    {
        BeginBatch();
        try
        {
            var shown = Filters.Where(c => c.Enabled && c.Filter.Field == field
                && c.Filter.Action == FilterAction.ShowOnly).ToList();
            var same = shown.Where(c => Same(c.Filter.Value, value)).ToList();
            if (same.Count > 0)
            {
                foreach (var c in same) TurnOff(c);
            }
            else
            {
                if (!add) foreach (var c in shown.Where(c => c.IsSession)) Filters.Remove(c);
                // A Hide on this value can't stand with Show only on it.
                foreach (var c in On(field, value).Where(c => c.Filter.Action == FilterAction.Hide).ToList()) TurnOff(c);
                var off = Filters.FirstOrDefault(c => !c.Enabled && c.IsSession && c.Filter.Field == field
                    && c.Filter.Action == FilterAction.ShowOnly && Same(c.Filter.Value, value));
                if (off is not null) off.Enabled = true;
                else Filters.Add(new FilterChip(new FilterDefinition
                    { Field = field, Value = value, Action = FilterAction.ShowOnly }, this));
            }
            FiltersChanged(saveFile: false);
        }
        finally
        {
            EndBatch();
        }
    }

    /// <summary>Session filters go; saved ones only turn off for this session (8.6.5).</summary>
    private void TurnOff(FilterChip chip)
    {
        if (chip.IsSession) Filters.Remove(chip);
        else chip.Enabled = false;
    }

    /// <summary>Right-click "Clear this filter": every active filter on exactly this value.</summary>
    public void ClearFilter(FilterField field, string value)
    {
        BeginBatch();
        try
        {
            foreach (var c in On(field, value).ToList()) TurnOff(c);
            FiltersChanged(saveFile: false);
        }
        finally
        {
            EndBatch();
        }
    }

    /// <summary>Something "Clear all" would change: a session filter, or an On Demand one that is on.</summary>
    public bool HasClearable => Filters.Any(c => c.IsSession
        || (c.Filter.Lifetime == FilterLifetime.OnDemand && c.Enabled));

    // Undo for the last clear: every filter as it was, with its on/off state.
    private List<(FilterDefinition Filter, bool Enabled)>? _undo;
    private DispatcherTimer? _undoTimer;
    [ObservableProperty] private bool _canUndo;

    /// <summary>
    /// Click on empty space, "Clear all filters", "Clear filters": removes
    /// session filters and turns On Demand ones off. Always On filters (and
    /// so excluded addresses) and the filter file are never touched.
    /// </summary>
    [RelayCommand]
    public void ClearAllFilters()
    {
        if (!HasClearable) return;
        var before = Filters.Select(c => (c.Filter.Clone(), c.Enabled)).ToList();
        BeginBatch();
        try
        {
            foreach (var c in Filters.Where(c => c.IsSession).ToList()) Filters.Remove(c);
            foreach (var c in Filters.Where(c => c.Filter.Lifetime == FilterLifetime.OnDemand)) c.Enabled = false;
            FiltersChanged(saveFile: false);
        }
        finally
        {
            EndBatch();
        }
        // After FiltersChanged, which forgets any older undo.
        _undo = before;
        CanUndo = true;
        _undoTimer?.Stop();
        _undoTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(10) };
        _undoTimer.Tick += (_, _) => { _undoTimer?.Stop(); CanUndo = false; };
        _undoTimer.Start();
    }

    /// <summary>"Undo" in the filter bar, or Ctrl+Z: brings back what the last clear removed.</summary>
    [RelayCommand]
    public void UndoClear()
    {
        if (_undo is not { } before) return;
        _undo = null;
        BeginBatch();
        try
        {
            Filters.Clear();
            foreach (var (f, on) in before)
            {
                var copy = f.Clone();
                copy.Enabled = on;
                Filters.Add(new FilterChip(copy, this));
            }
            FiltersChanged(saveFile: false);
        }
        finally
        {
            EndBatch();
        }
    }

    public void FiltersChanged(bool saveFile)
    {
        if (_batch == 0)
        {
            // Any other change to the filters makes the undo stale.
            _undo = null;
            CanUndo = false;
            _undoTimer?.Stop();
        }
        if (_batch > 0)
        {
            _batchChanged = true;
            _batchSave |= saveFile;
            return;
        }
        if (saveFile) SaveFilterFile();
        OnPropertyChanged(nameof(HasFilters));
        OnPropertyChanged(nameof(HasClearable));
        OnPropertyChanged(nameof(ExcludedAddresses));
        RawLog.FiltersChanged();
        Refresh();
    }

    private void BeginBatch() => _batch++;

    private void EndBatch()
    {
        if (--_batch > 0 || !_batchChanged) return;
        bool save = _batchSave;
        _batchChanged = _batchSave = false;
        FiltersChanged(save);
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
        RawLog.FiltersChanged();
        await ReloadSitesAsync(_settings.Site);
        _starting = false;
        if (SelectedSite is null) Page = SourcesPage;
        Refresh();
        // Pick up lines written since last time (REQUIREMENTS 5).
        if (LogSources.Count > 0) await ImportAllAsync();
    }

    // ------------------------------------------------------------ refresh

    /// <summary>The scope every screen queries with, captured now (UI thread). Null = no site.</summary>
    public ScopeInputs? CaptureScope() => SelectedSite is { } site
        ? new ScopeInputs(site, Filters.Select(c => c.Filter.Clone()).ToList(), Zone, SelectedRange.Days, PeopleOnly)
        : null;

    /// <summary>Recalculates the screen on show; the others when they are next shown (REQUIREMENTS 8.5).</summary>
    [RelayCommand]
    public void Refresh()
    {
        if (_starting) return;
        OnPropertyChanged(nameof(ZoneText));
        int version = ++_refreshVersion;
        _stale.Clear();
        foreach (var p in DataPages) if (p != Page) _stale.Add(p);
        _ = RefreshPageAsync(Page, version);
    }

    /// <summary>For the screenshot tool: refreshes the current page and waits for it.</summary>
    public Task RefreshNowAsync()
    {
        _stale.Remove(Page);
        return RefreshPageAsync(Page, ++_refreshVersion);
    }

    private async Task RefreshPageAsync(string page, int version)
    {
        if (page == SourcesPage) return;
        var inputs = CaptureScope();
        if (inputs is null) { HasData = false; return; }
        Status = "Working...";
        var info = await _data.RunAsync(d => ScopeInfo.Resolve(d, inputs));
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (version != _refreshVersion) return;
            HasData = info is not null;
            if (info is not null) RangeText = info.RangeText;
        });
        if (info is not null)
        {
            switch (page)
            {
                case OverviewPage: await RefreshOverviewAsync(info, version); break;
                case AudiencePage: await Audience.RefreshAsync(info); break;
                case BotsPage: await Bots.RefreshAsync(info); break;
                case RawLogPage: await RawLog.RefreshAsync(info, resetPage: true); break;
            }
        }
        await Dispatcher.UIThread.InvokeAsync(() => { if (version == _refreshVersion) Status = ""; });
    }

    private sealed record Snapshot(IReadOnlyList<Kpi> Kpis, IReadOnlyList<DayCount> Days,
        IReadOnlyList<Ranked> Pages, IReadOnlyList<Ranked> Sources, IReadOnlyList<Ranked> Referrers,
        IReadOnlyList<Ranked> Browsers, IReadOnlyList<Ranked> Systems, IReadOnlyList<Ranked> Devices);

    private async Task RefreshOverviewAsync(ScopeInfo info, int version)
    {
        bool people = info.Scope.PeopleOnly;
        var snap = await _data.RunAsync(d =>
        {
            var q = info.Scope;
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
            return new Snapshot(
                kpis,
                d.Analytics.VisitsPerDay(q, info.Zone, info.FirstDay, info.LastDay),
                // Each list ignores Show-only filters on its own field (ScopeInfo.Facet).
                d.Analytics.TopPages(info.Facet(FilterField.Page), 12),
                d.Analytics.Sources(info.Facet(FilterField.ReferrerGroup), 10),
                d.Analytics.ReferrerHosts(info.Facet(FilterField.ReferrerHost), 10),
                d.Analytics.AgentBreakdown(info.Facet(FilterField.Browser), "browser", 8),
                d.Analytics.AgentBreakdown(info.Facet(FilterField.Os), "os", 8),
                d.Analytics.AgentBreakdown(info.Facet(FilterField.Device), "device", 6));
        });

        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (version != _refreshVersion) return; // a newer refresh is on its way
            Kpis = snap.Kpis;
            Days = snap.Days;
            TopPages.Set(snap.Pages, FilterField.Page, this);
            SourcesPanel.Set(snap.Sources, FilterField.ReferrerGroup, this);
            Referrers.Set(snap.Referrers, FilterField.ReferrerHost, this);
            Browsers.Set(snap.Browsers, FilterField.Browser, this);
            Systems.Set(snap.Systems, FilterField.Os, this);
            Devices.Set(snap.Devices, FilterField.Device, this);
        });
    }
}
