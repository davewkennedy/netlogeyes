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
using NetLogEyes.Core.Parsing;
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
        _maskIps = settings.MaskIps;
        _selectedRange = Ranges.FirstOrDefault(r => r.Days == settings.RangeDays) ?? Ranges[1];
        Audience = new AudienceViewModel(this, data);
        Bots = new BotsViewModel(this, data);
        RawLog = new RawLogViewModel(this, data, settings);
        Pdf = new PdfExportViewModel(this, data);
        Import = new FilterImportViewModel(this);
        ApplyTheme();
    }

    public AudienceViewModel Audience { get; }
    public BotsViewModel Bots { get; }
    public RawLogViewModel RawLog { get; }
    public PdfExportViewModel Pdf { get; }
    public FilterImportViewModel Import { get; }

    /// <summary>Export PDF... in the top bar (Overview, Audience, Bots).</summary>
    [RelayCommand]
    private void OpenPdf() => Pdf.Open();
    public bool CanExportPdf => IsDataPage && Page != RawLogPage;

    // ---------------------------------------------------------------- pages

    public const string OverviewPage = "Overview", AudiencePage = "Audience", BotsPage = "Bots",
        RawLogPage = "Raw log", SourcesPage = "Sources";
    private static readonly string[] DataPages = { OverviewPage, AudiencePage, BotsPage, RawLogPage };
    private readonly HashSet<string> _stale = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsOverview), nameof(IsAudience), nameof(IsBots), nameof(IsRawLog),
        nameof(IsSources), nameof(IsDataPage), nameof(CanExportPdf))]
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

    /// <summary>Mask the last part of addresses on screen: saved, used by the Bots and Raw log screens (REQUIREMENTS 11.8).</summary>
    [ObservableProperty] private bool _maskIps;
    partial void OnMaskIpsChanged(bool value) { _settings.MaskIps = value; RawLog?.MaskChanged(); Bots?.MaskChanged(); }
    public string ShowIp(string ip) => MaskIps ? IpRange.Mask(ip) : ip;

    private void ApplyTheme()
    {
        if (Application.Current is { } app)
            app.RequestedThemeVariant = IsLight ? ThemeVariant.Light : ThemeVariant.Dark;
    }

    public string ZoneText => "Times in " + ScopeInfo.ZoneName(Zone);
    public TimeZoneInfo Zone => UseUtc ? TimeZoneInfo.Utc : TimeZoneInfo.Local;

    // ---------------------------------------------------------------- sites

    public ObservableCollection<SiteInfo> Sites { get; } = new();
    [ObservableProperty] private SiteInfo? _selectedSite;
    public string SiteWatermark => SelectedSite?.Name ?? "example.com";
    public string SiteHint => SelectedSite is { } s
        ? $"The folders of {s.Name}. To add another site, type its name next to Add folder."
        : "Type your site's name (example.com) and add the folder with its logs.";

    partial void OnSelectedSiteChanged(SiteInfo? value)
    {
        OnPropertyChanged(nameof(SiteWatermark));
        OnPropertyChanged(nameof(SiteHint));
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
        OnPropertyChanged(nameof(SavedFilters));
        OnPropertyChanged(nameof(HasSavedFilters));
    }

    /// <summary>
    /// After an import wrote the filter file: the saved chips are replaced by
    /// the file's (each on or off as its lifetime says); session ones stay.
    /// </summary>
    public void ReloadSavedFilters()
    {
        var load = FilterFile.Load(AppPaths.FilterFile);
        FilterFileError = load.Error;
        if (load.Error is not null) return;
        BeginBatch();
        try
        {
            // Saved filters that didn't change keep this session's on/off
            // (an Always On turned off stays off, an On Demand turned on
            // stays on); new or changed ones start as their lifetime says.
            var before = Filters.Where(c => c.IsSaved).ToList();
            foreach (var f in load.Filters)
                if (before.FirstOrDefault(c => c.Filter.Id == f.Id) is { } old && Unchanged(old.Filter, f))
                    f.Enabled = old.Enabled;
            foreach (var c in before) Filters.Remove(c);
            foreach (var f in load.Filters)
            {
                // Like AddFilter: an active saved filter doesn't sit next to
                // a session filter on the same value (an opposite pair, say
                // "Show only /x/" and "Hide /x/", would hide everything).
                if (f.Enabled)
                    foreach (var s in Filters.Where(c => c.IsSession && c.Filter.SameTarget(f)).ToList())
                        Filters.Remove(s);
                Filters.Add(new FilterChip(f, this));
            }
            FiltersChanged(saveFile: false);
        }
        finally
        {
            EndBatch();
        }
    }

    private static bool Unchanged(FilterDefinition a, FilterDefinition b) =>
        a.SameTarget(b) && a.Value == b.Value && a.Action == b.Action && a.Scope == b.Scope
        && a.Lifetime == b.Lifetime && a.Label == b.Label;

    /// <summary>Saved filters (Always On and On Demand) for the Log sources page.</summary>
    public IReadOnlyList<FilterChip> SavedFilters => Filters.Where(c => c.IsSaved).ToList();
    public bool HasSavedFilters => Filters.Any(c => c.IsSaved);

    private void SaveFilterFile()
    {
        // Never overwrite a file we couldn't read (REQUIREMENTS 9.4).
        if (FilterFileError is not null) return;
        FilterFile.Save(AppPaths.FilterFile, Filters.Select(c => c.Filter));
    }

    /// <summary>Right-click "Show only this" / "Hide this" from any panel.</summary>
    public void AddFilter(FilterField field, string value, FilterAction action) =>
        AddFilter(field, value, action, FilterScope.Everywhere);

    /// <summary>
    /// Adds a This session filter with the given scope (REQUIREMENTS 8.6.1,
    /// 8.7). An identical chip is turned back on instead. Other chips on the
    /// same value (the opposite action, or another scope) are removed when
    /// they are session filters and turned off when saved: a click never
    /// removes or replaces a saved filter, and the file is not changed.
    /// </summary>
    public void AddFilter(FilterField field, string value, FilterAction action, FilterScope scope)
    {
        var f = new FilterDefinition { Field = field, Value = value, Action = action, Scope = scope };
        BeginBatch();
        try
        {
            FilterChip? match = null;
            foreach (var chip in Filters.Where(c => c.Filter.SameTarget(f)).ToList())
            {
                if (match is null && chip.Filter.Action == action && chip.Filter.Scope == scope) match = chip;
                else if (chip.IsSession) Filters.Remove(chip);
                else chip.Enabled = false;
            }
            if (match is not null) match.Enabled = true;
            else Filters.Add(new FilterChip(f, this));
            FiltersChanged(saveFile: false);
        }
        finally
        {
            EndBatch();
        }
    }

    /// <summary>
    /// Sets one field's filters to exactly <paramref name="wanted"/> (the raw
    /// log's autofilter). Matching filters are kept, other session filters on
    /// the field are removed, and saved Show-only ones are turned off for this
    /// session (the file isn't changed, REQUIREMENTS 8.6.5; the chip says
    /// "off for this session"). Saved Hide filters are left alone: the
    /// autofilter never undoes a saved exclusion. New ones are This session.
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
                else if (chip.IsShowOnly) chip.Enabled = false;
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

    /// <summary>
    /// Deletes a filter. A saved one is removed from the filter file, so the
    /// user confirms first (REQUIREMENTS 8.6.9); a session one goes at once.
    /// </summary>
    public void RemoveFilter(FilterChip chip)
    {
        if (chip.IsSaved)
            Ask($"Delete the saved filter \"{chip.Text}\"? It is removed from your filter file "
                + "and won't come back next time.", "Delete", () => DeleteFilter(chip));
        else DeleteFilter(chip);
    }

    private void DeleteFilter(FilterChip chip)
    {
        if (!Filters.Remove(chip)) return;
        FiltersChanged(saveFile: chip.IsSaved);
    }

    // --------------------------------------------------------- are you sure?

    /// <summary>A question waiting for Yes or Cancel (one at a time).</summary>
    public sealed record ConfirmRequest(string Text, string YesText, Action Yes);

    [ObservableProperty] private ConfirmRequest? _confirm;

    public void Ask(string text, string yesText, Action yes) => Confirm = new ConfirmRequest(text, yesText, yes);

    [RelayCommand]
    public void ConfirmYes()
    {
        var c = Confirm;
        Confirm = null;
        c?.Yes();
    }

    [RelayCommand]
    public void ConfirmNo() => Confirm = null;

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
    /// A row that stands for two values together, broad first: a likely-bot
    /// group is (Label "Likely bot", Browser "Chrome"), since Browser alone
    /// would show every Chrome visitor. A click shows only both (two chips,
    /// which AND); Ctrl+click adds another group (the shared label stays,
    /// the browsers OR). Clicking a selected group turns its specific value
    /// off, and the broad one too once no other group needs it.
    /// </summary>
    public RowFilter RowGroup(string what, (FilterField Field, string Value) broad, (FilterField Field, string Value) specific)
    {
        var plain = Row(broad, specific);
        var menu = plain.Menu.ToList();
        int at = menu.FindIndex(m => m.Header == "Clear all filters") + 1;
        menu.Insert(at, new MenuChoice($"Show only {what}", new RelayCommand(() => ClickGroup(broad, specific, add: false, toggle: false))));
        bool selected = IsShownOnly(broad.Field, broad.Value) && IsShownOnly(specific.Field, specific.Value);
        return new RowFilter(menu, selected, add => ClickGroup(broad, specific, add, toggle: true));
    }

    private void ClickGroup((FilterField Field, string Value) broad, (FilterField Field, string Value) specific,
        bool add, bool toggle)
    {
        BeginBatch();
        try
        {
            if (toggle && IsShownOnly(broad.Field, broad.Value) && IsShownOnly(specific.Field, specific.Value))
            {
                ClickFilter(specific.Field, specific.Value, add);
                bool othersNeedBroad = Filters.Any(c => c.Enabled && c.Filter.Field == specific.Field
                    && c.Filter.Action == FilterAction.ShowOnly);
                if (!othersNeedBroad) ClickFilter(broad.Field, broad.Value, add);
            }
            else
            {
                if (!IsShownOnly(broad.Field, broad.Value)) ClickFilter(broad.Field, broad.Value, add);
                if (!IsShownOnly(specific.Field, specific.Value)) ClickFilter(specific.Field, specific.Value, add);
            }
        }
        finally
        {
            EndBatch();
        }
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
        OnPropertyChanged(nameof(SavedFilters));
        OnPropertyChanged(nameof(HasSavedFilters));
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

    /// <summary>
    /// "Pick from recent visitors" (8.8.2): the addresses that most recently
    /// browsed the site like a person, newest first. No network lookup: the
    /// owner opens their site, then finds their own visit near the top.
    /// </summary>
    [ObservableProperty] private IReadOnlyList<RecentAddressItem> _recentAddresses = Array.Empty<RecentAddressItem>();
    [ObservableProperty] private string _recentText = "";

    [RelayCommand]
    public async Task LoadRecentAsync()
    {
        if (SelectedSite is not { } site) { RecentAddresses = Array.Empty<RecentAddressItem>(); RecentText = "Add a site first."; return; }
        RecentText = "Loading...";
        try
        {
            var list = await _data.RunAsync(d => d.Analytics.RecentAddresses(site.Id, 15));
            var now = DateTime.UtcNow;
            // Addresses an Exclude (or another Hide filter that's on) already
            // covers say "hidden", so they aren't excluded twice.
            var hides = Filters.Where(c => c.Enabled && c.IsHide && c.Filter.Field == FilterField.Ip && !c.IsRawLogOnly)
                .Select(c => IpRange.TryParse(c.Filter.Value, out var r) ? r : null).OfType<IpRange>().ToList();
            RecentAddresses = list.Select(r => new RecentAddressItem(r.Ip, Ago(r.LastSeenUtc, now),
                $"{r.Browser} · {r.Os}", $"{r.Requests:N0} requests", hides.Any(h => h.Contains(r.Ip)))).ToList();
            RecentText = list.Count == 0 ? "No visits by people yet."
                : "Visiting your own site? Open it in a browser, press Import new lines, and your visit will be near the top.";
        }
        catch (NotImplementedException)
        {
            RecentAddresses = Array.Empty<RecentAddressItem>();
            RecentText = "The list of recent visitors is " + Panel.NotAvailable.ToLowerInvariant();
        }
        catch (Exception e) when (e is IOException or InvalidOperationException or Microsoft.Data.Sqlite.SqliteException)
        {
            RecentAddresses = Array.Empty<RecentAddressItem>();
            RecentText = "Couldn't read recent visitors: " + e.Message;
        }
    }

    /// <summary>Puts a recent address in the Exclude box, to edit into a prefix or range or exclude as it is.</summary>
    public void PickRecent(RecentAddressItem item)
    {
        NewExcludedAddress = item.Ip;
        ExcludedError = null;
    }

    /// <summary>"just now", "3 min ago", "5 h ago", "2 days ago".</summary>
    public static string Ago(DateTime utc, DateTime nowUtc)
    {
        var d = nowUtc - DateTime.SpecifyKind(utc, DateTimeKind.Utc);
        if (d.TotalMinutes < 1) return "just now";
        if (d.TotalHours < 1) return $"{(int)d.TotalMinutes} min ago";
        if (d.TotalDays < 1) return $"{(int)d.TotalHours} h ago";
        int days = (int)d.TotalDays;
        return days == 1 ? "1 day ago" : $"{days} days ago";
    }

    public IReadOnlyList<FilterChip> ExcludedAddresses =>
        Filters.Where(c => c.Filter.Field == FilterField.Ip && c.IsHide && c.IsSaved).ToList();

    [RelayCommand]
    private void AddExcludedAddress()
    {
        var text = NewExcludedAddress.Trim();
        // Core's wording: "198.51.100" is ambiguous, so both readings are offered.
        if (IpRange.Problem(text) is { } problem)
        {
            ExcludedError = problem;
            return;
        }
        ExcludedError = null;
        var f = new FilterDefinition
        {
            Field = FilterField.Ip, Value = text, Action = FilterAction.Hide,
            Lifetime = FilterLifetime.AlwaysOn, Label = text,
        };
        // Any filter already on this address gives way: a Hide one is promoted
        // to Always On (and turned on), session ones of another kind go, and
        // other saved ones are turned off. Exclude always ends with an
        // Always On exclusion, never silently does nothing.
        BeginBatch();
        try
        {
            FilterChip? keep = null;
            foreach (var chip in Filters.Where(c => c.Filter.SameTarget(f)).ToList())
            {
                if (keep is null && chip.IsHide && !chip.IsRawLogOnly) keep = chip;
                else if (chip.IsSession) Filters.Remove(chip);
                else chip.Enabled = false;
            }
            if (keep is null) Filters.Add(new FilterChip(f, this));
            else
            {
                keep.Enabled = true;
                if (keep.Filter.Lifetime != FilterLifetime.AlwaysOn) SetLifetime(keep, FilterLifetime.AlwaysOn);
            }
            NewExcludedAddress = "";
            FiltersChanged(saveFile: true);
        }
        finally
        {
            EndBatch();
        }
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

    /// <summary>
    /// Adds a folder of logs and imports it (REQUIREMENTS 5.3, 5.6). It goes
    /// to the site named in the site box when one is typed (a new site, or
    /// another existing one), otherwise to the current site ("My site" if
    /// there is none yet). A folder with no log files of its own but with
    /// sub-folders that have some (IIS keeps W3SVC1, W3SVC2 ... under
    /// LogFiles) asks whether to add those instead.
    /// </summary>
    public async Task AddFolderAsync(string folder)
    {
        var siteName = !string.IsNullOrWhiteSpace(NewSiteName) ? NewSiteName.Trim() : SelectedSite?.Name ?? "My site";
        if (!HasLogFiles(folder))
        {
            var subs = LogSubFolders(folder);
            if (subs.Count > 0)
            {
                var names = string.Join(", ", subs.Take(6).Select(s => Path.GetRelativePath(folder, s)))
                            + (subs.Count > 6 ? $" and {subs.Count - 6} more" : "");
                Ask($"There are no log files directly in {folder}, but {subs.Count} sub-folder"
                    + (subs.Count == 1 ? " has" : "s have") + $" some: {names}. Add "
                    + (subs.Count == 1 ? "it" : "them") + $" to {siteName}?",
                    subs.Count == 1 ? "Add the sub-folder" : $"Add {subs.Count} sub-folders",
                    () => _ = AddFoldersAsync(siteName, subs));
                return;
            }
            ImportText = $"No log files (u_ex*.log) found in {folder} or its sub-folders. Added anyway; "
                         + "new files there are read on the next import.";
        }
        await AddFoldersAsync(siteName, new[] { folder });
    }

    private async Task AddFoldersAsync(string siteName, IReadOnlyList<string> folders)
    {
        try
        {
            var site = await _data.RunAsync(d => d.Store.GetOrCreateSite(siteName));
            var ids = new List<long>();
            foreach (var f in folders) ids.Add((await _data.RunAsync(d => d.Store.AddSource(site.Id, f))).Id);
            NewSiteName = "";
            await ReloadSitesAsync(site.Name);
            foreach (var id in ids) { if (_shutdown.IsCancellationRequested) break; await ImportAsync(id); }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException
                                       or Microsoft.Data.Sqlite.SqliteException)
        {
            ImportText = "Couldn't add the folder: " + e.Message;
        }
    }

    private static readonly IisW3cReader LogReader = new();

    private static bool HasLogFiles(string folder)
    {
        try { return Directory.EnumerateFiles(folder).Any(LogReader.Matches); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    /// <summary>Sub-folders (two levels down at most) that hold log files.</summary>
    private static List<string> LogSubFolders(string folder)
    {
        var found = new List<string>();
        void Walk(string dir, int depth)
        {
            IEnumerable<string> subs;
            try { subs = Directory.EnumerateDirectories(dir).OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList(); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return; }
            foreach (var s in subs)
            {
                if (HasLogFiles(s)) found.Add(s);
                else if (depth < 2) Walk(s, depth + 1);
            }
        }
        Walk(folder, 1);
        return found;
    }

    [RelayCommand]
    private async Task ImportAllAsync()
    {
        foreach (var s in LogSources.ToList()) { if (_shutdown.IsCancellationRequested) break; await ImportAsync(s.Id); }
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
            var ct = _shutdown.Token;
            var r = await _data.RunAsync(d => d.Store.Import(sourceId, progress, ct));
            ImportText = $"Imported {r.NewLines:N0} new lines from {r.FilesRead} files " +
                         $"({r.FilesSkipped} unchanged) in {r.Elapsed.TotalSeconds:N1} s" +
                         (r.SkippedLines > 0 ? $"; {r.SkippedLines:N0} lines couldn't be read" : "") + ".";
        }
        catch (OperationCanceledException)
        {
            // The app is closing. What was read so far is kept; the rest is
            // read next time (imports resume by byte offset).
            Busy = false;
            return;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException
                                       or Microsoft.Data.Sqlite.SqliteException)
        {
            ImportText = "Import stopped: " + e.Message;
            Status = "Import stopped (see Log sources)";
        }
        finally
        {
            Busy = false;
        }
        if (_shutdown.IsCancellationRequested) return;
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
        // Data imported under older detection rules is brought up to date
        // first (Core's LogStore.Recheck), then new lines are picked up
        // (REQUIREMENTS 5).
        if (await RecheckAsync()) Refresh();
        if (_shutdown.IsCancellationRequested) return;
        if (LogSources.Count > 0) await ImportAllAsync();
    }

    private readonly CancellationTokenSource _shutdown = new();

    /// <summary>The app is closing: stop a running recheck (it is redone next start).</summary>
    public void Shutdown() => _shutdown.Cancel();

    /// <summary>Cancelled when the app closes: long work (import, recheck, exports) stops.</summary>
    public CancellationToken ShutdownToken => _shutdown.Token;

    /// <summary>"Updating bot detection for existing data..." while a recheck runs.</summary>
    [ObservableProperty] private string? _recheckText;

    /// <summary>Rechecks every site whose data was classified under older rules. True if any was.</summary>
    public async Task<bool> RecheckAsync()
    {
        bool any = false;
        foreach (var site in Sites.ToList())
        {
            var ct = _shutdown.Token;
            if (ct.IsCancellationRequested) break;
            try
            {
                if (!await _data.RunAsync(d => d.Store.NeedsRecheck(site.Id))) continue;
                any = true;
                Busy = true;
                string head = "Updating bot detection for existing data" + (Sites.Count > 1 ? $" ({site.Name})" : "");
                RecheckText = head + "...";
                var progress = new Progress<RecheckProgress>(p =>
                {
                    var step = p.Total > 1 ? $"{p.Step}: {p.Done:N0} of {p.Total:N0}" : p.Step;
                    RecheckText = $"{head}... {step}";
                    ImportText = step;
                });
                var r = await _data.RunAsync(d => d.Store.Recheck(site.Id, progress, ct));
                ImportText = $"Bot detection updated for {site.Name}: {r.VisitorsRechecked:N0} visitors rechecked "
                             + $"in {r.Elapsed.TotalSeconds:N1} s.";
            }
            catch (OperationCanceledException)
            {
                break;   // closing; Core leaves the site marked, so it runs again next start
            }
            catch (Exception e) when (e is IOException or InvalidOperationException
                                           or Microsoft.Data.Sqlite.SqliteException)
            {
                ImportText = "Updating bot detection stopped: " + e.Message;
                Status = "Updating bot detection stopped (see Log sources)";
            }
            finally
            {
                Busy = false;
                RecheckText = null;
            }
        }
        return any;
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
        string done = "";
        try
        {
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
        }
        catch (Exception e)
        {
            // A failed query must not leave "Working..." up forever, nor
            // escape a fire-and-forget task: say what happened instead.
            done = "Couldn't update this screen: " + e.Message;
            _stale.Add(page);
        }
        await Dispatcher.UIThread.InvokeAsync(() => { if (version == _refreshVersion) Status = done; });
    }

    private sealed record Snapshot(IReadOnlyList<Kpi> Kpis, IReadOnlyList<DayCount> Days,
        IReadOnlyList<Ranked> Pages, IReadOnlyList<Ranked> Sources, IReadOnlyList<Ranked> Referrers,
        IReadOnlyList<Ranked> Browsers, IReadOnlyList<Ranked> Systems, IReadOnlyList<Ranked> Devices);

    /// <summary>The headline numbers (Overview tiles and the PDF cover).</summary>
    public static IReadOnlyList<Kpi> MakeKpis(Totals t, bool people) => new List<Kpi>
    {
        new(people ? "Visits by people" : "Visits", t.Visits.ToString("N0"),
            people ? "Unsure visitors count as people" : $"{t.PeopleVisits:N0} by people"),
        new("Page views", t.PageViews.ToString("N0"), t.Visits > 0 ? $"{(double)t.PageViews / t.Visits:N1} per visit" : ""),
        new("Visitors", t.Visitors.ToString("N0"), $"{t.UniqueIps:N0} addresses"),
        new("Bot traffic", t.BotShare.ToString("P0"), people ? $"{t.BotRequests:N0} requests hidden" : $"{t.BotRequests:N0} requests"),
        new("Errors", t.ErrorRate.ToString("P1"), $"{t.Errors:N0} requests" + (t.ProbeErrors > 0 ? $", {t.ProbeErrors:N0} from bots" : "")),
    };

    // ------------------------------------------------- the window's services
    // Set by MainWindow (the Shots tool sets its own): file pickers, the
    // clipboard and off-screen light-theme rendering need a top level.

    /// <summary>Save-file picker: (title, suggested file name, extension) to a path, or null if cancelled.</summary>
    public Func<string, string, string, Task<string?>>? PickSavePath { get; set; }
    /// <summary>Open-file picker: (title, extension) to a path, or null if cancelled.</summary>
    public Func<string, string, Task<string?>>? PickOpenPath { get; set; }
    public Func<string, Task>? CopyText { get; set; }
    /// <summary>Renders a control off-screen in the Light theme at the given width; PNG bytes.</summary>
    public Func<Avalonia.Controls.Control, double, Task<byte[]?>>? RenderLight { get; set; }

    private async Task RefreshOverviewAsync(ScopeInfo info, int version)
    {
        bool people = info.Scope.PeopleOnly;
        var snap = await _data.RunAsync(d =>
        {
            var q = info.Scope;
            var kpis = MakeKpis(d.Analytics.Totals(q), people);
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
