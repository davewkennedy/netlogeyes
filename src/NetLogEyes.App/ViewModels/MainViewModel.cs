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
using NetLogEyes.Core.Geo;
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
        _group = settings.StartGroup;
        _themeChoice = settings.Theme is "Light" or "System" ? settings.Theme : "Dark";
        _zoneChoice = Zones.Known(settings.TimeZone) ? settings.TimeZone ?? Zones.Local : Zones.Local;
        _zone = Zones.Resolve(_zoneChoice);
        _maskIps = settings.MaskIps;
        _selectedRange = Ranges.FirstOrDefault(r => r.Days == settings.RangeDays) ?? Ranges[1];
        Audience = new AudienceViewModel(this, data);
        Pages = new PagesViewModel(this, data);
        Errors = new ErrorsViewModel(this, data);
        Bots = new BotsViewModel(this, data);
        Attacks = new AttacksViewModel(this, data);
        SitesScreen = new SitesViewModel(this, data);
        Flags = new FlagsViewModel(this, data);
        RawLog = new RawLogViewModel(this, data, settings);
        IpAddresses = new IpAddressesViewModel(this, data, settings);
        Traps = new TrapPathsViewModel(this, data);
        Pdf = new PdfExportViewModel(this, data);
        FiltersScreen = new FiltersViewModel(this);
        Settings = new SettingsViewModel(this);
        About = new AboutViewModel(this);
        ApplyTheme();
    }

    public AudienceViewModel Audience { get; }
    public PagesViewModel Pages { get; }
    public ErrorsViewModel Errors { get; }
    public BotsViewModel Bots { get; }
    /// <summary>The Attacks screen (REQUIREMENTS 15).</summary>
    public AttacksViewModel Attacks { get; }
    /// <summary>The Sites screen (REQUIREMENTS 16).</summary>
    public SitesViewModel SitesScreen { get; }
    /// <summary>The labels the user gave visitors, for every site (REQUIREMENTS 7.8).</summary>
    public FlagsViewModel Flags { get; }
    public RawLogViewModel RawLog { get; }
    /// <summary>The IP Addresses screen (REQUIREMENTS 14).</summary>
    public IpAddressesViewModel IpAddresses { get; }
    /// <summary>The selected site's trap paths, on Log sources (REQUIREMENTS 7.7).</summary>
    public TrapPathsViewModel Traps { get; }
    /// <summary>The settings, for a second raw log (an IP Addresses entry's lines).</summary>
    public AppSettings SettingsStore => _settings;
    public PdfExportViewModel Pdf { get; }
    /// <summary>The Filters screen: profiles and saved filters (REQUIREMENTS 9).</summary>
    public FiltersViewModel FiltersScreen { get; }
    public SettingsViewModel Settings { get; }
    /// <summary>The About screen: version, build date, licence (REQUIREMENTS 11.11).</summary>
    public AboutViewModel About { get; }

    /// <summary>Export PDF... in the top bar (Overview, Audience, Bots).</summary>
    [RelayCommand]
    private void OpenPdf() => Pdf.Open();
    public bool CanExportPdf => IsDataPage && Page != RawLogPage && Page != IpAddressesPage && Page != AttacksPage;

    // ---------------------------------------------------------------- pages

    public const string OverviewPage = "Overview", AudiencePage = "Audience", PagesPage = "Pages & referrers", ErrorsPage = "Errors",
        BotsPage = "Bots", AttacksPage = "Attacks", SitesPage = "Sites", IpAddressesPage = "IP Addresses",
        RawLogPage = "Raw log", SourcesPage = "Sources", SettingsPage = "Settings", FiltersPage = "Filters", AboutPage = "About";
    private static readonly string[] DataPages = { OverviewPage, AudiencePage, PagesPage, ErrorsPage, BotsPage, AttacksPage, IpAddressesPage, RawLogPage };
    private readonly HashSet<string> _stale = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsOverview), nameof(IsAudience), nameof(IsPages), nameof(IsErrors), nameof(IsBots), nameof(IsAttacks), nameof(IsSites), nameof(IsIpAddresses), nameof(IsRawLog),
        nameof(IsSources), nameof(IsSettings), nameof(IsFilters), nameof(IsAbout), nameof(IsDataPage), nameof(CanExportPdf),
        nameof(ShowTimeChip), nameof(HasFilters), nameof(HasClearable))]
    private string _page = OverviewPage;

    public bool IsOverview => Page == OverviewPage;
    public bool IsAudience => Page == AudiencePage;
    public bool IsPages => Page == PagesPage;
    public bool IsErrors => Page == ErrorsPage;
    public bool IsBots => Page == BotsPage;
    public bool IsAttacks => Page == AttacksPage;
    public bool IsSites => Page == SitesPage;
    public bool IsIpAddresses => Page == IpAddressesPage;
    public bool IsRawLog => Page == RawLogPage;
    public bool IsSources => Page == SourcesPage;
    public bool IsSettings => Page == SettingsPage;
    public bool IsFilters => Page == FiltersPage;
    public bool IsAbout => Page == AboutPage;
    /// <summary>Pages that share the top bar and filter chips.</summary>
    public bool IsDataPage => !IsSources && !IsSites && !IsSettings && !IsFilters && !IsAbout;

    [RelayCommand] private void ShowOverview() => Page = OverviewPage;
    [RelayCommand] private void ShowAudience() => Page = AudiencePage;
    [RelayCommand] private void ShowPages() => Page = PagesPage;
    [RelayCommand] private void ShowErrors() => Page = ErrorsPage;
    [RelayCommand] private void ShowBots() => Page = BotsPage;
    [RelayCommand] private void ShowAttacks() => Page = AttacksPage;
    [RelayCommand] private void ShowSites() => Page = SitesPage;
    [RelayCommand] private void ShowIpAddresses() => Page = IpAddressesPage;
    [RelayCommand] private void ShowRawLog() => Page = RawLogPage;
    [RelayCommand] private void ShowSources() => Page = SourcesPage;
    [RelayCommand] private void ShowSettings() => Page = SettingsPage;
    [RelayCommand] private void ShowFilters() => Page = FiltersPage;
    [RelayCommand] private void ShowAbout() => Page = AboutPage;

    partial void OnPageChanged(string value)
    {
        // Screens refresh when shown; ones changed while hidden catch up now.
        if (!_starting && _stale.Remove(value)) _ = RefreshPageAsync(value, _refreshVersion, keepPlace: _keepPlace.Remove(value));
        if (value == SourcesPage) foreach (var r in SourceRows) r.Tick();
        if (value == SitesPage) _ = SitesScreen.RefreshAsync();
        if (value == FiltersPage) FiltersScreen?.Shown();
        NoteView();
    }

    // -------------------------------------------------------------- display

    public IReadOnlyList<RangeOption> Ranges { get; } = new RangeOption[]
    {
        new("Last 7 days", 7), new("Last 30 days", 30), new("Last 90 days", 90),
        new("Last 12 months", 365), new("All time", 0),
    };

    [ObservableProperty] private RangeOption _selectedRange;

    /// <summary>
    /// Who this session's screens count: the top bar's All, People only or
    /// Bots only. Each run starts with the choice in Settings; the top bar
    /// doesn't change that.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(AllVisitors), nameof(PeopleOnly), nameof(BotsOnly), nameof(ShowsPeople), nameof(ShowsBots))]
    private VisitorGroup _group;

    // The three radio buttons. The one let go says false, which is ignored:
    // the one chosen has already said who.
    public bool AllVisitors { get => Group == VisitorGroup.All; set { if (value) Group = VisitorGroup.All; } }
    public bool PeopleOnly { get => Group == VisitorGroup.People; set { if (value) Group = VisitorGroup.People; } }
    public bool BotsOnly { get => Group == VisitorGroup.Bots; set { if (value) Group = VisitorGroup.Bots; } }
    public bool ShowsPeople => Group != VisitorGroup.Bots;
    public bool ShowsBots => Group != VisitorGroup.People;

    partial void OnSelectedRangeChanged(RangeOption value) { _settings.RangeDays = value.Days; RawLog?.FiltersChanged(); Refresh(); }
    partial void OnGroupChanged(VisitorGroup value) => Refresh();

    /// <summary>Settings: the visitors each run starts with.</summary>
    public VisitorGroup StartGroup
    {
        get => _settings.StartGroup;
        set { if (_settings.StartGroup == value) return; _settings.StartGroup = value; OnPropertyChanged(); }
    }

    /// <summary>The scope new filters get (8.7.3, set in Settings): Everywhere unless changed.</summary>
    public FilterScope DefaultScope
    {
        get => _settings.NewFiltersRawLogOnly ? FilterScope.RawLogOnly : FilterScope.Everywhere;
        set { _settings.NewFiltersRawLogOnly = value == FilterScope.RawLogOnly; OnPropertyChanged(); }
    }

    // Theme (11.1-11.3): "Dark", "Light" or "System" (Match Windows, which
    // Avalonia follows live when the Windows setting changes).
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsLight), nameof(ThemeDark), nameof(ThemeLight), nameof(ThemeSystem))]
    private string _themeChoice;

    partial void OnThemeChoiceChanged(string value) { _settings.Theme = value; ApplyTheme(); }

    /// <summary>Light chosen (Shots and older code); setting it picks Light or Dark.</summary>
    public bool IsLight { get => ThemeChoice == "Light"; set => ThemeChoice = value ? "Light" : "Dark"; }
    public bool ThemeDark { get => ThemeChoice == "Dark"; set { if (value) ThemeChoice = "Dark"; } }
    public bool ThemeLight { get => ThemeChoice == "Light"; set { if (value) ThemeChoice = "Light"; } }
    public bool ThemeSystem { get => ThemeChoice == "System"; set { if (value) ThemeChoice = "System"; } }

    // Time zone (11.4-11.7): "Local", "UTC" or a zone id; every timestamp,
    // day and hour grouping and export default follows it.
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(UseUtc), nameof(Zone), nameof(ZoneText))]
    private string _zoneChoice;

    private TimeZoneInfo _zone = TimeZoneInfo.Local;

    partial void OnZoneChoiceChanged(string value)
    {
        _zone = Zones.Resolve(value);
        _settings.TimeZone = value;
        RawLog?.ZoneChanged();
        Refresh();
    }

    /// <summary>UTC chosen; setting it picks UTC or Local.</summary>
    public bool UseUtc { get => ZoneChoice == Zones.Utc; set => ZoneChoice = value ? Zones.Utc : Zones.Local; }

    /// <summary>Mask the last part of addresses on screen: saved, used by the Bots and Raw log screens (REQUIREMENTS 11.8).</summary>
    [ObservableProperty] private bool _maskIps;
    partial void OnMaskIpsChanged(bool value)
    {
        _settings.MaskIps = value;
        RawLog?.MaskChanged();
        Bots?.MaskChanged();
        Flags?.MaskChanged();
        IpAddresses?.MaskChanged();
        foreach (var c in Filters) c.MaskChanged();
        FiltersScreen?.FiltersChanged();   // another profile's rows are made again, masked
        OnPropertyChanged(nameof(FilterFileErrorShown));
        if (RecentAddresses.Count > 0) _ = LoadRecentAsync();
        Refresh();   // ranked lists show addresses in their names masked too
    }
    public string ShowIp(string ip) => Display(FilterField.Ip, ip);

    /// <summary>
    /// The one way a log value reaches the screen (11.8): with Mask IP
    /// addresses on, an address is masked, and so is any address inside
    /// free text (referrers, agents, queries, filter values, ranges).
    /// Menus, lists, chips, tooltips and dialogs all go through here.
    /// </summary>
    public string Display(FilterField? field, string? value)
    {
        if (field is FilterField.Country) return CountryTable.Label(value);   // "DE (Germany)"
        if (string.IsNullOrEmpty(value) || !MaskIps) return value ?? "";
        if (field is FilterField.Ip && System.Net.IPAddress.TryParse(value, out _)) return IpRange.Mask(value);
        return IpRange.MaskText(value);
    }

    /// <summary>Free text for the screen (no field): addresses in it masked when Mask IP addresses is on.</summary>
    public string Display(string? text) => Display(null, text);

    private void ApplyTheme()
    {
        if (Application.Current is { } app)
            app.RequestedThemeVariant = ThemeChoice switch
            {
                "Light" => ThemeVariant.Light,
                "System" => ThemeVariant.Default,
                _ => ThemeVariant.Dark,
            };
    }

    public string ZoneText => "Times in " + ScopeInfo.ZoneName(Zone);
    public TimeZoneInfo Zone => _zone;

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
        // Picked in a site box, it is shown alone (16.5); a tick, a removal
        // or Back that makes it the current site keeps the others.
        if (!_keepShown) _alsoShown.Clear();
        else if (value is not null) _alsoShown.Remove(value.Name);
        NoteShown();
        if (!_starting) SiteProfile(value?.Name);
        _ = LoadSourcesAsync();
        _ = Traps.LoadAsync(value);
        Refresh();
    }

    // -------------------------------------------------------------- results

    [ObservableProperty] private IReadOnlyList<Kpi> _kpis = Array.Empty<Kpi>();
    [ObservableProperty] private IReadOnlyList<DayCount> _days = Array.Empty<DayCount>();
    [ObservableProperty] private string _rangeText = "";
    /// <summary>Screen refreshes: "Working...", or why a screen couldn't update.</summary>
    [ObservableProperty] private string _status = "";

    /// <summary>
    /// Long jobs (exports, copies, imports) have their own slot, so a
    /// refresh finishing meanwhile can't overwrite "Saved report.pdf" or
    /// an error. A finished job's message stays about 20 s, or until
    /// dismissed or the next job starts.
    /// </summary>
    [ObservableProperty] private string? _jobStatus;

    private DispatcherTimer? _jobTimer;

    /// <summary>A job is under way: its progress, kept until it finishes.</summary>
    public void Job(string text)
    {
        _jobTimer?.Stop();
        JobStatus = text;
    }

    /// <summary>A job finished: its result, kept for a while.</summary>
    public void JobDone(string text)
    {
        JobStatus = text;
        _jobTimer ??= new DispatcherTimer(TimeSpan.FromSeconds(20), DispatcherPriority.Background, (_, _) => { _jobTimer!.Stop(); JobStatus = null; });
        _jobTimer.Stop();
        _jobTimer.Start();
    }

    [RelayCommand]
    private void DismissJob()
    {
        _jobTimer?.Stop();
        JobStatus = null;
    }
    [ObservableProperty] private bool _busy;
    [ObservableProperty] private bool _hasData;
    /// <summary>Why the active profile's file can't be saved (it couldn't be read, or items were skipped); null = fine.</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(FilterFileError), nameof(FilterFileErrorShown))] private string? _profileError;
    /// <summary>The same for the All profiles file.</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(FilterFileError), nameof(FilterFileErrorShown))] private string? _allProfilesError;

    /// <summary>The banner: each file's problem, one after the other (null = none).</summary>
    public string? FilterFileError => ProfileError is null && AllProfilesError is null
        ? null : string.Join(" ", new[] { ProfileError, AllProfilesError }.Where(e => e is not null));

    /// <summary>The banner text: a skipped filter's reason can quote an address.</summary>
    public string? FilterFileErrorShown => FilterFileError is null ? null : Display(FilterFileError);

    public RankedPanel TopPages { get; } = new("Top pages", "views");
    public RankedPanel SourcesPanel { get; } = new("Where visits come from", "visits");
    public RankedPanel Referrers { get; } = new("Referring sites", "visits");
    public RankedPanel Browsers { get; } = new("Browsers", "visits");
    public RankedPanel Systems { get; } = new("Operating systems", "visits");
    public RankedPanel Devices { get; } = new("Devices", "visits");

    // -------------------------------------------------------------- filters

    public ObservableCollection<FilterChip> Filters { get; } = new();
    public bool HasFilters => Filters.Count > 0 || ShowTimeChip;

    /// <summary>The raw log's own time range, as a chip in the filter bar while the raw log is showing.</summary>
    public bool ShowTimeChip => IsRawLog && RawLog?.HasTimeRange == true;

    /// <summary>The raw log's time range was set or cleared.</summary>
    public void TimeRangeChanged()
    {
        _undo = null;
        CanUndo = false;
        NoteView();
        OnPropertyChanged(nameof(ShowTimeChip));
        OnPropertyChanged(nameof(HasFilters));
        OnPropertyChanged(nameof(HasClearable));
    }


    /// <summary>Right-click "Show only this" / "Hide this" from any panel.</summary>
    public void AddFilter(FilterField field, string value, FilterAction action) =>
        AddFilter(field, value, action, DefaultScope);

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
            Ask($"Delete the saved filter \"{chip.Text}\"? It is removed from "
                + (chip.AllProfiles ? "All profiles" : $"the profile \"{ActiveProfile}\"") + " and won't come back next time.", "Delete", () => DeleteFilter(chip));
        else DeleteFilter(chip);
    }

    private void DeleteFilter(FilterChip chip)
    {
        if (!Filters.Remove(chip)) return;
        // A session filter it covered (set aside while the profile has it,
        // 9.5) comes back at once (Peggy's round 4).
        if (chip.InProfile)
            foreach (var f in _coveredSessions.Where(f => f.SameTarget(chip.Filter) && f.Scope == chip.Filter.Scope).ToList())
            {
                _coveredSessions.Remove(f);
                Filters.Add(new FilterChip(f, this));
            }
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

    /// <summary>
    /// Saves, re-saves or un-saves a filter. Saved filters go to the active
    /// profile, or to All profiles when <paramref name="allProfiles"/> is
    /// true (9.12); left out, a saved filter stays where it is.
    /// </summary>
    public void SetLifetime(FilterChip chip, FilterLifetime lifetime, bool? allProfiles = null)
    {
        var f = chip.Filter.Clone();
        f.Lifetime = lifetime;
        f.Enabled = chip.Enabled;
        int i = Filters.IndexOf(chip);
        if (i < 0) return;
        Filters[i] = new FilterChip(f, this, allProfiles ?? (chip.IsSaved && chip.AllProfiles));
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
        Filters[i] = new FilterChip(f, this, chip.AllProfiles);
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
            menu.Add(new MenuChoice(FilterMenu.ClearText(this, f, v), new RelayCommand(() => ClearFilter(f, v))));
        menu.Add(new MenuChoice("Clear all filters", HasClearable ? new RelayCommand(ClearAllFilters) : null));
        foreach (var (f, v) in values)
        {
            menu.Add(new MenuChoice(FilterMenu.ShowOnlyText(this, f, v), new RelayCommand(() => AddFilter(f, v, FilterAction.ShowOnly))));
            menu.Add(new MenuChoice(FilterMenu.HideText(this, f, v), new RelayCommand(() => AddFilter(f, v, FilterAction.Hide))));
        }
        // 14.5: any single address offers itself to the IP Addresses list.
        foreach (var (f, v) in values.Where(i => i.Field == FilterField.Ip && System.Net.IPAddress.TryParse(i.Value, out _)))
            menu.Add(AddToIpAddresses(v));
        var (field, value) = values[0];
        return new RowFilter(menu, IsShownOnly(field, value), add => ClickFilter(field, value, add));
    }

    /// <summary>"Add 198.51.100.7 to IP Addresses" (14.5), or "Open ..." when it is listed already.</summary>
    public MenuChoice AddToIpAddresses(string ip) => IpAddresses.IsListedNow(ip)
        ? new MenuChoice($"Open {Display(FilterField.Ip, ip)} in IP Addresses", new RelayCommand(() => IpAddresses.AddFromMenu(ip)))
        : new MenuChoice($"Add {Display(FilterField.Ip, ip)} to IP Addresses...", new RelayCommand(() => IpAddresses.AddFromMenu(ip)));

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
                    { Field = field, Value = value, Action = FilterAction.ShowOnly, Scope = DefaultScope }, this));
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
    public bool HasClearable => ShowTimeChip || Filters.Any(c => c.IsSession
        || (c.Filter.Lifetime == FilterLifetime.OnDemand && c.Enabled));

    // Undo for the last clear: every filter as it was, with its on/off state.
    private List<(FilterDefinition Filter, bool Enabled)>? _undo;
    private (DateTime? From, DateTime? To) _undoRange;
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
        _coveredSessions.Clear();   // set-aside session filters go too, even with nothing else to clear
        if (!HasClearable) return;
        var before = Filters.Select(c => (c.Filter.Clone(), c.Enabled)).ToList();
        var range = (RawLog.FromUtc, RawLog.ToUtc);
        if (ShowTimeChip) RawLog.SetTimeRange(null, null);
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
        _undoRange = range;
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
        var (from, to) = _undoRange;
        if (from is not null || to is not null) RawLog.SetTimeRange(from, to);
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
        FiltersScreen?.FiltersChanged();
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
            var ids = ShownSiteIds;
            var list = await _data.RunAsync(d => d.Analytics.RecentAddresses(ids, 15));
            var now = DateTime.UtcNow;
            // Addresses an Exclude (or another Hide filter that's on) already
            // covers say "hidden", so they aren't excluded twice.
            var hides = Filters.Where(c => c.Enabled && c.IsHide && c.Filter.Field == FilterField.Ip && !c.IsRawLogOnly)
                .Select(c => IpRange.TryParse(c.Filter.Value, out var r) ? r : null).OfType<IpRange>().ToList();
            RecentAddresses = list.Select(r => new RecentAddressItem(r.Ip, Ago(r.LastSeenUtc, now),
                $"{r.Browser} · {r.Os}", $"{r.Requests:N0} requests", hides.Any(h => h.Contains(r.Ip)), ShowIp(r.Ip))
            {
                AddToList = new RelayCommand(() => IpAddresses.AddFromMenu(r.Ip)),
                Country = CountryOf(r.Ip),
            }).ToList();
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
            if (keep is null) Filters.Add(new FilterChip(f, this, allProfiles: true));   // 9.13
            else
            {
                keep.Enabled = true;
                if (keep.Filter.Lifetime != FilterLifetime.AlwaysOn || !keep.AllProfiles) SetLifetime(keep, FilterLifetime.AlwaysOn, allProfiles: true);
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
        var settled = SourceRows.ToDictionary(r => r.Id, r => r.Settled);
        var list = site is null ? Array.Empty<SourceInfo>() : await _data.RunAsync(d => d.Store.Sources(site.Id));
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            LogSources.Clear();
            foreach (var s in list) LogSources.Add(s);
            // The rows on screen are updated in place, so a reload after an
            // automatic import doesn't redraw a box the user is about to click.
            var keep = SourceRows.ToDictionary(r => r.Id);
            if (list.Select(s => s.Id).SequenceEqual(SourceRows.Select(r => r.Id)))
                foreach (var s in list) keep[s.Id].Update(s, settled.GetValueOrDefault(s.Id));
            else
            {
                SourceRows.Clear();
                foreach (var s in list)
                {
                    if (keep.TryGetValue(s.Id, out var row)) row.Update(s, settled.GetValueOrDefault(s.Id)); else row = new SourceRow(this, s);
                    SourceRows.Add(row);
                }
            }
            // Lines came in or folders changed: the Sites screen's numbers too, if it is up.
            if (IsSites) _ = SitesScreen.RefreshAsync();
        });
    }

    /// <summary>The selected site's folders as shown on Log sources (with the automatic import box).</summary>
    public ObservableCollection<SourceRow> SourceRows { get; } = new();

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
                Ask($"There are no log files directly in {SettingsViewModel.Short(folder)}, but {subs.Count} sub-folder"
                    + (subs.Count == 1 ? " has" : "s have") + $" some: {names}. Add "
                    + (subs.Count == 1 ? "it" : "them") + $" to {siteName}?",
                    subs.Count == 1 ? "Add the sub-folder" : $"Add {subs.Count} sub-folders",
                    () => _ = AddFoldersAsync(siteName, subs));
                return;
            }
            ImportText = $"No log files (u_ex*.log) found in {SettingsViewModel.Short(folder)} or its sub-folders. Added anyway; "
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
            await CheckWatchAlertsAsync();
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

    /// <summary>Import new lines: the folders on Log sources, then those of the other sites shown (16.11).</summary>
    [RelayCommand]
    private async Task ImportAllAsync()
    {
        var others = ShownSites.Skip(1).Select(s => s.Id).ToList();
        var more = others.Count == 0 ? new List<SourceInfo>()
            : await _data.RunAsync(d => others.SelectMany(id => d.Store.Sources(id)).ToList());
        foreach (var s in LogSources.ToList().Concat(more)) { if (_shutdown.IsCancellationRequested) break; await ImportAsync(s.Id); }
        await CheckWatchAlertsAsync();
    }

    /// <summary>After an import (and at start-up): watched addresses that are back (14.17).</summary>
    private async Task CheckWatchAlertsAsync(bool automatic = false)
    {
        if (_shutdown.IsCancellationRequested) return;
        try { await IpAddresses.CheckAlertsAsync(SelectedSite, ShownSiteIds, automatic); }
        catch (Exception e) when (e is IOException or InvalidOperationException or Microsoft.Data.Sqlite.SqliteException)
        {
            // An alert is a convenience: the IP Addresses screen still shows what is new.
        }
    }

    /// <summary>A folder's Remove: busy while it works, then says what went (as Remove site does, 5.9).</summary>
    [RelayCommand]
    private async Task RemoveSourceAsync(SourceInfo source)
    {
        if (Busy) return;
        Unwatch(source.Id);
        string what = SettingsViewModel.Short(source.Path) + (source.Lines > 0 ? $" and its {source.Lines:N0} lines" : "");
        Busy = true;
        ImportText = $"Removing {what}...";
        Job(ImportText);
        try
        {
            await _data.RunAsync(d => { d.Store.RemoveSource(source.Id); return 0; });
            ImportText = $"Removed {what}. The log files are where they were.";
            JobDone(ImportText);
        }
        catch (Exception e) when (e is IOException or ArgumentException or InvalidOperationException
                                       or Microsoft.Data.Sqlite.SqliteException)
        {
            ImportText = $"Couldn't remove {SettingsViewModel.Short(source.Path)}: {e.Message}";
            JobDone("Couldn't remove the folder (see Log sources)");
        }
        finally
        {
            Busy = false;
        }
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
            ImportText = "Looking for new lines…";
            var r = await _data.ImportAsync(sourceId, progress, ct);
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
            JobDone("Import stopped (see Log sources)");
        }
        finally
        {
            Busy = false;
        }
        if (_shutdown.IsCancellationRequested) return;
        await LoadSourcesAsync();
        Refresh();
    }

    /// <summary>
    /// Reads the sites again and makes <paramref name="select"/> the current
    /// one. One already shown keeps the others shown with it (a folder
    /// added, the start); one that wasn't is shown alone (16.5).
    /// </summary>
    private async Task ReloadSitesAsync(string? select)
    {
        var sites = await _data.RunAsync(d => d.Store.Sites());
        bool keep = _starting || select is null || select == SelectedSite?.Name || _alsoShown.Contains(select);
        _keepShown = true;
        try
        {
            Sites.Clear();
            foreach (var s in sites) Sites.Add(s);
            var next = Sites.FirstOrDefault(s => s.Name == select) ?? Sites.FirstOrDefault();
            if (!keep) _alsoShown.Clear();
            _alsoShown.RemoveAll(n => n == next?.Name || Sites.All(s => s.Name != n));
            SelectedSite = next;
        }
        finally
        {
            _keepShown = false;
        }
        NoteShown();
        _ = SitesScreen.RefreshAsync();
    }

    // ------------------------------------------------------------ startup

    public async Task StartAsync()
    {
        LoadFilterFile();
        RawLog.FiltersChanged();
        _alsoShown.AddRange((_settings.SitesAlso ?? new List<string>()).Distinct());
        // The country file is read while the sites load (6.7): about a
        // second, and the first screen doesn't wait for it.
        var countries = LoadCountriesAsync();
        await ReloadSitesAsync(_settings.Site);
        await Flags.StartAsync();
        _starting = false;
        if (SelectedSite is null) Page = SourcesPage;
        Refresh();
        // Data imported under older detection rules is brought up to date
        // first (Core's LogStore.Recheck), then new lines are picked up
        // (REQUIREMENTS 5).
        if (await RecheckAsync()) Refresh();
        // Then the index the Attacks screen and the CVE and Threat filters
        // use, on a database an older version filled (REQUIREMENTS 15).
        await AttackIndexAsync();
        if (_shutdown.IsCancellationRequested) return;
        // Then each address's country, for the addresses a version without
        // the file (or an older file) added (6.7). The lists that look an
        // address up themselves are shown again if they came first.
        await countries;
        bool needed = _countries is not null && await _data.RunAsync(d => d.Store.NeedsCountries);
        if (needed) await CountriesAsync();
        else if (_countries is not null && (IsBots || IsIpAddresses)) Refresh();
        if (_shutdown.IsCancellationRequested) return;
        // Importing ends with the watch alerts; with nothing to import, data
        // added since the last session (the command line, say) still counts.
        // (With nothing to import, ImportAllAsync only does the alerts.)
        await ImportAllAsync();
        // Then the folders with automatic import on are watched (5.8.2).
        if (!_shutdown.IsCancellationRequested) await StartWatchersAsync();
    }

    private readonly CancellationTokenSource _shutdown = new();

    /// <summary>The app is closing: stop a running recheck (it is redone next start).</summary>
    public void Shutdown()
    {
        _shutdown.Cancel();
        StopWatchers();
    }

    /// <summary>Cancelled when the app closes: long work (import, recheck, exports) stops.</summary>
    public CancellationToken ShutdownToken => _shutdown.Token;

    /// <summary>"Updating bot detection for existing data..." while a recheck runs.</summary>
    [ObservableProperty] private string? _recheckText;

    /// <summary>The widths the user gave the tables' columns, saved with the settings.</summary>
    public Dictionary<string, List<double>> TableColumns => _settings.TableColumns ??= new();

    /// <summary>Matches every imported line with the CVE signatures now installed, then shows the result.</summary>
    public async Task MatchCvesAsync()
    {
        await _data.RunAsync(d => { d.Store.EnsureCves(); return true; });
        Refresh();
    }

    /// <summary>Rechecks every site whose data was classified under older rules. True if any was.</summary>
    public async Task<bool> RecheckAsync()
    {
        bool any = false;
        foreach (var site in Sites.ToList())
        {
            if (_shutdown.IsCancellationRequested) break;
            if (!await _data.RunAsync(d => d.Store.NeedsRecheck(site.Id))) continue;
            any = true;
            if (!await RecheckSiteAsync(site)) break;
        }
        return any;
    }

    /// <summary>
    /// Recheck now (Log sources): the selected site's data goes through bot
    /// detection again, with the same banner. Also how the user answers a
    /// recheck warning that asks to run it again.
    /// </summary>
    [RelayCommand]
    private async Task RecheckNow()
    {
        if (SelectedSite is not { } site || Busy) return;
        if (await RecheckSiteAsync(site)) Refresh();
    }

    /// <summary>A warning from the last recheck (short disk space, say), until dismissed or rechecked again.</summary>
    [ObservableProperty] private string? _recheckWarning;

    [RelayCommand] private void DismissRecheckWarning() => RecheckWarning = null;

    /// <summary>Rechecks one site. False when closing stopped it.</summary>
    private async Task<bool> RecheckSiteAsync(SiteInfo site)
    {
        var ct = _shutdown.Token;
        if (ct.IsCancellationRequested) return false;
        RecheckWarning = null;
        try
        {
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
            RecheckWarning = r.Warning;
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;   // closing; Core leaves the site marked, so it runs again next start
        }
        catch (Exception e) when (e is IOException or InvalidOperationException
                                       or Microsoft.Data.Sqlite.SqliteException)
        {
            ImportText = "Updating bot detection stopped: " + e.Message;
            JobDone("Updating bot detection stopped (see Log sources)");
            return true;
        }
        finally
        {
            Busy = false;
            RecheckText = null;
        }
    }

    // ------------------------------------------------------------ refresh

    /// <summary>The scope every screen queries with, captured now (UI thread). Null = no site.</summary>
    public ScopeInputs? CaptureScope() => SelectedSite is { } site
        ? new ScopeInputs(site, Filters.Select(c => c.Filter.Clone()).ToList(), Zone, SelectedRange.Days, Group)
        {
            SiteIds = SeveralSites ? ShownSiteIds : Array.Empty<long>(),
        }
        : null;

    /// <summary>Recalculates the screen on show; the others when they are next shown (REQUIREMENTS 8.5).</summary>
    [RelayCommand]
    public void Refresh()
    {
        if (_starting) return;
        NoteView();   // every other change to what is shown ends up here
        OnPropertyChanged(nameof(ZoneText));
        int version = ++_refreshVersion;
        _stale.Clear();
        _keepPlace.Clear();
        foreach (var p in DataPages) if (p != Page) _stale.Add(p);
        _ = RefreshPageAsync(Page, version);
    }

    /// <summary>Pages to update, when next shown, without losing their place: only new lines came in.</summary>
    private readonly HashSet<string> _keepPlace = new();

    /// <summary>
    /// New lines came in (automatic import): the same as Refresh, but each
    /// screen keeps the user's place, filters and selection: the raw log its
    /// page, scroll and open line, IP Addresses its open entry (5.8.5).
    /// </summary>
    public void RefreshKeepingPlace()
    {
        if (_starting) return;
        int version = ++_refreshVersion;
        // A page already waiting for a full refresh stays that way.
        foreach (var p in DataPages)
            if (p != Page && _stale.Add(p)) _keepPlace.Add(p);
        _ = RefreshPageAsync(Page, version, keepPlace: true);
    }

    /// <summary>The current scope, resolved; null with no site or no data.</summary>
    public Task<ScopeInfo?>? CaptureInfoAsync() => CaptureScope() is { } inputs
        ? _data.RunAsync(d => ScopeInfo.Resolve(d, inputs)) : null;

    /// <summary>For the screenshot tool: refreshes the current page and waits for it.</summary>
    public Task RefreshNowAsync()
    {
        if (Page == SitesPage) return SitesScreen.RefreshAsync();
        _stale.Remove(Page);
        return RefreshPageAsync(Page, ++_refreshVersion);
    }

    private async Task RefreshPageAsync(string page, int version, bool keepPlace = false)
    {
        if (page is SourcesPage or SitesPage or SettingsPage or FiltersPage or AboutPage) return;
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
                    case PagesPage: await Pages.RefreshAsync(info); break;
                    case ErrorsPage: await Errors.RefreshAsync(info); break;
                    case BotsPage: await Bots.RefreshAsync(info); break;
                    case AttacksPage: await Attacks.RefreshAsync(info); break;
                    case IpAddressesPage: await IpAddresses.RefreshAsync(info, keepPlace); break;
                    case RawLogPage: await RawLog.RefreshAsync(info, resetPage: !keepPlace, keepPlace); break;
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
    public static IReadOnlyList<Kpi> MakeKpis(Totals t, VisitorGroup group) => new List<Kpi>
    {
        group switch
        {
            VisitorGroup.People => new("Visits by people", t.Visits.ToString("N0"), "Unsure visitors count as bots"),
            VisitorGroup.Bots => new("Visits by bots", t.Visits.ToString("N0"), "Known, likely and unsure"),
            _ => new Kpi("Visits", t.Visits.ToString("N0"), $"{t.PeopleVisits:N0} by people"),
        },
        new("Page views", t.PageViews.ToString("N0"), t.Visits > 0 ? $"{(double)t.PageViews / t.Visits:N1} per visit" : ""),
        new("Visitors", t.Visitors.ToString("N0"), t.UniqueIps == 1 ? "1 address" : $"{t.UniqueIps:N0} addresses"),
        new("Bot traffic", t.BotShare.ToString("P0"), group == VisitorGroup.People ? $"{t.BotRequests:N0} requests hidden" : $"{t.BotRequests:N0} requests"),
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
    /// <summary>Opens a folder in the file manager.</summary>
    public Func<string, Task>? OpenFolder { get; set; }
    /// <summary>Opens a web address in the browser (the About link only: never a visitor lookup).</summary>
    public Func<string, Task>? OpenUrl { get; set; }
    /// <summary>Renders a control off-screen in the Light theme at the given width; PNG bytes.</summary>
    public Func<Avalonia.Controls.Control, double, Task<byte[]?>>? RenderLight { get; set; }

    private async Task RefreshOverviewAsync(ScopeInfo info, int version)
    {
        var group = info.Scope.Group;
        var snap = await _data.RunAsync(d =>
        {
            var q = info.Scope;
            var kpis = MakeKpis(d.Analytics.Totals(q), group);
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
