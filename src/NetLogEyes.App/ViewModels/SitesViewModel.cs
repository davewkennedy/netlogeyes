using System.Collections.ObjectModel;
using System.Globalization;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Services;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>
/// The Sites screen (REQUIREMENTS 16): every site with its folders, lines,
/// the dates its lines cover and its last import; a box to show it with the
/// others ticked; and the site actions there already are, adding a folder
/// (5.6) and removing a site (5.9).
/// </summary>
public sealed partial class SitesViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    private readonly DataService _data;
    private int _version;

    public SitesViewModel(MainViewModel main, DataService data)
    {
        _main = main;
        _data = data;
        _main.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(MainViewModel.NewSiteName) or nameof(MainViewModel.Busy)) OnPropertyChanged(nameof(CanAdd));
        };
    }

    public MainViewModel Main => _main;

    public ObservableCollection<SiteRow> Rows { get; } = new();
    public bool HasRows => Rows.Count > 0;

    [ObservableProperty] private string _summaryText = "";

    /// <summary>Add its log folder...: a name is typed and nothing else is running.</summary>
    public bool CanAdd => !string.IsNullOrWhiteSpace(_main.NewSiteName) && !_main.Busy;

    public const string ShownTip =
        "Ticked sites are shown on the other screens, together when there are several. Visitors are counted for each site, "
        + "so someone who visits two of them counts twice; an address counts once.";

    /// <summary>Reads every site's folders and dates, then lists them (the screen is shown, or a site or its lines changed).</summary>
    public async Task RefreshAsync()
    {
        int version = ++_version;
        var sites = _main.Sites.ToList();
        var zone = _main.Zone;
        List<(SiteInfo Site, IReadOnlyList<SourceInfo> Folders, (DateTime First, DateTime Last)? Dates)> read;
        try
        {
            read = await _data.RunAsync(d => sites.Select(s => (s, d.Store.Sources(s.Id), d.Analytics.DataRange(s.Id))).ToList());
        }
        catch (Exception e) when (e is IOException or InvalidOperationException or Microsoft.Data.Sqlite.SqliteException)
        {
            if (version == _version) SummaryText = "Couldn't read the sites: " + e.Message;
            return;
        }
        if (version != _version) return;
        var now = DateTime.UtcNow;
        Rows.Clear();
        foreach (var (site, folders, dates) in read) Rows.Add(new SiteRow(this, site, folders, dates, zone, now));
        OnPropertyChanged(nameof(HasRows));
        ShownChanged();
    }

    /// <summary>The ticks follow the sites shown; only the last one shown can't be unticked (16.4).</summary>
    public void ShownChanged()
    {
        var shown = _main.ShownSites;
        foreach (var row in Rows) row.Set(shown.Any(s => s.Id == row.Info.Id), shown.Count > 1);
        SummaryText = Rows.Count == 0 ? "No sites yet: type a name below and choose its log folder."
            : shown.Count > 1 ? $"{shown.Count} of {Rows.Count:N0} sites shown, together."
            : Rows.Count == 1 ? "1 site." : $"{Rows.Count:N0} sites, 1 shown.";
    }
}

/// <summary>One site on the Sites screen.</summary>
public sealed partial class SiteRow : ObservableObject
{
    private readonly SitesViewModel _owner;
    private bool _setting;

    public SiteRow(SitesViewModel owner, SiteInfo info, IReadOnlyList<SourceInfo> folders,
        (DateTime First, DateTime Last)? dates, TimeZoneInfo zone, DateTime nowUtc)
    {
        _owner = owner;
        Info = info;
        FoldersText = folders.Count.ToString("N0", CultureInfo.CurrentCulture);
        FoldersTip = folders.Count == 0 ? "No folders: add one with its name below, or on Log sources."
            : string.Join("\n", folders.Select(f => f.Path));
        LinesText = folders.Sum(f => f.Lines).ToString("N0", CultureInfo.CurrentCulture);
        string Day(DateTime utc) => TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), zone)
            .ToString("MMM d, yyyy", CultureInfo.CurrentCulture);
        DatesText = dates is { } d ? $"{Day(d.First)} to {Day(d.Last)}" : "No lines yet";
        // The folder imported last; a problem with it, or with any, is said.
        var last = folders.Select(f => f.LastImport).OfType<ImportStatus>().OrderByDescending(s => s.Utc).FirstOrDefault();
        HasProblem = folders.Any(f => f.LastImport?.Error is not null);
        LastImportText = last is null ? "Not yet" : MainViewModel.Ago(last.Utc, nowUtc) + (HasProblem ? ", with a problem" : "");
        LastImportTip = last is null ? "Nothing imported yet."
            : TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(last.Utc, DateTimeKind.Utc), zone).ToString("f", CultureInfo.CurrentCulture)
              + (HasProblem ? ". See Log sources for what went wrong." : "");
    }

    public SiteInfo Info { get; }
    public string Name => Info.Name;
    public string FoldersText { get; }
    public string FoldersTip { get; }
    public string LinesText { get; }
    public string DatesText { get; }
    public string LastImportText { get; }
    public string LastImportTip { get; }
    public bool HasProblem { get; }

    /// <summary>Shown on the other screens (16.3).</summary>
    [ObservableProperty] private bool _shown;

    /// <summary>The box can change: it is unticked, or other sites are ticked too (16.4).</summary>
    [ObservableProperty] private bool _canChange = true;

    public string ShownTip => CanChange ? SitesViewModel.ShownTip : "At least one site is shown. Tick another first.";

    partial void OnCanChangeChanged(bool value) => OnPropertyChanged(nameof(ShownTip));

    partial void OnShownChanged(bool value)
    {
        if (_setting) return;
        _owner.Main.SetShown(Info, value);
        // Not taken (the last site shown stays, 16.4): the box goes back.
        if (value != _owner.Main.IsShown(Info)) Dispatcher.UIThread.Post(_owner.ShownChanged);
    }

    /// <summary>Sets the box without telling the main screen (it is where the change came from).</summary>
    public void Set(bool shown, bool several)
    {
        _setting = true;
        try
        {
            Shown = shown;
            CanChange = !shown || several;
        }
        finally
        {
            _setting = false;
        }
    }

    /// <summary>Remove...: the question first, as on Log sources (5.9).</summary>
    [RelayCommand]
    private void Remove() => _owner.Main.AskRemoveSiteCommand.Execute(Info);
}
