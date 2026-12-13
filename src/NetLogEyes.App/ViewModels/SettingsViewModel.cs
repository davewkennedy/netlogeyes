using System.Globalization;
using System.Net.Http;
using System.Reflection;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Services;
using NetLogEyes.Core;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Signatures;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>A third-party part in About: name, what it does, licence.</summary>
public sealed record Credit(string Name, string Use, string Licence);

/// <summary>
/// The Settings screen (REQUIREMENTS 11): theme, time zone, default scope,
/// masking, where files live, and About. The values themselves live on
/// <see cref="MainViewModel"/> (they drive every screen); this holds the
/// time zone picker and the rest of the page.
/// </summary>
public sealed partial class SettingsViewModel : ObservableObject
{
    public const string RepoUrl = "https://github.com/davewkennedy/netlogeyes";

    private readonly MainViewModel _main;
    private IReadOnlyList<ZoneOption>? _all;

    public SettingsViewModel(MainViewModel main)
    {
        _main = main;
        _main.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainViewModel.ZoneChoice))
            {
                OnPropertyChanged(nameof(ZoneLocal));
                OnPropertyChanged(nameof(ZoneUtc));
                OnPropertyChanged(nameof(ZoneOther));
                OnPropertyChanged(nameof(ZoneSummary));
                OnPropertyChanged(nameof(SelectedZone));
            }
        };
    }

    public MainViewModel Main => _main;

    // ------------------------------------------------------------ time zone

    public bool ZoneLocal
    {
        get => !_pickingOther && _main.ZoneChoice == Zones.Local;
        set { if (value) { _pickingOther = false; _main.ZoneChoice = Zones.Local; OnPropertyChanged(nameof(ZoneOther)); } }
    }

    public bool ZoneUtc
    {
        get => !_pickingOther && _main.ZoneChoice == Zones.Utc;
        set { if (value) { _pickingOther = false; _main.ZoneChoice = Zones.Utc; OnPropertyChanged(nameof(ZoneOther)); } }
    }

    // "Another zone" ticked: the list shows; the zone changes when one is picked.
    private bool _pickingOther;

    /// <summary>A chosen zone, or the list open to choose one.</summary>
    public bool ZoneOther
    {
        get => _pickingOther || (_main.ZoneChoice != Zones.Local && _main.ZoneChoice != Zones.Utc);
        set
        {
            if (!value || ZoneOther) return;
            _pickingOther = true;
            OnPropertyChanged();
            OnPropertyChanged(nameof(ZoneLocal));
            OnPropertyChanged(nameof(ZoneUtc));
        }
    }

    public string ZoneSummary
    {
        get
        {
            var z = _main.Zone;
            var offset = z.GetUtcOffset(DateTime.UtcNow);
            string sign = offset < TimeSpan.Zero ? "-" : "+";
            return $"Now: {ScopeInfo.ZoneName(z)}, UTC{sign}{offset.Duration():hh\\:mm}. Times follow daylight saving for each moment.";
        }
    }

    public string LocalText => "Local (this computer: " + ScopeInfo.ZoneName(TimeZoneInfo.Local) + ")";

    [ObservableProperty] private string _zoneSearch = "";
    partial void OnZoneSearchChanged(string value) => OnPropertyChanged(nameof(ZoneList));

    /// <summary>Every zone on this computer, narrowed by the search box (all words must match).</summary>
    public IReadOnlyList<ZoneOption> ZoneList
    {
        get
        {
            _all ??= Zones.All();
            var words = ZoneSearch.ToLowerInvariant().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            return words.Length == 0 ? _all : _all.Where(z => words.All(w => z.SearchText.Contains(w))).ToList();
        }
    }

    /// <summary>The zone highlighted in the list; picking one chooses it.</summary>
    public ZoneOption? SelectedZone
    {
        get => (_all ??= Zones.All()).FirstOrDefault(z => z.Id == _main.ZoneChoice);
        set
        {
            if (value is null || value.Id == _main.ZoneChoice) return;
            _pickingOther = false;
            _main.ZoneChoice = value.Id;
            OnPropertyChanged();
        }
    }

    // ---------------------------------------------------------------- scope

    // Radio buttons: choosing one sets it; the one let go says false, which is ignored.
    public bool StartAll { get => _main.StartGroup == VisitorGroup.All; set { if (value) SetStart(VisitorGroup.All); } }
    public bool StartPeopleOnly { get => _main.StartGroup == VisitorGroup.People; set { if (value) SetStart(VisitorGroup.People); } }
    public bool StartBotsOnly { get => _main.StartGroup == VisitorGroup.Bots; set { if (value) SetStart(VisitorGroup.Bots); } }

    private void SetStart(VisitorGroup g)
    {
        _main.StartGroup = g;
        OnPropertyChanged(nameof(StartAll));
        OnPropertyChanged(nameof(StartPeopleOnly));
        OnPropertyChanged(nameof(StartBotsOnly));
    }

    /// <summary>"Match Windows" on Windows, "Match system" elsewhere (Linux).</summary>
    public static string MatchSystemText => OperatingSystem.IsWindows() ? "Match Windows" : "Match system";

    // New filters apply (8.7.3).
    public bool NewEverywhere { get => _main.DefaultScope == FilterScope.Everywhere; set { if (value) { _main.DefaultScope = FilterScope.Everywhere; OnPropertyChanged(nameof(NewRawLogOnly)); } } }
    public bool NewRawLogOnly { get => _main.DefaultScope == FilterScope.RawLogOnly; set { if (value) { _main.DefaultScope = FilterScope.RawLogOnly; OnPropertyChanged(nameof(NewEverywhere)); } } }

    // ---------------------------------------------------------------- files

    // Shown short (%LOCALAPPDATA%\NetLogEyes): readable, and a screenshot
    // of this page doesn't carry the user's account name.
    public string DataFolder => Short(AppPaths.DataFolder);
    public string ConfigFolder => Short(AppPaths.ConfigFolder);
    public string LogFile => Short(AppLog.FilePath);

    public static string Short(string path)
    {
        var full = Path.GetFullPath(path);
        foreach (var (folder, name) in new[]
        {
            (Environment.SpecialFolder.LocalApplicationData, OperatingSystem.IsWindows() ? "%LOCALAPPDATA%" : "~/.local/share"),
            (Environment.SpecialFolder.ApplicationData, OperatingSystem.IsWindows() ? "%APPDATA%" : "~/.config"),
            (Environment.SpecialFolder.UserProfile, OperatingSystem.IsWindows() ? "%USERPROFILE%" : "~"),
        })
        {
            var root = Environment.GetFolderPath(folder);
            if (root.Length > 0 && full.StartsWith(root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar,
                    OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
                return name + full[root.TrimEnd(Path.DirectorySeparatorChar).Length..];
        }
        return full;
    }

    [RelayCommand] private Task OpenDataFolder() => Open(AppPaths.DataFolder);
    [RelayCommand] private Task OpenConfigFolder() => Open(AppPaths.ConfigFolder);

    private async Task Open(string folder)
    {
        try
        {
            Directory.CreateDirectory(folder);
            if (_main.OpenFolder is { } open) await open(folder);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            _main.JobDone("Couldn't open the folder: " + e.Message);
        }
    }

    // ------------------------------------------------------- CVE signatures

    public string CveText =>
        $"{CveSignatures.Current.Signatures.SelectMany(s => s.Cves).Distinct().Count():N0} known vulnerabilities, "
        + $"from the Nuclei templates of {CveSignatures.Taken.ToString("d MMMM yyyy", CultureInfo.CurrentCulture)}.";

    [ObservableProperty] private string? _cveStatus;

    /// <summary>How the download is made; the screen checks use one that stays on this computer.</summary>
    public Func<HttpClient> MakeHttp { get; set; } = () => new HttpClient { Timeout = TimeSpan.FromMinutes(5) };

    // Only ever on a click: the app makes no other network request (10.13.7).
    [RelayCommand]
    private async Task RefreshCves()
    {
        try
        {
            CveStatus = "Downloading the Nuclei templates from GitHub (about 20 MB)...";
            using var http = MakeHttp();
            await Task.Run(() => CveSignatures.Refresh(http));
            OnPropertyChanged(nameof(CveText));
            CveStatus = "Matching the imported lines...";
            await _main.MatchCvesAsync();
            CveStatus = "Up to date.";
        }
        catch (Microsoft.Data.Sqlite.SqliteException)
        {
            CveStatus = "The new signatures are saved, but the database was busy, so the lines aren't matched yet. They will be when you next use the CVE column or start NetLogEyes.";
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or InvalidDataException or IOException or UnauthorizedAccessException)
        {
            CveStatus = "Couldn't update; the signatures you have are kept. "
                + (e is OperationCanceledException ? "The download took too long." : e.Message);
        }
    }

    // ---------------------------------------------------------------- about

    public string Version { get; } = ReadVersion();

    private static string ReadVersion()
    {
        var asm = typeof(SettingsViewModel).Assembly;
        var v = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                ?? asm.GetName().Version?.ToString() ?? "unknown";
        // "1.0.0+<commit hash>": the hash is for bug reports, shortened.
        int plus = v.IndexOf('+');
        return plus > 0 && v.Length > plus + 8 ? v[..(plus + 8)] : v;
    }

    public IReadOnlyList<Credit> Credits { get; } = new Credit[]
    {
        new("Avalonia", "user interface", "MIT"),
        new("CommunityToolkit.Mvvm", "view models", "MIT"),
        new("Microsoft.Data.Sqlite", "database access", "MIT"),
        new("SQLite", "database", "public domain"),
        new("PDFsharp and MigraDoc", "PDF export", "MIT"),
        new("Nuclei templates", "CVE signatures", "MIT"),
        new("YamlDotNet", "reading the templates", "MIT"),
        new("Inter", "typeface", "SIL Open Font License 1.1"),
        new(".NET", "runtime", "MIT"),
    };

    [RelayCommand]
    private async Task OpenRepo()
    {
        if (_main.OpenUrl is { } open) await open(RepoUrl);
    }
}
