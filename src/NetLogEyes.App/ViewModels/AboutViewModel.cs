using System.Reflection;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace NetLogEyes.App.ViewModels;

/// <summary>A third-party part in About: name, what it does, licence.</summary>
public sealed record Credit(string Name, string Use, string Licence);

/// <summary>
/// The About screen (REQUIREMENTS 11.11): version, build date and licence.
/// The version is YYYY.MM.DD.N (David, 2026-12-14): the build's date, and
/// N = which published build of that day (1, 2, ...). Development builds
/// are N = 0 (Directory.Build.props, tools/publish.sh).
/// </summary>
public sealed partial class AboutViewModel : ObservableObject
{
    public const string RepoUrl = "https://github.com/davewkennedy/netlogeyes";
    public const string LicenseUrl = RepoUrl + "/blob/main/LICENSE";
    public const string LicenseName = "MIT License";

    private readonly MainViewModel _main;

    public AboutViewModel(MainViewModel main) => _main = main;

    private static readonly Assembly App = typeof(AboutViewModel).Assembly;

    /// <summary>"2026.12.14.1", without the commit.</summary>
    public string Version { get; } = SplitVersion(ReadInformational()).Version;

    /// <summary>The short commit hash the build came from, or "" if unknown.</summary>
    public string Commit { get; } = SplitVersion(ReadInformational()).Commit;

    public bool HasCommit => Commit.Length > 0;

    /// <summary>When this copy was built, on the build machine's clock.</summary>
    public string BuildDate { get; } =
        App.GetCustomAttributes<AssemblyMetadataAttribute>().FirstOrDefault(a => a.Key == "BuildDate")?.Value ?? "unknown";

    public IReadOnlyList<Credit> Credits { get; } = new Credit[]
    {
        new("Avalonia", "user interface", "MIT"),
        new("CommunityToolkit.Mvvm", "view models", "MIT"),
        new("Microsoft.Data.Sqlite", "database access", "MIT"),
        new("SQLite", "database", "public domain"),
        new("PDFsharp and MigraDoc", "PDF export", "MIT"),
        new("Nuclei templates", "CVE signatures", "MIT"),
        // Not in the source: the user downloads the file (6.7).
        new("DB-IP IP to Country Lite", "the country of each address: IP Geolocation by DB-IP", "CC BY 4.0"),
        // Drawn small for the raw log (Assets/flags, with the licence).
        new("flag-icons", "the country flags in the raw log, by Panayiotis Lipiridis", "MIT"),
        new("YamlDotNet", "reading the templates", "MIT"),
        new("Inter", "typeface", "SIL Open Font License 1.1"),
        new(".NET", "runtime", "MIT"),
    };

    private static string ReadInformational() =>
        App.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? App.GetName().Version?.ToString() ?? "unknown";

    /// <summary>"2026.12.14.1+&lt;hash&gt;" into the version and a 7-character hash.</summary>
    public static (string Version, string Commit) SplitVersion(string informational)
    {
        int plus = informational.IndexOf('+');
        if (plus < 0) return (informational, "");
        string hash = informational[(plus + 1)..];
        return (informational[..plus], hash.Length > 7 ? hash[..7] : hash);
    }

    [RelayCommand]
    private async Task OpenRepo()
    {
        if (_main.OpenUrl is { } open) await open(RepoUrl);
    }

    /// <summary>The DB-IP attribution's link (CC BY 4.0).</summary>
    [RelayCommand]
    private async Task OpenDbIp()
    {
        if (_main.OpenUrl is { } open) await open(NetLogEyes.Core.Geo.CountryTable.AttributionUrl);
    }

    [RelayCommand]
    private async Task OpenLicense()
    {
        if (_main.OpenUrl is { } open) await open(LicenseUrl);
    }
}
