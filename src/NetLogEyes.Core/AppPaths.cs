namespace NetLogEyes.Core;

/// <summary>Where NetLogEyes keeps its files.</summary>
public static class AppPaths
{
    /// <summary>Settings and the filter file (roams with the user on Windows).</summary>
    public static string ConfigFolder =>
        Environment.GetEnvironmentVariable("NETLOGEYES_CONFIG")
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "NetLogEyes");

    /// <summary>The database (local to this machine; can be large).</summary>
    public static string DataFolder =>
        Environment.GetEnvironmentVariable("NETLOGEYES_DATA")
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetLogEyes");

    public static string FilterFile => Path.Combine(ConfigFolder, "filters.json");
    /// <summary>The labels the user gave visitors, for every site (REQUIREMENTS 7.8).</summary>
    public static string FlagFile => Path.Combine(ConfigFolder, "visitor-flags.csv");
    public static string SettingsFile => Path.Combine(ConfigFolder, "settings.json");
    /// <summary>CVE signatures downloaded from Settings (REQUIREMENTS 10.13.7).</summary>
    public static string CveSignatureFile => Path.Combine(DataFolder, "cve-signatures.json.gz");

    /// <summary>
    /// Where the app looks for a DB-IP country file (REQUIREMENTS 6.7): a
    /// geo folder in the data folder (where "Choose file..." copies one),
    /// then one next to the app. The newest month found is used.
    /// </summary>
    public static string GeoFolder => Path.Combine(DataFolder, "geo");

    public static string AppGeoFolder => Path.Combine(AppContext.BaseDirectory, "geo");

    public static IReadOnlyList<string> GeoFolders => new[] { GeoFolder, AppGeoFolder };
    public static string Database => Path.Combine(DataFolder, "netlogeyes.db");
}
