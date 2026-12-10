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
    public static string SettingsFile => Path.Combine(ConfigFolder, "settings.json");
    public static string Database => Path.Combine(DataFolder, "netlogeyes.db");
}
