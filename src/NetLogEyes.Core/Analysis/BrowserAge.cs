using System.Globalization;

namespace NetLogEyes.Core.Analysis;

/// <summary>
/// Chrome, Edge and Firefox update themselves every four weeks, so their
/// version number tracks the calendar. A request claiming a version far
/// behind the one current on its date is usually a script with a copied
/// agent string, not a person.
/// </summary>
public static class BrowserAge
{
    private const int StaleVersions = 8; // about eight months

    // Known release points; versions advance one per 28 days from there.
    private static readonly DateTime ChromeBase = new(2024, 11, 12, 0, 0, 0, DateTimeKind.Utc); // Chrome 131
    private const int ChromeBaseVersion = 131;
    private static readonly DateTime FirefoxBase = new(2024, 11, 26, 0, 0, 0, DateTimeKind.Utc); // Firefox 133
    private const int FirefoxBaseVersion = 133;

    public static int? CurrentVersion(string browser, DateTime utc) => browser switch
    {
        "Chrome" or "Edge" => ChromeBaseVersion + (int)Math.Floor((utc - ChromeBase).TotalDays / 28),
        "Firefox" => FirefoxBaseVersion + (int)Math.Floor((utc - FirefoxBase).TotalDays / 28),
        _ => null,
    };

    /// <summary>True if the version is more than ~8 months behind on that date.</summary>
    public static bool IsStale(string browser, string version, DateTime utc)
    {
        var current = CurrentVersion(browser, utc);
        if (current is null) return false;
        if (!int.TryParse(version, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v)) return false;
        return v < current - StaleVersions;
    }
}
