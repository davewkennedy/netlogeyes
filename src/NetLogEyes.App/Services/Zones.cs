namespace NetLogEyes.App.Services;

/// <summary>A time zone the user can pick in Settings (REQUIREMENTS 11.4).</summary>
public sealed record ZoneOption(string Id, string Name)
{
    /// <summary>Lower-case text a search matches against: the name and both ids.</summary>
    public string SearchText { get; init; } = (Name + " " + Id).ToLowerInvariant();
}

/// <summary>
/// The time zone setting: "Local", "UTC", or a zone id. Ids are stored as
/// IANA ids ("America/Chicago") where one exists, so a settings file
/// copied between Windows and Linux keeps working; Windows ids
/// ("Central Standard Time") are converted both ways.
/// </summary>
public static class Zones
{
    public const string Local = "Local", Utc = "UTC";

    /// <summary>The zone for a setting; Local if the id is unknown here.</summary>
    public static TimeZoneInfo Resolve(string? choice)
    {
        if (string.IsNullOrEmpty(choice) || choice == Local) return TimeZoneInfo.Local;
        if (choice == Utc) return TimeZoneInfo.Utc;
        if (TryFind(choice) is { } zone) return zone;
        if (TimeZoneInfo.TryConvertIanaIdToWindowsId(choice, out var win) && TryFind(win) is { } w) return w;
        if (TimeZoneInfo.TryConvertWindowsIdToIanaId(choice, out var iana) && TryFind(iana) is { } i) return i;
        return TimeZoneInfo.Local;
    }

    /// <summary>True if <paramref name="choice"/> names a zone this computer knows.</summary>
    public static bool Known(string? choice) =>
        choice is null or Local or Utc || TryFind(choice) is not null
        || (TimeZoneInfo.TryConvertIanaIdToWindowsId(choice, out var w) && TryFind(w) is not null);

    /// <summary>The id to store for a zone: its IANA id when there is one.</summary>
    public static string StoredId(TimeZoneInfo zone)
    {
        if (zone.HasIanaId) return zone.Id;
        return TimeZoneInfo.TryConvertWindowsIdToIanaId(zone.Id, out var iana) ? iana : zone.Id;
    }

    /// <summary>Every zone on this computer, by offset then name, with stored ids.</summary>
    public static IReadOnlyList<ZoneOption> All() =>
        TimeZoneInfo.GetSystemTimeZones()
            .Where(z => z.Id != "UTC" && z.Id != "Etc/UTC")
            .Select(z => (Zone: z, Option: new ZoneOption(StoredId(z), z.DisplayName) { SearchText = (z.DisplayName + " " + z.Id + " " + StoredId(z)).ToLowerInvariant() }))
            .GroupBy(x => x.Option.Id).Select(g => g.First())
            .OrderBy(x => x.Zone.BaseUtcOffset).ThenBy(x => x.Option.Name, StringComparer.OrdinalIgnoreCase)
            .Select(x => x.Option).ToList();

    private static TimeZoneInfo? TryFind(string id)
    {
        try { return TimeZoneInfo.FindSystemTimeZoneById(id); }
        catch (Exception e) when (e is TimeZoneNotFoundException or InvalidTimeZoneException or ArgumentException) { return null; }
    }
}
