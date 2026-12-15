using NetLogEyes.Core.Filtering;

namespace NetLogEyes.Service;

/// <summary>What happens to the session filters when a profile becomes active (9.5, 9.6).</summary>
/// <param name="Covered">Session filters set aside: the profile has the same one saved and on.</param>
/// <param name="Kept">Session filters that stay, in their order.</param>
public sealed record ProfileSwitch(IReadOnlyList<FilterDefinition> Covered, IReadOnlyList<FilterDefinition> Kept);

/// <summary>
/// The filter-profile rules of REQUIREMENTS 9 that don't depend on a
/// screen: which session filters a profile covers, the words for a file
/// that didn't load, and the site-to-profile memory in the settings.
/// </summary>
public static class ProfileRules
{
    public const string AllProfilesWhat = "All profiles";

    public static string ProfileWhat(string name) => $"Profile \"{name}\"";

    /// <summary>
    /// What went wrong reading a filter file, in words for the banner; null
    /// when it loaded whole. While set, that file isn't saved over (9.17).
    /// </summary>
    public static string? Problem(FilterFileLoad load, string what)
    {
        if (load.Error is not null)
            return $"{what}: {load.Error.TrimEnd('.')}. Fix the file, then restart. Saving {what} is paused until then.";
        if (load.Skipped.Count == 0) return null;
        return $"{what}: " + (load.Skipped.Count == 1 ? "1 saved filter was skipped: " : $"{load.Skipped.Count} saved filters were skipped: ")
            + string.Join("; ", load.Skipped.Select(s => s.ToString().TrimEnd('.'))) + ". "
            + $"Fix the file, then restart. Saving {what} is paused until then.";
    }

    /// <summary>
    /// A profile's saved filters meet this session's (9.5, 9.6). A session
    /// filter on the same value with the opposite action wins: the saved one
    /// starts off (its <see cref="FilterDefinition.Enabled"/> is cleared, in
    /// place). Otherwise a saved filter that is on covers the session ones
    /// with the same scope: they are set aside while the profile is active.
    /// </summary>
    public static ProfileSwitch Merge(IEnumerable<FilterDefinition> sessions, IEnumerable<FilterDefinition> saved)
    {
        var kept = sessions.ToList();
        var covered = new List<FilterDefinition>();
        foreach (var f in saved)
        {
            var same = kept.Where(s => s.SameTarget(f)).ToList();
            if (same.Any(s => s.Action != f.Action)) f.Enabled = false;
            else if (f.Enabled)
                foreach (var s in same.Where(s => s.Scope == f.Scope))
                {
                    covered.Add(s);
                    kept.Remove(s);
                }
        }
        return new ProfileSwitch(covered, kept);
    }

    /// <summary>The site's remembered profile, if it still exists (9.7); as the profile list spells it.</summary>
    public static string? Remembered(AppSettings settings, string? site, IEnumerable<string> profiles) =>
        site is not null && settings.Profiles?.GetValueOrDefault(site) is { } p
            && profiles.FirstOrDefault(n => string.Equals(n, p, StringComparison.OrdinalIgnoreCase)) is { } name
            ? name : null;

    /// <summary>Remembers <paramref name="profile"/> as the site's (9.7).</summary>
    public static void Remember(AppSettings settings, string site, string profile) =>
        settings.Profiles = new Dictionary<string, string>(settings.Profiles ?? new()) { [site] = profile };

    /// <summary>A profile was renamed: sites that remembered it follow.</summary>
    public static void Renamed(AppSettings settings, string from, string to)
    {
        if (settings.Profiles is { } map)
            settings.Profiles = map.ToDictionary(kv => kv.Key,
                kv => string.Equals(kv.Value, from, StringComparison.OrdinalIgnoreCase) ? to : kv.Value);
    }

    /// <summary>A profile was deleted: sites that remembered it forget it (9.11).</summary>
    public static void Deleted(AppSettings settings, string name)
    {
        if (settings.Profiles is { } map)
            settings.Profiles = map.Where(kv => !string.Equals(kv.Value, name, StringComparison.OrdinalIgnoreCase))
                .ToDictionary(kv => kv.Key, kv => kv.Value);
    }
}
