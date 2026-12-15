using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Service;

/// <summary>An IP Addresses entry being watched, and since when (14.17).</summary>
public sealed record WatchedEntry(IpEntry Entry, DateTime SinceUtc);

/// <summary>Who came back, and the latest line seen for each (what a Dismiss marks as seen).</summary>
public sealed record AlertCheck(IReadOnlyList<string> Back, IReadOnlyDictionary<string, DateTime> SeenUpToUtc);

/// <summary>
/// Watch alerts (REQUIREMENTS 14.17) without the banner: which entries are
/// watched, and which of them have new lines. Settings maps are keyed by
/// address, ignoring case.
/// </summary>
public static class WatchAlerts
{
    /// <summary>
    /// A settings map keyed by address, ignoring case. Built with the
    /// indexer, so a hand-edited settings.json with two keys differing only
    /// in case doesn't throw: the last one wins.
    /// </summary>
    public static Dictionary<string, T> Fold<T>(IEnumerable<KeyValuePair<string, T>>? from)
    {
        var map = new Dictionary<string, T>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in from ?? Enumerable.Empty<KeyValuePair<string, T>>()) map[k] = v;
        return map;
    }

    /// <summary>Alerts are on for an entry unless turned off (14.17.3).</summary>
    public static bool AlertsOn(AppSettings settings, string address) =>
        settings.IpAlerts is not { } map || !map.TryGetValue(address, out var on) || on;

    /// <summary>
    /// The entries to check: alerts on, and opened at least once (one never
    /// opened has nothing it could be "back" from). Since = when last
    /// opened, or the dismissal's line if that is later: a dismissed alert
    /// stays quiet until there are lines after it.
    /// </summary>
    public static List<WatchedEntry> Watched(IEnumerable<IpEntry> entries, AppSettings settings)
    {
        var opened = Fold(settings.IpLastOpened);
        var dismissed = settings.IpAlertsDismissed ?? new();
        return entries
            .Where(e => AlertsOn(settings, e.Address) && opened.ContainsKey(e.Address))
            .Select(e => new WatchedEntry(e,
                dismissed.TryGetValue(e.Address, out var d) && d > opened[e.Address] ? d : opened[e.Address]))
            .ToList();
    }

    /// <summary>
    /// Which watched entries have lines after their time, on the site, and
    /// the latest line for each. A query not available (yet) counts as
    /// nothing new.
    /// </summary>
    public static Task<AlertCheck> CheckAsync(DataService data, long siteId, IReadOnlyList<WatchedEntry> watched) =>
        data.RunAsync(d =>
        {
            var back = watched.Where(x => Try(() => d.Analytics.IpActiveSince(siteId, x.Entry, x.SinceUtc)))
                .Select(x => x.Entry).ToList();
            var scope = new QueryScope { SiteId = siteId, FromUtc = DateTime.MinValue, ToUtc = DateTime.MaxValue };
            IReadOnlyList<IpSummary> seen = Array.Empty<IpSummary>();
            if (back.Count > 0)
                try { seen = d.Analytics.IpSummaries(scope, back); }
                catch (NotImplementedException) { }
            return new AlertCheck(
                back.Select(e => e.Address).ToList(),
                seen.Where(s => s.LastSeenUtc is not null)
                    .ToDictionary(s => s.Address, s => s.LastSeenUtc!.Value, StringComparer.OrdinalIgnoreCase));
        });

    private static bool Try(Func<bool> query)
    {
        try { return query(); }
        catch (NotImplementedException) { return false; }
    }
}
