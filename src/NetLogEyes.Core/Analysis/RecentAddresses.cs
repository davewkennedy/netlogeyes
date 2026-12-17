namespace NetLogEyes.Core.Analysis;

// CONTRACT for milestone 3 (8.8.2 "Hide my current IP" without any network
// lookup): the Exclude box offers the addresses that most recently browsed
// the site like a person, newest first, for the owner to pick theirs.
public sealed partial class Analytics
{
    /// <summary>
    /// Addresses of Person/Unsure visitors, most recently seen first, one
    /// row per address (latest browser/OS), ignoring filters and range.
    /// </summary>
    /// <remarks>
    /// Read from the visitors table (an address with several browsers is
    /// several visitors), so it is quick at any size. Requests counts all of
    /// the address's people-like visitors; Browser and OS are those of the
    /// one seen last. Bot visitors from the same address are left out of
    /// both, and an address seen only as a bot isn't listed. Unsure ones are
    /// kept, though they count as bots elsewhere: this list is for finding
    /// the owner's own address, and a visit of a page or two is often Unsure.
    /// </remarks>
    public IReadOnlyList<RecentAddress> RecentAddresses(long siteId, int limit) => RecentAddresses(new[] { siteId }, limit);

    /// <summary>
    /// The same over several sites shown together (REQUIREMENTS 16.3): still
    /// one row per address, its requests on all of them.
    /// </summary>
    public IReadOnlyList<RecentAddress> RecentAddresses(IReadOnlyList<long> siteIds, int limit)
    {
        var (sites, siteArgs) = FilterSql.SitesIn(siteIds, "v.site_id", "@s");
        using var cmd = _store.Cmd($"""
            SELECT i.text, g.last_ts, a.browser, a.os, g.total FROM (
                SELECT v.ip_id, v.agent_id, v.last_ts,
                    SUM(v.requests) OVER (PARTITION BY v.ip_id) AS total,
                    ROW_NUMBER() OVER (PARTITION BY v.ip_id ORDER BY v.last_ts DESC, v.id DESC) AS rn
                FROM visitors v
                WHERE {sites} AND {EffectiveLabel} <= 1 AND v.last_ts IS NOT NULL AND v.requests > 0
            ) g JOIN ips i ON i.id = g.ip_id JOIN agents a ON a.id = g.agent_id
            WHERE g.rn = 1
            ORDER BY g.last_ts DESC, i.sort_key LIMIT @limit
            """, [.. siteArgs, ("@limit", Math.Max(0, limit))]);
        var list = new List<RecentAddress>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new RecentAddress(r.GetString(0), DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(1)).UtcDateTime,
                r.GetString(2), r.GetString(3), r.GetInt64(4)));
        return list;
    }
}
