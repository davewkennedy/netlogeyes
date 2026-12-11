using NetLogEyes.Core.Filtering;

namespace NetLogEyes.Core.Analysis;

// CONTRACT for the IP Addresses screen (REQUIREMENTS 14). Most of an entry's
// overview reuses the existing queries on IpList.ScopeFor(entry, ...):
// Totals, VisitsPerDay, VisitsByHour, TopPages, ReferrerHosts,
// AgentBreakdown, StatusBreakdown, ErrorsPerDay, Errors, LabelBreakdown,
// Reasons, and RawLog for the lines. Only these are new.
public sealed partial class Analytics
{
    /// <summary>
    /// List columns for every entry in one pass (14.9): first and last seen
    /// over all time (ignoring the range), requests and visits in
    /// <paramref name="range"/> (its site and dates only; filters ignored),
    /// the label of the busiest visitor, and how many distinct addresses
    /// matched (1 for a single IP). Returned in the order of <paramref name="entries"/>.
    /// </summary>
    public IReadOnlyList<IpSummary> IpSummaries(QueryScope range, IReadOnlyList<IpEntry> entries) =>
        throw new NotImplementedException();

    /// <summary>
    /// The addresses inside a prefix or range entry that appear in
    /// <paramref name="scope"/>, busiest first (14.12). For a single IP,
    /// one row.
    /// </summary>
    public IReadOnlyList<IpMember> IpMembers(QueryScope scope, IpEntry entry, int limit) =>
        throw new NotImplementedException();

    /// <summary>True if the entry has any request after <paramref name="sinceUtc"/> (14.11), all time.</summary>
    public bool IpActiveSince(long siteId, IpEntry entry, DateTime sinceUtc) => throw new NotImplementedException();
}
