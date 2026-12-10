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
    public IReadOnlyList<RecentAddress> RecentAddresses(long siteId, int limit) =>
        throw new NotImplementedException();
}
