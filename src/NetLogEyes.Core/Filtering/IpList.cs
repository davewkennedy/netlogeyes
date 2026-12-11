using NetLogEyes.Core.Storage;
using NetLogEyes.Core.Analysis;

namespace NetLogEyes.Core.Filtering;

// CONTRACT for the IP Addresses screen (REQUIREMENTS 14, David 2026-12-10).
// Written by Hank; implemented by Dale; used by Bobby. Tell Hank before
// changing a signature.
//
// The file is AppPaths.ConfigFolder/ip-addresses.json: one flat JSON list,
// hand-editable, same style as the filter files. "When the user last opened
// an entry" (14.11) is per-machine state, NOT part of the file, so exports
// stay clean: the App keeps it in its settings, keyed by Address.

/// <summary>One address of interest (14.2). Address is a single IP, a prefix ("198.51.100.") or CIDR.</summary>
public sealed record IpEntry(string Address)
{
    public string? Name { get; init; }
    public string? Group { get; init; }
    public string? Notes { get; init; }
    public DateTime AddedUtc { get; init; }
}

/// <summary>A read of the list file: entries, plus items skipped for problems (as FilterFileLoad).</summary>
public sealed record IpListLoad(IReadOnlyList<IpEntry> Entries, string? Error)
{
    public IReadOnlyList<string> Skipped { get; init; } = Array.Empty<string>();
    /// <summary>True when the file must not be written over until the user fixes it.</summary>
    public bool ReadOnlyBecauseOfProblems { get; init; }
}

/// <summary>What an import did (14.7).</summary>
public sealed record IpImportResult(IReadOnlyList<IpEntry> Entries, int Added, int AlreadyListed, string? BackupPath);

public static class IpList
{
    public const string FileName = "ip-addresses.json";

    /// <summary>Loads the list, skipping unusable entries (bad address: IpRange.Problem). No file = empty list.</summary>
    public static IpListLoad Load(string path) => throw new NotImplementedException();

    /// <summary>Saves the list (temp file, then move into place).</summary>
    public static void Save(string path, IEnumerable<IpEntry> entries) => throw new NotImplementedException();

    /// <summary>Why an address can't be used, or null (IpRange.Problem); also refuses one already listed.</summary>
    public static string? Problem(string address, IEnumerable<IpEntry> current, string? except = null) => throw new NotImplementedException();

    /// <summary>
    /// Imports a list file (strict: a broken file throws InvalidDataException
    /// and changes nothing). Backs up <paramref name="listPath"/> first (14.8),
    /// adds entries whose address isn't listed yet (matched like filters:
    /// ignoring case and surrounding spaces) and counts the rest (14.7).
    /// Saves the result and returns it.
    /// </summary>
    public static IpImportResult Import(string listPath, string sourcePath) => throw new NotImplementedException();

    /// <summary>Copies the list file to <paramref name="targetPath"/> (14.6).</summary>
    public static void Export(string listPath, string targetPath) => throw new NotImplementedException();

    /// <summary>
    /// The scope for one entry's overview and raw lines (14.14): the base
    /// scope's site and date range, everyone (not People only), and a Show
    /// only filter for the entry's address. With <paramref name="applyFilters"/>,
    /// the base scope's PeopleOnly and filters are kept as well.
    /// </summary>
    public static QueryScope ScopeFor(IpEntry entry, QueryScope baseScope, bool applyFilters) => throw new NotImplementedException();
}

/// <summary>An entry's list columns (14.9). LastSeenUtc is over all time; Requests is in the range.</summary>
public sealed record IpSummary(string Address, DateTime? FirstSeenUtc, DateTime? LastSeenUtc, long Requests,
    long Visits, VisitorLabel? Label, int Addresses);

/// <summary>One address inside a prefix or range entry (14.12).</summary>
public sealed record IpMember(string Ip, DateTime FirstSeenUtc, DateTime LastSeenUtc, long Requests, VisitorLabel Label);
