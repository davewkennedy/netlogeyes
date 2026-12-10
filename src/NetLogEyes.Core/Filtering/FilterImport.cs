namespace NetLogEyes.Core.Filtering;

// CONTRACT for milestone 3 (REQUIREMENTS 9.5-9.14). Written by Hank;
// implemented by Dale; used by Bobby. Tell Hank before changing a signature.

/// <summary>An imported filter that matches a current one on field + value but differs.</summary>
public sealed record FilterConflict(FilterDefinition Current, FilterDefinition Imported)
{
    /// <summary>What differs, in words: "action", "lifetime", "label", "scope".</summary>
    public IReadOnlyList<string> Differences { get; init; } = Array.Empty<string>();
}

/// <summary>What an import would do, before the user decides (9.7-9.9).</summary>
public sealed record FilterImportPlan(
    IReadOnlyList<FilterDefinition> Current,
    IReadOnlyList<FilterConflict> Conflicts,
    IReadOnlyList<FilterDefinition> New,
    int IdenticalSkipped);

public static class FilterImport
{
    /// <summary>Compares saved filters with a file's filters. Session filters are ignored.</summary>
    public static FilterImportPlan Plan(IReadOnlyList<FilterDefinition> current, IReadOnlyList<FilterDefinition> imported) =>
        throw new NotImplementedException();

    /// <summary>
    /// The new saved filter list: current filters, with each accepted
    /// conflict replaced by its imported version and each accepted new
    /// filter added. Filters only in the current file are kept (9.12).
    /// </summary>
    public static IReadOnlyList<FilterDefinition> Apply(FilterImportPlan plan,
        ISet<FilterConflict> acceptedConflicts, ISet<FilterDefinition> acceptedNew) =>
        throw new NotImplementedException();

    /// <summary>Copies the filter file to filters.json.bak (9.14). Returns the backup path, or null if there was no file.</summary>
    public static string? Backup(string filterFilePath) => throw new NotImplementedException();
}
