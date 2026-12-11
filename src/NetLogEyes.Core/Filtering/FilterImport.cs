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
    int IdenticalSkipped)
{
    /// <summary>Imported items left out on purpose: session filters, and repeats of a filter earlier in the file.</summary>
    public int Ignored { get; init; }

    /// <summary>
    /// Imported items left out because they can't be used (an IP value
    /// that isn't an address, range or prefix, a missing value...). A file
    /// read with FilterFile.Load never has any: Load refuses such a file.
    /// </summary>
    public IReadOnlyList<string> Invalid { get; init; } = Array.Empty<string>();
}

// Kept until the App's merge-on-import screen is removed; then delete this
// file and its tests (Milestone3Tests' FilterImportTests and the import
// cases in Milestone3NotesTests).
[Obsolete("Importing now makes a new profile (FilterProfiles.Import, REQUIREMENTS 9.15); the merge review is gone.")]
public static class FilterImport
{
    /// <summary>Compares saved filters with a file's filters. Session filters are ignored.</summary>
    /// <remarks>
    /// Two filters are "the same filter" when their field matches and their
    /// values match ignoring case and surrounding spaces, for every field.
    /// That is the rule <see cref="FilterDefinition.SameTarget"/> uses, and
    /// it matches how filters behave: every field is matched without regard
    /// to case, so "/Blog/" and "/blog/" hide the same lines and one file
    /// shouldn't be allowed to hold both. If the imported file names the
    /// same filter twice, the first one counts and later ones are ignored.
    /// </remarks>
    public static FilterImportPlan Plan(IReadOnlyList<FilterDefinition> current, IReadOnlyList<FilterDefinition> imported)
    {
        var saved = current.Where(f => f.Lifetime != FilterLifetime.Session).ToList();
        var byKey = new Dictionary<(FilterField, string), FilterDefinition>();
        foreach (var f in saved) byKey.TryAdd(Key(f), f);

        var conflicts = new List<FilterConflict>();
        var fresh = new List<FilterDefinition>();
        var invalid = new List<string>();
        var seen = new HashSet<(FilterField, string)>();
        int identical = 0, ignored = 0;
        for (int i = 0; i < imported.Count; i++)
        {
            var f = imported[i];
            // The same checks as loading a file, so a filter that would
            // match nothing (or break a query) can't come in this way either.
            if (FilterFile.Problem(f) is { } problem)
            {
                invalid.Add($"Filter {i + 1} {problem}");
                continue;
            }
            if (f.Lifetime == FilterLifetime.Session || !seen.Add(Key(f)))
            {
                ignored++;
                continue;
            }
            if (!byKey.TryGetValue(Key(f), out var mine))
            {
                fresh.Add(f);
                continue;
            }
            var diff = Differences(mine, f);
            if (diff.Count == 0) identical++;
            else conflicts.Add(new FilterConflict(mine, f) { Differences = diff });
        }
        return new FilterImportPlan(saved, conflicts, fresh, identical) { Ignored = ignored, Invalid = invalid };
    }

    private static (FilterField, string) Key(FilterDefinition f) =>
        (f.Field, (f.Value ?? "").Trim().ToUpperInvariant());

    private static List<string> Differences(FilterDefinition a, FilterDefinition b)
    {
        var d = new List<string>();
        if (a.Action != b.Action) d.Add("action");
        if (a.Lifetime != b.Lifetime) d.Add("lifetime");
        // No label and an empty label are the same thing to a reader.
        if (!string.Equals(a.Label ?? "", b.Label ?? "", StringComparison.Ordinal)) d.Add("label");
        if (a.Scope != b.Scope) d.Add("scope");
        return d;
    }

    /// <summary>
    /// The new saved filter list: current filters, with each accepted
    /// conflict replaced by its imported version and each accepted new
    /// filter added. Filters only in the current file are kept (9.12).
    /// </summary>
    /// <remarks>
    /// Returns saved filters only (as <see cref="FilterImportPlan.Current"/>
    /// holds them); session filters are the caller's to keep. A replaced
    /// filter keeps the current one's id, so it stays the same chip, and
    /// takes everything else from the file. Every filter returned is a copy
    /// that is on or off as its lifetime says, as if just loaded (8.6).
    /// Only items from the plan count; anything else in the sets is ignored.
    /// </remarks>
    public static IReadOnlyList<FilterDefinition> Apply(FilterImportPlan plan,
        ISet<FilterConflict> acceptedConflicts, ISet<FilterDefinition> acceptedNew)
    {
        var replace = new Dictionary<FilterDefinition, FilterDefinition>(ReferenceEqualityComparer.Instance);
        foreach (var c in plan.Conflicts)
            if (acceptedConflicts.Contains(c)) replace.TryAdd(c.Current, c.Imported);

        var result = new List<FilterDefinition>();
        foreach (var f in plan.Current)
        {
            if (replace.TryGetValue(f, out var imported))
            {
                var copy = Loaded(imported);
                copy.Id = f.Id;
                result.Add(copy);
            }
            else result.Add(f.Clone());
        }
        var ids = new HashSet<string>(result.Select(f => f.Id));
        foreach (var f in plan.New)
        {
            if (!acceptedNew.Contains(f)) continue;
            var copy = Loaded(f);
            // Ids must stay unique, even if a hand-edited file reused one.
            if (string.IsNullOrEmpty(copy.Id) || !ids.Add(copy.Id))
            {
                copy.Id = new FilterDefinition().Id;
                ids.Add(copy.Id);
            }
            result.Add(copy);
        }
        return result;
    }

    private static FilterDefinition Loaded(FilterDefinition f)
    {
        var copy = f.Clone();
        copy.Enabled = copy.Lifetime == FilterLifetime.AlwaysOn;
        return copy;
    }

    /// <summary>Copies the filter file to filters.json.bak (9.14). Returns the backup path, or null if there was no file.</summary>
    /// <remarks>The backup sits next to the file, named after it plus ".bak"; each import replaces the last backup.</remarks>
    public static string? Backup(string filterFilePath)
    {
        if (!File.Exists(filterFilePath)) return null;
        var backup = filterFilePath + ".bak";
        File.Copy(filterFilePath, backup, overwrite: true);
        return backup;
    }
}
