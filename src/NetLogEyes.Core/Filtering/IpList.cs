using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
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
    /// <summary>
    /// The file was there. False for "no file yet" (an empty list): a list
    /// file moved away, or a share not mounted, must not count as a list
    /// that was emptied (Peggy, post-push e401254).
    /// </summary>
    public bool FileFound { get; init; }
}

/// <summary>What an import did (14.7).</summary>
public sealed record IpImportResult(IReadOnlyList<IpEntry> Entries, int Added, int AlreadyListed, string? BackupPath);

public static class IpList
{
    public const string FileName = "ip-addresses.json";
    public const int FormatVersion = 1;

    // { "netlogeyesIpAddresses": 1, "entries": [ { "address": "...", ... } ] }
    private sealed class FileShape
    {
        [JsonPropertyName("netlogeyesIpAddresses")] public int Version { get; set; } = FormatVersion;
        [JsonPropertyName("entries")] public List<IpEntry?> Entries { get; set; } = new();
    }

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>How addresses are compared: like filters, ignoring case and surrounding spaces.</summary>
    private static string Key(string address) => address.Trim().ToLowerInvariant();

    /// <summary>Loads the list, skipping unusable entries (bad address: IpRange.Problem). No file = empty list, FileFound false.</summary>
    /// <remarks>
    /// A skipped entry (bad or repeated address) makes the load read-only,
    /// so saving can't drop it; a file that isn't valid JSON loads nothing
    /// and is read-only too. The file itself is never changed here.
    /// </remarks>
    public static IpListLoad Load(string path)
    {
        if (!File.Exists(path)) return new IpListLoad(Array.Empty<IpEntry>(), null);
        string json;
        try
        {
            json = File.ReadAllText(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return Broken($"Could not read {path}: {e.Message}");
        }
        try
        {
            var (entries, skipped) = Read(json);
            return new IpListLoad(entries, null) { Skipped = skipped, ReadOnlyBecauseOfProblems = skipped.Count > 0, FileFound = true };
        }
        catch (InvalidDataException e)
        {
            return Broken($"The IP address list can't be used: {e.Message.TrimEnd('.')}. Starting with an empty list; the file was not changed.");
        }
    }

    private static IpListLoad Broken(string error) =>
        new(Array.Empty<IpEntry>(), error) { ReadOnlyBecauseOfProblems = true, FileFound = true };

    // The entries that can be used, and why the others can't. Throws
    // InvalidDataException if the text isn't a list file at all.
    private static (List<IpEntry> Entries, List<string> Skipped) Read(string json)
    {
        FileShape? shape;
        try
        {
            shape = JsonSerializer.Deserialize<FileShape>(json, Options);
        }
        catch (JsonException e)
        {
            throw new InvalidDataException(JsonProblem.Describe(e), e);
        }
        if (shape is null) throw new InvalidDataException("the file is empty (null)");
        if (shape.Version > FormatVersion)
            throw new InvalidDataException($"it was written by a newer version (format {shape.Version})");

        var entries = new List<IpEntry>();
        var skipped = new List<string>();
        var seen = new HashSet<string>();
        for (int i = 0; i < shape.Entries.Count; i++)
        {
            var e = shape.Entries[i];
            string? problem = e?.Address is not { } address
                ? "has no address"
                : IpRange.Problem(address) is { } bad
                    ? "can't be used: " + bad
                    : !seen.Add(Key(address))
                        ? $"repeats {address.Trim()}, which is already listed"
                        : null;
            if (problem is not null)
            {
                skipped.Add($"Entry {i + 1} {problem}");
                continue;
            }
            entries.Add(e! with { Address = e!.Address.Trim() });
        }
        return (entries, skipped);
    }

    /// <summary>Saves the list (temp file, then move into place).</summary>
    public static void Save(string path, IEnumerable<IpEntry> entries)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var json = JsonSerializer.Serialize(new FileShape { Entries = entries.Cast<IpEntry?>().ToList() }, Options);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, json);
        File.Move(tmp, path, overwrite: true);
    }

    /// <summary>Why an address can't be used, or null (IpRange.Problem); also refuses one already listed.</summary>
    /// <param name="except">The address of the entry being edited: keeping its own address is fine.</param>
    public static string? Problem(string address, IEnumerable<IpEntry> current, string? except = null)
    {
        if (string.IsNullOrWhiteSpace(address)) return "Type an address (198.51.100.7), a range (198.51.100.0/24) or a prefix (198.51.100.).";
        if (IpRange.Problem(address) is { } bad) return bad;
        var key = Key(address);
        if (except is not null && Key(except) == key) return null;
        return current.Any(e => Key(e.Address) == key) ? $"{address.Trim()} is already in the list." : null;
    }

    /// <summary>
    /// Imports a list file (strict: a broken file throws InvalidDataException
    /// and changes nothing). Backs up <paramref name="listPath"/> first (14.8),
    /// adds entries whose address isn't listed yet (matched like filters:
    /// ignoring case and surrounding spaces) and counts the rest (14.7).
    /// Saves the result and returns it.
    /// </summary>
    /// <exception cref="FileNotFoundException">The file to import isn't there.</exception>
    /// <exception cref="InvalidDataException">It isn't a list file, or an entry in it can't be used.</exception>
    /// <exception cref="InvalidOperationException">The current list has problems: saving would lose entries.</exception>
    /// <summary>Backups an import keeps: the newest this many.</summary>
    public const int BackupsKept = 10;

    // Import backups are named list.json.yyyyMMddTHHmmssZ.bak, so name
    // order is age order; all but the newest BackupsKept go. A backup that
    // can't be deleted now is left for the next import.
    private static void PruneBackups(string listPath)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(listPath))!;
        var name = Path.GetFileName(listPath);
        var old = Directory.EnumerateFiles(dir, name + ".*.bak")
            .Where(f => System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(f)[name.Length..], @"^\.\d{8}T\d{6}Z\.bak$"))
            .OrderByDescending(f => f, StringComparer.Ordinal).Skip(BackupsKept);
        foreach (var f in old)
        {
            try { File.Delete(f); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }

    public static IpImportResult Import(string listPath, string sourcePath)
    {
        if (!File.Exists(sourcePath)) throw new FileNotFoundException("The file to import isn't there.", sourcePath);
        List<IpEntry> incoming;
        List<string> problems;
        try
        {
            (incoming, problems) = Read(File.ReadAllText(sourcePath));
        }
        catch (InvalidDataException e)
        {
            throw new InvalidDataException(
                $"{Path.GetFileName(sourcePath)} isn't an IP address list that can be used ({e.Message.TrimEnd('.')}).", e);
        }
        // Repeats inside the file are counted below, not refused.
        var bad = problems.Where(p => !p.Contains(" repeats ", StringComparison.Ordinal)).ToList();
        if (bad.Count > 0) throw new InvalidDataException($"{Path.GetFileName(sourcePath)} can't be imported: {bad[0].TrimEnd('.')}.");
        int repeats = problems.Count - bad.Count;

        var current = Load(listPath);
        if (current.ReadOnlyBecauseOfProblems)
            throw new InvalidOperationException(
                "The IP address list has problems; fix it before importing, so that nothing in it is lost. " +
                (current.Error ?? string.Join("; ", current.Skipped)));

        string? backup = null;
        if (File.Exists(listPath))
        {
            backup = listPath + "." + DateTime.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture) + ".bak";
            File.Copy(listPath, backup, overwrite: true);
            PruneBackups(listPath);
        }

        var list = current.Entries.ToList();
        var listed = list.Select(e => Key(e.Address)).ToHashSet();
        int added = 0, already = repeats;
        var now = DateTime.UtcNow;
        foreach (var e in incoming)
        {
            if (!listed.Add(Key(e.Address))) { already++; continue; }
            list.Add(e.AddedUtc == default ? e with { AddedUtc = now } : e);
            added++;
        }
        Save(listPath, list);
        return new IpImportResult(list, added, already, backup);
    }

    /// <summary>Copies the list file to <paramref name="targetPath"/> (14.6).</summary>
    /// <remarks>No list file yet: writes an empty list. Overwrites the target (the save dialog has asked).</remarks>
    public static void Export(string listPath, string targetPath)
    {
        if (!File.Exists(listPath))
        {
            Save(targetPath, Array.Empty<IpEntry>());
            return;
        }
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(targetPath))!);
        var tmp = targetPath + ".tmp";
        File.Copy(listPath, tmp, overwrite: true);
        File.Move(tmp, targetPath, overwrite: true);
    }

    /// <summary>
    /// The scope for one entry's overview and raw lines (14.14): the base
    /// scope's site and date range, everyone (both visitor groups), and a Show
    /// only filter for the entry's address. With <paramref name="applyFilters"/>,
    /// the base scope's visitor group and filters are kept as well.
    /// </summary>
    /// <remarks>
    /// Show-only IP filters widen each other (OR), so a kept Show-only IP
    /// filter would widen the entry's instead of narrowing it. Those are
    /// folded into one query filter ("ip = a or ip = b"), which narrows.
    /// </remarks>
    public static QueryScope ScopeFor(IpEntry entry, QueryScope baseScope, bool applyFilters)
    {
        var filters = new List<FilterDefinition>
        {
            new() { Field = FilterField.Ip, Value = entry.Address.Trim(), Action = FilterAction.ShowOnly },
        };
        if (applyFilters)
        {
            var applying = baseScope.Filters
                .Where(f => f.Enabled && (baseScope.ForRawLog || f.Scope == FilterScope.Everywhere)).ToList();
            var showIps = applying.Where(f => f.Field == FilterField.Ip && f.Action == FilterAction.ShowOnly).ToList();
            filters.AddRange(applying.Except(showIps));
            if (showIps.Count > 0)
                filters.Add(new FilterDefinition
                {
                    Field = FilterField.RawQuery, Action = FilterAction.ShowOnly,
                    Value = string.Join(" or ", showIps.Select(f =>
                        (f.Value.Contains('*') && !IpRange.TryParse(f.Value, out _) ? "ip like '" : "ip = '")
                        + f.Value.Trim().Replace("'", "''") + "'")),
                });
        }
        return new QueryScope
        {
            SiteId = baseScope.SiteId, SiteIds = baseScope.SiteIds, FromUtc = baseScope.FromUtc, ToUtc = baseScope.ToUtc,
            TimeZone = baseScope.TimeZone, ForRawLog = baseScope.ForRawLog,
            Group = applyFilters ? baseScope.Group : VisitorGroup.All,
            Filters = filters,
        };
    }
}

/// <summary>An entry's list columns (14.9). LastSeenUtc is over all time; Requests is in the range.</summary>
public sealed record IpSummary(string Address, DateTime? FirstSeenUtc, DateTime? LastSeenUtc, long Requests,
    long Visits, VisitorLabel? Label, int Addresses);

/// <summary>One address inside a prefix or range entry (14.12).</summary>
public sealed record IpMember(string Ip, DateTime FirstSeenUtc, DateTime LastSeenUtc, long Requests, VisitorLabel Label);
