using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetLogEyes.Core.Filtering;

/// <summary>The result of reading a filter file.</summary>
public sealed record FilterFileLoad(IReadOnlyList<FilterDefinition> Filters, string? Error)
{
    /// <summary>
    /// Items left out because they can't be used (only when loading with
    /// skipBadItems): 1-based position in the file and why.
    /// </summary>
    public IReadOnlyList<FilterFileSkip> Skipped { get; init; } = Array.Empty<FilterFileSkip>();

    /// <summary>When Error is set: just what is wrong ("line 3: unexpected
    /// text"), for a message of the caller's own, such as an import's.</summary>
    public string? Reason { get; init; }

    /// <summary>
    /// True when saving would lose something the user wrote: the file was
    /// broken, or items were skipped. Don't save over it then; let the
    /// user fix the file (the messages say what to fix).
    /// </summary>
    public bool ReadOnlyBecauseOfProblems => Error is not null || Skipped.Count > 0;
}

/// <summary>A filter left out of a load: its 1-based position in the file and why.</summary>
public sealed record FilterFileSkip(int Index, string Reason)
{
    public override string ToString() => $"Filter {Index} {Reason}";
}

/// <summary>
/// Saved filters (Always On and On Demand) in one hand-editable JSON file
/// (REQUIREMENTS 9). Session filters are never written.
/// </summary>
public static class FilterFile
{
    public const int FormatVersion = 1;

    private sealed class FileShape
    {
        [JsonPropertyName("netlogeyesFilters")] public int Version { get; set; } = FormatVersion;
        [JsonPropertyName("filters")] public List<FilterDefinition> Filters { get; set; } = new();
    }

    // For reading: the items as they are, so each is read on its own and
    // one that can't be (a field a newer version added, "field": "Type" in
    // an older build) is skipped alone instead of failing the whole file.
    private sealed class RawShape
    {
        [JsonPropertyName("netlogeyesFilters")] public int Version { get; set; } = FormatVersion;
        [JsonPropertyName("filters")] public List<JsonElement>? Filters { get; set; } = new();
    }

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
    };

    /// <summary>
    /// Reads the file. A missing file is an empty list. A broken file
    /// returns an error naming the line, and no filters; the file itself is
    /// left alone (REQUIREMENTS 9.4).
    /// </summary>
    /// <remarks>
    /// With <paramref name="skipBadItems"/> (the app's own file), an item
    /// that can't be used is left out and listed in Skipped, and the rest
    /// load: one bad entry in an older file must not switch off every
    /// exclusion. Without it (an import), any bad item refuses the file.
    /// A file that isn't valid JSON is refused either way.
    /// </remarks>
    public static FilterFileLoad Load(string path, bool skipBadItems = false)
    {
        if (!File.Exists(path)) return new FilterFileLoad(Array.Empty<FilterDefinition>(), null);
        try
        {
            return Parse(File.ReadAllText(path), skipBadItems);
        }
        catch (IOException e)
        {
            return new FilterFileLoad(Array.Empty<FilterDefinition>(), $"Could not read {path}: {e.Message}");
        }
    }

    /// <inheritdoc cref="Load"/>
    public static FilterFileLoad Parse(string json, bool skipBadItems = false)
    {
        try
        {
            var shape = JsonSerializer.Deserialize<RawShape>(json, Options) ?? new RawShape();
            // Valid JSON can still describe filters that would break every
            // query later ("filters": null, a null item, "value": null, an
            // action of 7), so each one is checked here, where the problem
            // can still be reported.
            if (shape.Filters is null) return Broken("\"filters\" is null; it should be a list, even an empty one []");
            var list = new List<FilterDefinition>();
            var skipped = new List<FilterFileSkip>();
            for (int i = 0; i < shape.Filters.Count; i++)
            {
                FilterDefinition? f;
                string? problem;
                try
                {
                    f = shape.Filters[i].Deserialize<FilterDefinition>(Options);
                    problem = Problem(f);
                }
                catch (JsonException e)
                {
                    f = null;
                    problem = "can't be read: " + ItemProblem(e, shape.Filters[i]);
                }
                if (problem is not null || f is null)
                {
                    if (!skipBadItems) return Broken($"filter {i + 1} {problem ?? "is null"}");
                    skipped.Add(new FilterFileSkip(i + 1, problem ?? "is null"));
                    continue;
                }
                if (string.IsNullOrWhiteSpace(f.Id)) f.Id = new FilterDefinition().Id;
                if (f.Lifetime == FilterLifetime.Session) continue;
                f.Enabled = f.Lifetime == FilterLifetime.AlwaysOn;
                list.Add(f);
            }
            return new FilterFileLoad(list, null) { Skipped = skipped };
        }
        catch (JsonException e)
        {
            return Broken(JsonProblem.Describe(e));
        }
        catch (Exception e) when (e is NotSupportedException or InvalidOperationException or ArgumentException)
        {
            return Broken(e.Message);
        }
    }

    // Which property of an item was wrong, said plainly: "its field
    // "Bogus" is unknown to this version".
    private static string ItemProblem(JsonException e, JsonElement item)
    {
        var name = e.Path is { Length: > 2 } p && p.StartsWith("$.", StringComparison.Ordinal) ? p[2..] : null;
        if (name is not null && item.ValueKind == JsonValueKind.Object)
            foreach (var prop in item.EnumerateObject())
                if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
                    return $"its {prop.Name} {prop.Value.GetRawText()} is unknown to this version or of the wrong kind";
        return JsonProblem.Describe(e);
    }

    private static FilterFileLoad Broken(string what) => new(Array.Empty<FilterDefinition>(),
        $"The filter file can't be used: {what.TrimEnd('.')}. Starting with no saved filters; the file was not changed.")
    {
        Reason = what.TrimEnd('.'),
    };

    /// <summary>Why a filter can't be used as written, or null.</summary>
    internal static string? Problem(FilterDefinition? f)
    {
        if (f is null) return "is null; it should be an object like { \"field\": \"Ip\", \"value\": \"192.0.2.1\", ... }";
        if (!Enum.IsDefined(f.Field)) return $"has an unknown field ({(int)f.Field})";
        if (!Enum.IsDefined(f.Action)) return $"has an unknown action ({(int)f.Action})";
        if (!Enum.IsDefined(f.Lifetime)) return $"has an unknown lifetime ({(int)f.Lifetime})";
        if (!Enum.IsDefined(f.Scope)) return $"has an unknown scope ({(int)f.Scope})";
        if (f.Value is null) return "has no value";
        // An empty query or referrer means "lines that have none", which is
        // a real choice in the raw log's value list. Empty anything else
        // would match nothing (or, hidden, nothing would change).
        if (f.Value.Trim().Length == 0 && f.Field is not (FilterField.Query or FilterField.Referrer))
            return "has an empty value";
        // An IP value that isn't an address, range or prefix would quietly
        // fall back to matching its exact text, i.e. nothing: "Exclude
        // 198.51.100" would hide no one. A '*' pattern (the raw log's "all
        // matches" box, "*113*") is text matching on purpose and is fine.
        if (f.Field == FilterField.Ip && !f.Value.Contains('*') && Analysis.IpRange.Problem(f.Value) is { } ip)
            return "has an IP value that can't be used: " + ip.TrimEnd('.');
        if (f.Field == FilterField.RawQuery && RawQuery.Parse(f.Value).Error is { } bad)
            return $"has a query that can't be used: {bad.Message.TrimEnd('.')} (at character {bad.Position + 1})";
        return null;
    }

    public static string Serialize(IEnumerable<FilterDefinition> filters) =>
        JsonSerializer.Serialize(new FileShape
        {
            Filters = filters.Where(f => f.Lifetime != FilterLifetime.Session).ToList(),
        }, Options);

    /// <summary>Writes saved filters, via a temporary file so a crash can't leave half a file.</summary>
    public static void Save(string path, IEnumerable<FilterDefinition> filters)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, Serialize(filters));
        File.Move(tmp, path, overwrite: true);
    }
}
