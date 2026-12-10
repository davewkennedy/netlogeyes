using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetLogEyes.Core.Filtering;

/// <summary>The result of reading a filter file.</summary>
public sealed record FilterFileLoad(IReadOnlyList<FilterDefinition> Filters, string? Error);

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
    public static FilterFileLoad Load(string path)
    {
        if (!File.Exists(path)) return new FilterFileLoad(Array.Empty<FilterDefinition>(), null);
        try
        {
            return Parse(File.ReadAllText(path));
        }
        catch (IOException e)
        {
            return new FilterFileLoad(Array.Empty<FilterDefinition>(), $"Could not read {path}: {e.Message}");
        }
    }

    public static FilterFileLoad Parse(string json)
    {
        try
        {
            var shape = JsonSerializer.Deserialize<FileShape>(json, Options) ?? new FileShape();
            // Valid JSON can still describe filters that would break every
            // query later ("filters": null, a null item, "value": null, an
            // action of 7), so each one is checked here, where the problem
            // can still be reported.
            if (shape.Filters is null) return Broken("\"filters\" is null; it should be a list, even an empty one []");
            var list = new List<FilterDefinition>();
            for (int i = 0; i < shape.Filters.Count; i++)
            {
                var f = shape.Filters[i];
                if (Problem(f) is { } problem) return Broken($"filter {i + 1} {problem}");
                if (string.IsNullOrWhiteSpace(f.Id)) f.Id = new FilterDefinition().Id;
                if (f.Lifetime == FilterLifetime.Session) continue;
                f.Enabled = f.Lifetime == FilterLifetime.AlwaysOn;
                list.Add(f);
            }
            return new FilterFileLoad(list, null);
        }
        catch (JsonException e)
        {
            var line = e.LineNumber is long n ? $"line {n + 1}" : "an unknown line";
            return Broken($"there is an error on {line}: {e.Message}");
        }
        catch (Exception e) when (e is NotSupportedException or InvalidOperationException or ArgumentException)
        {
            return Broken(e.Message);
        }
    }

    private static FilterFileLoad Broken(string what) => new(Array.Empty<FilterDefinition>(),
        $"The filter file can't be used: {what}. Starting with no saved filters; the file was not changed.");

    /// <summary>Why a filter can't be used as written, or null. Also checks imports (FilterImport.Plan).</summary>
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
