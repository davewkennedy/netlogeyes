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
            var list = new List<FilterDefinition>();
            foreach (var f in shape.Filters)
            {
                if (f.Lifetime == FilterLifetime.Session) continue;
                f.Enabled = f.Lifetime == FilterLifetime.AlwaysOn;
                list.Add(f);
            }
            return new FilterFileLoad(list, null);
        }
        catch (JsonException e)
        {
            var line = e.LineNumber is long n ? $"line {n + 1}" : "an unknown line";
            return new FilterFileLoad(Array.Empty<FilterDefinition>(),
                $"The filter file has an error on {line}: {e.Message}. Starting with no saved filters; the file was not changed.");
        }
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
