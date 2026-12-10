using System.Text.Json;

namespace NetLogEyes.App.Services;

/// <summary>Display settings that persist between runs (REQUIREMENTS 11).</summary>
public sealed class AppSettings
{
    public string Theme { get; set; } = "Dark";
    public bool UseUtc { get; set; }
    public bool PeopleOnly { get; set; } = true;
    public int RangeDays { get; set; } = 30;
    public string? Site { get; set; }

    /// <summary>Raw log columns in display order (RawColumn names); null = the defaults (REQUIREMENTS 10.4).</summary>
    public List<string>? RawColumns { get; set; }

    /// <summary>Raw log agent column shows the agent text as written instead of "Browser · OS" (10.6).</summary>
    public bool RawAgentText { get; set; }

    /// <summary>Show addresses with the last part masked, on every screen (REQUIREMENTS 11.8).</summary>
    public bool MaskIps { get; set; }

    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public static AppSettings Load(string path)
    {
        try
        {
            return File.Exists(path)
                ? JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path), Options) ?? new()
                : new();
        }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException)
        {
            return new();
        }
    }

    public void Save(string path)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, JsonSerializer.Serialize(this, Options));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Settings are a convenience; never crash on the way out.
        }
    }
}
