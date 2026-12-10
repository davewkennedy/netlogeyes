using System.Text.Json;

namespace NetLogEyes.App.Services;

/// <summary>Display settings that persist between runs (REQUIREMENTS 11).</summary>
public sealed class AppSettings
{
    /// <summary>"Dark" (the default, 11.2), "Light" or "System" (Match Windows).</summary>
    public string Theme { get; set; } = "Dark";

    /// <summary>Older settings files: true meant UTC. Read once into <see cref="TimeZone"/>.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public bool? UseUtc { get; set; }

    /// <summary>"Local" (the default, 11.5), "UTC", or a zone id (IANA where possible).</summary>
    public string? TimeZone { get; set; }

    /// <summary>The scope each run starts with: People only (true) or Everyone.</summary>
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
            var s = File.Exists(path)
                ? JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path), Options) ?? new()
                : new();
            if (s.TimeZone is null && s.UseUtc is { } utc) s.TimeZone = utc ? Zones.Utc : Zones.Local;
            s.UseUtc = null;
            return s;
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
