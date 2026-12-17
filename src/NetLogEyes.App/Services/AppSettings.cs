using System.Text.Json;
using NetLogEyes.Core.Storage;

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

    /// <summary>Older settings files: People only (true) or Everyone. Read once into <see cref="StartGroup"/>.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public bool? PeopleOnly { get; set; }

    /// <summary>The visitors each run starts with: "All", "People" (the default) or "Bots".</summary>
    public string? Visitors { get; set; }

    [System.Text.Json.Serialization.JsonIgnore]
    public VisitorGroup StartGroup
    {
        get => Enum.TryParse<VisitorGroup>(Visitors, out var g) && Enum.IsDefined(g) ? g : VisitorGroup.People;
        set => Visitors = value.ToString();
    }

    public int RangeDays { get; set; } = 30;
    public string? Site { get; set; }

    /// <summary>
    /// Other sites shown with <see cref="Site"/>, ticked on the Sites screen
    /// (REQUIREMENTS 16.3), by name; null = Site alone.
    /// </summary>
    public List<string>? SitesAlso { get; set; }

    /// <summary>Raw log columns in display order (RawColumn names); null = the defaults (REQUIREMENTS 10.4).</summary>
    public List<string>? RawColumns { get; set; }

    /// <summary>
    /// Columns added to the defaults after a layout was saved, already put
    /// on the end of it once (RawColumns.AddedLater); hidden after that,
    /// they stay hidden.
    /// </summary>
    public List<string>? RawColumnsOffered { get; set; }

    /// <summary>Column widths set by the user in the other tables, by table (REQUIREMENTS 11.9).</summary>
    public Dictionary<string, List<double>>? TableColumns { get; set; }

    /// <summary>Raw log agent column shows the agent text as written instead of "Browser · OS" (10.6).</summary>
    public bool RawAgentText { get; set; }

    /// <summary>Show addresses with the last part masked, on every screen (REQUIREMENTS 11.8).</summary>
    public bool MaskIps { get; set; }

    /// <summary>New filters apply to the raw log only (else everywhere, the default; 8.7.2, 8.7.3).</summary>
    public bool NewFiltersRawLogOnly { get; set; }

    /// <summary>The active filter profile of each site, by site name (REQUIREMENTS 9.7).</summary>
    public Dictionary<string, string>? Profiles { get; set; }

    /// <summary>The raw log's recent queries, newest first (10.10.7; at most 20).</summary>
    public List<string>? RawQueryHistory { get; set; }

    /// <summary>When each IP Addresses entry was last opened, by address (14.11; kept here, not in the list file).</summary>
    public Dictionary<string, DateTime>? IpLastOpened { get; set; }

    /// <summary>IP Addresses entries with watch alerts turned off, by address (14.17.3; missing = on).</summary>
    public Dictionary<string, bool>? IpAlerts { get; set; }

    /// <summary>
    /// Watch alerts dismissed: by address, the entry's latest log line then.
    /// It alerts again only for lines after that (14.17; the New mark still
    /// follows IpLastOpened).
    /// </summary>
    public Dictionary<string, DateTime>? IpAlertsDismissed { get; set; }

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
            if (s.Visitors is null && s.PeopleOnly is { } people) s.StartGroup = people ? VisitorGroup.People : VisitorGroup.All;
            s.PeopleOnly = null;
            return s;
        }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException)
        {
            return new();
        }
    }

    // What the file holds now, so an unchanged setting isn't written again.
    private string? _saved;

    public void Save(string path) => SaveIfChanged(path);

    /// <summary>
    /// Writes the file when a setting changed since the last write (or the
    /// load). The app calls this about once a second, so a change is kept
    /// even if the app is killed (Peggy's bug 4). Written to a .tmp and
    /// moved into place: a crash mid-write can't leave half a file.
    /// Returns false when the write failed.
    /// </summary>
    public bool SaveIfChanged(string path)
    {
        var json = JsonSerializer.Serialize(this, Options);
        if (json == _saved) return true;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var tmp = path + ".tmp";
            File.WriteAllText(tmp, json);
            File.Move(tmp, path, overwrite: true);
            _saved = json;
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Settings are a convenience; never crash over them.
            return false;
        }
    }
}
