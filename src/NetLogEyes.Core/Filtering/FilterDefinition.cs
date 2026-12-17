using System.Text.Json.Serialization;

namespace NetLogEyes.Core.Filtering;

/// <summary>Which part of a request a filter looks at.</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum FilterField
{
    Ip,
    Page,
    Query,
    Referrer,
    ReferrerHost,
    ReferrerGroup,
    Status,
    Method,
    Agent,
    Browser,
    Os,
    Device,
    Label,
    /// <summary>
    /// A raw-log query (REQUIREMENTS 10.10); the value is the query text,
    /// see <see cref="RawQuery"/>. Unlike other fields, two Show-only
    /// queries narrow each other (AND): each is a whole condition already.
    /// </summary>
    RawQuery,
    /// <summary>The raw log's Type column (Page, Image...), guessed from the path's extension: see UriTypes.</summary>
    Type,
    /// <summary>The raw log's Threat column: an exploit attempt in the URL or query string (see ThreatSignals).</summary>
    Threat,
    /// <summary>The raw log's CVE column: the known vulnerabilities whose probe the request looks like (see CveMatcher).</summary>
    Cve,
    /// <summary>The worst severity of those CVEs.</summary>
    CveSeverity,
    /// <summary>The address's country (REQUIREMENTS 6.7): a two-letter code, "LAN", or empty.</summary>
    Country,
}

/// <summary>Show only matching requests, or hide them.</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum FilterAction
{
    ShowOnly,
    Hide,
}

/// <summary>How long a filter lasts (REQUIREMENTS 8.6).</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum FilterLifetime
{
    /// <summary>Never written to the file; gone when the app closes.</summary>
    Session,
    /// <summary>Saved; on every time the app starts.</summary>
    AlwaysOn,
    /// <summary>Saved; off every time the app starts.</summary>
    OnDemand,
}

/// <summary>Where a filter applies (REQUIREMENTS 8.7).</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum FilterScope
{
    Everywhere,
    RawLogOnly,
}

/// <summary>
/// One filter. The value is matched against the field:
/// <list type="bullet">
/// <item>Ip: an address, a prefix ("198.51.100.") or a CIDR range.</item>
/// <item>Page, Query, Referrer, Agent: exact text, or a pattern with '*'.</item>
/// <item>Status: a code ("404") or a class ("4xx").</item>
/// <item>Everything else: exact text, case-insensitive.</item>
/// </list>
/// </summary>
public sealed class FilterDefinition
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public FilterField Field { get; set; }
    public string Value { get; set; } = "";
    public FilterAction Action { get; set; }
    public FilterLifetime Lifetime { get; set; } = FilterLifetime.Session;
    public FilterScope Scope { get; set; } = FilterScope.Everywhere;
    public string? Label { get; set; }

    /// <summary>On or off right now. Not saved: it follows from the lifetime at start-up.</summary>
    [JsonIgnore]
    public bool Enabled { get; set; } = true;

    /// <summary>Same field and value (any case): the same filter, whatever its action or lifetime.</summary>
    public bool SameTarget(FilterDefinition other) =>
        Field == other.Field && string.Equals(Value, other.Value, StringComparison.OrdinalIgnoreCase);

    public FilterDefinition Clone() => (FilterDefinition)MemberwiseClone();

    public static string FieldName(FilterField f) => f switch
    {
        FilterField.Ip => "IP",
        FilterField.ReferrerHost => "Referrer site",
        FilterField.ReferrerGroup => "Source",
        FilterField.Os => "OS",
        FilterField.RawQuery => "Where",
        _ => f.ToString(),
    };

    public override string ToString() => Field == FilterField.RawQuery
        ? (Action == FilterAction.ShowOnly ? $"Where {Value}" : $"Not ({Value})")
        : $"{FieldName(Field)} {(Action == FilterAction.ShowOnly ? "=" : "≠")} {Value}";
}
