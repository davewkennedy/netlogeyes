namespace NetLogEyes.Core.Analysis;

/// <summary>
/// Shares the text of lines loaded together (Load more, REQUIREMENTS 10.15):
/// an agent, a page or an address read for many lines is read once and kept
/// once. Half a million lines hold a few thousand distinct agents and pages;
/// without this, each line would keep copies of its own. Pass the same pool
/// to each <see cref="RawLog.RowsByIds"/> call of one block of lines, and a
/// new one for a new block. Not thread-safe: one caller at a time, like the
/// store.
/// </summary>
public sealed class RowPool
{
    // By the id in the dictionary table the text comes from.
    internal readonly Dictionary<long, (string Text, string? Country)> Ips = new();
    internal readonly Dictionary<long, (string Text, string? Type, string? Threat)> Uris = new();
    internal readonly Dictionary<long, (string Text, string Browser, string Version, string Os, string Device)> Agents = new();
    internal readonly Dictionary<long, (string? Text, string? Threat)> Queries = new();
    internal readonly Dictionary<long, string?> Referrers = new();
    internal readonly Dictionary<long, string?> Reasons = new();

    // Short text without an id of its own (method, site, a CVE list): by value.
    private readonly Dictionary<string, string> _texts = new(StringComparer.Ordinal);
    private readonly Dictionary<string, IReadOnlyDictionary<string, string>?> _extras = new(StringComparer.Ordinal);
    private const int MaxKept = 100_000;

    /// <summary>The one copy of this text kept so far (this one, the first time).</summary>
    internal string Text(string s)
    {
        if (_texts.TryGetValue(s, out var kept)) return kept;
        if (_texts.Count < MaxKept) _texts[s] = s;
        return s;
    }

    /// <summary>A line's fields outside the standard set: lines with the same ones share them.</summary>
    internal IReadOnlyDictionary<string, string>? Extra(string? json)
    {
        if (json is null) return null;
        if (_extras.TryGetValue(json, out var kept)) return kept;
        var extra = RawLog.ExtraFrom(json);
        if (_extras.Count < MaxKept) _extras[json] = extra;
        return extra;
    }
}
