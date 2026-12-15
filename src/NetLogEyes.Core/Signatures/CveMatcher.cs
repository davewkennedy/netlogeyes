using System.Text.RegularExpressions;

namespace NetLogEyes.Core.Signatures;

/// <summary>
/// Finds the CVEs whose published probe a request looks like, from its
/// method, path and query string (REQUIREMENTS 10.13). A match says what was
/// tried, never that it worked: logs don't hold what the server sent back.
/// </summary>
public sealed class CveMatcher
{
    /// <summary>What the column's heading, the detail and the query help say about it.</summary>
    public const string Explanation =
        "CVE: the request looks like the published probe for this known vulnerability " +
        "(signatures from the Nuclei templates). It shows what someone tried, not that it worked " +
        "or that you run the software.";

    /// <summary>Severities, worst first, as the templates name them.</summary>
    public static readonly IReadOnlyList<string> Severities = new[] { "Critical", "High", "Medium", "Low", "Info", "Unknown" };

    private readonly Dictionary<string, List<Entry>> _exact = new(StringComparer.Ordinal);
    private readonly List<Entry> _wild = new();

    internal sealed record Entry(CveSignature Signature, string Path, string Anchor, (string Name, string Value)[]? Query);

    public CveMatcher(IReadOnlyList<CveSignature> signatures, string stamp)
    {
        Signatures = signatures;
        Stamp = stamp;
        foreach (var s in signatures)
        {
            var path = Normalize(s.Path);
            // The longest piece without a '*': a quick test that rules out
            // nearly every path before the pattern itself is tried.
            var anchor = path.Split('*').MaxBy(x => x.Length)!;
            var e = new Entry(s, path, anchor, s.Query is null ? null : Params(s.Query));
            if (path.Contains('*')) { _wild.Add(e); continue; }
            if (!_exact.TryGetValue(path, out var list)) _exact[path] = list = new List<Entry>();
            list.Add(e);
        }
    }

    public IReadOnlyList<CveSignature> Signatures { get; }

    /// <summary>Names this set of signatures: the store matches its lines again when it changes.</summary>
    public string Stamp { get; }

    /// <summary>The signatures for one path, before the method and query are looked at. Null = none.</summary>
    internal Candidates? For(string path)
    {
        var p = Normalize(path);
        List<Entry>? found = _exact.TryGetValue(p, out var exact) ? new(exact) : null;
        foreach (var e in _wild)
            if (p.Contains(e.Anchor, StringComparison.Ordinal) && Like(p, e.Path)) (found ??= new()).Add(e);
        return found is null ? null : new Candidates(found);
    }

    /// <summary>Every signature the request matches, worst first, then newest CVE first.</summary>
    public IReadOnlyList<CveSignature> Match(string method, string path, string? query) =>
        For(path)?.Match(method, query) ?? Array.Empty<CveSignature>();

    internal sealed class Candidates
    {
        private readonly List<Entry> _entries;
        public Candidates(List<Entry> entries) => _entries = entries;

        public IReadOnlyList<CveSignature> Match(string method, string? query)
        {
            List<CveSignature>? found = null;
            (string Name, string Value)[]? asked = null;
            foreach (var e in _entries)
            {
                if (e.Signature.Method.Length > 0 && !e.Signature.Method.Equals(method, StringComparison.OrdinalIgnoreCase)) continue;
                if (e.Query is { } want)
                {
                    asked ??= Params(query ?? "");
                    if (!want.All(w => asked.Any(a => Like(a.Name, w.Name) && Like(a.Value, w.Value)))) continue;
                }
                (found ??= new()).Add(e.Signature);
            }
            return found is null ? Array.Empty<CveSignature>()
                : found.OrderBy(s => Rank(s.Severity)).ThenByDescending(s => CveOrder(s.Cves.FirstOrDefault() ?? ""))
                    .ThenBy(s => s.TemplateId, StringComparer.Ordinal).ToList();
        }
    }

    /// <summary>The CVEs of some matches as one cell: "CVE-2021-41773, CVE-2021-42013".</summary>
    public static string CveText(IEnumerable<CveSignature> matches) =>
        string.Join(", ", matches.SelectMany(m => m.Cves).Distinct(StringComparer.OrdinalIgnoreCase));

    /// <summary>The worst severity among some matches; empty for none.</summary>
    public static string WorstSeverity(IEnumerable<CveSignature> matches) =>
        matches.Select(m => Rank(m.Severity)).DefaultIfEmpty(-1).Min() is var r and >= 0 ? Severities[r] : "";

    internal static int Rank(string severity)
    {
        for (int i = 0; i < Severities.Count; i++)
            if (Severities[i].Equals(severity, StringComparison.OrdinalIgnoreCase)) return i;
        return Severities.Count - 1;
    }

    // "CVE-2021-41773" as a number that sorts by year, then number.
    private static long CveOrder(string cve)
    {
        var m = Regex.Match(cve, @"^CVE-(\d{4})-(\d{1,9})$", RegexOptions.IgnoreCase);
        return m.Success ? long.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) * 1_000_000_000
            + long.Parse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture) : 0;
    }

    /// <summary>
    /// Lower case, with percent-encoding undone twice (scanners double it up
    /// to get past filters). Signatures and requests go through the same.
    /// </summary>
    internal static string Normalize(string s)
    {
        for (int i = 0; i < 2 && s.Contains('%'); i++)
        {
            var d = Uri.UnescapeDataString(s);
            if (d == s) break;
            s = d;
        }
        // A space is '+' in a query string, and IIS writes one as '+' in a
        // path too, so the two count as the same.
        return s.Replace('+', ' ').ToLowerInvariant();
    }

    // Split first, then decode: an encoded & or = belongs to its value.
    private static (string Name, string Value)[] Params(string query) =>
        query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries).Select(p =>
        {
            int eq = p.IndexOf('=');
            return eq < 0 ? (Normalize(p), "") : (Normalize(p[..eq]), Normalize(p[(eq + 1)..]));
        }).ToArray();

    /// <summary>'*' = any text. Linear in practice: one backtrack point.</summary>
    internal static bool Like(string text, string pattern)
    {
        int t = 0, p = 0, star = -1, mark = 0;
        while (t < text.Length)
        {
            if (p < pattern.Length && pattern[p] == '*') { star = p++; mark = t; }
            else if (p < pattern.Length && pattern[p] == text[t]) { p++; t++; }
            else if (star >= 0) { p = star + 1; t = ++mark; }
            else return false;
        }
        while (p < pattern.Length && pattern[p] == '*') p++;
        return p == pattern.Length;
    }
}
