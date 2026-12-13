using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using NetLogEyes.Core.Analysis;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace NetLogEyes.Core.Signatures;

/// <summary>What a distilling run read and kept.</summary>
public sealed record DistillCounts(int CveTemplates, int Unreadable, int Kept, int Signatures);

/// <summary>
/// Turns the Nuclei templates (github.com/projectdiscovery/nuclei-templates,
/// MIT) into the few thousand signatures that can be matched from a log:
/// the CVE templates' method, path and query string. What the templates
/// check in the server's answer can't be seen in a log, so a request that
/// ordinary traffic makes too is left out (REQUIREMENTS 10.13.3).
/// Nothing in the templates is run or unpacked to disk.
/// </summary>
public static class NucleiDistiller
{
    private const int MaxEntries = 100_000, MaxTemplateBytes = 1_000_000;
    // The same request in more CVEs than this is a step they share (a
    // login, an upload check), not the probe for one of them.
    private const int MaxCvesPerRequest = 4;

    /// <param name="zip">The repository as GitHub's zip: seekable, and read in memory.</param>
    public static (IReadOnlyList<CveSignature> Signatures, DistillCounts Counts) Distill(Stream zip, CancellationToken ct = default)
    {
        using var archive = new ZipArchive(zip, ZipArchiveMode.Read, leaveOpen: true);
        if (archive.Entries.Count > MaxEntries) throw new InvalidDataException("The download holds more files than expected.");
        var all = new List<CveSignature>();
        int templates = 0, unreadable = 0;
        foreach (var entry in archive.Entries)
        {
            ct.ThrowIfCancellationRequested();
            if (!entry.FullName.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase)
                || !entry.FullName.Contains("/http/", StringComparison.Ordinal) || entry.Length > MaxTemplateBytes) continue;
            var text = ReadCapped(entry);
            if (text is null || !text.Contains("cve-id:", StringComparison.Ordinal)) continue;
            try
            {
                var found = FromTemplate(text);
                if (found is null) continue; // an empty cve-id
                templates++;
                all.AddRange(found);
            }
            catch (YamlException) { templates++; unreadable++; }
        }

        var kept = all.GroupBy(s => (s.Method, s.Path, s.Query))
            .Where(g => g.SelectMany(s => s.Cves).Distinct().Count() <= MaxCvesPerRequest)
            .SelectMany(g => g.DistinctBy(s => s.TemplateId))
            .OrderBy(s => s.TemplateId, StringComparer.Ordinal).ThenBy(s => s.Path, StringComparer.Ordinal)
            .ThenBy(s => s.Query, StringComparer.Ordinal).ThenBy(s => s.Method, StringComparer.Ordinal).ToList();
        return (kept, new DistillCounts(templates, unreadable, kept.Select(s => s.TemplateId).Distinct().Count(), kept.Count));
    }

    // The length in a zip's listing is only a claim, so the read is capped too.
    private static string? ReadCapped(ZipArchiveEntry entry)
    {
        using var s = entry.Open();
        using var m = new MemoryStream();
        var buffer = new byte[16 * 1024];
        int n;
        while ((n = s.Read(buffer)) > 0)
        {
            if (m.Length + n > MaxTemplateBytes) return null;
            m.Write(buffer, 0, n);
        }
        return Encoding.UTF8.GetString(m.GetBuffer(), 0, (int)m.Length);
    }

    /// <summary>The signatures of one template; null if it names no CVE.</summary>
    internal static List<CveSignature>? FromTemplate(string yaml)
    {
        var stream = new YamlStream();
        stream.Load(new StringReader(yaml));
        if (stream.Documents.Count == 0 || stream.Documents[0].RootNode is not YamlMappingNode root) return null;
        if (Get(root, "info") is not YamlMappingNode info || Get(info, "classification") is not YamlMappingNode cls) return null;
        var cves = Texts(Get(cls, "cve-id")).SelectMany(t => t.Split(',')).Select(t => t.Trim().ToUpperInvariant())
            .Where(t => Regex.IsMatch(t, @"^CVE-\d{4}-\d{4,9}$")).Distinct().ToArray();
        if (cves.Length == 0) return null;

        var id = Text(Get(root, "id")) ?? "";
        var name = (Text(Get(info, "name")) ?? id).Trim();
        if (name.Length > 160) name = name[..160];
        var severity = CveMatcher.Severities[CveMatcher.Rank(Text(Get(info, "severity")) ?? "")];
        var constants = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        AddValues(constants, Get(root, "variables"));

        var result = new List<CveSignature>();
        foreach (var item in (Get(root, "http") ?? Get(root, "requests")) as YamlSequenceNode ?? new YamlSequenceNode())
        {
            if (item is not YamlMappingNode request) continue;
            var values = new Dictionary<string, List<string>>(constants, StringComparer.Ordinal);
            AddValues(values, Get(request, "payloads"));
            bool prelude = IsPrelude(request);
            var targets = new List<(string Method, string Target)>();
            var method = (Text(Get(request, "method")) ?? "GET").Trim().ToUpperInvariant();
            foreach (var p in Texts(Get(request, "path"))) targets.Add((method, p));
            foreach (var r in Texts(Get(request, "raw")))
                if (RequestLine(r) is { } line) targets.Add(line);
            foreach (var (m, t) in targets)
                foreach (var target in Expand(t, values))
                    if (Signature(m, target, prelude) is { } s)
                        result.Add(new CveSignature(id, name, severity, cves, s.Method, s.Path, s.Query));
        }
        return result.DistinctBy(s => (s.Method, s.Path, s.Query)).ToList();
    }

    // ---------- reading the request ----------

    // The first line that is one: "@timeout: 20s" can come before it.
    private static (string Method, string Target)? RequestLine(string raw)
    {
        foreach (var line in raw.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).Take(5))
        {
            if (line[0] == '@') continue;
            var m = Regex.Match(line, @"^([A-Z]{3,10})\s+(\S.*?)(?:\s+HTTP/[\d.]+)?$");
            return m.Success ? (m.Groups[1].Value, m.Groups[2].Value) : null;
        }
        return null;
    }

    // A step whose result is only used by the template itself: usually
    // "is this product here?".
    private static bool IsPrelude(YamlMappingNode request) =>
        Get(request, "matchers") is YamlSequenceNode { Children.Count: > 0 } matchers
        && matchers.All(m => m is YamlMappingNode x && Text(Get(x, "internal")) == "true");

    private static readonly Regex Placeholder = new(@"\{\{(.*?)\}\}", RegexOptions.CultureInvariant);

    // Placeholders with values written in the template become those values;
    // the rest (random text, tokens from earlier answers) become '*'.
    private static IEnumerable<string> Expand(string target, Dictionary<string, List<string>> values)
    {
        target = Regex.Replace(target.Trim(), @"^(\{\{(BaseURL|RootURL)\}\}|https?://\{\{Host(name)?\}\})", "");
        var lists = Placeholder.Matches(target).Select(m => m.Groups[1].Value.Trim()).Distinct()
            .Where(values.ContainsKey).ToList();
        var made = new List<string> { target };
        foreach (var name in lists)
        {
            if (made.Count * values[name].Count > 60) continue;
            made = made.SelectMany(t => values[name].Select(v =>
                Regex.Replace(t, @"\{\{\s*" + Regex.Escape(name) + @"\s*\}\}", v.Replace("$", "$$")))).ToList();
        }
        return made.Select(t => Regex.Replace(Placeholder.Replace(t, "*"), @"\*{2,}", "*"));
    }

    private static void AddValues(Dictionary<string, List<string>> into, YamlNode? node)
    {
        if (node is not YamlMappingNode map) return;
        foreach (var (key, value) in map.Children)
        {
            // A list, or one value. Values built from others stay unknown.
            var list = Texts(value).Select(v => v.Trim()).ToList();
            if (Text(key) is { } name && list.Count > 0 && list.All(v => v.Length is > 0 and < 300 && !v.Contains("{{")))
                into[name] = list;
        }
    }

    // ---------- which requests are telling ----------

    internal static (string Method, string Path, string? Query)? Signature(string method, string target, bool prelude)
    {
        if (target.Length is 0 or > 600 || target[0] != '/') return null;
        // Part of a placeholder left over: one inside another, or misspelt.
        if (target.Any(char.IsControl) || target.Contains("{{") || target.Contains("}}")) return null;
        int q = target.IndexOf('?');
        var path = (q < 0 ? target : target[..q]).ToLowerInvariant();
        var query = q < 0 ? null : target[(q + 1)..].ToLowerInvariant();
        // A query that is all placeholder says nothing.
        if (query is not null && query.Trim('*', '&', '=').Length == 0) query = null;

        // An attack in the URL itself: telling whatever the page is.
        var plain = CveMatcher.Normalize(path);
        bool payload = ThreatSignals.Of(target[..path.Length], query) is not null || plain.Contains("/../");
        if (payload) return Letters(plain) + Letters(query ?? "") >= 10 ? ("", path, query) : null;

        if (prelude && method is "GET" or "HEAD") return null;
        if (!Telling(plain, query, method)) return null;
        // The address alone is telling, so any method is; a POST may be to
        // a page that is ordinary to look at.
        return (method is "GET" or "HEAD" ? "" : method, path, query);
    }

    private static int Letters(string s) => s.Count(char.IsLetterOrDigit);

    // Pages every site, or every WordPress site, gets asked for. WordPress
    // plugins' own pages, ajax actions and REST calls are how those plugins
    // work, so without an attack in the URL they say nothing.
    private static readonly Regex Common = new(
        @"^/(wp-login\.php|xmlrpc\.php|wp-cron\.php|wp-comments-post\.php|wp-admin(/.*)?|wp-json(/.*)?|wp-content/uploads/.*"
        + @"|administrator(/index\.php)?/?|user/(login|register)|users/(sign_in|login)|api/(v\d+/)?(login|auth|users?|version|status|health)/?)$",
        RegexOptions.CultureInvariant);

    // Last parts of a path that are ordinary on many products.
    private static readonly Regex CommonEnd = new(
        @"^(index|default|home|main|login|logon|signin|sign_in|logout|register|signup|auth|authenticate|session|sessions|token|dashboard|admin"
        + @"|readme|changelog|license|version|status|info|about|help|search|upload|uploads|download|user|users|account|profile|settings"
        + @"|config|api|graphql|favicon|robots|sitemap|security|health|ping|test)(\.[a-z0-9]{1,5})?$",
        RegexOptions.CultureInvariant);

    private static bool Telling(string path, string? query, string method)
    {
        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        // Named parts: those with enough text of their own.
        int named = parts.Count(p => Letters(p) >= 3);
        if (named == 0) return false;
        // What pages load by themselves (and so any visitor asks for).
        if (UriTypes.Of(path) is UriTypes.Image or UriTypes.Style or UriTypes.Script or UriTypes.Font or UriTypes.Media) return false;

        // A query that names the weak spot: admin-ajax.php?action=some_plugin_call.
        bool tellingQuery = query is not null && query.Split('&').Any(p =>
        {
            int eq = p.IndexOf('=');
            var value = eq < 0 ? "" : p[(eq + 1)..];
            return Letters(value.Replace("*", "")) >= 8 && !Regex.IsMatch(value, @"^\d+$");
        });
        if (Common.IsMatch(path)) return false;
        if (tellingQuery) return true;
        var last = parts[^1];
        // "*.php": any file of the folder, so the rest has to be named.
        var name = Regex.Replace(last, @"\.[a-z0-9]{1,6}$", "");
        if (name.Contains('*') && Letters(name) < 4 || Letters(last) < 3) return false;
        if (CommonEnd.IsMatch(last) || last.Contains("sitemap")) return false;
        bool file = Regex.IsMatch(last, @"\.[a-z0-9]{2,6}$");
        return named >= 3 || named >= 2 && (file || method is not "GET") || file && Letters(last) >= 12;
    }

    // ---------- YAML ----------

    private static YamlNode? Get(YamlMappingNode map, string key) =>
        map.Children.TryGetValue(new YamlScalarNode(key), out var v) ? v : null;

    private static string? Text(YamlNode? n) => (n as YamlScalarNode)?.Value;

    private static IEnumerable<string> Texts(YamlNode? n) => n switch
    {
        YamlScalarNode { Value: { } v } => new[] { v },
        YamlSequenceNode s => s.OfType<YamlScalarNode>().Select(x => x.Value).OfType<string>(),
        _ => Array.Empty<string>(),
    };
}
