namespace NetLogEyes.Core.Analysis;

/// <summary>
/// Trap paths (REQUIREMENTS 7.7): decoy paths a site owner lists as
/// Disallow in robots.txt that exist nowhere and are linked nowhere. A
/// visitor that asks for one, or anything below it, has read robots.txt
/// and gone looking: Likely bot (not Known: a curious person may do it).
/// </summary>
public static class TrapPaths
{
    /// <summary>
    /// The trap path a line stands for, or null if the line is blank or a
    /// comment. Accepts what a robots.txt line looks like, so a user can
    /// paste "Disallow: /example-trap/" or "/example-trap/*" as well as
    /// "example-trap". Call <see cref="Problem"/> first for a reason why a
    /// line can't be used; this throws ArgumentException for one.
    /// </summary>
    public static string? Normalize(string line)
    {
        var (path, problem) = Parse(line);
        if (problem is not null) throw new ArgumentException(problem, nameof(line));
        return path;
    }

    /// <summary>Why a line can't be a trap path, or null if it can (or is blank).</summary>
    public static string? Problem(string line) => Parse(line).Problem;

    private static (string? Path, string? Problem) Parse(string line)
    {
        var s = line.Trim();
        if (s.Length == 0 || s.StartsWith('#')) return (null, null);
        if (s.StartsWith("Disallow:", StringComparison.OrdinalIgnoreCase)) s = s["Disallow:".Length..].Trim();
        // robots.txt patterns: a trailing * or $ adds nothing to a prefix.
        s = s.TrimEnd('*', '$');
        if (s.Length == 0 || s.Trim('/').Length == 0)
            return (null, "A trap path can't be the whole site (\"/\")");
        if (s.Contains("://", StringComparison.Ordinal))
            return (null, "A trap path is a path such as /example-trap/, not a whole address");
        if (s.IndexOfAny(new[] { '*', '$', '?', '#', ' ', '\t' }) >= 0)
            return (null, "A trap path is a plain path such as /example-trap/: no *, $, ?, # or spaces");
        if (!s.StartsWith('/')) s = "/" + s;
        while (s.Contains("//", StringComparison.Ordinal)) s = s.Replace("//", "/", StringComparison.Ordinal);
        return (s, null);
    }

    /// <summary>
    /// The trap a request's path falls under, or null. Case-insensitive, on
    /// whole segments: "/example-trap/" matches /example-trap, /example-trap/
    /// and /Example-Trap/db.zip, but not /example-trap-2/. Repeated slashes
    /// in the request ("//example-trap") count as one.
    /// </summary>
    public static string? Match(string uriStem, IReadOnlyList<string> traps)
    {
        if (traps.Count == 0) return null;
        var uri = uriStem.Contains("//", StringComparison.Ordinal) ? Collapse(uriStem) : uriStem;
        foreach (var trap in traps)
        {
            var core = trap.AsSpan().TrimEnd('/');
            if (core.Length == 0) continue;
            if (!uri.AsSpan().StartsWith(core, StringComparison.OrdinalIgnoreCase)) continue;
            if (uri.Length == core.Length || uri[core.Length] == '/') return trap;
        }
        return null;
    }

    private static string Collapse(string s)
    {
        var sb = new System.Text.StringBuilder(s.Length);
        foreach (var c in s)
            if (c != '/' || sb.Length == 0 || sb[^1] != '/') sb.Append(c);
        return sb.ToString();
    }

    /// <summary>The label reason for a visitor caught by a trap.</summary>
    public static string Reason(string trap) => $"Requested a trap path ({trap})";
}
