using System.Text.RegularExpressions;

namespace NetLogEyes.Core.Analysis;

/// <summary>
/// The raw log's Threat signal: a request whose URL or query string holds
/// something that looks like an actual exploit attempt, as opposed to the
/// ordinary scanning <see cref="RequestKinds.IsProbe"/> catches (asking for
/// /wp-admin on a site that has no WordPress is a probe, not an attack).
///
/// This is precision-first: it matches attack *syntax* in the decoded URL,
/// not keywords, so a blog post at /shell-scripting/ or a product page at
/// /union-jack-flags/ is never flagged. It would rather miss a stealthy
/// attempt than cry wolf on a real page. IIS logs hold no POST body, so this
/// sees only the path (cs-uri-stem) and the query string (cs-uri-query).
/// </summary>
public static class ThreatSignals
{
    public const string SqlInjection = "SQL injection";
    public const string Xss = "Cross-site scripting";
    public const string PathTraversal = "Path traversal";
    public const string CommandInjection = "Command injection";
    public const string CodeInjection = "Code injection";

    /// <summary>Every category, in the order Detect returns them when more than one matches.</summary>
    public static readonly IReadOnlyList<string> All = new[]
    {
        SqlInjection, Xss, PathTraversal, CommandInjection, CodeInjection,
    };

    /// <summary>
    /// Bump when the rules below change: LogStore then works the threat out
    /// again for every stored URL and query string. Tracked in meta
    /// "threat_rules".
    /// </summary>
    public const int Version = 2;

    /// <summary>What the column's heading and the query help say about it.</summary>
    public const string Explanation =
        "Threat: the URL or query string holds something that looks like an exploit attempt " +
        "(SQL injection, XSS, path traversal, command or code injection), not just scanning.";

    // Each rule is a high-confidence pattern. Anchored to attack syntax so
    // that normal words (select, union, system, admin) on their own never
    // match: they must appear in a shape only an attacker writes.
    private static readonly (string Category, Regex Rule)[] Rules =
    {
        // ---- SQL injection -------------------------------------------------
        // UNION SELECT, with optional comment/whitespace between.
        (SqlInjection, Rx(@"\bunion\b[\s/*!0-9]+\bselect\b")),
        // Tautologies: or 1=1, and 1=1, ' or '1'='1, or 1>0.
        (SqlInjection, Rx(@"[\s'""()]\b(or|and)\b\s*['""(]*\s*\d+\s*['"")]*\s*(=|<|>|<>|!=|like)\s*['""(]*\s*\d+")),
        // Time-based: sleep(, benchmark(, pg_sleep(, waitfor delay, sysdate().
        (SqlInjection, Rx(@"\b(sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b|\bsysdate\s*\(\s*\)")),
        // Data-theft / error-based functions and metadata.
        (SqlInjection, Rx(@"\b(information_schema|@@version|xp_cmdshell|load_file\s*\(|into\s+(out|dump)file|extractvalue\s*\(|updatexml\s*\(|group_concat\s*\()")),
        // A quote (or its encoded form, already decoded) then a statement verb.
        (SqlInjection, Rx(@"['""]\s*;?\s*(drop|insert|update|delete|select|alter|create|truncate)\s+\w")),

        // ---- Cross-site scripting -----------------------------------------
        (Xss, Rx(@"<\s*script\b|<\s*/\s*script\s*>")),
        (Xss, Rx(@"javascript\s*:")),
        // A tag that carries an inline event handler or a source URL. The
        // angle bracket keeps this off benign params that merely start "on..."
        // (a lone onload= in a query is not flagged, precision over recall).
        (Xss, Rx(@"<\s*(img|svg|iframe|body|details|video|audio|object|embed|input|marquee)\b[^>]*\b(on\w+|src|href|data)\s*=")),
        (Xss, Rx(@"document\s*\.\s*(cookie|location|write)|\.innerhtml\b|String\s*\.\s*fromCharCode")),

        // ---- Path traversal / local file include --------------------------
        // Two or more levels up (one ../ can be a legitimate relative link).
        (PathTraversal, Rx(@"(\.\.[\\/]){2,}")),
        // Traversal that reaches a known sensitive target, even one level.
        (PathTraversal, Rx(@"\.\.[\\/].*?(etc[\\/]passwd|etc[\\/]shadow|win\.ini|boot\.ini|windows[\\/]system32|proc[\\/]self|wp-config\.php|web\.config|\.htpasswd)")),
        // PHP/stream wrappers used for file read and RCE.
        (PathTraversal, Rx(@"\b(php|file|data|expect|zip|phar|glob|ftp)://|php://(filter|input)")),
        // A null byte truncation after decoding.
        (PathTraversal, Rx("\u0000")),

        // ---- Command injection --------------------------------------------
        // A shell metacharacter immediately followed by a known command. Not
        // a parameter with that name: "?page=2&id=7" is an ordinary link.
        (CommandInjection, Rx(@"[;|&`$]\s*\(?\s*(cat|ls|id|whoami|wget|curl|nc|netcat|bash|sh|zsh|cmd|powershell|pwsh|ping|nslookup|uname|rm|chmod|busybox|certutil)\b(?!\s*=)")),
        // A command given to a web shell: ?cmd=whoami.
        (CommandInjection, Rx(@"(^|[?&])(cmd|command|exec|execute)=\s*(cat|ls|id|whoami|wget|curl|nc|netcat|bash|sh|zsh|cmd|powershell|pwsh|ping|nslookup|uname|rm|chmod|busybox|certutil|ipconfig|ifconfig|dir|net|echo|type)(\s|&|;|\||$)")),
        // $(...) or `...` command substitution with content.
        (CommandInjection, Rx(@"\$\(\s*\w|`[^`]*\w[^`]*`")),
        // Windows living-off-the-land invocations.
        (CommandInjection, Rx(@"\bcmd(\.exe)?\s*/c\b|\bpowershell\b.*\b-(e|enc|encodedcommand)\b|\bcertutil\b.*-urlcache")),

        // ---- Code injection / RCE -----------------------------------------
        // Log4Shell and JNDI lookups.
        (CodeInjection, Rx(@"\$\{\s*jndi\s*:|\b(ldap|ldaps|rmi|dns|iiop)://.*\}")),
        // Log4j nested lookups: ${env:...}, ${lower:...}, ${::-j}.
        (CodeInjection, Rx(@"\$\{[^}]*\$\{|\$\{(env|sys|lower|upper|date|java|main):")),
        // PHP code-exec functions.
        (CodeInjection, Rx(@"\b(eval|assert|system|passthru|shell_exec|proc_open|popen|base64_decode|call_user_func(_array)?|create_function)\s*\(")),
        // PHP serialized object (insecure deserialization).
        (CodeInjection, Rx(@"\bO:\d+:""[^""]+"":\d+:\{")),
        // Server-side template injection probes.
        (CodeInjection, Rx(@"\{\{\s*\d+\s*[*+]\s*\d+\s*\}\}|#\{\s*\d+\s*[*+]\s*\d+\s*\}|\$\{\s*\d+\s*[*+]\s*\d+\s*\}")),
    };

    private static Regex Rx(string pattern) =>
        new(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <summary>
    /// The threat category of a single logged value (a URL path or a query
    /// string), or null if it looks benign. Percent-encoding and "+"-as-space
    /// are decoded first (twice, to defeat double-encoding) and every decoded
    /// form is tested, so an encoded payload is caught. Returns the first
    /// category in <see cref="All"/> order when several match.
    /// </summary>
    public static string? Detect(string? value)
    {
        if (string.IsNullOrEmpty(value)) return null;
        var candidates = Decodings(value);
        foreach (var (category, rule) in Rules)
            foreach (var c in candidates)
                if (rule.IsMatch(c))
                    return category;
        return null;
    }

    /// <summary>
    /// The threat of a request from its path and query string together: the
    /// path's category, or the query's if the path is clean.
    /// </summary>
    public static string? Of(string? uriStem, string? query) =>
        Detect(uriStem) ?? Detect(query);

    // The raw value plus its decoded forms. Kept small and de-duplicated.
    private static List<string> Decodings(string value)
    {
        var seen = new List<string>(4) { value };
        void AddDecode(string s)
        {
            string plus = s.Replace('+', ' ');
            foreach (var v in new[] { s, plus })
            {
                string d;
                try { d = Uri.UnescapeDataString(v); }
                catch { continue; }
                if (!seen.Contains(d)) seen.Add(d);
            }
        }
        AddDecode(value);
        // Second pass defeats double-encoding (%252e -> %2e -> .).
        int firstRound = seen.Count;
        for (int i = 1; i < firstRound; i++) AddDecode(seen[i]);
        return seen;
    }
}
