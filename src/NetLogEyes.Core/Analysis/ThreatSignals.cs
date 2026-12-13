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
    public const int Version = 4;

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
        // UNION SELECT, with optional comment/whitespace between, and a list
        // of columns after it ("union select committee" is a search).
        (SqlInjection, Rx(@"\bunion\b[\s/*!0-9(]+((all|distinct)\b[\s/*!0-9(]+)?select\b[\s/*!(]*([\d'""@*,-]|null\b|[\w.]+\s*[,(]|.*\bfrom\b)")),
        // Tautologies: or 1=1, and 1=1, ' or '1'='1, or 1>0.
        (SqlInjection, Rx(@"[\s'""()]\b(or|and)\b\s*['""(]*\s*\d+\s*['"")]*\s*(=|<|>|<>|!=|like)\s*['""(]*\s*\d+")),
        // Time-based: sleep(, benchmark(, pg_sleep(, waitfor delay, sysdate().
        (SqlInjection, Rx(@"\b(sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b|\bsysdate\s*\(\s*\)")),
        // Data-theft / error-based functions and metadata.
        (SqlInjection, Rx(@"\b(information_schema|@@version|xp_cmdshell|load_file\s*\(|into\s+(out|dump)file|extractvalue\s*\(|updatexml\s*\(|group_concat\s*\()")),
        // A quote (or its encoded form, already decoded) then a statement verb.
        (SqlInjection, Rx(@"['""]\s*;?\s*((drop|alter|create|truncate)[\s/*]+(table|database|user|schema|function|procedure|view|index|login)\b|insert\s+into\b|delete\s+from\b|update\s+\S+\s+set\b|select\s+([\d'""@*(]|[\w.]+\s*[,(]|.*\bfrom\b))")),

        // No quote (the value was a number), but the rest is commented out.
        (SqlInjection, Rx(@";\s*(drop|truncate)[\s/*]+table[\s/*]+\w+\s*(--|#|;)")),

        // ---- Cross-site scripting -----------------------------------------
        (Xss, Rx(@"<\s*script\b|<\s*/\s*script\s*>")),
        // After a space only a call counts: "JavaScript: Array.map" is a title.
        (Xss, Rx(@"javascript\s*:((?![\s+])\S*[(`/=\[.]|[\s+]+\S*[(`])")),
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
        // A value that is the password file, "/./" and all.
        (PathTraversal, PerParameter(@"(^|=)(/|\./)+etc(/|\./)+(passwd|shadow)\s*(\0|$)|(^|=)[a-z]:[\\/]+win(dows|nt)[\\/]+(win\.ini|system\.ini|system32\b)")),
        // PHP/stream wrappers used for file read and RCE. Not ftp://, which
        // a download link has too.
        (PathTraversal, Rx(@"\b(php|file|data|expect|zip|phar|glob)://")),
        // A null byte truncation after decoding.
        (PathTraversal, Rx("\u0000")),

        // ---- Command injection --------------------------------------------
        // These are tried on each parameter by itself (PerParameter): the
        // '&' between two parameters isn't a shell's, so "?page=2&id[]=7" is
        // an ordinary link.
        // A shell metacharacter, then a command that is nothing else.
        (CommandInjection, PerParameter(@"[;|&`]\s*\(?\s*(whoami|wget|curl|netcat|nslookup|uname|busybox|certutil|ipconfig|ifconfig|/(usr/)?s?bin/\w+)\b(?!\s*=)")),
        // A command that is also a word ("title|id|date", "dogs & cat food")
        // needs an argument such as a command takes...
        (CommandInjection, PerParameter(@"[;|&`]\s*\(?\s*" + WordCommand + @"(\s|\$\{?ifs\}?)+[-/.~$*""']")),
        // ...or no space before the separator, as a title would have
        // ("diet & type 2"): ip=192.0.2.1;ping x
        (CommandInjection, PerParameter(@"[^\s;|&][;|&`]+" + WordCommand + @"\s+\S|[;|&]\s*cmd\.exe\b")),
        // ...or to stand where a host or an empty value was: ip=192.0.2.1;id
        (CommandInjection, PerParameter(@"(=|\d\.\d+|['""])\s*[;|&`\r\n]+\s*(id|ls|dir)\s*([;|&#`<>]|$)")),
        // ...or to come later in a value that starts as a command: =;echo x | id
        (CommandInjection, PerParameter(@"=\s*[;|&`].*[;|&`]\s*(id|ls|dir)\s*([;|&#`<>]|$)")),
        // A command given to a web shell: ?cmd=whoami, ?cmd=cat /etc/passwd.
        // File managers have commands of their own, ?cmd=ls&target=..., so a
        // word needs an argument here too.
        (CommandInjection, PerParameter(@"^\??(cmd|command|exec|execute)(\[\])?=\s*((whoami|ipconfig|ifconfig|uname|systeminfo|tasklist|/(usr/)?s?bin/\w+)\b|(wget|curl|netcat|nslookup|busybox|certutil|" + WordCommand + @")\s+\S)")),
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

    private static readonly Regex Separator = new("(?<!&)&(?!&)", RegexOptions.CultureInvariant | RegexOptions.Compiled);

    // Shell commands that are also ordinary words or names.
    private const string WordCommand = "(cat|ls|id|nc|cmd|ping|rm|chmod|dir|echo|type|net|base64|bash|sh|zsh|powershell|pwsh)";

    private static Regex Rx(string pattern) =>
        new(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    // ExplicitCapture changes nothing for a yes-or-no test: it is the mark
    // that tells Detect to try the rule on one parameter at a time.
    private const RegexOptions OneParameter = RegexOptions.ExplicitCapture;
    private static Regex PerParameter(string pattern) =>
        new(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled | OneParameter);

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
        var whole = Decodings(value);
        // Split first, then decode: an encoded & belongs to its value, and
        // so does "&&", which separates commands and not parameters.
        var parts = value.Contains('&') ? Separator.Split(value).Where(p => p.Length > 0).SelectMany(Decodings).ToList() : whole;
        foreach (var (category, rule) in Rules)
            foreach (var c in rule.Options.HasFlag(OneParameter) ? parts : whole)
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
