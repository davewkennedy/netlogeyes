namespace NetLogEyes.Core.Analysis;

/// <summary>Classifies URLs and referrers.</summary>
public static class RequestKinds
{
    private static readonly HashSet<string> AssetExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".ico",
        ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".mp3", ".wav", ".ogg",
        ".wasm", ".pdf", ".zip", ".json", ".xml", ".txt", ".webmanifest",
    };

    // Paths that only an attacker or scanner asks for on a site that doesn't
    // run that software. They are matched as whole path segments, never as
    // parts of words: a blog post called /blog/shell-scripting/ or
    // /backup-guide/ is read by people, and must stay a page view.

    // Names that are a probe wherever they appear in the path.
    private static readonly HashSet<string> ProbeSegments = new(StringComparer.Ordinal)
    {
        "wp-login.php", "wp-admin", "wp-content", "wp-includes", "wp-config.php", "xmlrpc.php",
        ".env", ".git", ".aws", ".ssh", ".vscode", ".ds_store", ".htaccess", "web.config",
        "phpmyadmin", "cgi-bin", "admin.php", "config.php", "setup.php", "shell.php", "phpinfo.php",
        "eval-stdin.php", "boaform", "server-status", "hnap1", "autodiscover.xml",
    };

    // Plain words that are only a probe at the top of the site: /console/
    // is a Jenkins or Rails probe, /blog/console/ is somebody's post.
    private static readonly HashSet<string> ProbeFirstSegments = new(StringComparer.Ordinal)
    {
        "console", "shell", "backup", "wordpress", "solr", "owa", "actuator", "autodiscover", "pma",
    };

    // Two segments in a row.
    private static readonly (string, string)[] ProbePairs =
    {
        ("vendor", "phpunit"), ("manager", "html"), ("etc", "passwd"),
    };

    // Variants: /.env.local, /phpMyAdmin4.8/, /backup.zip, /dump.sql.
    private static readonly System.Text.RegularExpressions.Regex ProbePattern = new(
        @"^(\.env\..+|wp-config\.php.+|phpmyadmin[\d.]+|backup\..+|.+\.sql)$",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>True for CSS, scripts, images, fonts and other non-page files.</summary>
    public static bool IsAsset(string uriStem)
    {
        var ext = Path.GetExtension(uriStem);
        return ext.Length > 0 && AssetExtensions.Contains(ext);
    }

    /// <summary>True if the URL is one scanners probe for.</summary>
    public static bool IsProbe(string uriStem)
    {
        var segments = uriStem.ToLowerInvariant().Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length > 0 && ProbeFirstSegments.Contains(segments[0])) return true;
        for (int i = 0; i < segments.Length; i++)
        {
            var s = segments[i];
            if (ProbeSegments.Contains(s) || ProbePattern.IsMatch(s)) return true;
            if (i + 1 < segments.Length && ProbePairs.Contains((s, segments[i + 1]))) return true;
        }
        return false;
    }

    /// <summary>
    /// A page view: a successful GET for something that isn't an asset, an
    /// API call, a probe or robots.txt.
    /// </summary>
    public static bool IsPageView(string method, string uriStem, int status) =>
        method == "GET" && status < 400 && IsPageUri(uriStem);

    /// <summary>
    /// The URL part of <see cref="IsPageView"/>. LogStore.Recheck applies it
    /// per distinct URL and adds the method and status test in SQL
    /// (method = 'GET' AND status &lt; 400), so keep the two in step.
    /// </summary>
    internal static bool IsPageUri(string uriStem) =>
        !IsAsset(uriStem) && !IsProbe(uriStem)
        && !uriStem.StartsWith("/api/", StringComparison.OrdinalIgnoreCase)
        && !uriStem.Equals("/robots.txt", StringComparison.OrdinalIgnoreCase);

    /// <summary>The host part of a referrer URL, lower case, without "www.".</summary>
    public static string? ReferrerHost(string? referrer)
    {
        if (string.IsNullOrEmpty(referrer)) return null;
        if (!Uri.TryCreate(referrer, UriKind.Absolute, out var uri)) return null;
        var h = uri.Host.ToLowerInvariant();
        return h.StartsWith("www.") ? h[4..] : h;
    }

    /// <summary>A friendly group for a referrer host.</summary>
    public static string ReferrerCategory(string? host)
    {
        if (host is null) return "Direct / none";
        // Checked first: gemini.google.com is an assistant, not a search.
        if (Has(host, "chatgpt.com", "chat.openai.com", "claude.ai", "perplexity.ai", "gemini.google.com",
                "copilot.microsoft.com"))
            return "AI assistants";
        if (Has(host, "google.", "bing.com", "duckduckgo.com", "search.yahoo.", "yahoo.com", "baidu.com",
                "yandex.", "ecosia.org", "search.brave.com", "startpage.com", "qwant.com", "kagi.com"))
            return "Search engines";
        if (Has(host, "linkedin.com", "lnkd.in")) return "LinkedIn";
        if (Has(host, "github.com", "github.io")) return "GitHub";
        if (Has(host, "facebook.com", "fb.com", "instagram.com", "t.co", "twitter.com", "x.com",
                "reddit.com", "news.ycombinator.com", "mastodon", "bsky.app", "threads.net", "youtube.com"))
            return "Social sites";
        return "Other sites";
    }

    private static bool Has(string host, params string[] needles)
    {
        foreach (var n in needles)
        {
            // "google." matches google.com, google.co.uk, news.google.de.
            if (n.EndsWith('.'))
            {
                if (host.StartsWith(n) || host.Contains("." + n)) return true;
            }
            // "mastodon" matches any host with that word as a label.
            else if (!n.Contains('.'))
            {
                if (host.Split('.').Contains(n)) return true;
            }
            // "t.co" matches t.co and sub.t.co, never microsoft.com.
            else if (host == n || host.EndsWith("." + n)) return true;
        }
        return false;
    }
}
