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
    // run that software.
    private static readonly string[] ProbeFragments =
    {
        "wp-login", "wp-admin", "wp-content", "wp-includes", "xmlrpc.php", "/.env", "/.git", "/.aws",
        "/.ssh", "phpmyadmin", "/pma", "/cgi-bin", "/vendor/phpunit", "/admin.php", "/config.php",
        "/setup.php", "/shell", "/boaform", "/actuator", "/solr", "/owa/", "/autodiscover",
        "/.ds_store", "/server-status", "/.vscode", "/console", "/hnap1", "/manager/html",
        "eval-stdin", "/wordpress", "/backup", ".sql", "/.htaccess", "/web.config", "/etc/passwd",
    };

    /// <summary>True for CSS, scripts, images, fonts and other non-page files.</summary>
    public static bool IsAsset(string uriStem)
    {
        var ext = Path.GetExtension(uriStem);
        return ext.Length > 0 && AssetExtensions.Contains(ext);
    }

    /// <summary>True if the URL is one scanners probe for.</summary>
    public static bool IsProbe(string uriStem)
    {
        var u = uriStem.ToLowerInvariant();
        foreach (var f in ProbeFragments)
            if (u.Contains(f)) return true;
        return false;
    }

    /// <summary>
    /// A page view: a successful GET for something that isn't an asset, an
    /// API call, a probe or robots.txt.
    /// </summary>
    public static bool IsPageView(string method, string uriStem, int status) =>
        method == "GET" && status < 400 && !IsAsset(uriStem) && !IsProbe(uriStem)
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
