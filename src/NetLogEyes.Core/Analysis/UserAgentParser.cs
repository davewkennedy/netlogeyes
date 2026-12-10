using System.Text.RegularExpressions;

namespace NetLogEyes.Core.Analysis;

/// <summary>What kind of software a user agent string says it is.</summary>
public enum AgentKind
{
    Browser = 0,
    /// <summary>Names itself as a crawler, preview fetcher or monitor.</summary>
    NamedBot = 1,
    /// <summary>A programming library or command-line tool.</summary>
    Script = 2,
    /// <summary>No agent string at all.</summary>
    Empty = 3,
    /// <summary>Not a browser and not a known tool, e.g. "Nx-zDHub".</summary>
    Unknown = 4,
    /// <summary>Starts like a browser ("Mozilla/5.0 ...") but names no browser.</summary>
    Partial = 5,
}

public sealed record AgentInfo(
    string Browser, string BrowserVersion, string Os, string Device, AgentKind Kind, string? BotName);

/// <summary>
/// A small, dependency-free user agent parser. It covers the browsers,
/// systems and bots that make up nearly all real traffic; anything else
/// is reported as "Other".
/// </summary>
public static class UserAgentParser
{
    private static readonly (Regex Pattern, string Name)[] NamedBots =
    {
        (new(@"Googlebot|Google-InspectionTool|GoogleOther|AdsBot-Google|Mediapartners-Google|Storebot-Google", RegexOptions.IgnoreCase), "Googlebot"),
        (new(@"bingbot|BingPreview|msnbot|adidxbot", RegexOptions.IgnoreCase), "Bingbot"),
        (new(@"DuckDuckBot|DuckAssistBot", RegexOptions.IgnoreCase), "DuckDuckBot"),
        (new(@"YandexBot|YandexImages|YandexMobileBot", RegexOptions.IgnoreCase), "YandexBot"),
        (new(@"Baiduspider", RegexOptions.IgnoreCase), "Baiduspider"),
        (new(@"Applebot", RegexOptions.IgnoreCase), "Applebot"),
        (new(@"facebookexternalhit|facebookcatalog|meta-externalagent", RegexOptions.IgnoreCase), "Facebook preview"),
        (new(@"LinkedInBot", RegexOptions.IgnoreCase), "LinkedIn preview"),
        (new(@"Twitterbot", RegexOptions.IgnoreCase), "X/Twitter preview"),
        (new(@"Slackbot|Slack-ImgProxy", RegexOptions.IgnoreCase), "Slack preview"),
        (new(@"Discordbot", RegexOptions.IgnoreCase), "Discord preview"),
        (new(@"WhatsApp", RegexOptions.IgnoreCase), "WhatsApp preview"),
        (new(@"TelegramBot", RegexOptions.IgnoreCase), "Telegram preview"),
        (new(@"AhrefsBot", RegexOptions.IgnoreCase), "AhrefsBot"),
        (new(@"SemrushBot", RegexOptions.IgnoreCase), "SemrushBot"),
        (new(@"MJ12bot", RegexOptions.IgnoreCase), "MJ12bot"),
        (new(@"DotBot", RegexOptions.IgnoreCase), "DotBot"),
        (new(@"PetalBot", RegexOptions.IgnoreCase), "PetalBot"),
        (new(@"GPTBot|ChatGPT-User|OAI-SearchBot", RegexOptions.IgnoreCase), "OpenAI"),
        (new(@"ClaudeBot|Claude-User|Claude-SearchBot|anthropic-ai", RegexOptions.IgnoreCase), "Anthropic"),
        (new(@"PerplexityBot|Perplexity-User", RegexOptions.IgnoreCase), "Perplexity"),
        (new(@"CCBot", RegexOptions.IgnoreCase), "Common Crawl"),
        (new(@"Bytespider", RegexOptions.IgnoreCase), "Bytespider"),
        (new(@"UptimeRobot|Pingdom|StatusCake|Site24x7|BetterUptime|uptime", RegexOptions.IgnoreCase), "Uptime monitor"),
        (new(@"Censys|Expanse|zgrab|masscan|Nmap|Nuclei|InternetMeasurement|CensysInspect|Palo Alto", RegexOptions.IgnoreCase), "Scanner"),
        (new(@"bot\b|bot/|crawler|spider|crawl|slurp|fetcher|scraper|preview", RegexOptions.IgnoreCase), "Other bot"),
    };

    private static readonly Regex ScriptPattern = new(
        @"^(curl|Wget|WindowsPowerShell|python-requests|python-urllib|Python|aiohttp|httpx|Go-http-client|Java/|Apache-HttpClient|okhttp|libwww-perl|PHP|Ruby|node-fetch|axios|undici|PostmanRuntime|Dart|reqwest|HTTPie|Scrapy|colly)",
        RegexOptions.IgnoreCase);

    private static readonly Regex Headless = new(@"HeadlessChrome|PhantomJS|Puppeteer|Playwright|Selenium", RegexOptions.IgnoreCase);

    public static AgentInfo Parse(string? ua)
    {
        if (string.IsNullOrWhiteSpace(ua))
            return new AgentInfo("None", "", "Unknown", "Unknown", AgentKind.Empty, null);

        foreach (var (pattern, name) in NamedBots)
        {
            if (!pattern.IsMatch(ua)) continue;
            var botName = name == "Other bot" ? SelfName(ua) ?? name : name;
            return new AgentInfo(botName, "", Os(ua), "Bot", AgentKind.NamedBot, botName);
        }
        // "(compatible; Name/1.0; +https://...)" inside a browser-like string:
        // the agent names itself and links to its own page, so it's a bot.
        if (SelfIdentified.IsMatch(ua) && SelfName(ua) is { } self)
            return new AgentInfo(self, "", Os(ua), "Bot", AgentKind.NamedBot, self);

        if (ScriptPattern.IsMatch(ua))
        {
            var tool = ua.Split('/', ' ')[0];
            return new AgentInfo(tool, Version(ua, tool + "/"), "Unknown", "Script", AgentKind.Script, null);
        }
        if (EmbeddedTool.Match(ua) is { Success: true } et)
            return new AgentInfo(et.Groups[1].Value, et.Groups[2].Value, "Unknown", "Script", AgentKind.Script, null);
        if (Headless.IsMatch(ua))
            return new AgentInfo("Headless browser", "", Os(ua), "Script", AgentKind.Script, null);

        var (browser, version) = Browser(ua);
        var os = Os(ua);
        if (browser == "Other")
        {
            if (ua.StartsWith("Mozilla/", StringComparison.Ordinal))
                return new AgentInfo("Other", "", os, Device(ua, os), AgentKind.Partial, null);
            var token = ua.Split('/', ' ', ';', '(')[0];
            return new AgentInfo(token.Length > 0 ? token : "Other", Version(ua, token + "/"), os, "Unknown", AgentKind.Unknown, null);
        }
        return new AgentInfo(browser, version, os, Device(ua, os), AgentKind.Browser, null);
    }

    private static readonly Regex SelfIdentified = new(@"compatible;[^)]*(https?://|@|\.(com|net|org|io|ai)\b)", RegexOptions.IgnoreCase);
    private static readonly Regex CompatibleName = new(@"compatible;\s*([A-Za-z][\w.\-]*[A-Za-z0-9])", RegexOptions.IgnoreCase);
    private static readonly Regex BotToken = new(@"([A-Za-z][\w.\-]*(?:bot|crawler|spider|indexer|fetcher|scanner|checker))\b", RegexOptions.IgnoreCase);
    // Tools that dress up as a browser but name themselves later in the string.
    private static readonly Regex EmbeddedTool = new(@"\b(WindowsPowerShell)/(\d+)", RegexOptions.IgnoreCase);

    // The name a bot gives itself: "compatible; Amazonbot/0.1" -> "Amazonbot".
    private static string? SelfName(string ua)
    {
        var m = CompatibleName.Match(ua);
        if (m.Success && !m.Groups[1].Value.StartsWith("MSIE", StringComparison.OrdinalIgnoreCase)) return m.Groups[1].Value;
        m = BotToken.Match(ua);
        return m.Success ? m.Groups[1].Value : null;
    }

    private static (string, string) Browser(string ua)
    {
        if (ua.Contains("Edg/")) return ("Edge", Version(ua, "Edg/"));
        if (ua.Contains("EdgA/")) return ("Edge", Version(ua, "EdgA/"));
        if (ua.Contains("EdgiOS/")) return ("Edge", Version(ua, "EdgiOS/"));
        if (ua.Contains("OPR/")) return ("Opera", Version(ua, "OPR/"));
        if (ua.Contains("SamsungBrowser/")) return ("Samsung Internet", Version(ua, "SamsungBrowser/"));
        if (ua.Contains("Vivaldi/")) return ("Vivaldi", Version(ua, "Vivaldi/"));
        if (ua.Contains("YaBrowser/")) return ("Yandex Browser", Version(ua, "YaBrowser/"));
        if (ua.Contains("Firefox/")) return ("Firefox", Version(ua, "Firefox/"));
        if (ua.Contains("FxiOS/")) return ("Firefox", Version(ua, "FxiOS/"));
        if (ua.Contains("CriOS/")) return ("Chrome", Version(ua, "CriOS/"));
        if (ua.Contains("Chrome/")) return ("Chrome", Version(ua, "Chrome/"));
        if (ua.Contains("Safari/") && ua.Contains("Version/")) return ("Safari", Version(ua, "Version/"));
        if (ua.Contains("Trident/") || ua.Contains("MSIE ")) return ("Internet Explorer", "");
        return ("Other", "");
    }

    private static string Os(string ua)
    {
        if (ua.Contains("Windows")) return "Windows";
        if (ua.Contains("iPhone") || ua.Contains("iPad") || ua.Contains("iPod")) return "iOS";
        if (ua.Contains("Android")) return "Android";
        if (ua.Contains("CrOS")) return "ChromeOS";
        if (ua.Contains("Mac OS X") || ua.Contains("Macintosh")) return "macOS";
        if (ua.Contains("Linux") || ua.Contains("X11")) return "Linux";
        return "Unknown";
    }

    private static string Device(string ua, string os)
    {
        if (ua.Contains("iPad") || ua.Contains("Tablet")) return "Tablet";
        if (os == "Android") return ua.Contains("Mobile") ? "Phone" : "Tablet";
        if (ua.Contains("iPhone") || ua.Contains("iPod") || ua.Contains("Mobile")) return "Phone";
        return "Desktop";
    }

    // Major version only: "131.0.6778.86" -> "131". Safari keeps major.minor.
    private static string Version(string ua, string token)
    {
        int i = ua.IndexOf(token, StringComparison.Ordinal);
        if (i < 0) return "";
        i += token.Length;
        int end = i;
        while (end < ua.Length && (char.IsDigit(ua[end]) || ua[end] == '.')) end++;
        var v = ua[i..end].Split('.');
        if (v.Length == 0 || v[0].Length == 0) return "";
        return token == "Version/" && v.Length > 1 ? v[0] + "." + v[1] : v[0];
    }
}
