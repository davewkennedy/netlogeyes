using System.Globalization;
using System.Text;

namespace NetLogEyes.Core.Testing;

/// <summary>
/// Writes realistic but entirely invented IIS logs for tests, screenshots
/// and demos (REQUIREMENTS 13.2). Every address is from the ranges reserved
/// for documentation (RFC 5737), so no real visitor can appear.
/// </summary>
public static class FakeLogGenerator
{
    /// <summary>First line after the header of every generated file.</summary>
    public const string Marker = "#Remark: NetLogEyes generated sample - invented traffic, reserved test addresses only";

    public static readonly string[] ReservedPrefixes = { "192.0.2.", "198.51.100.", "203.0.113." };

    private const string Fields =
        "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken";

    private static readonly string[] Pages =
        { "/", "/blog/", "/blog/example-post/", "/blog/second-post/", "/projects/", "/about/", "/resume/", "/contact/" };
    private static readonly int[] PageWeights = { 30, 18, 14, 8, 10, 7, 9, 4 };
    private static readonly string[] Assets =
        { "/assets/css/site.css", "/assets/js/site.js", "/assets/img/logo.svg", "/favicon.ico", "/assets/fonts/inter.woff2" };

    private static readonly string[] Browsers =
    {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
        "Mozilla/5.0 (iPad; CPU OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    };
    private static readonly int[] BrowserWeights = { 34, 12, 18, 9, 14, 8, 5 };

    private static readonly (string Agent, string Prefix)[] Crawlers =
    {
        ("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "198.51.100.1"),
        ("Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", "198.51.100.4"),
        ("LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)", "203.0.113.8"),
    };

    private static readonly (string Url, int Weight)[] Referrers =
    {
        ("", 45), ("https://www.google.com/", 25), ("https://www.linkedin.com/feed/", 12),
        ("https://github.com/example/project", 8), ("https://www.bing.com/search?q=example", 5),
        ("https://news.example.org/links", 5),
    };

    private static readonly string[] Probes =
        { "/wp-login.php", "/.env", "/wp-admin/setup-config.php", "/.git/config", "/phpmyadmin/index.php", "/xmlrpc.php" };

    /// <summary>
    /// Writes one file per day, u_exYYMMDD.log, into <paramref name="folder"/>.
    /// The same seed always produces the same files.
    /// </summary>
    public static IReadOnlyList<string> Generate(string folder, DateOnly firstDay, int days, int seed = 1,
        int peoplePerDay = 40, string siteHost = "example.com")
    {
        Directory.CreateDirectory(folder);
        var rng = new Random(seed);
        var files = new List<string>();
        for (int d = 0; d < days; d++)
        {
            var day = firstDay.AddDays(d);
            var lines = new List<(DateTime Ts, string Line)>();
            var start = day.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc);

            int people = Math.Max(1, peoplePerDay + rng.Next(-peoplePerDay / 3, peoplePerDay / 3 + 1));
            for (int p = 0; p < people; p++) Person(rng, start, siteHost, lines);
            foreach (var (agent, prefix) in Crawlers)
            {
                int n = rng.Next(5, 25);
                var ip = prefix + rng.Next(0, 10);
                var t = start.AddSeconds(rng.Next(0, 86_000));
                lines.Add((t, Line(t, "GET", "/robots.txt", null, ip, agent, null, 200, 2)));
                for (int i = 0; i < n; i++)
                {
                    t = t.AddSeconds(rng.Next(20, 600));
                    lines.Add((t, Line(t, "GET", Pick(rng, Pages, PageWeights), null, ip, agent, null, 200, rng.Next(5, 40))));
                }
            }
            if (rng.NextDouble() < 0.7) Scanner(rng, start, lines);
            if (rng.NextDouble() < 0.5) Script(rng, start, lines);
            // Own generator, so adding these left every other line as it was.
            Hostile(new Random(unchecked(seed * 7919 + d)), start, d == 0, siteHost, lines);
            SiteFaults(new Random(unchecked(seed * 104729 + d)), start, d == 0, siteHost, lines);

            var name = $"u_ex{day:yyMMdd}.log";
            var path = Path.Combine(folder, name);
            var sb = new StringBuilder();
            sb.Append("#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n");
            sb.Append($"#Date: {start:yyyy-MM-dd} 00:00:00\r\n{Marker}\r\n{Fields}\r\n");
            foreach (var (_, line) in lines.OrderBy(l => l.Ts)) sb.Append(line).Append("\r\n");
            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
            files.Add(path);
        }
        return files;
    }

    private static void Person(Random rng, DateTime dayStart, string host, List<(DateTime, string)> lines)
    {
        // People use the first two ranges; 203.0.113.x is kept for scanners,
        // scripts and preview bots so tests can tell them apart.
        var ip = ReservedPrefixes[rng.Next(2)] + rng.Next(10, 250);
        var agent = Current(Pick(rng, Browsers, BrowserWeights), dayStart);
        var referrer = PickRef(rng);
        // Busier in the afternoon and evening (UTC).
        var t = dayStart.AddSeconds(Math.Clamp((int)(rng.NextDouble() * rng.NextDouble() * 86_000 + 30_000 * rng.NextDouble()), 0, 86_000));
        int pages = 1 + (int)(rng.NextDouble() * rng.NextDouble() * 5);
        string? prev = referrer;
        for (int i = 0; i < pages; i++)
        {
            var page = Pick(rng, Pages, PageWeights);
            int status = rng.NextDouble() < 0.02 ? 404 : 200;
            lines.Add((t, Line(t, "GET", page, i == 0 && rng.NextDouble() < 0.1 ? "utm_source=newsletter" : null,
                ip, agent, prev, status, rng.Next(8, 60))));
            if (i == 0 || rng.NextDouble() < 0.2)
                foreach (var asset in Assets)
                    lines.Add((t.AddMilliseconds(300), Line(t.AddSeconds(1), "GET", asset, null, ip, agent,
                        $"https://{host}{page}", 200, rng.Next(1, 8))));
            if (rng.NextDouble() < 0.03)
                lines.Add((t.AddSeconds(5), Line(t.AddSeconds(5), "POST", "/api/chat", null, ip, agent,
                    $"https://{host}{page}", rng.NextDouble() < 0.2 ? 500 : 200, rng.Next(400, 2500))));
            prev = $"https://{host}{page}";
            t = t.AddSeconds(rng.Next(15, 240));
        }
    }

    private static void Scanner(Random rng, DateTime dayStart, List<(DateTime, string)> lines)
    {
        var ip = "203.0.113." + rng.Next(100, 200);
        var agent = Browsers[0];
        var t = dayStart.AddSeconds(rng.Next(0, 86_000));
        foreach (var probe in Probes.Concat(Probes))
        {
            lines.Add((t, Line(t, "GET", probe, null, ip, agent, null, 404, 1)));
            t = t.AddMilliseconds(300);
        }
    }

    private static void Script(Random rng, DateTime dayStart, List<(DateTime, string)> lines)
    {
        var ip = "203.0.113." + rng.Next(60, 90);
        var t = dayStart.AddSeconds(rng.Next(0, 86_000));
        for (int i = 0; i < rng.Next(3, 12); i++)
        {
            lines.Add((t, Line(t, "GET", Pick(rng, Pages, PageWeights), null, ip, "python-requests/2.32.3", null, 200, 12)));
            t = t.AddSeconds(rng.Next(1, 30));
        }
    }

    // Text anyone can send a web server and that has caught exports out:
    // formula starts (= + - @) in the agent, query and referrer, a quote
    // and a comma, address-like text outside the address column, and
    // non-ASCII. (Agents are written with '+' for spaces, as IIS does, so
    // an agent can't start with a real '+'; the query and referrer do.)
    private static readonly (string Agent, string? Query, string? Referrer)[] HostileLines =
    {
        ("=cmd|'/c calc'!A1", null, null),
        ("Mozilla/5.0 (compatible; Plus/1.0)", "=1+1", "+SUM(1,2)"),
        ("-2+3 (compatible; Fetch/1.0)", null, "=HYPERLINK(\"http://203.0.113.9/\")"),
        ("@SUM(A1) Bot/2.0", "@x=1", "-https://news.example.org/"),
        ("Mozilla/5.0 (compatible; \"Quoted, Bot\"/1.0)", "a=\"b,c\"", "https://example.org/?a=\"1,2\""),
        ("Fetcher/1.0 (from 203.0.113.7; +http://203.0.113.8/bot)", "ip=198.51.100.77", "http://203.0.113.9/links"),
        ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/133.0", "q=café+日本語+über", "https://example.org/résumé/"),
    };

    private static void Hostile(Random rng, DateTime dayStart, bool all, string host, List<(DateTime, string)> lines)
    {
        // The first day has every kind, so even a one-day sample does;
        // after that each kind turns up now and then.
        for (int i = 0; i < HostileLines.Length; i++)
        {
            if (!all && rng.NextDouble() >= 0.3) continue;
            var (agent, query, referrer) = HostileLines[i];
            var t = dayStart.AddSeconds(rng.Next(0, 86_000));
            lines.Add((t, Line(t, "GET", "/", query, "203.0.113." + (30 + i), agent,
                referrer ?? $"https://{host}/", 200, rng.Next(5, 40))));
        }
    }

    // Things the Errors and Pages screens look for: people following a
    // broken link on the site itself, a page that sometimes fails with a
    // 5xx, a mistyped address, and a search engine that still passes the
    // search words on.
    private static readonly string[] BrokenTargets = { "/blog/old-post/", "/projects/retired/" };

    private static void SiteFaults(Random rng, DateTime dayStart, bool all, string host, List<(DateTime, string)> lines)
    {
        const string agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0";
        int n = all ? 3 : rng.Next(0, 3);
        for (int i = 0; i < n; i++)
        {
            // A person reads a post, follows its stale link, gets a 404.
            var ip = "192.0.2." + rng.Next(160, 200);
            var t = dayStart.AddSeconds(rng.Next(0, 86_000));
            var from = i % 2 == 0 ? "/blog/" : "/projects/";
            lines.Add((t, Line(t, "GET", from, null, ip, agent, "https://www.google.com/", 200, 20)));
            WithAssets(t, ip, agent, host, from, lines);
            lines.Add((t.AddSeconds(9), Line(t.AddSeconds(9), "GET", BrokenTargets[i % 2], null, ip, agent,
                $"https://{host}{from}", 404, 3)));
        }
        if (all || rng.NextDouble() < 0.4)
        {
            var t = dayStart.AddSeconds(rng.Next(0, 86_000));
            lines.Add((t, Line(t, "GET", "/projects/", null, "198.51.100." + rng.Next(160, 200), agent, null,
                rng.NextDouble() < 0.5 ? 503 : 500, 3000)));
        }
        if (all || rng.NextDouble() < 0.3)
        {
            var t = dayStart.AddSeconds(rng.Next(0, 86_000));
            // Someone types the address wrong, then right.
            var ip = "198.51.100." + rng.Next(160, 200);
            lines.Add((t, Line(t, "GET", "/resmue/", null, ip, agent, null, 404, 2)));
            lines.Add((t.AddSeconds(6), Line(t.AddSeconds(6), "GET", "/resume/", null, ip, agent, null, 200, 12)));
            WithAssets(t.AddSeconds(6), ip, agent, host, "/resume/", lines);
        }
        if (all || rng.NextDouble() < 0.3)
        {
            var t = dayStart.AddSeconds(rng.Next(0, 86_000));
            lines.Add((t, Line(t, "GET", "/about/", null, "192.0.2." + rng.Next(200, 230), agent,
                "https://duckduckgo.com/?q=Example+Site+About&ia=web", 200, 15)));
        }
    }

    // What a browser fetches with a page: what makes a visitor look like a person.
    private static void WithAssets(DateTime t, string ip, string agent, string host, string page, List<(DateTime, string)> lines)
    {
        foreach (var asset in Assets)
            lines.Add((t.AddMilliseconds(300), Line(t.AddSeconds(1), "GET", asset, null, ip, agent, $"https://{host}{page}", 200, 3)));
    }

    private static string Line(DateTime t, string method, string stem, string? query, string ip, string agent,
        string? referrer, int status, int ms) =>
        string.Join(' ',
            t.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), t.ToString("HH:mm:ss", CultureInfo.InvariantCulture),
            "192.0.2.10", method, stem, query ?? "-", "443", "-", ip, agent.Replace(' ', '+'),
            string.IsNullOrEmpty(referrer) ? "-" : referrer, status.ToString(CultureInfo.InvariantCulture), "0", "0",
            ms.ToString(CultureInfo.InvariantCulture));

    // Browsers update themselves, so give each day the versions current then.
    private static string Current(string agent, DateTime day)
    {
        var chrome = Analysis.BrowserAge.CurrentVersion("Chrome", day)!.Value.ToString(CultureInfo.InvariantCulture);
        var firefox = Analysis.BrowserAge.CurrentVersion("Firefox", day)!.Value.ToString(CultureInfo.InvariantCulture);
        return agent.Replace("Chrome/131", "Chrome/" + chrome).Replace("Edg/131", "Edg/" + chrome)
            .Replace("Firefox/133", "Firefox/" + firefox).Replace("rv:133", "rv:" + firefox);
    }

    private static string Pick(Random rng, string[] items, int[] weights)
    {
        int total = weights.Sum(), x = rng.Next(total);
        for (int i = 0; i < items.Length; i++)
        {
            if (x < weights[i]) return items[i];
            x -= weights[i];
        }
        return items[^1];
    }

    private static string? PickRef(Random rng)
    {
        int total = Referrers.Sum(r => r.Weight), x = rng.Next(total);
        foreach (var (url, w) in Referrers)
        {
            if (x < w) return url.Length == 0 ? null : url;
            x -= w;
        }
        return null;
    }
}
