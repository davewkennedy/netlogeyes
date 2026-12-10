using System.Text;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Parsing;

namespace NetLogEyes.Core.Tests;

public class ParsingTests
{
    private const string Header =
        "#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n" +
        "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\r\n";

    private const string Line1 =
        "2026-12-09 23:58:41 192.0.2.10 GET /blog/ - 443 - 198.51.100.23 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/131.0.0.0+Safari/537.36 https://www.linkedin.com/ 200 0 0 31";
    private const string Line2 =
        "2026-12-09 23:59:02 192.0.2.10 GET /wp-login.php a=1 443 - 203.0.113.120 - - 404 0 2 2";

    private static List<LogRecord> ReadAll(string text, ReadPosition pos)
    {
        using var ms = new MemoryStream(Encoding.UTF8.GetBytes(text));
        return new IisW3cReader().Read(ms, pos).ToList();
    }

    [Fact]
    public void Reads_fields_from_header()
    {
        var pos = new ReadPosition();
        var recs = ReadAll(Header + Line1 + "\r\n" + Line2 + "\r\n", pos);
        Assert.Equal(2, recs.Count);
        var a = recs[0];
        Assert.Equal(new DateTime(2026, 12, 9, 23, 58, 41, DateTimeKind.Utc), a.TimestampUtc);
        Assert.Equal("/blog/", a.UriStem);
        Assert.Null(a.Query);
        Assert.Equal("198.51.100.23", a.ClientIp);
        Assert.StartsWith("Mozilla/5.0 (Windows NT 10.0;", a.UserAgent);
        Assert.Equal("https://www.linkedin.com/", a.Referrer);
        Assert.Equal(200, a.Status);
        Assert.Equal(31, a.TimeTakenMs);
        Assert.Equal(443, a.ServerPort);
        var b = recs[1];
        Assert.Equal("a=1", b.Query);
        Assert.Null(b.UserAgent);
        Assert.Equal(2, b.Win32Status);
        Assert.Equal(5, b.LineNumber);
    }

    [Fact]
    public void Leaves_unfinished_last_line_for_next_time_and_resumes_exactly()
    {
        var full = Header + Line1 + "\r\n" + Line2 + "\r\n";
        var partial = Header + Line1 + "\r\n" + Line2[..20];
        var pos = new ReadPosition();
        Assert.Single(ReadAll(partial, pos));
        Assert.Equal(Encoding.UTF8.GetByteCount(Header + Line1 + "\r\n"), pos.Offset);

        var rest = ReadAll(full, pos);
        Assert.Single(rest);
        Assert.Equal("/wp-login.php", rest[0].UriStem);
        Assert.Equal(Encoding.UTF8.GetByteCount(full), pos.Offset);
        Assert.Empty(ReadAll(full, pos));
    }

    [Fact]
    public void Follows_a_fields_change_mid_file_and_keeps_unknown_fields()
    {
        var text = Header + Line1 + "\r\n" +
                   "#Fields: date time c-ip cs-method cs-uri-stem sc-status sc-bytes cs-host x-custom\r\n" +
                   "2026-12-10 00:00:01 198.51.100.7 GET /about/ 200 5120 example.com hello\r\n";
        var pos = new ReadPosition();
        var recs = ReadAll(text, pos);
        Assert.Equal(2, recs.Count);
        Assert.Equal(5120, recs[1].BytesSent);
        Assert.Equal("example.com", recs[1].Host);
        Assert.Equal("hello", recs[1].Extra!["x-custom"]);
        Assert.StartsWith("#Fields: date time c-ip", pos.State);
    }

    [Fact]
    public void Offsets_point_at_the_original_line()
    {
        var text = Header + Line1 + "\n" + Line2 + "\n";
        var bytes = Encoding.UTF8.GetBytes(text);
        var recs = ReadAll(text, new ReadPosition());
        var back = Encoding.UTF8.GetString(bytes, (int)recs[1].Offset, recs[1].Length);
        Assert.Equal(Line2, back);
    }

    [Theory]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", "Edge", "131", "Windows", "Desktop", AgentKind.Browser)]
    [InlineData("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "Safari", "18.1", "iOS", "Phone", AgentKind.Browser)]
    [InlineData("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36", "Chrome", "131", "Android", "Phone", AgentKind.Browser)]
    [InlineData("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "Firefox", "133", "Linux", "Desktop", AgentKind.Browser)]
    [InlineData("Mozilla/5.0 (iPad; CPU OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "Safari", "18.1", "iOS", "Tablet", AgentKind.Browser)]
    [InlineData("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Googlebot", "", "Unknown", "Bot", AgentKind.NamedBot)]
    [InlineData("python-requests/2.32.3", "python-requests", "2", "Unknown", "Script", AgentKind.Script)]
    [InlineData("", "None", "", "Unknown", "Unknown", AgentKind.Empty)]
    [InlineData("Nx-zDHub", "Nx-zDHub", "", "Unknown", "Unknown", AgentKind.Unknown)]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", "Other", "", "Windows", "Desktop", AgentKind.Partial)]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 (compatible; meta-webindexer/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler))", "meta-webindexer", "", "Windows", "Bot", AgentKind.NamedBot)]
    [InlineData("Mozilla/5.0 (compatible; CMS-Checker/1.0; +https://example.com)", "CMS-Checker", "", "Unknown", "Bot", AgentKind.NamedBot)]
    [InlineData("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot) Chrome/119.0.6045.214 Safari/537.36", "Amazonbot", "", "Unknown", "Bot", AgentKind.NamedBot)]
    [InlineData("Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.6456", "WindowsPowerShell", "5", "Unknown", "Script", AgentKind.Script)]
    [InlineData("Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1; Trident/6.0; .NET CLR 2.0)", "Internet Explorer", "", "Windows", "Desktop", AgentKind.Browser)]
    public void Parses_user_agents(string ua, string browser, string version, string os, string device, AgentKind kind)
    {
        var a = UserAgentParser.Parse(ua);
        Assert.Equal(browser, a.Browser);
        Assert.Equal(version, a.BrowserVersion);
        Assert.Equal(os, a.Os);
        Assert.Equal(device, a.Device);
        Assert.Equal(kind, a.Kind);
    }

    [Theory]
    [InlineData(null, "Direct / none")]
    [InlineData("google.com", "Search engines")]
    [InlineData("google.co.uk", "Search engines")]
    [InlineData("gemini.google.com", "AI assistants")]
    [InlineData("linkedin.com", "LinkedIn")]
    [InlineData("t.co", "Social sites")]
    [InlineData("microsoft.com", "Other sites")]
    [InlineData("example.org", "Other sites")]
    public void Groups_referrers(string? host, string group) =>
        Assert.Equal(group, RequestKinds.ReferrerCategory(host));

    [Fact]
    public void Referrer_host_drops_www_and_case() =>
        Assert.Equal("linkedin.com", RequestKinds.ReferrerHost("https://WWW.LinkedIn.com/feed/"));

    [Theory]
    [InlineData("198.51.100.0/24", "198.51.100.23", true)]
    [InlineData("198.51.100.0/24", "192.0.2.23", false)]
    [InlineData("203.0.113.0/28", "203.0.113.15", true)]
    [InlineData("203.0.113.0/28", "203.0.113.16", false)]
    [InlineData("198.51.100.", "198.51.100.9", true)]
    [InlineData("198.51.100.*", "198.51.1009.9", false)]
    [InlineData("198.51.100.10", "198.51.100.10", true)]
    [InlineData("198.51.100.10", "198.51.100.100", false)]
    [InlineData("2001:db8::/32", "2001:db8:1::5", true)]
    // Outside the range but still a documentation address (privacy hook).
    [InlineData("2001:db8::/48", "2001:db8:1::5", false)]
    public void Matches_ip_ranges(string pattern, string ip, bool expected)
    {
        Assert.True(IpRange.TryParse(pattern, out var r));
        Assert.Equal(expected, r.Contains(ip));
    }

    [Theory]
    [InlineData("198.51.100.23", "198.51.100.x")]
    [InlineData("2001:db8:1:2::5", "2001:db8:1:x")]
    public void Masks_ips(string ip, string masked) => Assert.Equal(masked, IpRange.Mask(ip));

    [Fact]
    public void Page_views_exclude_assets_probes_errors_and_posts()
    {
        Assert.True(RequestKinds.IsPageView("GET", "/blog/", 200));
        Assert.True(RequestKinds.IsPageView("GET", "/about", 301));
        Assert.False(RequestKinds.IsPageView("GET", "/assets/site.css", 200));
        Assert.False(RequestKinds.IsPageView("GET", "/wp-login.php", 200));
        Assert.False(RequestKinds.IsPageView("GET", "/missing/", 404));
        Assert.False(RequestKinds.IsPageView("POST", "/api/chat", 200));
        Assert.False(RequestKinds.IsPageView("GET", "/robots.txt", 200));
    }
}
