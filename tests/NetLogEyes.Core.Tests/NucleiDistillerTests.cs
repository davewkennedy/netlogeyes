using System.IO.Compression;
using System.Net;
using System.Text;
using NetLogEyes.Core.Signatures;

namespace NetLogEyes.Core.Tests;

// Making signatures from Nuclei templates (REQUIREMENTS 10.13). The
// templates here are made up, in the shape of the real ones.
public class NucleiDistillerTests
{
    private static string Template(string cve, string http, string severity = "high") => $$$"""
        id: {{{cve}}}
        info:
          name: Made-up Product - Made-up Flaw
          severity: {{{severity}}}
          classification:
            cve-id: {{{cve}}}
        http:
        {{{http}}}
        """;

    private static string Path(params string[] paths) =>
        "  - method: GET\n    path:\n" + string.Concat(paths.Select(p => $"      - '{p}'\n"));

    private static MemoryStream Zip(params (string Name, string Text)[] files)
    {
        var m = new MemoryStream();
        using (var z = new ZipArchive(m, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, text) in files)
                using (var w = new StreamWriter(z.CreateEntry(name).Open())) w.Write(text);
        m.Position = 0;
        return m;
    }

    private static IReadOnlyList<CveSignature> Distill(params string[] templates) =>
        NucleiDistiller.Distill(Zip(templates.Select((t, i) => ($"main/http/cves/{i}.yaml", t)).ToArray())).Signatures;

    [Fact]
    public void A_path_template_gives_its_path_and_query()
    {
        var s = Assert.Single(Distill(Template("CVE-2020-0001", Path("{{BaseURL}}/Made/Up/Export.php?file=secret-report"), "critical")));
        Assert.Equal(("CVE-2020-0001", "Made-up Product - Made-up Flaw", "Critical", "", "/made/up/export.php", "file=secret-report"),
            (s.TemplateId, s.Name, s.Severity, s.Method, s.Path, s.Query));
        Assert.Equal(new[] { "CVE-2020-0001" }, s.Cves);
    }

    [Fact]
    public void A_raw_template_gives_its_request_line_and_keeps_POST()
    {
        var raw = "  - raw:\n      - |\n        @timeout: 20s\n        POST /made/up/save.cgi HTTP/1.1\n        Host: {{Hostname}}\n\n        a=GET /other HTTP/1.1\n";
        var s = Assert.Single(Distill(Template("CVE-2020-0001", raw)));
        Assert.Equal(("POST", "/made/up/save.cgi", (string?)null), (s.Method, s.Path, s.Query));
    }

    [Fact]
    public void Values_in_the_template_are_filled_in_and_the_rest_is_any_text()
    {
        var http = Path("{{BaseURL}}/made/{{part}}/export.php?id={{randstr}}&do=run-command") + "    payloads:\n      part:\n        - upper\n        - lower\n";
        Assert.Equal(new[] { ("/made/lower/export.php", "id=*&do=run-command"), ("/made/upper/export.php", "id=*&do=run-command") },
            Distill(Template("CVE-2020-0001", http)).Select(s => (s.Path, s.Query!)));
    }

    [Theory]
    // What anyone's visitors ask for
    [InlineData("/")]
    [InlineData("/index.php")]
    [InlineData("/login")]
    [InlineData("/made/up/login.php")]
    [InlineData("/author-sitemap.xml")]
    [InlineData("/wp-login.php")]
    [InlineData("/wp-comments-post.php")]
    [InlineData("/wp-admin/admin-ajax.php?action=made_up_plugin_call")]
    [InlineData("/wp-json/made-up/v1/options")]
    [InlineData("/wp-content/plugins/made-up/readme.txt")]
    [InlineData("/wp-content/plugins/made-up/assets/script.js")]
    [InlineData("/index.php?id=12345678901")]
    // Nearly anything would match
    [InlineData("/{{randstr}}")]
    [InlineData("/wp-content/themes/{{theme}}/{{file}}.php")]
    [InlineData("/include/{{file}}.txt")]
    [InlineData("/made/up/{{a{{b}}}}/export.php")]
    public void Requests_that_say_nothing_are_left_out(string target) =>
        Assert.Empty(Distill(Template("CVE-2020-0001", Path("{{BaseURL}}" + target))));

    [Theory]
    [InlineData("/?x=../../../../etc/passwd")]
    [InlineData("/wp-admin/admin-ajax.php?action=show&img=../../../../etc/passwd")]
    [InlineData("/icons/.%2e/%2e%2e/%2e%2e/etc/passwd")]
    public void An_attack_in_the_address_is_kept_whatever_the_page(string target) =>
        Assert.Equal("", Assert.Single(Distill(Template("CVE-2020-0001", Path("{{BaseURL}}" + target)))).Method);

    [Fact]
    public void A_request_many_CVEs_share_is_left_out()
    {
        string T(int i) => Template($"CVE-2020-000{i}", Path("{{BaseURL}}/shared/made/up.php"));
        Assert.Equal(4, Distill(T(1), T(2), T(3), T(4)).Count);
        Assert.Empty(Distill(T(1), T(2), T(3), T(4), T(5)));
    }

    [Fact]
    public void Only_readable_http_templates_with_a_CVE_count()
    {
        var good = Template("CVE-2020-0001", Path("{{BaseURL}}/made/up/export.php"));
        var (signatures, counts) = NucleiDistiller.Distill(Zip(
            ("main/http/cves/a.yaml", good),
            ("main/network/b.yaml", good),
            ("main/http/c.txt", good),
            ("main/http/d.yaml", good.Replace("cve-id: CVE-2020-0001", "cwe-id: CWE-1")),
            ("main/http/e.yaml", good + "\n  - [broken: {"),
            ("main/http/f.yaml", good + "\n# " + new string('x', 1_000_001))));
        Assert.Single(signatures);
        Assert.Equal((2, 1), (counts.CveTemplates, counts.Unreadable));
    }

    // ---------- the installed set ----------

    [Fact]
    public void The_signatures_that_come_with_the_application_find_well_known_probes()
    {
        using var f = typeof(CveSignatures).Assembly.GetManifestResourceStream("cve-signatures.json.gz")!;
        Assert.InRange(f.Length, 50_000, 1_000_000);
        var set = CveSignatures.Read(f);
        Assert.True(set.Signatures.Count > 2500);
        var m = new CveMatcher(set.Signatures, "t");
        string Of(string method, string path, string? query = null) => CveMatcher.CveText(m.Match(method, path, query));
        Assert.Contains("CVE-2017-9841", Of("POST", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"));
        Assert.Contains("CVE-2021-41773", Of("GET", "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd"));
        foreach (var page in new[] { "/", "/index.html", "/index.php", "/login", "/robots.txt", "/favicon.ico", "/sitemap.xml",
                     "/wp-login.php", "/xmlrpc.php", "/blog/a-post", "/css/site.css", "/api/users", "/default.aspx" })
        {
            Assert.Equal("", Of("GET", page));
            Assert.Equal("", Of("POST", page, "page=2&q=garden+chairs"));
        }
    }

    [Fact]
    public void A_set_survives_being_written_and_read()
    {
        var set = new SignatureSet(new DateOnly(2026, 12, 12), new[] { CveMatcherTests.Sig("CVE-2020-0001", "High", "/a", "b=<c>&d=é", "POST") });
        var m = new MemoryStream();
        CveSignatures.Write(set, m);
        m.Position = 0;
        var back = CveSignatures.Read(m);
        Assert.Equal(set.Taken, back.Taken);
        Assert.Equal((set.Signatures[0].Path, set.Signatures[0].Query, set.Signatures[0].Method),
            (back.Signatures[0].Path, back.Signatures[0].Query, back.Signatures[0].Method));
        Assert.Throws<InvalidDataException>(() => CveSignatures.Read(new MemoryStream(Encoding.ASCII.GetBytes("not a gzip"))));
    }

    private sealed class Answer(HttpStatusCode status, byte[] body) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Asked { get; } = new();
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Asked.Add(request);
            return Task.FromResult(new HttpResponseMessage(status) { Content = new ByteArrayContent(body) });
        }
    }

    [Fact]
    public async Task A_download_that_is_no_use_leaves_the_signatures_alone()
    {
        var before = CveSignatures.Current;
        var small = Zip(("main/http/a.yaml", Template("CVE-2020-0001", Path("{{BaseURL}}/made/up/export.php")))).ToArray();
        foreach (var (status, body, error) in new[]
                 {
                     (HttpStatusCode.NotFound, Array.Empty<byte>(), typeof(HttpRequestException)),
                     (HttpStatusCode.OK, Encoding.ASCII.GetBytes("<html>sign in</html>"), typeof(InvalidDataException)),
                     (HttpStatusCode.OK, small, typeof(InvalidDataException)),
                 })
        {
            var handler = new Answer(status, body);
            using var http = new HttpClient(handler);
            await Assert.ThrowsAsync(error, () => CveSignatures.Refresh(http));
            var asked = Assert.Single(handler.Asked);
            Assert.Equal("github.com", asked.RequestUri!.Host);
            Assert.Null(asked.Content);
        }
        Assert.Same(before, CveSignatures.Current);
    }
}
