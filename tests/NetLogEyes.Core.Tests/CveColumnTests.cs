using Microsoft.Data.Sqlite;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Signatures;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Tests;

// The raw log's CVE columns (REQUIREMENTS 10.13). The signatures here are
// made up, so the tests don't depend on what Nuclei publishes.
public class CveMatcherTests
{
    internal static CveSignature Sig(string cve, string severity, string path, string? query = null, string method = "") =>
        new(cve.ToLowerInvariant(), "Made-up flaw in " + cve, severity, new[] { cve }, method, path, query);

    [Theory]
    // path: the whole path, any case, decoded (even twice)
    [InlineData("/a/b.php", null, "", "GET", "/a/b.php", null, true)]
    [InlineData("/a/b.php", null, "", "GET", "/A/B.PHP", "x=1", true)]
    [InlineData("/a/b.php", null, "", "GET", "/a/b.php/more", null, false)]
    [InlineData("/a/b.php", null, "", "GET", "/z/a/b.php", null, false)]
    [InlineData("/cgi/../../etc", null, "", "GET", "/cgi/%2e%2e/%2E%2E/etc", null, true)]
    [InlineData("/cgi/../../etc", null, "", "GET", "/cgi/%252e%252e/%252e%252e/etc", null, true)]
    // '*' is any text
    [InlineData("/p/*/x.php", null, "", "GET", "/p/1.2/x.php", null, true)]
    [InlineData("/p/*/x.php", null, "", "GET", "/p/x.php", null, false)]
    [InlineData("*/x.php", null, "", "GET", "/deep/er/x.php", null, true)]
    // method
    [InlineData("/a", null, "POST", "GET", "/a", null, false)]
    [InlineData("/a", null, "POST", "post", "/a", null, true)]
    // query: every part, in any order, with others allowed
    [InlineData("/a", "do=go&id=*", "", "GET", "/a", "id=7&z=1&do=GO", true)]
    [InlineData("/a", "do=go&id=*", "", "GET", "/a", "do=go", false)]
    [InlineData("/a", "do=go&id=*", "", "GET", "/a", null, false)]
    [InlineData("/a", "q=*<script>*", "", "GET", "/a", "q=1%3Cscript%3Ealert", true)]
    [InlineData("/a", "q=1 or 2", "", "GET", "/a", "q=1+or+2", true)]
    // an encoded & doesn't start a parameter
    [InlineData("/a", "q=x", "", "GET", "/a", "r=1%26q=x", false)]
    public void A_request_matches_the_signature(string path, string? query, string method,
        string gotMethod, string gotPath, string? gotQuery, bool match)
    {
        var m = new CveMatcher(new[] { Sig("CVE-2020-0001", "High", path, query, method) }, "t");
        Assert.Equal(match ? "CVE-2020-0001" : "", CveMatcher.CveText(m.Match(gotMethod, gotPath, gotQuery)));
    }

    [Fact]
    public void Several_matches_are_worst_first_then_newest_and_each_CVE_once()
    {
        var m = new CveMatcher(new[]
        {
            Sig("CVE-2019-0002", "Medium", "/a"), Sig("CVE-2019-0001", "Critical", "/a"),
            Sig("CVE-2021-0003", "Critical", "/*"), Sig("CVE-2021-0003", "Critical", "/a", "x=1"),
        }, "t");
        var found = m.Match("GET", "/a", "x=1");
        Assert.Equal("CVE-2021-0003, CVE-2019-0001, CVE-2019-0002", CveMatcher.CveText(found));
        Assert.Equal("Critical", CveMatcher.WorstSeverity(found));
        Assert.Equal("", CveMatcher.WorstSeverity(m.Match("GET", "nothing", null)));
    }

    [Fact]
    public void Broken_encoding_and_very_long_requests_are_handled()
    {
        var m = new CveMatcher(new[] { Sig("CVE-2020-0001", "High", "*a*b*c*d*e*.php", "q=*x*y*z*") }, "t");
        var time = System.Diagnostics.Stopwatch.StartNew();
        Assert.Empty(m.Match("GET", "/%zz%", "%=&&=%"));
        Assert.Empty(m.Match("GET", new string('a', 20_000) + new string('b', 20_000), "q=" + new string('x', 20_000)));
        Assert.True(time.ElapsedMilliseconds < 2000);
    }
}

public class CveColumnTests
{
    private const string Probes =
        "2026-11-01 10:00:01 192.0.2.1 GET /cgi-bin/.%2e/etc/passwd - 443 - 198.51.100.10 curl/8.0 - 404 0 0 5\r\n" +
        "2026-11-01 10:00:02 192.0.2.1 GET /index.php do=go&id=7 443 - 198.51.100.11 curl/8.0 - 200 0 0 7\r\n" +
        "2026-11-01 10:00:03 192.0.2.1 GET /index.php do=stay 443 - 198.51.100.11 curl/8.0 - 200 0 0 7\r\n" +
        "2026-11-01 10:00:04 192.0.2.1 POST /upload.ashx - 443 - 198.51.100.12 curl/8.0 - 500 0 0 3\r\n" +
        "2026-11-01 10:00:05 192.0.2.1 GET /upload.ashx - 443 - 198.51.100.12 curl/8.0 - 404 0 0 3\r\n";

    private static readonly string[] Expected = { "CVE-2021-0010, CVE-2021-0011", "CVE-2018-0020", "CVE-2022-0030" };

    private static CveMatcher Signatures(string stamp = "one") => new(new[]
    {
        CveMatcherTests.Sig("CVE-2021-0010", "Critical", "/cgi-bin/../etc/passwd"),
        CveMatcherTests.Sig("CVE-2021-0011", "High", "/cgi-bin/*/etc/passwd"),
        CveMatcherTests.Sig("CVE-2018-0020", "Medium", "/index.php", "do=go&id=*"),
        CveMatcherTests.Sig("CVE-2022-0030", "High", "/upload.ashx", null, "POST"),
    }, stamp);

    private static Fixture WithProbes() => new Fixture(days: 1, seed: 5).Then(f =>
    {
        f.Store.Cves = Signatures();
        File.AppendAllText(Directory.GetFiles(f.Logs).OrderBy(x => x).Last(), Probes);
        f.Store.Import(f.Source.Id);
    });

    private static List<RawRow> AllRows(Fixture fx) =>
        new RawLog(fx.Store).Rows(new RawLogQuery { Scope = fx.Scope(), Limit = 10_000_000 }).ToList();

    private static string[] Cves(Fixture fx) =>
        AllRows(fx).Where(r => r.Cve != "").OrderBy(r => r.TimestampUtc).Select(r => r.Cve).ToArray();

    private static long Count(Fixture fx, FilterField field, string value, FilterAction action = FilterAction.ShowOnly) =>
        new RawLog(fx.Store).Count(fx.Scope().With(
            filters: new[] { new FilterDefinition { Field = field, Value = value, Action = action } }));

    [Fact]
    public void An_import_marks_the_lines_that_match_and_no_others()
    {
        using var fx = WithProbes();
        Assert.Equal(Expected, Cves(fx));
        var rows = AllRows(fx);
        Assert.Equal("Critical", rows.Single(r => r.Cve.Contains(',')).CveSeverity);
        Assert.All(rows.Where(r => r.Cve == ""), r => Assert.Equal("", r.CveSeverity));
    }

    [Fact]
    public void Stored_lines_are_matched_again_when_the_signatures_change()
    {
        using var fx = WithProbes();
        fx.Store.EnsureCves();
        Assert.False(fx.Store.NeedsCves);
        fx.Store.Cves = new CveMatcher(new[] { CveMatcherTests.Sig("CVE-2030-0001", "Low", "/index.php", "do=stay") }, "two");
        Assert.True(fx.Store.NeedsCves);
        fx.Store.EnsureCves();
        Assert.False(fx.Store.NeedsCves);
        Assert.Equal(new[] { "CVE-2030-0001" }, Cves(fx));
        // Matching stored lines gives what the import gave.
        fx.Store.Cves = Signatures("three");
        fx.Store.EnsureCves();
        Assert.Equal(Expected, Cves(fx));
    }

    [Fact]
    public void Lines_an_older_version_added_are_matched_too()
    {
        using var fx = WithProbes();
        fx.Store.EnsureCves();
        Assert.False(fx.Store.NeedsCves);
        // An older build knows nothing of cve_targets or the marker.
        fx.Store.Exec("DELETE FROM cve_targets");
        fx.Store.Exec("UPDATE meta SET value = CAST(value AS INTEGER) - 1 WHERE key = 'cve_upto'");
        Assert.True(fx.Store.NeedsCves);
        Assert.Equal(3, Count(fx, FilterField.Cve, "", FilterAction.Hide));
        Assert.False(fx.Store.NeedsCves);
    }

    [Fact]
    public void Filters_pick_whole_cells()
    {
        using var fx = WithProbes();
        int all = AllRows(fx).Count;
        Assert.Equal(1, Count(fx, FilterField.Cve, "CVE-2021-0010, CVE-2021-0011"));
        Assert.Equal(1, Count(fx, FilterField.Cve, "*cve-2021-0011*"));
        Assert.Equal(all - 3, Count(fx, FilterField.Cve, ""));
        Assert.Equal(3, Count(fx, FilterField.Cve, "", FilterAction.Hide));
        Assert.Equal(1, Count(fx, FilterField.CveSeverity, "high"));
        Assert.Equal(0, Count(fx, FilterField.Cve, "CVE-1999-0001"));
    }

    [Theory]
    [InlineData("cve != ''", 3)]
    [InlineData("cve = 'CVE-2021-0011'", 1)] // one of two on its line
    [InlineData("cve = 'CVE-2021-0010, CVE-2021-0011'", 1)]
    [InlineData("cve like 'CVE-2021-%'", 1)]
    [InlineData("vulnerability contains '2018'", 1)]
    [InlineData("severity in (Critical, High)", 2)]
    [InlineData("severity != '' and status = 500", 1)]
    [InlineData("cve = 'CVE-2018-0020' or cve = 'CVE-2022-0030'", 2)]
    public void The_query_box_knows_them(string query, int lines)
    {
        using var fx = WithProbes();
        Assert.True(RawQuery.Parse(query).Ok);
        Assert.Equal(lines, Count(fx, FilterField.RawQuery, query));
    }

    [Fact]
    public void Not_a_CVE_is_every_other_line()
    {
        using var fx = WithProbes();
        Assert.Equal(AllRows(fx).Count - 1, Count(fx, FilterField.RawQuery, "cve != 'CVE-2021-0011'"));
    }

    [Fact]
    public void Value_lists_count_every_line_and_severity_sorts_by_how_bad()
    {
        using var fx = WithProbes();
        var raw = new RawLog(fx.Store);
        var rows = AllRows(fx);
        foreach (var (column, of) in new (RawColumn, Func<RawRow, string>)[]
                 { (RawColumn.Cve, r => r.Cve), (RawColumn.CveSeverity, r => r.CveSeverity) })
        {
            var expected = rows.GroupBy(of).ToDictionary(g => g.Key, g => (long)g.Count());
            Assert.Equal(expected, raw.DistinctValues(fx.Scope(), column).ToDictionary(v => v.Value, v => v.Count));
        }
        var top = raw.Rows(new RawLogQuery { Scope = fx.Scope(), SortBy = RawColumn.CveSeverity, Limit = 4 });
        Assert.Equal(new[] { "Critical", "High", "Medium", "" }, top.Select(r => r.CveSeverity));
        Assert.Equal("CVE-2022-0030", raw.Rows(new RawLogQuery { Scope = fx.Scope(), SortBy = RawColumn.Cve, Limit = 1 })[0].Cve);
    }

    [Fact]
    public void A_CSV_export_has_the_threat_and_CVE_columns()
    {
        using var fx = WithProbes();
        var csv = new StringWriter();
        Export.CsvExport.WriteRawLog(new RawLog(fx.Store), new RawLogQuery { Scope = fx.Scope() },
            new[] { RawColumn.Page, RawColumn.Threat, RawColumn.Cve, RawColumn.CveSeverity }, TimeZoneInfo.Utc, false, csv);
        var lines = csv.ToString().TrimStart((char)0xFEFF).Split("\r\n");
        Assert.Equal("Page,Threat,CVE,CVE severity", lines[0]);
        Assert.Contains("/cgi-bin/.%2e/etc/passwd,Path traversal,\"CVE-2021-0010, CVE-2021-0011\",Critical", lines);
    }

    [Fact]
    public void The_expanded_line_names_what_matched()
    {
        using var fx = WithProbes();
        var rows = AllRows(fx);
        var raw = new RawLog(fx.Store);
        Assert.Equal(new[] { "cve-2021-0010", "cve-2021-0011" },
            raw.Detail(rows.Single(r => r.Cve.Contains(',')).Id)!.Cves.Select(c => c.TemplateId));
        Assert.Empty(raw.Detail(rows.First(r => r.Cve == "").Id)!.Cves);
    }

    [Fact]
    public void A_schema_5_database_gets_its_CVEs()
    {
        using var fx = WithProbes();
        var path = fx.Store.Path;
        fx.Store.Dispose();
        using (var db = new SqliteConnection($"Data Source={path};Pooling=False"))
        {
            db.Open();
            using var cmd = db.CreateCommand();
            cmd.CommandText = "DROP TABLE cve_targets; DELETE FROM meta WHERE key = 'cve_signatures'; " +
                              "UPDATE meta SET value = '5' WHERE key = 'schema'";
            cmd.ExecuteNonQuery();
        }
        using var store = new LogStore(path);
        Assert.Equal(Schema.Version, store.SchemaVersion);
        Assert.False(store.NeedsCves);
        store.Cves = Signatures();
        store.EnsureCves();
        Assert.Equal(3, new RawLog(store).Rows(new RawLogQuery { Scope = fx.Scope(), Limit = 1_000_000 }).Count(r => r.Cve != ""));
    }
}
