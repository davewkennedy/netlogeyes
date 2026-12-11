using System.Text;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;
using NetLogEyes.Core.Testing;

namespace NetLogEyes.Core.Tests;

// Fixes from Peggy's milestone 1-2 review.

public class FilterFileValidationTests
{
    [Theory]
    [InlineData("""{ "filters": null }""", "null")]
    [InlineData("""{ "filters": [ null ] }""", "filter 1")]
    [InlineData("""{ "filters": [ { "field": "Ip", "value": "192.0.2.1", "lifetime": "AlwaysOn" }, { "field": "Ip", "value": null, "lifetime": "AlwaysOn" } ] }""", "filter 2 has no value")]
    [InlineData("""{ "filters": [ { "field": "Page", "lifetime": "AlwaysOn", "value": "  " } ] }""", "empty value")]
    [InlineData("""{ "filters": [ { "field": 99, "value": "x", "lifetime": "AlwaysOn" } ] }""", "unknown field")]
    [InlineData("""{ "filters": [ { "field": "Ip", "value": "x", "action": 7, "lifetime": "AlwaysOn" } ] }""", "unknown action")]
    [InlineData("""{ "filters": [ { "field": "Ip", "value": "x", "lifetime": 5 } ] }""", "unknown lifetime")]
    [InlineData("""{ "filters": [ { "field": "Ip", "value": "x", "lifetime": "AlwaysOn", "scope": 4 } ] }""", "unknown scope")]
    [InlineData("""{ "filters": [ { "field": "Nope", "value": "x" } ] }""", "field \"Nope\" is unknown")]
    [InlineData("""[ 1, 2 ]""", "line 1")]
    public void Bad_files_report_an_error_and_never_throw(string json, string expected)
    {
        var load = FilterFile.Parse(json);
        Assert.Empty(load.Filters);
        Assert.NotNull(load.Error);
        Assert.Contains(expected, load.Error);
        Assert.Contains("file was not changed", load.Error);
    }

    [Fact]
    public void Empty_query_or_referrer_means_none_and_loads()
    {
        var load = FilterFile.Parse("""
            { "filters": [ { "field": "Referrer", "value": "", "action": "Hide", "lifetime": "AlwaysOn", "id": null } ] }
            """);
        Assert.Null(load.Error);
        var f = Assert.Single(load.Filters);
        Assert.Equal("", f.Value);
        Assert.False(string.IsNullOrEmpty(f.Id));
    }

    [Fact]
    public void A_null_document_is_an_empty_list() =>
        Assert.Equal(new FilterFileLoad(Array.Empty<FilterDefinition>(), null).Error, FilterFile.Parse("null").Error);
}

public class IpRangeStrictTests
{
    [Theory]
    [InlineData("198.51.100")] // IPAddress reads a.b.c as a.b.0.c
    [InlineData("10.1")]
    [InlineData("1")]
    [InlineData("3221225985")]
    [InlineData("198.51.100.256")]
    [InlineData("198.51.100.1.5")]
    [InlineData("198.51.100.1.")]
    [InlineData("198.51.100/24")]
    [InlineData("198.51.100.0/33")]
    [InlineData("198.51.100.0/-1")]
    [InlineData("0x7f.1.1.1")]
    [InlineData("1..2.3")]
    [InlineData(".51.100.")]
    [InlineData("*")]
    [InlineData("abc")]
    [InlineData("198.51.x.*")]
    [InlineData("2001:db8:zz::")]
    public void Rejects_anything_but_four_numbers_cidr_or_a_prefix(string text) =>
        Assert.False(IpRange.TryParse(text, out _));

    [Theory]
    [InlineData("198.51.100.7", "198.51.100.7", true)]
    [InlineData("198.51.100.7", "198.51.100.70", false)]
    [InlineData("198.51.100.", "198.51.100.7", true)]
    [InlineData("198.51.100.*", "198.51.100.7", true)]
    [InlineData("198.51.*", "198.51.100.7", true)]
    [InlineData("198.51.*", "192.0.2.7", false)]
    [InlineData("198.51.100.1*", "198.51.100.15", true)]
    [InlineData("198.51.100.1*", "198.51.100.150", true)]
    [InlineData("198.51.100.1*", "198.51.100.2", false)]
    [InlineData("198.51.100.0/24", "198.51.100.200", true)]
    [InlineData("0.0.0.0/0", "203.0.113.1", true)]
    [InlineData("2001:db8::1", "2001:db8::1", true)]
    [InlineData("2001:db8:", "2001:db8::1", true)]
    [InlineData("2001:db8:*", "2001:db8::1", true)]
    public void Accepts_addresses_ranges_and_prefixes(string pattern, string ip, bool contains)
    {
        Assert.True(IpRange.TryParse(pattern, out var r));
        Assert.Equal(contains, r.Contains(ip));
    }
}

public class ProbeTests
{
    [Theory]
    [InlineData("/wp-login.php")]
    [InlineData("/WP-LOGIN.PHP")]
    [InlineData("/wp-admin/setup-config.php")]
    [InlineData("/blog/wp-includes/wlwmanifest.xml")]
    [InlineData("/wordpress/wp-admin/")]
    [InlineData("/wp-config.php.bak")]
    [InlineData("/xmlrpc.php")]
    [InlineData("/.env")]
    [InlineData("/api/.env")]
    [InlineData("/.env.production")]
    [InlineData("/.git/config")]
    [InlineData("/.aws/credentials")]
    [InlineData("/phpmyadmin/index.php")]
    [InlineData("/phpMyAdmin4.8/")]
    [InlineData("/pma/")]
    [InlineData("/cgi-bin/luci")]
    [InlineData("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php")]
    [InlineData("/console")]
    [InlineData("/console/")]
    [InlineData("/shell")]
    [InlineData("/shell.php")]
    [InlineData("/backup")]
    [InlineData("/backup.zip")]
    [InlineData("/db/dump.sql")]
    [InlineData("/manager/html")]
    [InlineData("/../../etc/passwd")]
    [InlineData("/actuator/health")]
    [InlineData("/solr/admin/info/system")]
    [InlineData("/owa/auth/logon.aspx")]
    [InlineData("/autodiscover/autodiscover.xml")]
    [InlineData("/.DS_Store")]
    [InlineData("/server-status")]
    [InlineData("/.vscode/sftp.json")]
    [InlineData("/HNAP1/")]
    [InlineData("/boaform/admin/formLogin")]
    [InlineData("/admin.php")]
    [InlineData("/config.php")]
    [InlineData("/.htaccess")]
    [InlineData("/web.config")]
    public void Scanner_paths_are_probes(string path) => Assert.True(RequestKinds.IsProbe(path));

    // A developer blog writes about all of these.
    [Theory]
    [InlineData("/blog/shell-scripting/")]
    [InlineData("/blog/powershell-tips/")]
    [InlineData("/console-tips/")]
    [InlineData("/blog/console/")]
    [InlineData("/backup-guide/")]
    [InlineData("/blog/backup/")]
    [InlineData("/blog/backups-that-work/")]
    [InlineData("/blog/admin-dashboards/")]
    [InlineData("/admin-tools/")]
    [InlineData("/blog/config-files-explained/")]
    [InlineData("/blog/wp-to-static-site/")]
    [InlineData("/blog/wordpress-migration/")]
    [InlineData("/blog/php-is-fine/")]
    [InlineData("/blog/phpmyadmin-alternatives/")]
    [InlineData("/blog/env-vars-done-right/")]
    [InlineData("/blog/dotenv/")]
    [InlineData("/blog/git-worktrees/")]
    [InlineData("/blog/github-actions/")]
    [InlineData("/blog/sql-tips/")]
    [InlineData("/blog/solr-vs-elastic/")]
    [InlineData("/projects/shell/")]
    [InlineData("/blog/etc-and-passwd-files/")]
    [InlineData("/manager/")]
    public void Blog_slugs_with_those_words_are_not_probes(string path)
    {
        Assert.False(RequestKinds.IsProbe(path));
        Assert.True(RequestKinds.IsPageView("GET", path, 200));
    }

    [Fact]
    public void A_reader_of_a_shell_scripting_post_is_a_person()
    {
        using var fx = new Fixture(days: 1);
        const string ua = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/142.0.0.0+Safari/537.36";
        var file = Directory.GetFiles(fx.Logs).Single();
        File.AppendAllText(file,
            $"2026-11-01 23:50:00 192.0.2.10 GET /blog/shell-scripting/ - 443 - 198.51.100.252 {ua} - 200 0 0 9\r\n" +
            $"2026-11-01 23:50:01 192.0.2.10 GET /assets/css/site.css - 443 - 198.51.100.252 {ua} https://example.com/blog/shell-scripting/ 200 0 0 2\r\n");
        fx.Store.Import(fx.Source.Id);
        var a = new Analytics(fx.Store);
        var me = fx.Scope(false, new FilterDefinition { Field = FilterField.Ip, Value = "198.51.100.252" });
        Assert.Equal(VisitorLabel.Person, a.Visitors(me, null, 0, 5).Single().Label);
        Assert.Equal(1, a.Totals(me).PageViews);
        Assert.Contains(a.TopPages(fx.Scope(people: true), 50), p => p.Name == "/blog/shell-scripting/");
    }
}

public class WildcardFilterTests : IClassFixture<ImportedFixture>
{
    private readonly Fixture _fx;
    private readonly RawLog _raw;

    public WildcardFilterTests(ImportedFixture f)
    {
        _fx = f.Fx;
        _raw = new RawLog(_fx.Store);
    }

    private long N(FilterField field, string value, FilterAction action = FilterAction.ShowOnly) =>
        _raw.Count(_fx.Scope(false, new FilterDefinition { Field = field, Value = value, Action = action }));

    private long All => _raw.Count(_fx.Scope());

    [Fact]
    public void Status_wildcards_match_the_code_as_text()
    {
        Assert.True(N(FilterField.Status, "404") > 0);
        Assert.Equal(N(FilterField.Status, "404"), N(FilterField.Status, "40*"));
        Assert.Equal(N(FilterField.Status, "4xx"), N(FilterField.Status, "4*"));
        Assert.Equal(N(FilterField.Status, "5xx"), N(FilterField.Status, "5*"));
        Assert.Equal(0, N(FilterField.Status, "[45]*")); // only '*' is special
        Assert.Equal(All, N(FilterField.Status, "*"));
        Assert.Equal(N(FilterField.Status, "200") + N(FilterField.Status, "500"), N(FilterField.Status, "*00"));
        Assert.Equal(All - N(FilterField.Status, "404"), N(FilterField.Status, "*4*", FilterAction.Hide));
    }

    [Fact]
    public void Method_wildcards()
    {
        long post = N(FilterField.Method, "POST");
        Assert.True(post > 0);
        Assert.Equal(post, N(FilterField.Method, "p*"));
        Assert.Equal(post, N(FilterField.Method, "*os*"));
        Assert.Equal(All - post, N(FilterField.Method, "P*", FilterAction.Hide));
        Assert.Equal(N(FilterField.Method, "GET"), N(FilterField.Method, "get"));
        // LIKE's own wildcards are plain characters here.
        Assert.Equal(0, N(FilterField.Method, "_ET"));
        Assert.Equal(0, N(FilterField.Method, "%"));
    }

    [Theory]
    [InlineData(FilterField.Browser, "Chrome", "*hrom*")]
    [InlineData(FilterField.Browser, "Chrome", "chr*")]
    [InlineData(FilterField.Os, "Windows", "*INDOWS")]
    [InlineData(FilterField.Device, "Phone", "*hone")]
    [InlineData(FilterField.Label, "Known bot", "known*")]
    [InlineData(FilterField.Label, "Known bot", "*nownbo*")] // the enum name KnownBot
    [InlineData(FilterField.ReferrerHost, "linkedin.com", "*linkedin*")]
    [InlineData(FilterField.ReferrerGroup, "LinkedIn", "*Link*")]
    [InlineData(FilterField.ReferrerGroup, "Direct / none", "direct*")]
    public void Text_fields_take_wildcards(FilterField field, string exact, string pattern)
    {
        long n = N(field, exact);
        Assert.True(n > 0);
        Assert.Equal(n, N(field, pattern));
        Assert.Equal(All - n, N(field, pattern, FilterAction.Hide));
        Assert.Equal(0, N(field, "*no-such-thing*"));
    }

    [Fact]
    public void A_label_wildcard_can_pick_several_labels()
    {
        Assert.Equal(N(FilterField.Label, "Known bot") + N(FilterField.Label, "Likely bot"), N(FilterField.Label, "*bot"));
        Assert.Equal(All, N(FilterField.Label, "*"));
    }
}

/// <summary>What the database says about visitors, independent of ids.</summary>
internal static class Snapshot
{
    public static List<string> Of(LogStore store)
    {
        var rows = new List<string>();
        using (var cmd = store.Cmd("""
            SELECT i.text, a.text, v.label, v.reason, v.requests, v.pages, v.assets, v.first_ts, v.last_ts,
                (SELECT COUNT(*) FROM visits vi WHERE vi.visitor_id = v.id),
                (SELECT group_concat(vi.start_ts || '-' || vi.end_ts || ':' || vi.requests, ',')
                    FROM (SELECT * FROM visits WHERE visitor_id = v.id ORDER BY start_ts) vi)
            FROM visitors v JOIN ips i ON i.id = v.ip_id JOIN agents a ON a.id = v.agent_id
            """))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                rows.Add(string.Join('|', Enumerable.Range(0, r.FieldCount).Select(i => r.IsDBNull(i) ? "" : r.GetValue(i).ToString())));
        rows.Sort(StringComparer.Ordinal);
        using (var cmd = store.Cmd("SELECT COUNT(*) FROM visits"))
            rows.Add("visits " + cmd.ExecuteScalar());
        using (var cmd = store.Cmd("SELECT COUNT(*) FROM visits WHERE visitor_id NOT IN (SELECT id FROM visitors)"))
            rows.Add("orphan visits " + cmd.ExecuteScalar());
        using (var cmd = store.Cmd("SELECT COUNT(*) FROM requests WHERE visit_id IS NULL OR visit_id NOT IN (SELECT id FROM visits)"))
            rows.Add("requests without a visit " + cmd.ExecuteScalar());
        rows.Add("own hosts " + string.Join(',', store.Sites()[0].OwnHosts));
        return rows;
    }
}

public class RemovalTests
{
    [Fact]
    public void Removing_a_source_recomputes_visitors_as_if_it_was_never_imported()
    {
        using var fx = new Fixture(days: 3, seed: 5);
        var second = Path.Combine(fx.Folder, "logs2");
        // Later days, same address pool: many visitors appear in both.
        FakeLogGenerator.Generate(second, new DateOnly(2026, 11, 4), 3, seed: 6);
        var src2 = fx.Store.AddSource(fx.Site.Id, second);
        fx.Store.Import(fx.Source.Id);
        fx.Store.Import(src2.Id);
        var both = Snapshot.Of(fx.Store);

        fx.Store.RemoveSource(src2.Id);
        var after = Snapshot.Of(fx.Store);
        Assert.NotEqual(both, after);

        using var only = new Fixture(days: 3, seed: 5);
        only.Store.Import(only.Source.Id);
        Assert.Equal(Snapshot.Of(only.Store), after);
        var a = new Analytics(fx.Store);
        var b = new Analytics(only.Store);
        Assert.Equal(b.Totals(only.Scope()), a.Totals(fx.Scope()));
        Assert.Equal(b.NewVsReturning(only.Scope()), a.NewVsReturning(fx.Scope()));
        Assert.Equal(b.Totals(only.Scope()).Requests, fx.Store.Sources(fx.Site.Id).Single().Lines);
    }

    [Fact]
    public void Removing_the_last_source_leaves_nothing_behind()
    {
        using var fx = new Fixture(days: 2);
        fx.Store.Import(fx.Source.Id);
        Assert.NotEmpty(fx.Store.Sites()[0].OwnHosts);
        fx.Store.RemoveSource(fx.Source.Id);
        foreach (var table in new[] { "requests", "visitors", "visits", "files", "sources" })
        {
            using var cmd = fx.Store.Cmd($"SELECT COUNT(*) FROM {table}");
            Assert.Equal(0L, (long)cmd.ExecuteScalar()!);
        }
        Assert.Empty(fx.Store.Sites()[0].OwnHosts);
    }

    [Fact]
    public void A_file_that_got_shorter_is_reread_and_its_visitors_recomputed()
    {
        using var fx = new Fixture(days: 3, seed: 9);
        fx.Store.Import(fx.Source.Id);
        var file = Directory.GetFiles(fx.Logs).OrderBy(f => f).Last();
        var lines = File.ReadAllLines(file);
        File.WriteAllLines(file, lines.Take(lines.Length / 3));
        var result = fx.Store.Import(fx.Source.Id);
        Assert.Contains(result.Warnings, w => w.Contains("got shorter"));

        using var fresh = new Fixture(days: 3, seed: 9);
        var freshFile = Directory.GetFiles(fresh.Logs).OrderBy(f => f).Last();
        File.WriteAllLines(freshFile, lines.Take(lines.Length / 3));
        fresh.Store.Import(fresh.Source.Id);
        Assert.Equal(Snapshot.Of(fresh.Store), Snapshot.Of(fx.Store));

        // Emptied completely: read once, then left alone.
        File.WriteAllText(file, "");
        Assert.Contains(fx.Store.Import(fx.Source.Id).Warnings, w => w.Contains("got shorter"));
        Assert.DoesNotContain(fx.Store.Import(fx.Source.Id).Warnings, w => w.Contains("got shorter"));
    }
}

public class SmallFixTests
{
    [Fact]
    public void Source_lines_count_requests_not_header_lines()
    {
        using var fx = new Fixture(days: 3);
        fx.Store.Import(fx.Source.Id);
        var dataLines = Directory.GetFiles(fx.Logs).Sum(f => File.ReadLines(f).Count(l => !l.StartsWith('#')));
        Assert.Equal(dataLines, fx.Store.Sources(fx.Site.Id).Single().Lines);
    }

    [Fact]
    public void A_byte_order_mark_is_not_an_unreadable_line()
    {
        using var fx = new Fixture(days: 1);
        var file = Directory.GetFiles(fx.Logs).Single();
        var text = File.ReadAllText(file);
        File.WriteAllText(file, text, new UTF8Encoding(true));
        var result = fx.Store.Import(fx.Source.Id);
        Assert.Equal(0, result.SkippedLines);
        Assert.Empty(result.Warnings);
        Assert.Equal(text.Split("\r\n").Count(l => l.Length > 0 && !l.StartsWith('#')), result.NewLines);

        var raw = new RawLog(fx.Store);
        var first = raw.Rows(new RawLogQuery { Scope = fx.Scope(), Descending = false }).First();
        var d = raw.Detail(first.Id)!;
        Assert.Equal(text.Split("\r\n").First(l => !l.StartsWith('#')), d.OriginalLine);
        Assert.Equal(15, d.Fields.Count);
    }

    [Fact]
    public void A_line_that_starts_the_file_with_a_mark_still_comes_back()
    {
        using var fx = new Fixture(days: 1);
        var file = Directory.GetFiles(fx.Logs).Single();
        var data = File.ReadAllLines(file).Where(l => !l.StartsWith('#')).Take(3);
        File.WriteAllText(file, string.Join("\r\n", data) + "\r\n", new UTF8Encoding(true));
        var result = fx.Store.Import(fx.Source.Id);
        Assert.Equal(3, result.NewLines);
        var raw = new RawLog(fx.Store);
        var first = raw.Rows(new RawLogQuery { Scope = fx.Scope(), Descending = false }).First();
        Assert.Equal(data.First(), raw.Detail(first.Id)!.OriginalLine);
    }

    [Fact]
    public void Detail_sees_a_fields_line_added_after_it_last_looked()
    {
        using var fx = new Fixture(days: 1);
        fx.Store.Import(fx.Source.Id);
        var raw = new RawLog(fx.Store);
        var first = raw.Rows(new RawLogQuery { Scope = fx.Scope(), Descending = false }).First();
        Assert.Equal(15, raw.Detail(first.Id)!.Fields.Count); // scans and remembers the file

        var file = Directory.GetFiles(fx.Logs).Single();
        File.AppendAllText(file,
            "#Fields: date time c-ip cs-method cs-uri-stem sc-status\r\n" +
            "2026-11-01 23:59:59 198.51.100.253 GET /late/ 200\r\n");
        fx.Store.Import(fx.Source.Id);
        var only = fx.Scope(false, new FilterDefinition { Field = FilterField.Ip, Value = "198.51.100.253" });
        var late = raw.Detail(raw.Rows(new RawLogQuery { Scope = only }).Single().Id)!;
        Assert.Equal(new[] { "date", "time", "c-ip", "cs-method", "cs-uri-stem", "sc-status" }, late.Fields.Select(f => f.Key));
        Assert.NotNull(late.OriginalLine);
        Assert.Equal(15, raw.Detail(first.Id)!.Fields.Count);
    }
}
