using Microsoft.Data.Sqlite;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Export;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Tests;

// Milestone 4, Core side: masking inside text, IP sort order, the raw
// log's own time range.

public class MaskTextTests
{
    [Theory]
    // Addresses in text are masked...
    [InlineData("Fetcher/1.0 (from 203.0.113.7; +http://203.0.113.8/bot)", "Fetcher/1.0 (from 203.0.113.x; +http://203.0.113.x/bot)")]
    [InlineData("ip=198.51.100.77", "ip=198.51.100.x")]
    [InlineData("http://203.0.113.9/links", "http://203.0.113.x/links")]
    [InlineData("https://example.org/ip/198.51.100.5", "https://example.org/ip/198.51.100.x")]
    [InlineData("https://example.org/198.51.100.5/", "https://example.org/198.51.100.x/")]
    [InlineData("user@192.0.2.44", "user@192.0.2.x")]
    [InlineData("198.51.100.1,198.51.100.2", "198.51.100.x,198.51.100.x")]
    [InlineData("http://[2001:db8::5]:8080/", "http://[2001:db8:0:x]:8080/")]
    [InlineData("from 2001:db8:1:2::7 today", "from 2001:db8:1:x today")]
    // ...version numbers are not.
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0")]
    [InlineData("YaBrowser/24.1.0.0 OPR/105.0.0.0", "YaBrowser/24.1.0.0 OPR/105.0.0.0")]
    [InlineData("(compatible;Chrome/192.0.2.4)", "(compatible;Chrome/192.0.2.4)")]
    [InlineData("build 192.0.2.4.5", "build 192.0.2.4.5")]
    [InlineData("v192.0.2.4", "v192.0.2.4")]
    [InlineData("192.0.2.256 and 192.0.2", "192.0.2.256 and 192.0.2")]
    [InlineData("at 14:05:00", "at 14:05:00")]
    [InlineData("2001:db8::1::2", "2001:db8::1::2")]
    [InlineData("", "")]
    public void Masks_addresses_but_not_versions(string text, string expected) =>
        Assert.Equal(expected, IpRange.MaskText(text));

    [Fact]
    public void Null_is_empty() => Assert.Equal("", IpRange.MaskText(null));

    [Fact]
    public void Csv_masks_inside_text_only_when_asked()
    {
        using var fx = new Fixture(days: 1, seed: 4);
        fx.Store.Import(fx.Source.Id);
        var cols = new[] { RawColumn.Ip, RawColumn.Query, RawColumn.Referrer, RawColumn.Agent };
        string Export(bool mask)
        {
            var sw = new StringWriter();
            CsvExport.WriteRawLog(new RawLog(fx.Store), new RawLogQuery { Scope = fx.Scope() }, cols, TimeZoneInfo.Utc, mask, sw);
            return sw.ToString();
        }

        var plain = Export(false);
        Assert.Contains("from 203.0.113.7;", plain); // (IIS logs a "+" in an agent as a space)
        Assert.Contains("http://203.0.113.8/bot", plain);
        Assert.Contains("ip=198.51.100.77", plain);

        var masked = Export(true);
        Assert.Contains("from 203.0.113.x;", masked);
        Assert.Contains("http://203.0.113.x/bot", masked);
        Assert.Contains("ip=198.51.100.x", masked);
        Assert.Contains("http://203.0.113.x/links", masked);
        // No whole address left anywhere, yet browser versions survive.
        Assert.DoesNotMatch(@"(?<![\w.])(192\.0\.2|198\.51\.100|203\.0\.113)\.\d", masked);
        Assert.Matches(@"Chrome/\d+\.0\.0\.0", masked);
    }
}

public class IpSortTests
{
    private static Fixture Make()
    {
        return new Fixture(days: 1, seed: 9).Then(fx =>
        {
            var file = Directory.GetFiles(fx.Logs).Single();
            // An IPv6 visitor and a few addresses whose text order is wrong.
            File.AppendAllText(file,
                "2026-11-01 23:59:50 192.0.2.10 GET / - 443 - 2001:db8::5 Mozilla/5.0+(X11;+Linux+x86_64) - 200 0 0 9\r\n" +
                "2026-11-01 23:59:51 192.0.2.10 GET / - 443 - 2001:db8::1:0 Mozilla/5.0+(X11;+Linux+x86_64) - 200 0 0 9\r\n" +
                "2026-11-01 23:59:52 192.0.2.10 GET / - 443 - 192.0.2.9 Mozilla/5.0+(X11;+Linux+x86_64) - 200 0 0 9\r\n" +
                "2026-11-01 23:59:53 2001:db8::a GET / - 443 - 192.0.2.100 Mozilla/5.0+(X11;+Linux+x86_64) - 200 0 0 9\r\n");
            fx.Store.Import(fx.Source.Id);
        });
    }

    private static void AssertSorted(IReadOnlyList<string?> ips, bool desc)
    {
        for (int i = 1; i < ips.Count; i++)
        {
            int c = IpRange.CompareKeys(IpRange.SortKey(ips[i - 1]), IpRange.SortKey(ips[i]));
            Assert.True(desc ? c >= 0 : c <= 0, $"{ips[i - 1]} then {ips[i]}");
        }
    }

    [Fact]
    public void Keys_put_ipv4_first_then_ipv6_by_value()
    {
        var order = new[] { "not an ip", "2001:db8::1:0", "198.51.100.10", "2001:db8::5", "192.0.2.9", "198.51.100.9", "192.0.2.100" }
            .OrderBy(IpRange.SortKey, Comparer<byte[]>.Create(IpRange.CompareKeys)).ToArray();
        Assert.Equal(new[] { "192.0.2.9", "192.0.2.100", "198.51.100.9", "198.51.100.10", "2001:db8::5", "2001:db8::1:0", "not an ip" }, order);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Raw_log_and_export_sort_addresses_by_value(bool desc)
    {
        using var fx = Make();
        var raw = new RawLog(fx.Store);
        var q = new RawLogQuery { Scope = fx.Scope(), SortBy = RawColumn.Ip, Descending = desc, Limit = 1_000_000 };
        var rows = raw.Rows(q);
        AssertSorted(rows.Select(r => r.Ip).ToList(), desc);
        // The largest address is IPv6, and IPv6 comes after every IPv4.
        Assert.Equal("2001:db8::1:0", desc ? rows[0].Ip : rows[^1].Ip);
        // 192.0.2.9 comes before 192.0.2.100 going up, unlike text order.
        var ips = rows.Select(r => r.Ip).ToList();
        Assert.True(desc ? ips.IndexOf("192.0.2.9") > ips.IndexOf("192.0.2.100") : ips.IndexOf("192.0.2.9") < ips.IndexOf("192.0.2.100"));

        // The CSV export (which ranks in C#) gives the same order, and a page matches too.
        var sw = new StringWriter();
        CsvExport.WriteRawLog(raw, q, new[] { RawColumn.Ip }, TimeZoneInfo.Utc, false, sw);
        Assert.Equal(ips, CsvExportTests.Parse(sw.ToString()).Skip(1).Select(r => r[0]));
        var page = raw.Rows(new RawLogQuery { Scope = fx.Scope(), SortBy = RawColumn.Ip, Descending = desc, Offset = 10, Limit = 5 });
        Assert.Equal(ips.Skip(10).Take(5), page.Select(r => r.Ip));
    }

    [Fact]
    public void Server_addresses_sort_by_value_too()
    {
        using var fx = Make();
        var rows = new RawLog(fx.Store).Rows(new RawLogQuery { Scope = fx.Scope(), SortBy = RawColumn.ServerIp, Descending = false, Limit = 1_000_000 });
        AssertSorted(rows.Select(r => r.ServerIp).ToList(), false);
        Assert.Equal("2001:db8::a", rows.Last().ServerIp);
    }

    [Fact]
    public void An_older_database_gets_its_keys_when_opened()
    {
        using var fx = Make();
        var path = fx.Store.Path;
        fx.Store.Dispose();
        using (var db = new SqliteConnection($"Data Source={path};Pooling=False"))
        {
            db.Open();
            using var cmd = db.CreateCommand();
            // What a version 1 database looks like.
            cmd.CommandText = "ALTER TABLE ips DROP COLUMN sort_key; UPDATE meta SET value = '1' WHERE key = 'schema';";
            cmd.ExecuteNonQuery();
        }

        using var store = new LogStore(path);
        Assert.Equal(Schema.Version, store.SchemaVersion);
        using (var cmd = store.Cmd("SELECT COUNT(*) FROM ips WHERE sort_key IS NULL"))
            Assert.Equal(0L, (long)cmd.ExecuteScalar()!);
        var rows = new RawLog(store).Rows(new RawLogQuery { Scope = fx.Scope(), SortBy = RawColumn.Ip, Descending = false, Limit = 1_000_000 });
        AssertSorted(rows.Select(r => r.Ip).ToList(), false);
    }
}

public class ExtraFieldTests
{
    [Fact]
    public void Unknown_fields_survive_import_and_show_as_columns()
    {
        using var fx = new Fixture(days: 2, seed: 5);
        var file = Directory.GetFiles(fx.Logs).OrderBy(f => f).Last();
        // A log that starts writing two more fields part-way through.
        File.AppendAllText(file,
            "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs-version cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken X-Forwarded-For\r\n" +
            "2026-11-02 23:59:58 192.0.2.10 GET /about/ - 443 - 198.51.100.250 HTTP/1.1 Mozilla/5.0+(X11) - 200 0 0 9 =203.0.113.77\r\n" +
            "2026-11-02 23:59:59 192.0.2.10 GET /about/ - 443 - 198.51.100.251 HTTP/2 Mozilla/5.0+(X11) - 200 0 0 9 -\r\n");
        fx.Store.Import(fx.Source.Id);
        var raw = new RawLog(fx.Store);
        Assert.Equal(new[] { "cs-version", "X-Forwarded-For" }, raw.ExtraFields(fx.Site.Id));

        var rows = raw.Rows(new RawLogQuery { Scope = fx.Scope(), Limit = 3 });
        Assert.Equal("HTTP/2", rows[0].Extra!["cs-version"]);
        Assert.False(rows[0].Extra!.ContainsKey("X-Forwarded-For")); // logged as "-"
        Assert.Equal("=203.0.113.77", rows[1].Extra!["X-Forwarded-For"]);
        Assert.Null(rows[2].Extra); // an older line, before the new #Fields

        var sw = new StringWriter();
        CsvExport.WriteRawLog(raw, new RawLogQuery { Scope = fx.Scope() }, new[] { RawColumn.Ip }, TimeZoneInfo.Utc, true, sw,
            extraFields: raw.ExtraFields(fx.Site.Id));
        var csv = CsvExportTests.Parse(sw.ToString());
        Assert.Equal(new[] { "IP address", "cs-version", "X-Forwarded-For" }, csv[0]);
        Assert.Equal(new[] { "198.51.100.x", "HTTP/2", "" }, csv[1]);
        Assert.Equal(new[] { "198.51.100.x", "HTTP/1.1", "'=203.0.113.x" }, csv[2]); // guarded and masked
        Assert.Equal(new[] { "", "" }, csv[3].Skip(1));
    }
}

public class RawLogTimeRangeTests : IClassFixture<ImportedFixture>
{
    private readonly ImportedFixture _f;
    public RawLogTimeRangeTests(ImportedFixture f) => _f = f;

    [Fact]
    public void Rows_count_and_export_keep_to_the_range()
    {
        var fx = _f.Fx;
        var raw = new RawLog(fx.Store);
        var (from, to) = RawLogRange.Day(TimeZoneInfo.Utc, new DateOnly(2026, 11, 2));
        var q = new RawLogQuery { Scope = fx.Scope(), FromUtc = from, ToUtc = to, Limit = 1_000_000 };
        var rows = raw.Rows(q);
        Assert.NotEmpty(rows);
        Assert.All(rows, r => Assert.InRange(r.TimestampUtc, from, to.AddTicks(-1)));

        var all = raw.Rows(new RawLogQuery { Scope = fx.Scope(), Limit = 1_000_000 });
        Assert.Equal(all.Count(r => r.TimestampUtc >= from && r.TimestampUtc < to), rows.Count);
        Assert.Equal(rows.Count, raw.Count(q));
        Assert.True(raw.Count(q) < raw.Count(fx.Scope()));

        var sw = new StringWriter();
        Assert.Equal(rows.Count, CsvExport.WriteRawLog(raw, q, new[] { RawColumn.Time }, TimeZoneInfo.Utc, false, sw));
        var sorted = raw.Rows(new RawLogQuery { Scope = fx.Scope(), FromUtc = from, ToUtc = to, SortBy = RawColumn.Page, Limit = 1_000_000 });
        Assert.Equal(rows.Count, sorted.Count);
        sw = new StringWriter();
        Assert.Equal(rows.Count, CsvExport.WriteRawLog(raw, new RawLogQuery { Scope = fx.Scope(), FromUtc = from, ToUtc = to, SortBy = RawColumn.Page },
            new[] { RawColumn.Time }, TimeZoneInfo.Utc, false, sw));
    }

    [Fact]
    public void The_range_only_narrows_the_scope()
    {
        var fx = _f.Fx;
        var scope = new Core.Analysis.QueryScope
        {
            SiteId = fx.Site.Id,
            FromUtc = new DateTime(2026, 11, 2, 0, 0, 0, DateTimeKind.Utc),
            ToUtc = new DateTime(2026, 11, 3, 0, 0, 0, DateTimeKind.Utc),
        };
        var wide = new RawLogQuery { Scope = scope, FromUtc = new DateTime(2026, 10, 1, 0, 0, 0, DateTimeKind.Utc), ToUtc = new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc) };
        Assert.Equal(scope.FromUtc, wide.ScopeInRange.FromUtc);
        Assert.Equal(scope.ToUtc, wide.ScopeInRange.ToUtc);
        Assert.True(wide.ScopeInRange.ForRawLog);
        var raw = new RawLog(fx.Store);
        Assert.Equal(raw.Count(scope), raw.Count(wide));
        // No range at all: the scope as it is.
        Assert.Equal(raw.Count(scope), raw.Count(new RawLogQuery { Scope = scope }));
    }

    [Fact]
    public void Quick_choices()
    {
        var la = TimeZoneInfo.FindSystemTimeZoneById(OperatingSystem.IsWindows() ? "Pacific Standard Time" : "America/Los_Angeles");
        var now = new DateTime(2026, 11, 2, 3, 30, 0, DateTimeKind.Utc); // 1 Nov, 19:30 in LA
        Assert.Equal((now.AddHours(-1), now.AddSeconds(1)), RawLogRange.LastHour(now));
        Assert.Equal((now.AddHours(-24), now.AddSeconds(1)), RawLogRange.LastHours(now, 24));

        // 1 Nov 2026 in LA is the day the clocks go back: 25 hours long.
        var (from, to) = RawLogRange.Today(la, now);
        Assert.Equal(new DateTime(2026, 11, 1, 7, 0, 0, DateTimeKind.Utc), from);
        Assert.Equal(new DateTime(2026, 11, 2, 8, 0, 0, DateTimeKind.Utc), to);
        Assert.Equal((new DateTime(2026, 10, 31, 7, 0, 0, DateTimeKind.Utc), from), RawLogRange.Yesterday(la, now));
        Assert.Equal((new DateTime(2026, 11, 2, 0, 0, 0, DateTimeKind.Utc), new DateTime(2026, 11, 3, 0, 0, 0, DateTimeKind.Utc)),
            RawLogRange.Today(TimeZoneInfo.Utc, now));
    }
}
