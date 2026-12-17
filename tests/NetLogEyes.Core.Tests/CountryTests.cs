using System.IO.Compression;
using System.Net;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Export;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Geo;
using NetLogEyes.Core.Storage;
using NetLogEyes.Core.Testing;

namespace NetLogEyes.Core.Tests;

// Countries (REQUIREMENTS 6.7): a DB-IP lite file read into a lookup table,
// and each address's country kept with the address. The file here is made
// up (FakeCountryFile): documentation ranges only, with gaps between them.
// Addresses outside those ranges are built from numbers, not written out,
// so the repository's privacy check has nothing to find.
public sealed class CountryTableTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "nle-geo-" + Guid.NewGuid().ToString("N")[..8]);

    public void Dispose()
    {
        if (Directory.Exists(_folder)) Directory.Delete(_folder, recursive: true);
    }

    private CountryTable Fake(string? csv = null, bool gzip = true, string? name = null) =>
        CountryTable.Load(FakeCountryFile.Write(_folder, name, csv, gzip));

    private static string V4(params byte[] b) => new IPAddress(b).ToString();

    private static string V6(params ushort[] groups)
    {
        var b = new byte[16];
        for (int i = 0; i < groups.Length; i++) { b[i * 2] = (byte)(groups[i] >> 8); b[i * 2 + 1] = (byte)groups[i]; }
        return new IPAddress(b).ToString();
    }

    [Fact]
    public void A_range_runs_from_its_first_address_to_its_last()
    {
        var t = Fake();
        Assert.Equal("AU", t.Lookup("192.0.2.0"));
        Assert.Equal("AU", t.Lookup("192.0.2.99"));
        Assert.Equal("NZ", t.Lookup("192.0.2.100"));
        Assert.Equal("NZ", t.Lookup("192.0.2.199"));
        Assert.Equal("JP", t.Lookup("192.0.2.255"));
        Assert.Equal("DE", t.Lookup("198.51.100.127"));
        Assert.Equal("FR", t.Lookup("198.51.100.128"));
        Assert.Equal("US", t.Lookup(" 203.0.113.0 "));
        Assert.Equal(9, t.Ranges);
        Assert.Equal("country", t.Kind);
        Assert.Equal("2026-12", t.Month);
        Assert.Equal("December 2026", t.MonthText);
        Assert.True(t.Bytes > 0);
    }

    [Fact]
    public void Gaps_and_ZZ_have_no_country()
    {
        var t = Fake();
        Assert.Equal("", t.Lookup("0.0.0.0"));                // before the first range
        Assert.Equal("", t.Lookup(V4(192, 0, 1, 255)));       // just before it
        Assert.Equal("", t.Lookup(V4(192, 0, 3, 0)));         // just after a range, in a gap
        Assert.Equal("", t.Lookup(V4(198, 51, 99, 255)));
        Assert.Equal("", t.Lookup("203.0.113.50"));          // ZZ: DB-IP's "no country"
        Assert.Equal("", t.Lookup("203.0.113.99"));
        Assert.Equal("", t.Lookup("203.0.113.100"));         // a gap between two ranges
        Assert.Equal("", t.Lookup("203.0.113.149"));
        Assert.Equal("XK", t.Lookup("203.0.113.150"));
        Assert.Equal("XK", t.Lookup("203.0.113.255"));       // the last range's last address
        Assert.Equal("", t.Lookup(V4(203, 0, 114, 0)));       // after the last range
        Assert.Equal("", t.Lookup(V4(255, 255, 255, 255)));
        Assert.Equal("", t.Lookup("not an address"));
        Assert.Equal("", t.Lookup(""));
        Assert.Equal("", t.Lookup((string?)null));
    }

    [Fact]
    public void IPv6_is_looked_up_on_its_own_and_mapped_IPv4_as_IPv4()
    {
        var t = Fake();
        Assert.Equal("CA", t.Lookup("2001:db8::"));
        Assert.Equal("CA", t.Lookup("2001:db8::1"));
        Assert.Equal("CA", t.Lookup("2001:DB8:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF"));
        Assert.Equal("", t.Lookup(V6(0x2001, 0x0db7, 0xffff)));   // just before
        Assert.Equal("", t.Lookup(V6(0x2001, 0x0db9)));           // just after
        Assert.Equal("AU", t.Lookup(IPAddress.Parse("192.0.2.5").MapToIPv6().ToString()));
        // An IPv4 address never matches an IPv6 range, nor the other way round.
        Assert.Equal("", t.Lookup(V6(0, 0, 0, 0, 0, 0, 0xc000, 0x0205)));   // ::192.0.2.5, not mapped
    }

    [Fact]
    public void Private_and_local_addresses_are_LAN_whatever_the_file_says()
    {
        var t = Fake();
        foreach (var ip in new[]
                 {
                     V4(10, 0, 0, 1), V4(10, 255, 255, 255), V4(172, 16, 0, 1), V4(172, 31, 255, 254),
                     V4(192, 168, 1, 20), "127.0.0.1", V4(169, 254, 3, 4), V4(100, 64, 0, 1), V4(100, 127, 255, 255),
                     "::1", V6(0xfe80, 0, 0, 0, 1), V6(0xfd12, 0x3456, 0, 0, 0, 0, 0, 1), V6(0xfc00, 0, 0, 0, 0, 0, 0, 1),
                 })
            Assert.Equal(CountryTable.Lan, t.Lookup(ip));
        foreach (var ip in new[] { V4(172, 32, 0, 1), V4(172, 15, 255, 255), V4(100, 128, 0, 1), V4(11, 0, 0, 1), V6(0xfec0, 0, 0, 1) })
            Assert.Equal("", t.Lookup(ip));
        Assert.Equal(CountryTable.Lan, t.Lookup(IPAddress.Parse(V4(192, 168, 0, 7)).MapToIPv6().ToString()));
    }

    [Fact]
    public void The_city_file_has_the_country_fourth_and_plain_CSV_reads_too()
    {
        var city = Fake("""
            ip_start,ip_end,continent,country,stateprov,city,latitude,longitude
            192.0.2.0,192.0.2.127,OC,AU,Queensland,"South Brisbane",-27.4748,153.017
            192.0.2.128,192.0.2.255,EU,DE,Berlin,Berlin,52.52,13.405
            2001:db8::,2001:db8::ffff,NA,CA,Ontario,Toronto,43.65,-79.38
            """, name: "dbip-city-lite-2026-12.csv.gz");
        Assert.Equal(("AU", "DE", "CA", ""), (city.Lookup("192.0.2.127"), city.Lookup("192.0.2.128"), city.Lookup("2001:db8::ff"),
            city.Lookup("2001:db8::1:0")));
        Assert.Equal(("city", 3, 1), (city.Kind, city.Ranges, city.SkippedLines));

        var plain = Fake(gzip: false, name: "dbip-country-lite-2026-11.csv");
        Assert.Equal(("NZ", "November 2026"), (plain.Lookup("192.0.2.150"), plain.MonthText));
    }

    [Fact]
    public void A_header_and_odd_lines_are_skipped_and_out_of_order_ranges_sorted()
    {
        var t = Fake("""
            ip_start,ip_end,country
            198.51.100.0,198.51.100.255,FR
            192.0.2.0,192.0.2.255,AU

            192.0.2.0,not-an-address,US
            203.0.113.0,203.0.113.9,usa
            203.0.113.9,203.0.113.0,US
            """);
        Assert.Equal(("AU", "FR", "", ""), (t.Lookup("192.0.2.1"), t.Lookup("198.51.100.1"), t.Lookup("203.0.113.5"), t.Lookup(V4(193, 0, 0, 0))));
        Assert.Equal((2, 5), (t.Ranges, t.SkippedLines));
    }

    [Fact]
    public void A_bad_file_says_so()
    {
        Directory.CreateDirectory(_folder);
        var random = Path.Combine(_folder, "dbip-country-lite-2026-10.csv.gz");
        File.WriteAllBytes(random, new byte[] { 0x1F, 0x8B, 8, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 });
        Assert.Contains("too short", Assert.ThrowsAny<InvalidDataException>(() => CountryTable.Load(random)).Message);
        // Long enough, but not gzip inside: said plainly, not in GZipStream's words.
        File.WriteAllBytes(random, new byte[] { 0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 });
        Assert.Contains("can't be unpacked", Assert.ThrowsAny<InvalidDataException>(() => CountryTable.Load(random)).Message);

        var words = FakeCountryFile.Write(_folder, "dbip-country-lite-2026-09.csv.gz", "this is not\na country file");
        var e = Assert.Throws<InvalidDataException>(() => CountryTable.Load(words));
        Assert.Contains("no address ranges", e.Message);

        // Cut short part way through, as a failed download would be.
        var whole = File.ReadAllBytes(FakeCountryFile.Write(_folder, "whole.csv.gz", string.Concat(Enumerable.Repeat(FakeCountryFile.Csv + "\n", 400))));
        var cut = Path.Combine(_folder, "dbip-country-lite-2026-08.csv.gz");
        File.WriteAllBytes(cut, whole[..(whole.Length / 2)]);
        Assert.Contains("cut short", Assert.ThrowsAny<InvalidDataException>(() => CountryTable.Load(cut)).Message);

        Assert.ThrowsAny<IOException>(() => CountryTable.Load(Path.Combine(_folder, "missing.csv.gz")));
    }

    [Fact]
    public void The_newest_file_is_found_by_the_month_in_its_name()
    {
        var a = Path.Combine(_folder, "a");
        var b = Path.Combine(_folder, "b");
        Assert.Null(CountryTable.FindNewest(new[] { a, b }));   // no folders at all
        Directory.CreateDirectory(a);
        Assert.Null(CountryTable.FindNewest(new[] { a, b }));   // no file
        FakeCountryFile.Write(a, "dbip-country-lite-2026-11.csv.gz");
        FakeCountryFile.Write(a, "dbip-country-lite-2025-12.csv.gz");
        FakeCountryFile.Write(a, "other-2027-01.csv.gz");
        FakeCountryFile.Write(b, "dbip-city-lite-2026-12.csv.gz");
        Assert.Equal(Path.Combine(b, "dbip-city-lite-2026-12.csv.gz"), CountryTable.FindNewest(new[] { a, b }));
        FakeCountryFile.Write(a, "dbip-country-lite-2026-12.csv.gz");   // the country file before the city one
        Assert.Equal(Path.Combine(a, "dbip-country-lite-2026-12.csv.gz"), CountryTable.FindNewest(new[] { b, a }));
        Assert.True(CountryTable.IsDbIpFile("dbip-country-lite-2026-12.csv.gz"));
        Assert.False(CountryTable.IsDbIpFile("countries.csv"));
    }

    [Fact]
    public void Codes_have_names_even_the_ones_the_system_may_not_know()
    {
        Assert.Equal("United States", CountryTable.NameOf("US"));
        Assert.Equal("Germany", CountryTable.NameOf("DE"));
        Assert.Equal("Kosovo", CountryTable.NameOf("XK"));
        Assert.StartsWith("Local network", CountryTable.NameOf(CountryTable.Lan));
        Assert.Equal("", CountryTable.NameOf(""));
        Assert.Equal("", CountryTable.NameOf(null));
        Assert.Equal("Q1", CountryTable.NameOf("Q1"));   // not a region: the code itself
        Assert.Equal("DE (Germany)", CountryTable.Label("DE"));
        Assert.Equal("LAN (Local network)", CountryTable.Label(CountryTable.Lan));
        Assert.Equal(("Q1", ""), (CountryTable.Label("Q1"), CountryTable.Label("")));
    }
}

// The country kept with each address: at import, in batches for addresses
// that have none, again for a newer file, and read by the raw log, filters,
// queries and the CSV export.
public sealed class CountryStoreTests : IDisposable
{
    private readonly Fixture _fx = new Fixture(days: 3, seed: 21);

    public void Dispose() => _fx.Dispose();

    private CountryTable Table(string month = "2026-12", string? csv = null) =>
        CountryTable.Load(FakeCountryFile.Write(Path.Combine(_fx.Folder, "geo"), FakeCountryFile.Name(month), csv));

    private Dictionary<string, string?> Stored()
    {
        var d = new Dictionary<string, string?>();
        using var cmd = _fx.Store.Cmd("SELECT text, country FROM ips");
        using var r = cmd.ExecuteReader();
        while (r.Read()) d[r.GetString(0)] = r.IsDBNull(1) ? null : r.GetString(1);
        return d;
    }

    [Fact]
    public void An_import_with_a_country_file_gives_each_new_address_its_country()
    {
        var table = Table();
        _fx.Store.Countries = table;
        _fx.Store.Import(_fx.Source.Id);
        var stored = Stored();
        Assert.NotEmpty(stored);
        Assert.All(stored, p => Assert.Equal(table.Lookup(p.Key), p.Value));
        Assert.Contains(stored.Values, v => v == "AU");
        // The lines say so too.
        var rows = new RawLog(_fx.Store).Rows(new RawLogQuery { Scope = _fx.Scope(), Limit = 1_000_000 });
        Assert.All(rows, r => Assert.Equal(table.Lookup(r.Ip), r.Country));
    }

    [Fact]
    public void Without_a_file_addresses_wait_and_get_theirs_in_batches_later()
    {
        _fx.Store.Import(_fx.Source.Id);
        Assert.All(Stored().Values, Assert.Null);
        Assert.False(_fx.Store.NeedsCountries);   // nothing to do it with
        Assert.Null(_fx.Store.CountryFile);

        var table = Table();
        _fx.Store.Countries = table;
        long all = _fx.Store.AddressCount;
        Assert.True(_fx.Store.NeedsCountries);
        Assert.Equal(all, _fx.Store.CountriesToDo);
        int batches = 0;
        while (_fx.Store.FillCountries(batch: 25) is var n && n > 0) { batches++; Assert.True(n <= 25); }
        Assert.True(batches >= all / 25);
        Assert.False(_fx.Store.NeedsCountries);
        Assert.Equal(0, _fx.Store.CountriesToDo);
        Assert.Equal(table.FileName, _fx.Store.CountryFile);
        Assert.All(Stored(), p => Assert.Equal(table.Lookup(p.Key), p.Value));
    }

    [Fact]
    public void A_newer_file_gives_every_address_its_country_again()
    {
        _fx.Store.Countries = Table("2026-11");
        _fx.Store.Import(_fx.Source.Id);
        _fx.Store.FillAllCountries();
        Assert.False(_fx.Store.NeedsCountries);
        Assert.Contains(Stored().Values, v => v == "AU");

        // December's file moves the AU range to GB.
        var newer = Table("2026-12", FakeCountryFile.Csv.Replace(",AU", ",GB"));
        _fx.Store.Countries = newer;
        Assert.True(_fx.Store.NeedsCountries);
        Assert.Equal(_fx.Store.AddressCount, _fx.Store.CountriesToDo);
        _fx.Store.FillAllCountries();
        var stored = Stored();
        Assert.DoesNotContain(stored.Values, v => v == "AU");
        Assert.Contains(stored.Values, v => v == "GB");
        Assert.Equal(newer.FileName, _fx.Store.CountryFile);
    }

    [Fact]
    public void The_country_filters_sorts_lists_and_can_be_asked_for()
    {
        _fx.Store.Countries = Table();
        _fx.Store.Import(_fx.Source.Id);
        var raw = new RawLog(_fx.Store);
        var a = new Analytics(_fx.Store);
        var scope = _fx.Scope();
        long all = raw.Count(scope);
        var rows = raw.Rows(new RawLogQuery { Scope = scope, Limit = 1_000_000 });
        long au = rows.Count(r => r.Country == "AU");
        Assert.True(au > 0 && au < all);

        // A filter, as the column's menu makes it, on every screen's numbers.
        FilterDefinition Country(string v, FilterAction action) => new() { Field = FilterField.Country, Value = v, Action = action };
        Assert.Equal(au, raw.Count(_fx.Scope(false, Country("AU", FilterAction.ShowOnly))));
        Assert.Equal(all - au, raw.Count(_fx.Scope(false, Country("au", FilterAction.Hide))));
        Assert.Equal(a.Totals(scope).Requests,
            a.Totals(_fx.Scope(false, Country("AU", FilterAction.ShowOnly))).Requests + a.Totals(_fx.Scope(false, Country("AU", FilterAction.Hide))).Requests);

        // The query language.
        QueryScope Asking(string q) => _fx.Scope(false, new FilterDefinition { Field = FilterField.RawQuery, Value = q });
        Assert.Equal(au, raw.Count(Asking("country = 'AU'")));
        Assert.Equal(rows.Count(r => r.Country is "DE" or "FR"), raw.Count(Asking("country in ('DE', 'fr')")));
        long none = rows.Count(r => r.Country == "");
        Assert.True(none > 0);   // the scanners' addresses in the gaps
        Assert.Equal(none, raw.Count(Asking("country = ''")));
        Assert.Equal(all - au, raw.Count(Asking("country != 'AU'")));

        // Its values, and its sort.
        Assert.Equal(rows.GroupBy(r => r.Country).Select(g => (g.Key, (long)g.Count())).OrderBy(p => p.Key),
            raw.DistinctValues(scope, RawColumn.Country).Select(v => (v.Value, v.Count)).OrderBy(p => p.Value));
        var sorted = raw.Rows(new RawLogQuery { Scope = scope, SortBy = RawColumn.Country, Descending = false, Limit = 1_000_000 })
            .Select(r => r.Country).ToList();
        Assert.Equal(sorted.Order(StringComparer.Ordinal), sorted);

        // The CSV export.
        var csv = new StringWriter();
        CsvExport.WriteRawLog(raw, new RawLogQuery { Scope = scope }, new[] { RawColumn.Ip, RawColumn.Country }, TimeZoneInfo.Utc, false, csv);
        var lines = CsvExportTests.Parse(csv.ToString());
        Assert.Equal(new[] { "IP address", "Country" }, lines[0]);
        Assert.All(lines.Skip(1), l => Assert.Equal(_fx.Store.Countries!.Lookup(l[0]), l[1]));
    }

    [Fact]
    public void A_database_from_before_countries_gets_the_column_when_opened()
    {
        var path = _fx.Store.Path;
        _fx.Store.Import(_fx.Source.Id);
        _fx.Store.Exec("DROP INDEX ix_ips_country_todo");
        _fx.Store.Exec("ALTER TABLE ips DROP COLUMN country");
        _fx.Store.Exec("UPDATE meta SET value = '6' WHERE key = 'schema'");
        using var again = new LogStore(path);
        Assert.Equal(Schema.Version, again.SchemaVersion);
        again.Countries = Table();
        Assert.True(again.NeedsCountries);
        again.FillAllCountries();
        Assert.Equal(0, again.CountriesToDo);
        Assert.Contains("AU", new RawLog(again).Rows(new RawLogQuery { Scope = _fx.Scope(), Limit = 1_000_000 }).Select(r => r.Country));
    }
}
