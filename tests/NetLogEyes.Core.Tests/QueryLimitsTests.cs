using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.Core.Tests;

// Peggy's review, CHECK 1 and 2: a query too deep, too long or with a huge
// list must give a plain error or work, never crash the app or hit a raw
// SQLite limit.

public class QueryLimitsParseTests
{
    private static RawQueryError Bad(string text)
    {
        var p = RawQuery.Parse(text);
        Assert.False(p.Ok);
        return p.Error!;
    }

    [Fact]
    public void Deep_brackets_are_an_error_not_a_crash()
    {
        var deep = new string('(', 2000) + "status = 200" + new string(')', 2000);
        var e = Bad(deep);
        Assert.Contains("brackets or nots", e.Message);
        Assert.Equal(RawQuery.MaxDepth, e.Position); // the first ( past the limit

        var ok = new string('(', RawQuery.MaxDepth) + "status = 200" + new string(')', RawQuery.MaxDepth);
        Assert.True(RawQuery.Parse(ok).Ok);
    }

    [Fact]
    public void A_long_not_chain_is_an_error_not_a_crash()
    {
        var e = Bad(string.Concat(Enumerable.Repeat("not ", 5000)) + "status = 200");
        Assert.Contains("brackets or nots", e.Message);
        Assert.Equal(RawQuery.MaxDepth * 4, e.Position);
        Assert.True(RawQuery.Parse(string.Concat(Enumerable.Repeat("not ", RawQuery.MaxDepth)) + "status = 200").Ok);
    }

    [Fact]
    public void Over_long_text_too_many_conditions_or_values_say_so()
    {
        var e = Bad("status = 200 or " + new string(' ', RawQuery.MaxLength) + "status = 404");
        Assert.Contains("too long", e.Message);
        Assert.Equal(RawQuery.MaxLength, e.Position);

        var chain = string.Join(" or ", Enumerable.Range(0, RawQuery.MaxConditions + 1).Select(i => $"status = {i}"));
        Assert.Contains("Too many conditions", Bad(chain).Message);

        var list = "status in (" + string.Join(",", Enumerable.Range(0, RawQuery.MaxListValues + 1)) + ")";
        var l = Bad(list);
        Assert.Equal("This list is too long: the most is 10,000 values.", l.Message);
    }

    [Fact]
    public void A_saved_deep_query_is_skipped_on_load()
    {
        var deep = new string('(', 3000) + "status = 200" + new string(')', 3000);
        var json = FilterFile.Serialize(new[]
        {
            new FilterDefinition { Field = FilterField.RawQuery, Value = deep, Lifetime = FilterLifetime.AlwaysOn },
            new FilterDefinition { Field = FilterField.Ip, Value = "192.0.2.1", Action = FilterAction.Hide, Lifetime = FilterLifetime.AlwaysOn },
        });
        var load = FilterFile.Parse(json, skipBadItems: true);
        Assert.Null(load.Error);
        Assert.Single(load.Filters);
        Assert.Equal(1, Assert.Single(load.Skipped).Index);
        Assert.Contains("brackets or nots", load.Skipped[0].Reason);
        Assert.NotNull(FilterFile.Parse(json).Error); // an import refuses it
    }
}

public class QueryLimitsResultTests : IClassFixture<ImportedFixture>
{
    private readonly Fixture _fx;
    private readonly RawLog _raw;

    public QueryLimitsResultTests(ImportedFixture f)
    {
        _fx = f.Fx;
        _raw = new RawLog(_fx.Store);
    }

    private long Count(string query)
    {
        var p = RawQuery.Parse(query);
        Assert.True(p.Ok, p.Error?.Message);
        return _raw.Count(_fx.Scope(false, new FilterDefinition { Field = FilterField.RawQuery, Value = query }));
    }

    [Fact]
    public void Status_in_two_thousand_values()
    {
        var values = Enumerable.Range(0, 2000).Select(i => i == 7 ? 200 : i == 1500 ? 404 : 1000 + i);
        long big = Count("status in (" + string.Join(", ", values) + ")");
        Assert.Equal(Count("status in (200, 404)"), big);
        Assert.True(big > 0);
        // A class among many values still works, and "not in" is the rest.
        Assert.Equal(Count("status in (4xx, 200)"),
            Count("status in (4xx, " + string.Join(", ", Enumerable.Range(0, 2000).Select(i => i == 3 ? 200 : 1000 + i)) + ")"));
        Assert.Equal(Count("status != 0") - big, Count("status not in (" + string.Join(", ", values) + ")"));
    }

    [Fact]
    public void A_thousand_addresses_and_ranges()
    {
        var some = _raw.Rows(new RawLogQuery { Scope = _fx.Scope(), Limit = 100_000 })
            .Select(r => r.Ip).Distinct().Take(3).ToList();
        // 1,000 values: three addresses that are there, ranges and prefixes
        // of reserved space that is not, and one CIDR that holds all of
        // 198.51.100.x.
        var values = new List<string>(some.Select(ip => $"'{ip}'")) { "198.51.100.0/24" };
        for (int i = 0; values.Count < 1000; i++)
            values.Add(i % 3 == 0 ? $"'203.0.113.{i % 250}'" : i % 3 == 1 ? $"2001:db8:{i:x}::/48" : $"'192.0.2.{i % 250}'");
        // Leave out 203.0.113 / 192.0.2 addresses that might be in the data.
        var known = _raw.Rows(new RawLogQuery { Scope = _fx.Scope(), Limit = 10_000_000 }).Select(r => r.Ip).ToHashSet();
        values = values.Where(v => !known.Contains(v.Trim('\'')) || some.Contains(v.Trim('\''))).ToList();
        var small = "ip in (" + string.Join(", ", some.Select(ip => $"'{ip}'").Append("198.51.100.0/24")) + ")";
        Assert.Equal(Count(small), Count("ip in (" + string.Join(", ", values) + ")"));
        // The server address column goes another way; same answers.
        Assert.Equal(Count("server ip in ('192.0.2.10', 198.51.100.0/24)"),
            Count("server ip in (" + string.Join(", ", values.Append("'192.0.2.10'")) + ")"));
    }

    [Fact]
    public void Long_text_lists_and_long_chains_work()
    {
        var methods = Enumerable.Range(0, 30).Select(i => $"'NOPE{i}'").Append("'get'");
        Assert.Equal(Count("method = 'GET'"), Count("method in (" + string.Join(", ", methods) + ")"));
        var chain = string.Join(" or ", Enumerable.Range(0, RawQuery.MaxConditions).Select(i => i == 5 ? "status = 404" : $"status = {1000 + i}"));
        Assert.Equal(Count("status = 404"), Count(chain));
        // Chains on one column are run as a list; mixed with others they
        // keep their meaning.
        Assert.Equal(Count("status in (200, 404) or method = 'POST'"),
            Count("status = 200 or method = 'POST' or status = 404"));
        Assert.Equal(Count("status not in (200, 404) and method = 'GET'"),
            Count("status != 200 and method = 'GET' and not status in (404)"));
        Assert.Equal(Count("not (status in (200, 304))"), Count("status != 200 and status != 304"));
        Assert.Equal(Count("status in (4xx, 200)"), Count("status = 4xx or status = 200"));
        var deep = new string('(', RawQuery.MaxDepth) + "status = 404" + new string(')', RawQuery.MaxDepth);
        Assert.Equal(Count("status = 404"), Count(deep));
        var nots = string.Concat(Enumerable.Repeat("not ", RawQuery.MaxDepth)) + "status = 404"; // an even number
        Assert.Equal(Count("status = 404"), Count(nots));
    }
}

public class QueryLimitsTimingTests
{
    /// <summary>
    /// The CHECK 2 cases on a big generated database. Set NLE_QUERY_PERF to
    /// a scratch folder (built there once, about 1.3 M lines, and kept for
    /// reruns); without it the test does nothing.
    /// </summary>
    [Fact]
    public void Big_lists_and_chains_on_a_big_site()
    {
        if (Environment.GetEnvironmentVariable("NLE_QUERY_PERF") is not { Length: > 0 } folder) return;
        var db = Path.Combine(folder, "big.db");
        bool fresh = !File.Exists(db);
        using var store = new Storage.LogStore(db);
        var site = store.GetOrCreateSite("example.com");
        if (fresh)
        {
            var logs = Path.Combine(folder, "logs");
            Testing.FakeLogGenerator.Generate(logs, new DateOnly(2025, 12, 1), 365, 3, peoplePerDay: 440);
            store.Import(store.AddSource(site.Id, logs).Id);
        }
        var raw = new RawLog(store);
        var scope = new QueryScope { SiteId = site.Id };
        Console.WriteLine($"QPERF {raw.Count(scope):N0} requests");

        var ips = raw.Rows(new RawLogQuery { Scope = scope, Limit = 200_000 }).Select(r => r.Ip).Distinct().Take(500).ToList();
        var addresses = ips.Select(ip => $"'{ip}'").ToList();
        for (int i = 0; addresses.Count < 1000; i++)
            addresses.Add(i % 2 == 0 ? $"2001:db8:{i:x}::/48" : $"203.0.113.{i % 256}/32");
        var cases = new (string Name, string Query)[]
        {
            ("status in 2,000 values", "status in (" + string.Join(", ", Enumerable.Range(0, 2000).Select(i => i == 7 ? 200 : 1000 + i)) + ")"),
            ("client ip in 1,000 addresses/CIDRs", "ip in (" + string.Join(", ", addresses) + ")"),
            ("server ip in 1,000 addresses/CIDRs", "server ip in (" + string.Join(", ", addresses.Append("198.51.100.0/24")) + ")"),
            ("method in 10,000 values", "method in (" + string.Join(", ", Enumerable.Range(0, 9999).Select(i => $"'M{i}'").Append("'get'")) + ")"),
            ("1,000-term or chain", string.Join(" or ", Enumerable.Range(0, 1000).Select(i => i == 5 ? "status = 404" : $"status = {1000 + i}"))),
            ("100-deep brackets", new string('(', 100) + "status = 404" + new string(')', 100)),
        };
        foreach (var (name, query) in cases)
        {
            var times = new List<long>();
            long n = 0;
            for (int run = 0; run < 3; run++)
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                var p = RawQuery.Parse(query);
                Assert.True(p.Ok, p.Error?.Message);
                n = raw.Count(new QueryScope { SiteId = site.Id, Filters = new[] { new FilterDefinition { Field = FilterField.RawQuery, Value = query } } });
                times.Add(sw.ElapsedMilliseconds);
            }
            Console.WriteLine($"QPERF {name}: {n:N0} rows; {string.Join(" / ", times)} ms (query text {query.Length:N0} chars)");
        }
    }
}

public sealed class ImportMessageTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "nle-test-" + Guid.NewGuid().ToString("N")[..8]);

    public ImportMessageTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (DirectoryNotFoundException) { }
    }

    private static void Plain(string message)
    {
        Assert.DoesNotContain("BytePosition", message);
        Assert.DoesNotContain("Path: $", message);
        Assert.DoesNotContain("..", message);
        Assert.DoesNotContain("Starting with", message);
        Assert.DoesNotContain("NetLogEyes.", message);
    }

    [Fact]
    public void A_broken_profile_import_says_so_plainly()
    {
        var bad = Path.Combine(_dir, "Mine.json");
        File.WriteAllText(bad, "{\n  \"filters\": [\n    nonsense\n  ]\n}");
        var e = Assert.Throws<InvalidDataException>(() => new FilterProfiles(Path.Combine(_dir, "config")).Import(bad));
        Assert.Equal("Mine.json isn't a filter profile that can be used (line 3: unexpected text).", e.Message);
        Plain(e.Message);

        File.WriteAllText(bad, "{ \"filters\": [ { \"field\": \"Nope\", \"value\": \"x\" } ] }");
        var e2 = Assert.Throws<InvalidDataException>(() => new FilterProfiles(Path.Combine(_dir, "config")).Import(bad));
        Assert.Contains("field \"Nope\" is unknown", e2.Message);   // the item, named (one bad item no longer fails a profile's own file)
        Plain(e2.Message);
    }

    [Fact]
    public void A_broken_ip_list_says_so_plainly()
    {
        var list = Path.Combine(_dir, "ip-addresses.json");
        var bad = Path.Combine(_dir, "theirs.json");
        File.WriteAllText(bad, "{ \"entries\": [ { \"address\": ");
        var e = Assert.Throws<InvalidDataException>(() => IpList.Import(list, bad));
        Assert.StartsWith("theirs.json isn't an IP address list that can be used (line 1: ", e.Message);
        Plain(e.Message);

        File.WriteAllText(list, "not json");
        var load = IpList.Load(list);
        Assert.Equal("The IP address list can't be used: line 1: unexpected text. Starting with an empty list; the file was not changed.", load.Error);
    }

    [Fact]
    public void Import_backups_keep_the_newest_ten()
    {
        var list = Path.Combine(_dir, "ip-addresses.json");
        var other = Path.Combine(_dir, "theirs.json");
        File.WriteAllText(other, """{ "entries": [ { "address": "192.0.2.9" } ] }""");
        IpList.Save(list, Array.Empty<IpEntry>());
        // Fifteen older backups, plus an unrelated file that looks close.
        for (int i = 0; i < 15; i++)
            File.WriteAllText($"{list}.202501{i + 1:00}T000000Z.bak", "[]");
        File.WriteAllText(list + ".mine.bak", "keep me");
        var result = IpList.Import(list, other);
        var backups = Directory.GetFiles(_dir, "ip-addresses.json.*.bak").Select(Path.GetFileName).Order(StringComparer.Ordinal).ToList();
        Assert.Contains(Path.GetFileName(result.BackupPath!), backups);
        Assert.Contains("ip-addresses.json.mine.bak", backups);
        Assert.Equal(IpList.BackupsKept, backups.Count - 1);
    }
}
