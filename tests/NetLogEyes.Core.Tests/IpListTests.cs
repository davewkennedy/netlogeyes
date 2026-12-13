using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Tests;

// The IP Addresses screen (REQUIREMENTS 14): the list file, the scope for
// one entry, and the list's numbers, checked against the raw rows and the
// existing Totals query.

public sealed class IpListFileTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "nle-test-" + Guid.NewGuid().ToString("N")[..8]);
    private string List => Path.Combine(_dir, IpList.FileName);
    private string Other => Path.Combine(_dir, "other.json");

    public IpListFileTests() => Directory.CreateDirectory(_dir);
    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static IpEntry E(string address, string? name = null) =>
        new(address) { Name = name, AddedUtc = new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc) };

    [Fact]
    public void No_file_is_an_empty_list()
    {
        var load = IpList.Load(List);
        Assert.Empty(load.Entries);
        Assert.Null(load.Error);
        Assert.False(load.ReadOnlyBecauseOfProblems);
        Assert.False(load.FileFound);   // the App keeps its alert settings then
    }

    [Fact]
    public void A_file_that_is_there_is_found_even_empty_or_broken()
    {
        IpList.Save(List, Array.Empty<IpEntry>());
        Assert.True(IpList.Load(List).FileFound);
        File.WriteAllText(List, "{ not json");
        Assert.True(IpList.Load(List).FileFound);
    }

    [Fact]
    public void Saves_and_loads_every_field_through_a_temp_file()
    {
        var entries = new[]
        {
            new IpEntry("198.51.100.7") { Name = "Office", Group = "Us", Notes = "the \"main\" one\nline 2", AddedUtc = new DateTime(2026, 12, 10, 8, 30, 0, DateTimeKind.Utc) },
            E("203.0.113."), E("2001:db8::/32"),
        };
        IpList.Save(List, entries);
        Assert.False(File.Exists(List + ".tmp"));
        var load = IpList.Load(List);
        Assert.Equal(entries, load.Entries);
        Assert.Contains("\"address\": \"198.51.100.7\"", File.ReadAllText(List)); // readable by hand
    }

    [Fact]
    public void Load_skips_bad_entries_keeps_the_rest_and_will_not_save_over_them()
    {
        File.WriteAllText(List, """
            { "netlogeyesIpAddresses": 1, "entries": [
              { "address": "198.51.100.7", "name": "ok" },
              { "address": "198.51.100" },
              { "name": "no address" },
              null,
              { "address": " 198.51.100.7 " },
              { "address": " 203.0.113.0/24 ", },
            ] }
            """);
        var load = IpList.Load(List);
        Assert.Equal(new[] { "198.51.100.7", "203.0.113.0/24" }, load.Entries.Select(e => e.Address));
        Assert.Equal(4, load.Skipped.Count);
        Assert.StartsWith("Entry 2 can't be used", load.Skipped[0]);
        Assert.StartsWith("Entry 5 repeats 198.51.100.7", load.Skipped[3]);
        Assert.True(load.ReadOnlyBecauseOfProblems);
    }

    [Fact]
    public void A_broken_file_loads_nothing_and_is_left_alone()
    {
        File.WriteAllText(List, "{ \"entries\": [ { \"address\": ");
        var before = File.ReadAllText(List);
        var load = IpList.Load(List);
        Assert.Empty(load.Entries);
        Assert.Contains("can't be used", load.Error);
        Assert.True(load.ReadOnlyBecauseOfProblems);
        Assert.Equal(before, File.ReadAllText(List));
    }

    [Fact]
    public void Problem_refuses_bad_and_repeated_addresses()
    {
        var current = new[] { E("198.51.100.7"), E("203.0.113.") };
        Assert.Null(IpList.Problem("198.51.100.8", current));
        Assert.Null(IpList.Problem("198.51.100.0/24", current));
        Assert.Contains("isn't a whole address", IpList.Problem("198.51.100", current));
        Assert.NotNull(IpList.Problem("  ", current));
        Assert.Contains("already in the list", IpList.Problem(" 198.51.100.7 ", current));
        Assert.Contains("already in the list", IpList.Problem("203.0.113.", current));
        Assert.Null(IpList.Problem("198.51.100.7", current, except: "198.51.100.7")); // editing it, address kept
        Assert.NotNull(IpList.Problem("203.0.113.", current, except: "198.51.100.7"));
    }

    [Fact]
    public void Import_backs_up_adds_new_addresses_and_counts_the_rest()
    {
        IpList.Save(List, new[] { E("198.51.100.7", "mine"), E("203.0.113.") });
        var original = File.ReadAllText(List);
        File.WriteAllText(Other, """
            { "netlogeyesIpAddresses": 1, "entries": [
              { "address": "198.51.100.7", "name": "theirs" },
              { "address": "192.0.2.0/24", "group": "Test" },
              { "address": "192.0.2.0/24" },
              { "address": "203.0.113.5" },
            ] }
            """);
        var result = IpList.Import(List, Other);
        Assert.Equal(2, result.Added);
        Assert.Equal(2, result.AlreadyListed); // 198.51.100.7, and the repeat in the file
        Assert.NotNull(result.BackupPath);
        Assert.Equal(original, File.ReadAllText(result.BackupPath!));
        Assert.Equal(new[] { "198.51.100.7", "203.0.113.", "192.0.2.0/24", "203.0.113.5" }, result.Entries.Select(e => e.Address));
        Assert.Equal("mine", result.Entries[0].Name); // a listed one is left as it is
        Assert.NotEqual(default, result.Entries[3].AddedUtc);
        Assert.Equal(result.Entries, IpList.Load(List).Entries); // saved
    }

    [Fact]
    public void Import_is_strict_and_changes_nothing_when_it_refuses()
    {
        IpList.Save(List, new[] { E("198.51.100.7") });
        var original = File.ReadAllText(List);

        File.WriteAllText(Other, "not json");
        Assert.Throws<InvalidDataException>(() => IpList.Import(List, Other));
        File.WriteAllText(Other, """{ "entries": [ { "address": "192.0.2.9" }, { "address": "192.0.2" } ] }""");
        var e = Assert.Throws<InvalidDataException>(() => IpList.Import(List, Other));
        Assert.Contains("Entry 2", e.Message);
        Assert.Throws<FileNotFoundException>(() => IpList.Import(List, Path.Combine(_dir, "missing.json")));

        Assert.Equal(original, File.ReadAllText(List));
        Assert.Empty(Directory.GetFiles(_dir, "*.bak")); // refused before the backup
    }

    [Fact]
    public void Import_into_a_list_with_problems_is_refused()
    {
        File.WriteAllText(List, """{ "entries": [ { "address": "198.51.100.7" }, { "address": "bad" } ] }""");
        File.WriteAllText(Other, """{ "entries": [ { "address": "192.0.2.9" } ] }""");
        Assert.Throws<InvalidOperationException>(() => IpList.Import(List, Other));
        Assert.Contains("\"bad\"", File.ReadAllText(List));
    }

    [Fact]
    public void Import_into_no_list_makes_one_without_a_backup()
    {
        File.WriteAllText(Other, """{ "entries": [ { "address": "192.0.2.9" } ] }""");
        var result = IpList.Import(List, Other);
        Assert.Null(result.BackupPath);
        Assert.Equal(1, result.Added);
        Assert.Single(IpList.Load(List).Entries);
    }

    [Fact]
    public void Export_copies_the_list_or_writes_an_empty_one()
    {
        IpList.Export(List, Other);
        Assert.Empty(IpList.Load(Other).Entries);
        Assert.Null(IpList.Load(Other).Error);

        IpList.Save(List, new[] { E("198.51.100.7") });
        IpList.Export(List, Other);
        Assert.Equal(File.ReadAllText(List), File.ReadAllText(Other));
    }
}

public class IpActivityTests : IClassFixture<ImportedFixture>
{
    private readonly Fixture _fx;
    private readonly Analytics _a;
    private readonly List<RawRow> _rows;

    public IpActivityTests(ImportedFixture f)
    {
        _fx = f.Fx;
        _a = new Analytics(_fx.Store);
        _rows = new RawLog(_fx.Store).Rows(new RawLogQuery { Scope = _fx.Scope(), Limit = 10_000_000 }).ToList();
    }

    // The fixture's days are 2026-11-01 to -04; the range is the middle two.
    private QueryScope Range(bool people = false, params FilterDefinition[] filters) => new()
    {
        SiteId = _fx.Site.Id, Group = people ? VisitorGroup.People : VisitorGroup.All, Filters = filters,
        FromUtc = new DateTime(2026, 11, 2, 0, 0, 0, DateTimeKind.Utc), ToUtc = new DateTime(2026, 11, 4, 0, 0, 0, DateTimeKind.Utc),
    };

    private bool InRange(RawRow r) => r.TimestampUtc >= Range().FromUtc && r.TimestampUtc < Range().ToUtc;

    private IpEntry[] Entries()
    {
        var busiest = _rows.Where(InRange).GroupBy(r => r.Ip).OrderByDescending(g => g.Count()).First().Key;
        return new[]
        {
            new IpEntry(busiest),
            new IpEntry("203.0.113."),
            new IpEntry("198.51.100.0/24"),
            new IpEntry("192.0.2.128/25"),
            new IpEntry("2001:db8::99"), // never seen
            new IpEntry("not an address"), // can't be used: matches nothing
            new IpEntry("203.0.113."), // twice: each gets its numbers
        };
    }

    [Fact]
    public void Summaries_match_the_rows_and_totals()
    {
        var entries = Entries();
        var list = _a.IpSummaries(Range(), entries);
        Assert.Equal(entries.Select(e => e.Address), list.Select(s => s.Address));
        for (int i = 0; i < entries.Length; i++)
        {
            var s = list[i];
            IpRange.TryParse(entries[i].Address, out var range);
            var all = range is null ? new List<RawRow>() : _rows.Where(r => range.Contains(r.Ip)).ToList();
            var inRange = all.Where(InRange).ToList();
            Assert.Equal(inRange.Count, s.Requests);
            Assert.Equal(all.Count == 0 ? (DateTime?)null : all.Min(r => r.TimestampUtc), s.FirstSeenUtc);
            Assert.Equal(all.Count == 0 ? (DateTime?)null : all.Max(r => r.TimestampUtc), s.LastSeenUtc);
            if (range is not null)
            {
                var t = _a.Totals(IpList.ScopeFor(entries[i], Range(), false));
                Assert.Equal(t.Requests, s.Requests);
                Assert.Equal(t.Visits, s.Visits);
                Assert.Equal(range.Exact is not null ? 1 : t.UniqueIps, s.Addresses); // a single IP is 1, seen or not
            }
            if (inRange.Count > 0)
            {
                var byVisitor = inRange.GroupBy(r => r.VisitorId).Select(g => (n: g.Count(), g.First().Label)).ToList();
                int top = byVisitor.Max(x => x.n);
                Assert.Contains(s.Label!.Value, byVisitor.Where(x => x.n == top).Select(x => x.Label));
            }
            else if (all.Count == 0) Assert.Null(s.Label);
        }
        Assert.True(list[1].Addresses > 1);
        Assert.Equal(list[1], list[6]);
        Assert.Equal(0, list[4].Requests);
        Assert.Null(list[4].LastSeenUtc);
    }

    [Fact]
    public void Members_are_the_addresses_inside_busiest_first()
    {
        var entry = new IpEntry("198.51.100.0/24");
        var scope = IpList.ScopeFor(entry, Range(), false);
        var members = _a.IpMembers(scope, entry, 1000);
        var expected = _rows.Where(InRange).Where(r => r.Ip.StartsWith("198.51.100.", StringComparison.Ordinal))
            .GroupBy(r => r.Ip).ToDictionary(g => g.Key, g => g.ToList());
        Assert.Equal(expected.Count, members.Count);
        foreach (var m in members)
        {
            var rows = expected[m.Ip];
            Assert.Equal(rows.Count, m.Requests);
            Assert.Equal(rows.Min(r => r.TimestampUtc), m.FirstSeenUtc);
            Assert.Equal(rows.Max(r => r.TimestampUtc), m.LastSeenUtc);
        }
        Assert.Equal(members.Select(m => m.Requests).OrderByDescending(n => n), members.Select(m => m.Requests));
        Assert.Equal(3, _a.IpMembers(scope, entry, 3).Count);

        var single = new IpEntry(members[0].Ip);
        var one = Assert.Single(_a.IpMembers(IpList.ScopeFor(single, Range(), false), single, 10));
        Assert.Equal(members[0], one);
    }

    [Fact]
    public void Active_since_looks_at_all_time()
    {
        var entry = new IpEntry("203.0.113.");
        var last = _rows.Where(r => r.Ip.StartsWith("203.0.113.", StringComparison.Ordinal)).Max(r => r.TimestampUtc);
        Assert.True(_a.IpActiveSince(_fx.Site.Id, entry, last.AddSeconds(-1)));
        Assert.False(_a.IpActiveSince(_fx.Site.Id, entry, last));
        Assert.False(_a.IpActiveSince(_fx.Site.Id, new IpEntry("2001:db8::99"), DateTime.MinValue));
    }

    [Fact]
    public void An_entry_scope_ignores_filters_unless_asked()
    {
        var entry = new IpEntry("203.0.113.0/24");
        var people = new FilterDefinition { Field = FilterField.Page, Value = "/blog/*", Action = FilterAction.Hide };
        var onlyOthers = new FilterDefinition { Field = FilterField.Ip, Value = "192.0.2.", Action = FilterAction.ShowOnly };
        var baseScope = Range(true, people, onlyOthers);

        var plain = IpList.ScopeFor(entry, baseScope, false);
        Assert.Equal(VisitorGroup.All, plain.Group);
        Assert.Equal((baseScope.SiteId, baseScope.FromUtc, baseScope.ToUtc), (plain.SiteId, plain.FromUtc, plain.ToUtc));
        var f = Assert.Single(plain.Filters);
        Assert.Equal((FilterField.Ip, "203.0.113.0/24", FilterAction.ShowOnly), (f.Field, f.Value, f.Action));
        Assert.Equal(_rows.Count(r => InRange(r) && r.Ip.StartsWith("203.0.113.", StringComparison.Ordinal)), _a.Totals(plain).Requests);

        // Applied: the show-only IP filter narrows the entry instead of
        // widening it, so 203.0.113.x and 192.0.2.x leave nothing.
        var applied = IpList.ScopeFor(entry, baseScope, true);
        Assert.Equal(VisitorGroup.People, applied.Group);
        Assert.Contains(people, applied.Filters);
        Assert.Equal(0, _a.Totals(applied).Requests);
        var noIp = IpList.ScopeFor(entry, Range(false, people), true);
        Assert.Equal(_rows.Count(r => InRange(r) && r.Ip.StartsWith("203.0.113.", StringComparison.Ordinal) && !r.Page.StartsWith("/blog/", StringComparison.OrdinalIgnoreCase)),
            _a.Totals(noIp).Requests);
    }
}
