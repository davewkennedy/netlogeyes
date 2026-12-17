using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Export;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;
using NetLogEyes.Core.Testing;

namespace NetLogEyes.Core.Tests;

// Sites shown together (REQUIREMENTS 16): every query counts their lines as
// one, the raw log merges them newest first and names each line's site, and
// one site alone is asked for exactly as before. Three sites with lines, one
// address that browsed two of them, and one site with no lines at all.
public sealed class SitesTests : IDisposable
{
    private const string Shared = "192.0.2.253";   // no generated visitor has it
    private const string Chrome = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/120.0.0.0+Safari/537.36";

    private readonly Fixture _fx;
    private SiteInfo _two = null!, _three = null!, _empty = null!;

    public SitesTests()
    {
        _fx = new Fixture(days: 4, seed: 11).Then(f =>
        {
            // The shared address is a person wherever it goes.
            f.Store.SetFlags(new[] { new VisitorFlag(Shared, null, VisitorLabel.Person) });
            Append(f.Logs, $"2026-11-04 12:00:00 192.0.2.1 GET /shared/ - 443 - {Shared} {Chrome} - 200 0 0 5");
            f.Store.Import(f.Source.Id);

            var two = Path.Combine(f.Folder, "two");
            FakeLogGenerator.Generate(two, new DateOnly(2026, 11, 3), 4, seed: 12, peoplePerDay: 30, siteHost: "two.example");
            Append(two, $"2026-11-06 12:00:00 192.0.2.2 GET /shared/ - 443 - {Shared} {Chrome} - 200 0 0 5");
            _two = f.Store.GetOrCreateSite("two.example");
            f.Store.Import(f.Store.AddSource(_two.Id, two).Id);

            // A few lines of its own, with a field the others don't log.
            var three = Path.Combine(f.Folder, "three");
            Directory.CreateDirectory(three);
            File.WriteAllText(Path.Combine(three, "u_ex261110.log"),
                "#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n#Date: 2026-11-10 00:00:00\r\n" +
                "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken X-Forwarded-For\r\n" +
                $"2026-11-10 08:00:00 192.0.2.3 GET / - 443 - 198.51.100.30 {Chrome} - 200 0 0 7 -\r\n" +
                $"2026-11-10 08:00:01 192.0.2.3 GET /gone - 443 - 198.51.100.30 {Chrome} - 404 0 2 3 -\r\n" +
                $"2026-11-10 09:30:00 192.0.2.3 GET /about/ - 443 - 198.51.100.31 {Chrome} - 200 0 0 4 =203.0.113.77\r\n");
            _three = f.Store.GetOrCreateSite("three.example");
            f.Store.Import(f.Store.AddSource(_three.Id, three).Id);

            _empty = f.Store.GetOrCreateSite("empty.example");
        });
    }

    public void Dispose() => _fx.Dispose();

    private static void Append(string folder, string line) =>
        File.AppendAllText(Directory.GetFiles(folder).Order().Last(), line + "\r\n");

    private SiteInfo[] All => new[] { _fx.Site, _two, _three };

    private static QueryScope One(SiteInfo site) => new() { SiteId = site.Id };

    private static QueryScope Together(params SiteInfo[] sites) =>
        new() { SiteId = sites[0].Id, SiteIds = sites.Select(s => s.Id).ToList() };

    private static QueryScope Asking(QueryScope scope, string query) => new()
    {
        SiteId = scope.SiteId, SiteIds = scope.SiteIds,
        Filters = new[] { new FilterDefinition { Field = FilterField.RawQuery, Value = query } },
    };

    [Fact]
    public void Sites_shown_together_are_counted_as_one()
    {
        var a = new Analytics(_fx.Store);
        var each = All.Select(s => a.Totals(One(s))).ToList();
        var together = a.Totals(Together(All));
        Assert.True(each.All(t => t.Requests > 0));
        Assert.Equal(each.Sum(t => t.Requests), together.Requests);
        Assert.Equal(each.Sum(t => t.PageViews), together.PageViews);
        Assert.Equal(each.Sum(t => t.Errors), together.Errors);
        Assert.Equal(each.Sum(t => t.BotRequests), together.BotRequests);
        // A visitor, and so its visits, is one site's: the address that
        // browsed two sites is a visitor on each.
        Assert.Equal(each.Sum(t => t.Visitors), together.Visitors);
        Assert.Equal(each.Sum(t => t.Visits), together.Visits);
        // An address is an address: the shared one counts once.
        var raw = new RawLog(_fx.Store);
        var addresses = All.SelectMany(s => raw.AllValues(One(s), RawColumn.Ip)).Select(v => v.Value).Distinct().Count();
        Assert.Equal(addresses, together.UniqueIps);
        Assert.True(addresses < each.Sum(t => t.UniqueIps));
        // The order the sites come in makes no difference.
        Assert.Equal(together, a.Totals(Together(_three, _fx.Site, _two)));
    }

    [Fact]
    public void One_site_is_asked_for_as_before_and_several_as_a_list()
    {
        var (one, oneArgs) = new FilterSql(_fx.Store).Where(One(_two));
        Assert.StartsWith(" FROM requests r WHERE r.site_id = @site AND r.ts >= @from", one);
        Assert.Contains(("@site", (object?)_two.Id), oneArgs);
        var (several, args) = new FilterSql(_fx.Store).Where(Together(_two, _fx.Site));
        Assert.StartsWith(" FROM requests r WHERE r.site_id IN (@site, @site1) AND r.ts >= @from", several);
        Assert.Contains(("@site", (object?)_two.Id), args);
        Assert.Contains(("@site1", (object?)_fx.Site.Id), args);
        Assert.Equal(new[] { _fx.Site.Id }, One(_fx.Site).Sites);
    }

    [Fact]
    public void The_raw_log_merges_the_sites_newest_first_and_names_each_line_s_site()
    {
        var raw = new RawLog(_fx.Store);
        var lines = All.SelectMany(s => raw.Rows(new RawLogQuery { Scope = One(s), Limit = 1_000_000 })
            .Select(r => (r.Id, r.TimestampUtc, r.Site, Expected: s.Name))).ToList();
        Assert.All(lines, l => Assert.Equal(l.Expected, l.Site));
        var newest = lines.OrderByDescending(l => l.TimestampUtc).ThenByDescending(l => l.Id).Select(l => l.Id).ToList();

        var scope = Together(All);
        Assert.Equal(newest.Count, raw.Count(scope));
        var paged = new List<long>();
        for (int off = 0; off < newest.Count; off += 997)
            paged.AddRange(raw.Rows(new RawLogQuery { Scope = scope, Offset = off, Limit = 997 }).Select(r => r.Id));
        Assert.Equal(newest, paged);
        var oldest = raw.Rows(new RawLogQuery { Scope = scope, Descending = false, Limit = 1_000_000 }).Select(r => r.Id).ToList();
        Assert.Equal(lines.OrderBy(l => l.TimestampUtc).ThenBy(l => l.Id).Select(l => l.Id), oldest);

        // The export reads them the same way round, each with its site.
        Assert.Equal(newest, raw.AllRows(new RawLogQuery { Scope = scope }).Select(r => r.Id));
        var csv = new StringWriter();
        CsvExport.WriteRawLog(raw, new RawLogQuery { Scope = scope }, new[] { RawColumn.Site, RawColumn.Status }, TimeZoneInfo.Utc, false, csv);
        var rows = CsvExportTests.Parse(csv.ToString());
        Assert.Equal(new[] { "Site", "Status" }, rows[0]);
        Assert.Equal(lines.OrderByDescending(l => l.TimestampUtc).ThenByDescending(l => l.Id).Select(l => l.Site), rows.Skip(1).Select(r => r[0]));
    }

    [Fact]
    public void The_site_column_sorts_lists_its_sites_and_can_be_asked_for()
    {
        var raw = new RawLog(_fx.Store);
        var scope = Together(All);
        long Lines(SiteInfo s) => raw.Count(One(s));

        foreach (var descending in new[] { false, true })
        {
            var names = raw.Rows(new RawLogQuery { Scope = scope, SortBy = RawColumn.Site, Descending = descending, Limit = 1_000_000 })
                .Select(r => r.Site).ToList();
            var sorted = names.Order(StringComparer.OrdinalIgnoreCase).ToList();
            if (descending) sorted.Reverse();
            Assert.Equal(sorted, names);
        }
        Assert.Equal(All.Select(s => (s.Name, Lines(s))).OrderBy(p => p.Name),
            raw.DistinctValues(scope, RawColumn.Site).Select(v => (v.Value, v.Count)).OrderBy(p => p.Value));
        Assert.Equal(Lines(_two), raw.Count(Asking(scope, "site = 'two.example'")));
        Assert.Equal(raw.Count(scope) - Lines(_two), raw.Count(Asking(scope, "site != 'TWO.example'")));
        Assert.Equal(Lines(_three), raw.Count(Asking(scope, "site like 'three%'")));
    }

    [Fact]
    public void The_dates_cover_every_site_shown()
    {
        var a = new Analytics(_fx.Store);
        var first = a.DataRange(_fx.Site.Id)!.Value;
        var third = a.DataRange(_three.Id)!.Value;
        Assert.True(first.Last < third.First);
        Assert.Equal((first.First, third.Last), a.DataRange(new[] { _three.Id, _empty.Id, _fx.Site.Id }));
        Assert.Equal(third, a.DataRange(new[] { _empty.Id, _three.Id }));
        Assert.Null(a.DataRange(new[] { _empty.Id }));
        Assert.Null(a.DataRange(_empty.Id));
    }

    [Fact]
    public void An_address_is_followed_across_the_sites_shown()
    {
        var a = new Analytics(_fx.Store);
        var entry = new IpEntry(Shared);
        var one = a.IpSummaries(One(_fx.Site), new[] { entry }).Single();
        var two = a.IpSummaries(One(_two), new[] { entry }).Single();
        var both = a.IpSummaries(Together(_fx.Site, _two), new[] { entry }).Single();
        Assert.Equal((1L, 1L), (one.Requests, two.Requests));
        Assert.Equal(one.Requests + two.Requests, both.Requests);
        Assert.Equal(one.Visits + two.Visits, both.Visits);
        Assert.Equal((one.FirstSeenUtc, two.LastSeenUtc), (both.FirstSeenUtc, both.LastSeenUtc));

        // Back since its visit to the first site: only the second says so.
        var since = one.LastSeenUtc!.Value;
        Assert.False(a.IpActiveSince(_fx.Site.Id, entry, since));
        Assert.True(a.IpActiveSince(new[] { _fx.Site.Id, _two.Id }, entry, since));
        Assert.False(a.IpActiveSince(new[] { _fx.Site.Id, _two.Id }, entry, two.LastSeenUtc!.Value));

        // The recent visitors list it once, with its requests on both.
        var recent = a.RecentAddresses(new[] { _fx.Site.Id, _two.Id }, 10_000).Where(r => r.Ip == Shared).ToList();
        Assert.Single(recent);
        Assert.Equal(2, recent[0].Requests);
        Assert.Equal(two.LastSeenUtc, recent[0].LastSeenUtc);
        Assert.Equal(1, a.RecentAddresses(_fx.Site.Id, 10_000).Single(r => r.Ip == Shared).Requests);
    }

    [Fact]
    public void Broken_links_of_the_sites_shown_add_up()
    {
        var a = new Analytics(_fx.Store);
        long Sum(QueryScope q) => a.BrokenLinks(q, 100_000, includeFlaky: true).Sum(l => l.Count);
        long each = All.Sum(s => Sum(One(s)));
        Assert.True(each > 0);
        Assert.Equal(each, Sum(Together(All)));
    }

    [Fact]
    public void Fields_any_site_shown_logs_are_offered()
    {
        var raw = new RawLog(_fx.Store);
        Assert.Empty(raw.ExtraFields(_fx.Site.Id));
        Assert.Equal(new[] { "X-Forwarded-For" }, raw.ExtraFields(_three.Id));
        Assert.Equal(new[] { "X-Forwarded-For" }, raw.ExtraFields(new[] { _fx.Site.Id, _three.Id }));
    }

    [Fact]
    public void Value_lists_are_kept_for_each_set_of_sites()
    {
        using var values = new RawLogValues(Path.Combine(_fx.Folder, "test.db"));
        var raw = new RawLog(_fx.Store);
        var one = values.DistinctValues(One(_fx.Site), RawColumn.Status);
        var both = values.DistinctValues(Together(_fx.Site, _two), RawColumn.Status);
        Assert.Equal(raw.DistinctValues(One(_fx.Site), RawColumn.Status), one);
        Assert.Equal(raw.DistinctValues(Together(_fx.Site, _two), RawColumn.Status), both);
        Assert.NotEqual(one, both);
        Assert.Equal(2, values.Queries);
        // The same sites in another order are the same list.
        Assert.Equal(both, values.DistinctValues(Together(_two, _fx.Site), RawColumn.Status));
        Assert.Equal(2, values.Queries);
    }
}
