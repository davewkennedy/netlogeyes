using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Tests;

// The "Pages & referrers" and "Errors" screens. Expected numbers are
// worked out from the raw log's rows, a separate path to the same data.

public class PagesAndErrorsTests : IClassFixture<ImportedFixture>
{
    private readonly Fixture _fx;
    private readonly Analytics _a;
    private readonly List<RawRow> _rows;

    public PagesAndErrorsTests(ImportedFixture f)
    {
        _fx = f.Fx;
        _a = new Analytics(_fx.Store);
        _rows = new RawLog(_fx.Store).Rows(new RawLogQuery { Scope = _fx.Scope(), Limit = 10_000_000 }).ToList();
    }

    private static bool People(RawRow r) => r.Label <= VisitorLabel.Unsure;

    [Fact]
    public void Status_breakdown_adds_up_and_respects_filters()
    {
        var all = _a.StatusBreakdown(_fx.Scope());
        Assert.Equal(_rows.Count, all.Sum(s => s.Requests));
        foreach (var s in all)
        {
            Assert.Equal(_rows.Count(r => r.Status == s.Status), s.Requests);
            Assert.Equal(_rows.Count(r => r.Status == s.Status && !People(r)), s.FromBots);
            Assert.Equal($"{s.Status / 100}xx", s.Class);
        }
        Assert.Equal(all.Select(s => s.Status).Order(), all.Select(s => s.Status));
        Assert.Contains(all, s => s.Status == 404);
        Assert.Contains(all, s => s.Status >= 500);

        var people = _a.StatusBreakdown(_fx.Scope(true));
        Assert.Equal(_rows.Count(People), people.Sum(s => s.Requests));
        Assert.All(people, s => Assert.Equal(0, s.FromBots));
        var no404 = _a.StatusBreakdown(_fx.Scope(false, new FilterDefinition { Field = FilterField.Status, Value = "404", Action = FilterAction.Hide }));
        Assert.DoesNotContain(no404, s => s.Status == 404);
    }

    [Fact]
    public void Errors_per_day_split_people_and_bots()
    {
        var utc = TimeZoneInfo.Utc;
        var days = _a.ErrorsPerDay(_fx.Scope(), utc, new DateOnly(2026, 10, 31), new DateOnly(2026, 11, 5));
        Assert.Equal(6, days.Count);
        Assert.Equal(0, days[0].People4xx + days[0].Bots4xx + days[0].People5xx + days[0].Bots5xx);
        foreach (var d in days)
        {
            var on = _rows.Where(r => DateOnly.FromDateTime(r.TimestampUtc) == d.Day).ToList();
            Assert.Equal(on.Count(r => r.Status is >= 400 and < 500 && People(r)), d.People4xx);
            Assert.Equal(on.Count(r => r.Status is >= 400 and < 500 && !People(r)), d.Bots4xx);
            Assert.Equal(on.Count(r => r.Status is >= 500 and < 600 && People(r)), d.People5xx);
            Assert.Equal(on.Count(r => r.Status is >= 500 and < 600 && !People(r)), d.Bots5xx);
        }
        Assert.True(days.Sum(d => d.Bots4xx) > 0 && days.Sum(d => d.People4xx) > 0);

        // A zone moves errors near midnight to the neighbouring day; the total stays.
        var india = TimeZoneInfo.FindSystemTimeZoneById(OperatingSystem.IsWindows() ? "India Standard Time" : "Asia/Kolkata");
        var local = _a.ErrorsPerDay(_fx.Scope(), india, new DateOnly(2026, 10, 31), new DateOnly(2026, 11, 6));
        Assert.Equal(days.Sum(d => d.People4xx + d.Bots4xx + d.People5xx + d.Bots5xx),
            local.Sum(d => d.People4xx + d.Bots4xx + d.People5xx + d.Bots5xx));
        foreach (var d in local)
            Assert.Equal(_rows.Count(r => r.Status is >= 400 and < 600
                && DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(r.TimestampUtc, india)) == d.Day),
                d.People4xx + d.Bots4xx + d.People5xx + d.Bots5xx);
    }

    [Fact]
    public void Broken_links_are_404s_linked_from_the_site()
    {
        var links = _a.BrokenLinks(_fx.Scope(), 50);
        Assert.Contains(links, l => l.Page == "/blog/old-post/" && l.FromPage == "https://example.com/blog/");
        Assert.Contains(links, l => l.Page == "/projects/retired/" && l.FromPage == "https://example.com/projects/");
        foreach (var l in links)
        {
            var hits = _rows.Where(r => r.Status == 404 && r.Page == l.Page && r.Referrer == l.FromPage).ToList();
            Assert.Equal(hits.Count, l.Count);
            Assert.Equal(hits.Max(r => r.TimestampUtc), l.LastSeenUtc);
            Assert.StartsWith("https://example.com/", l.FromPage);
        }
        // Scanners' 404s have no referrer from the site: not broken links.
        Assert.DoesNotContain(links, l => l.Page == "/wp-login.php");
        Assert.Equal(links.OrderByDescending(l => l.Count).Select(l => l.Count), links.Select(l => l.Count));
    }

    [Fact]
    public void A_page_that_also_worked_is_a_one_off_not_a_broken_link()
    {
        var worked = _rows.Where(r => r.Status is >= 200 and < 400).Select(r => r.Page).ToHashSet();
        var expected = _rows
            .Where(r => r.Status == 404 && (r.Referrer ?? "").StartsWith("https://example.com/", StringComparison.Ordinal))
            .GroupBy(r => (r.Page, Referrer: r.Referrer!))
            .Select(g => (g.Key.Page, g.Key.Referrer, Count: (long)g.Count(), Flaky: worked.Contains(g.Key.Page)))
            .OrderBy(x => x.Page, StringComparer.Ordinal).ThenBy(x => x.Referrer, StringComparer.Ordinal)
            .ToList();
        Assert.Contains(expected, x => x.Flaky);   // the fixture has both kinds
        Assert.Contains(expected, x => !x.Flaky);

        static List<(string, string, long, bool)> Sorted(IEnumerable<BrokenLink> links) => links
            .Select(l => (l.Page, l.FromPage, l.Count, l.Flaky))
            .OrderBy(x => x.Page, StringComparer.Ordinal).ThenBy(x => x.FromPage, StringComparer.Ordinal).ToList();

        Assert.Equal(expected.Where(x => !x.Flaky).ToList(), Sorted(_a.BrokenLinks(_fx.Scope(), 1000)));
        Assert.Equal(expected, Sorted(_a.BrokenLinks(_fx.Scope(), 1000, includeFlaky: true)));
        // Filters don't decide whether a page worked: hiding the 200s
        // doesn't turn a one-off into a broken link.
        var oneOff = expected.First(x => x.Flaky);
        var no200 = new FilterDefinition { Field = FilterField.Status, Value = "200", Action = FilterAction.Hide };
        Assert.DoesNotContain(_a.BrokenLinks(_fx.Scope(false, no200), 1000), l => l.Page == oneOff.Page);

        // The scope's dates do: in a second where it only failed, it's broken.
        var when = _rows.First(r => r.Status == 404 && r.Page == oneOff.Page && r.Referrer == oneOff.Referrer).TimestampUtc;
        Assert.DoesNotContain(_rows, r => r.Page == oneOff.Page && r.TimestampUtc == when && r.Status is >= 200 and < 400);
        var second = new QueryScope { SiteId = _fx.Site.Id, FromUtc = when, ToUtc = when.AddSeconds(1) };
        Assert.Contains(_a.BrokenLinks(second, 1000), l => l.Page == oneOff.Page && !l.Flaky);
    }

    [Fact]
    public void Server_errors_by_page()
    {
        var rows = _a.ServerErrors(_fx.Scope(), 100);
        Assert.Equal(_rows.Count(r => r.Status is >= 500 and < 600), rows.Sum(r => r.Count));
        var projects = rows.Single(r => r.Page == "/projects/");
        var hits = _rows.Where(r => r.Page == "/projects/" && r.Status >= 500).ToList();
        Assert.Equal(hits.Count, projects.Count);
        Assert.Equal(hits.Max(r => r.TimestampUtc), projects.LastSeenUtc);
        Assert.Contains(projects.CommonStatus, new[] { 500, 503 });
        Assert.Contains("Firefox", projects.TopAgent);
        Assert.Equal(hits.GroupBy(r => r.Label).OrderByDescending(g => g.Count()).First().Key, projects.TopLabel);
        Assert.Single(_a.ServerErrors(_fx.Scope(), 1));
    }

    [Fact]
    public void Not_found_by_people_leaves_out_scanners()
    {
        var rows = _a.NotFoundByPeople(_fx.Scope(), 100);
        Assert.Contains(rows, r => r.Page == "/resmue/");
        var old = rows.Single(r => r.Page == "/blog/old-post/");
        Assert.Equal("https://example.com/blog/", old.TopReferrer);
        var hits = _rows.Where(r => r.Page == "/blog/old-post/" && r.Status == 404 && People(r)).ToList();
        Assert.Equal(hits.Count, old.Hits);
        Assert.Equal(hits.Select(r => r.VisitorId).Distinct().Count(), old.Visitors);
        Assert.Null(rows.Single(r => r.Page == "/resmue/").TopReferrer);
        Assert.DoesNotContain(rows, r => RequestKinds.IsProbe(r.Page));
        // Filters apply like everywhere else.
        var hidden = _a.NotFoundByPeople(_fx.Scope(false, new FilterDefinition { Field = FilterField.Page, Value = "/resmue/", Action = FilterAction.Hide }), 100);
        Assert.DoesNotContain(hidden, r => r.Page == "/resmue/");
    }

    [Fact]
    public void Exit_pages_one_per_visit()
    {
        var exits = _a.ExitPages(_fx.Scope(), 1000);
        long visitsWithPages;
        using (var cmd = _fx.Store.Cmd("SELECT COUNT(*) FROM visits WHERE pages > 0"))
            visitsWithPages = (long)cmd.ExecuteScalar()!;
        Assert.Equal(visitsWithPages, exits.Sum(e => e.Count));
        Assert.All(exits, e => Assert.True(RequestKinds.IsPageUri(e.Name), e.Name));
        // Someone who reads /blog/ and follows its broken link exits on /blog/
        // (the 404 isn't a page view).
        Assert.Contains(exits, e => e.Name == "/blog/");
    }

    [Fact]
    public void Referrer_urls_and_search_terms_are_external()
    {
        var urls = _a.ReferrerUrls(_fx.Scope(), 100);
        Assert.Contains(urls, u => u.Name == "https://www.linkedin.com/feed/");
        Assert.DoesNotContain(urls, u => u.Name.Contains("example.com/"));
        var terms = _a.SearchTerms(_fx.Scope(), 100);
        Assert.Contains(terms, t => t.Name == "example site about");
        Assert.Contains(terms, t => t.Name == "example"); // bing.com/search?q=example
        Assert.Empty(_a.SearchTerms(_fx.Scope(false, new FilterDefinition { Field = FilterField.Referrer, Value = "*", Action = FilterAction.Hide }), 100));
    }

    [Theory]
    [InlineData("https://www.bing.com/search?q=Hello+World&form=x", "hello world")]
    [InlineData("https://duckduckgo.com/?ia=web&q=caf%C3%A9%20menu", "café menu")]
    [InlineData("https://search.yahoo.com/search?p=%20two%20%20words%20", "two words")]
    [InlineData("https://yandex.ru/search/?text=abc#frag", "abc")]
    [InlineData("https://example.org/?query=x&q=y", "y")]
    [InlineData("https://www.google.com/", null)]
    [InlineData("https://www.google.com/?q=", null)]
    [InlineData("https://example.org/?q=%E0%A4%A", "%e0%a4%a")]
    public void Search_words_from_a_referrer(string url, string? expected) =>
        Assert.Equal(expected, Analytics.SearchTerm(url));

    [Fact]
    public void Page_detail()
    {
        var d = _a.PageDetail(_fx.Scope(), "/projects/")!;
        var hits = _rows.Where(r => r.Page == "/projects/").ToList();
        Assert.Equal(hits.Count, d.Requests);
        Assert.Equal(hits.Count(r => r.Method == "GET" && r.Status < 400), d.Views);
        Assert.Equal(hits.Select(r => r.VisitorId).Distinct().Count(), d.Visitors);
        Assert.Equal(hits.Count, d.Statuses.Sum(s => s.Count));
        Assert.Equal("200", d.Statuses[0].Name);
        Assert.Contains(d.Statuses, s => s.Name is "500" or "503");
        Assert.Equal(hits.GroupBy(r => r.Referrer).Max(g => g.Count()), d.TopReferrers[0].Count);
        Assert.Contains(d.TopReferrers, r => r.Name == "(none)");
        Assert.True(d.TopReferrers.Count <= 10);

        Assert.Null(_a.PageDetail(_fx.Scope(), "/no-such-page/"));
        var people = _a.PageDetail(_fx.Scope(true), "/projects/")!;
        Assert.Equal(hits.Count(People), people.Requests);
    }
}
