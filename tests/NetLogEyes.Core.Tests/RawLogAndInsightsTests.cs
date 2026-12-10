using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Tests;

/// <summary>A fixture already imported, shared by tests that only read.</summary>
public sealed class ImportedFixture : IDisposable
{
    public Fixture Fx { get; } = new(days: 4, seed: 11);
    public ImportedFixture() => Fx.Then(f => f.Store.Import(f.Source.Id));
    public void Dispose() => Fx.Dispose();
}

public class RawLogTests : IClassFixture<ImportedFixture>
{
    private readonly Fixture _fx;
    private readonly RawLog _raw;
    private readonly Analytics _a;

    public RawLogTests(ImportedFixture f)
    {
        _fx = f.Fx;
        _raw = new RawLog(_fx.Store);
        _a = new Analytics(_fx.Store);
    }

    private static FilterDefinition F(FilterField field, string value, FilterAction action = FilterAction.ShowOnly,
        FilterScope scope = FilterScope.Everywhere) =>
        new() { Field = field, Value = value, Action = action, Scope = scope };

    private List<RawRow> All(QueryScope scope, RawColumn sort = RawColumn.Time, bool desc = true) =>
        _raw.Rows(new RawLogQuery { Scope = scope, SortBy = sort, Descending = desc, Limit = 1_000_000 }).ToList();

    [Fact]
    public void Rows_are_newest_first_by_default_and_page_without_gaps()
    {
        var scope = _fx.Scope();
        var all = All(scope);
        Assert.Equal(_raw.Count(scope), all.Count);
        for (int i = 1; i < all.Count; i++)
        {
            Assert.True(all[i - 1].TimestampUtc >= all[i].TimestampUtc);
            if (all[i - 1].TimestampUtc == all[i].TimestampUtc) Assert.True(all[i - 1].Id > all[i].Id);
        }

        var paged = new List<RawRow>();
        for (int off = 0; ; off += 250)
        {
            var page = _raw.Rows(new RawLogQuery { Scope = scope, Offset = off, Limit = 250 });
            paged.AddRange(page);
            if (page.Count < 250) break;
        }
        Assert.Equal(all.Select(r => r.Id), paged.Select(r => r.Id));
    }

    [Fact]
    public void Every_column_sorts_both_ways_with_a_stable_tie_break()
    {
        var scope = _fx.Scope();
        long count = _raw.Count(scope);
        foreach (var col in Enum.GetValues<RawColumn>())
            foreach (var desc in new[] { false, true })
            {
                var all = All(scope, col, desc);
                Assert.Equal(count, all.Count);
                // Paging gives exactly the same order as one big page.
                var paged = new List<long>();
                for (int off = 0; off < count; off += 997)
                    paged.AddRange(_raw.Rows(new RawLogQuery { Scope = scope, SortBy = col, Descending = desc, Offset = off, Limit = 997 })
                        .Select(r => r.Id));
                Assert.Equal(all.Select(r => r.Id), paged);
            }

        var byStatus = All(scope, RawColumn.Status, desc: false);
        Assert.True(byStatus.Zip(byStatus.Skip(1)).All(p => p.First.Status < p.Second.Status
            || (p.First.Status == p.Second.Status && p.First.Id < p.Second.Id)));
        var byPage = All(scope, RawColumn.Page, desc: true);
        Assert.True(byPage.Zip(byPage.Skip(1)).All(p =>
            string.Compare(p.First.Page, p.Second.Page, StringComparison.OrdinalIgnoreCase) >= 0));
        var byTaken = All(scope, RawColumn.TimeTaken, desc: true);
        Assert.Equal(byTaken.Max(r => r.TimeTakenMs), byTaken[0].TimeTakenMs);
        var byLabel = All(scope, RawColumn.Label, desc: true);
        Assert.Equal(VisitorLabel.KnownBot, byLabel[0].Label);
    }

    [Fact]
    public void Rows_carry_every_stored_field()
    {
        var row = All(_fx.Scope(false, F(FilterField.Page, "/blog/"))).First(r => r.Referrer is null);
        Assert.Equal("GET", row.Method);
        Assert.Equal("/blog/", row.Page);
        Assert.Equal("192.0.2.10", row.ServerIp);
        Assert.Equal(443, row.Port);
        Assert.Equal(0, row.SubStatus);
        Assert.NotNull(row.TimeTakenMs);
        Assert.False(string.IsNullOrEmpty(row.Agent));
        Assert.False(string.IsNullOrEmpty(row.Reason));
        Assert.True(row.VisitorId > 0);
    }

    [Fact]
    public void Count_equals_totals_under_the_same_scope()
    {
        var scopes = new[]
        {
            _fx.Scope(),
            _fx.Scope(people: true),
            _fx.Scope(false, F(FilterField.Status, "4xx")),
            _fx.Scope(true, F(FilterField.Ip, "203.0.113.0/24", FilterAction.Hide), F(FilterField.Page, "/blog/*")),
            new QueryScope { SiteId = _fx.Site.Id, FromUtc = new DateTime(2026, 11, 2), ToUtc = new DateTime(2026, 11, 3) },
        };
        foreach (var s in scopes)
            Assert.Equal(_a.Totals(s.With(forRawLog: true)).Requests, _raw.Count(s));
    }

    [Fact]
    public void Raw_log_only_filters_apply_to_the_raw_log_even_if_the_scope_says_otherwise()
    {
        var rawOnly = F(FilterField.Ip, "203.0.113.0/24", FilterAction.Hide, FilterScope.RawLogOnly);
        var scope = _fx.Scope(false, rawOnly);
        long charts = _a.Totals(scope).Requests;
        long raw = _raw.Count(scope);
        Assert.True(raw < charts);
        Assert.DoesNotContain(All(scope), r => r.Ip.StartsWith("203.0.113.", StringComparison.Ordinal));
        Assert.Equal(raw, _a.Totals(scope.With(forRawLog: true)).Requests);
    }

    [Fact]
    public void Detail_names_every_field_and_returns_the_original_line()
    {
        var row = All(_fx.Scope()).Last(); // the oldest line: first in the first file
        var d = _raw.Detail(row.Id)!;
        Assert.Equal(row, d.Row);
        var file = Directory.GetFiles(_fx.Logs).OrderBy(f => f).First();
        Assert.Equal(Path.GetFullPath(file), Path.GetFullPath(d.FilePath));
        var lines = File.ReadAllLines(file);
        Assert.Equal(lines[d.LineNumber - 1], d.OriginalLine);
        var header = lines.Last(l => l.StartsWith("#Fields:"));
        Assert.Equal(header["#Fields: ".Length..].Split(' '), d.Fields.Select(f => f.Key));
        Assert.Equal(d.OriginalLine!.Split(' '), d.Fields.Select(f => f.Value));
        Assert.Equal(row.Ip, d.Fields.Single(f => f.Key == "c-ip").Value);
        Assert.Null(_raw.Detail(-1));
    }

    [Fact]
    public void DistinctValues_ignore_the_columns_own_filters()
    {
        var hidePost = F(FilterField.Method, "POST", FilterAction.Hide);
        var scope = _fx.Scope(false, hidePost);
        var methods = _raw.DistinctValues(scope, RawColumn.Method);
        Assert.Contains(methods, v => v.Value == "POST" && v.Count > 0);
        Assert.Equal(_raw.Count(_fx.Scope()), methods.Sum(v => v.Count));
        // Other columns do feel the filter: /api/chat is only ever POSTed.
        Assert.DoesNotContain(_raw.DistinctValues(scope, RawColumn.Page), v => v.Value == "/api/chat");
        Assert.Contains(_raw.DistinctValues(_fx.Scope(), RawColumn.Page), v => v.Value == "/api/chat");

        // Most common first; counts add up to the lines in scope.
        var statuses = _raw.DistinctValues(_fx.Scope(), RawColumn.Status);
        Assert.Equal("200", statuses[0].Value);
        Assert.True(statuses.Zip(statuses.Skip(1)).All(p => p.First.Count >= p.Second.Count));
        Assert.Equal(_raw.Count(_fx.Scope()), statuses.Sum(v => v.Count));
    }

    [Fact]
    public void DistinctValues_stop_one_past_the_checkbox_limit()
    {
        var ips = _raw.DistinctValues(_fx.Scope(), RawColumn.Ip);
        Assert.Equal(RawLog.CheckboxListMax + 1, ips.Count);
        foreach (var col in Enum.GetValues<RawColumn>())
            Assert.InRange(_raw.DistinctValues(_fx.Scope(), col).Count, 1, RawLog.CheckboxListMax + 1);
    }

    [Fact]
    public void Missing_values_are_listed_as_empty_and_can_be_filtered()
    {
        var all = _raw.Count(_fx.Scope());
        var refs = _raw.DistinctValues(_fx.Scope(), RawColumn.Referrer);
        var none = refs.Single(v => v.Value == "");
        Assert.Equal(none.Count, _raw.Count(_fx.Scope(false, F(FilterField.Referrer, ""))));

        // Hiding one referrer must not also hide lines with no referrer.
        var google = refs.Single(v => v.Value == "https://www.google.com/");
        Assert.Equal(all - google.Count,
            _raw.Count(_fx.Scope(false, F(FilterField.Referrer, "https://www.google.com/", FilterAction.Hide))));
        var queries = _raw.DistinctValues(_fx.Scope(), RawColumn.Query);
        var utm = queries.Single(v => v.Value == "utm_source=newsletter");
        Assert.Equal(all - utm.Count, _raw.Count(_fx.Scope(false, F(FilterField.Query, "*utm*", FilterAction.Hide))));
        Assert.Equal(all - queries.Single(v => v.Value == "").Count,
            _raw.Count(_fx.Scope(false, F(FilterField.Query, "", FilterAction.Hide))));
    }

    [Fact]
    public void Search_is_case_insensitive_and_ignores_its_own_column()
    {
        var onlyAbout = F(FilterField.Page, "/about/");
        var found = _raw.Search(_fx.Scope(false, onlyAbout), RawColumn.Page, "BLOG");
        Assert.Contains(found, v => v.Value == "/blog/example-post/");
        Assert.All(found, v => Assert.Contains("blog", v.Value));
        var unfiltered = _raw.DistinctValues(_fx.Scope(), RawColumn.Page).Single(v => v.Value == "/blog/");
        Assert.Equal(unfiltered.Count, found.Single(v => v.Value == "/blog/").Count);

        Assert.Equal(2, _raw.Search(_fx.Scope(), RawColumn.Page, "blog", limit: 2).Count);
        Assert.Empty(_raw.Search(_fx.Scope(), RawColumn.Page, "no-such-page"));
        var agents = _raw.Search(_fx.Scope(), RawColumn.Agent, "googlebot");
        Assert.All(agents, v => Assert.Contains("Googlebot", v.Value));
        Assert.NotEmpty(agents);
        // A "*text*" filter is the "all N matches" box; its count agrees.
        Assert.Equal(agents.Sum(v => v.Count), _raw.Count(_fx.Scope(false, F(FilterField.Agent, "*googlebot*"))));
    }

    [Fact]
    public void Label_values_use_display_names()
    {
        var labels = _raw.DistinctValues(_fx.Scope(), RawColumn.Label);
        Assert.Contains(labels, v => v.Value == "Known bot");
        Assert.Contains(labels, v => v.Value == "Person");
        var known = labels.Single(v => v.Value == "Known bot").Count;
        Assert.Equal(known, _raw.Count(_fx.Scope(false, F(FilterField.Label, "Known bot"))));
    }
}

/// <summary>Tests that change the files or the labels get their own data.</summary>
public class RawLogDetailTests
{
    [Fact]
    public void Detail_follows_a_fields_change_mid_file_and_falls_back_when_the_file_is_gone()
    {
        using var fx = new Fixture(days: 2);
        var file = Directory.GetFiles(fx.Logs).OrderBy(f => f).Last();
        File.AppendAllText(file,
            "#Fields: date time c-ip cs-method cs-uri-stem sc-status cs-host x-custom\r\n" +
            "2026-11-02 23:59:59 198.51.100.251 GET /late/ 200 example.com abc\r\n");
        fx.Store.Import(fx.Source.Id);
        var raw = new RawLog(fx.Store);
        var only = new FilterDefinition { Field = FilterField.Ip, Value = "198.51.100.251", Action = FilterAction.ShowOnly };
        var row = raw.Rows(new RawLogQuery { Scope = fx.Scope(false, only) }).Single();
        Assert.Equal("example.com", row.Host);

        var d = raw.Detail(row.Id)!;
        var expected = new[]
        {
            ("date", "2026-11-02"), ("time", "23:59:59"), ("c-ip", "198.51.100.251"), ("cs-method", "GET"),
            ("cs-uri-stem", "/late/"), ("sc-status", "200"), ("cs-host", "example.com"), ("x-custom", "abc"),
        };
        Assert.Equal(expected, d.Fields.Select(f => (f.Key, f.Value)));
        Assert.Equal("2026-11-02 23:59:59 198.51.100.251 GET /late/ 200 example.com abc", d.OriginalLine);
        Assert.Equal(File.ReadAllLines(file).Length, d.LineNumber);

        // An earlier line in the same file still uses the first #Fields line.
        var early = raw.Detail(raw.Rows(new RawLogQuery { Scope = fx.Scope(), Descending = false }).First().Id)!;
        Assert.Equal(15, early.Fields.Count);
        Assert.Equal("cs(User-Agent)", early.Fields[9].Key);

        // The file is gone: the same fields, rebuilt from the database.
        var earlyFile = early.FilePath;
        File.Delete(file);
        var gone = raw.Detail(row.Id)!;
        Assert.Null(gone.OriginalLine);
        Assert.Equal(expected, gone.Fields.Select(f => (f.Key, f.Value)));
        Assert.Equal(d.FilePath, gone.FilePath);

        // A file whose content changed doesn't pass off another line as this one.
        var firstLines = File.ReadAllLines(earlyFile);
        var target = early.LineNumber - 1;
        firstLines[target] = firstLines[target].Replace(early.Row.Ip, "192.0.2.99");
        File.WriteAllLines(earlyFile, firstLines);
        var changed = raw.Detail(early.Row.Id)!;
        Assert.Null(changed.OriginalLine);
        Assert.Equal(early.Fields, changed.Fields);
    }

    [Fact]
    public void Overrides_show_in_rows_and_values()
    {
        using var fx = new Fixture(days: 2);
        fx.Store.Import(fx.Source.Id);
        var raw = new RawLog(fx.Store);
        var onlyPython = new FilterDefinition { Field = FilterField.Agent, Value = "python-requests*", Action = FilterAction.ShowOnly };
        var before = raw.Rows(new RawLogQuery { Scope = fx.Scope(false, onlyPython) });
        Assert.NotEmpty(before);
        Assert.All(before, r => Assert.Equal(VisitorLabel.LikelyBot, r.Label));

        fx.Store.SetLabelOverride(before[0].VisitorId, VisitorLabel.Person);
        var after = raw.Rows(new RawLogQuery { Scope = fx.Scope(false, onlyPython) });
        var mine = after.Where(r => r.VisitorId == before[0].VisitorId).ToList();
        Assert.All(mine, r => { Assert.Equal(VisitorLabel.Person, r.Label); Assert.True(r.LabelOverridden); });
        Assert.Equal(mine.Count, raw.Count(fx.Scope(true, onlyPython)));
        Assert.Equal(mine.Count, raw.DistinctValues(fx.Scope(false, onlyPython), RawColumn.Label)
            .Single(v => v.Value == "Person").Count);
    }
}

public class InsightsTests : IClassFixture<ImportedFixture>
{
    private readonly Fixture _fx;
    private readonly Analytics _a;

    public InsightsTests(ImportedFixture f)
    {
        _fx = f.Fx;
        _a = new Analytics(_fx.Store);
    }

    [Fact]
    public void Label_breakdown_lists_every_label_and_ignores_people_only()
    {
        var b = _a.LabelBreakdown(_fx.Scope());
        Assert.Equal(Enum.GetValues<VisitorLabel>(), b.Select(x => x.Label));
        var t = _a.Totals(_fx.Scope());
        Assert.Equal(t.Requests, b.Sum(x => x.Requests));
        Assert.Equal(t.Visitors, b.Sum(x => x.Visitors));
        Assert.Equal(t.BotRequests, b.Where(x => x.Label >= VisitorLabel.LikelyBot).Sum(x => x.Requests));
        Assert.Equal(b, _a.LabelBreakdown(_fx.Scope(people: true)));
    }

    [Fact]
    public void Top_bots_name_known_bots_first_then_likely_bot_families()
    {
        var bots = _a.TopBots(_fx.Scope(people: true), 50).ToList();
        Assert.Contains(bots, b => b.Name == "Googlebot" && b.Label == VisitorLabel.KnownBot);
        Assert.Contains(bots, b => b.Name == "Bingbot" && b.Label == VisitorLabel.KnownBot);
        Assert.Contains(bots, b => b.Name == "python-requests" && b.Label == VisitorLabel.LikelyBot);
        Assert.Contains(bots, b => b.Name == "Chrome" && b.Label == VisitorLabel.LikelyBot); // scanners
        int lastKnown = bots.FindLastIndex(b => b.Label == VisitorLabel.KnownBot);
        int firstLikely = bots.FindIndex(b => b.Label == VisitorLabel.LikelyBot);
        Assert.True(lastKnown < firstLikely);
        Assert.Equal(_a.Totals(_fx.Scope()).BotRequests, bots.Sum(b => b.Requests));
        Assert.All(bots, b => Assert.InRange(b.LastSeenUtc, new DateTime(2026, 11, 1), new DateTime(2026, 11, 5)));
        Assert.Equal(2, _a.TopBots(_fx.Scope(), 2).Count);
    }

    [Fact]
    public void Reasons_group_visitors_by_why_they_were_labelled()
    {
        var known = _a.Reasons(_fx.Scope(), VisitorLabel.KnownBot, 20);
        Assert.Contains(known, r => r.Name == "Agent says Googlebot");
        var likely = _a.Reasons(_fx.Scope(people: true), VisitorLabel.LikelyBot, 50);
        Assert.Contains(likely, r => r.Name.StartsWith("Asked for /", StringComparison.Ordinal));
        Assert.Contains(likely, r => r.Name.Contains("python-requests"));
        var all = _a.Reasons(_fx.Scope(), null, 1000);
        Assert.Equal(_a.Totals(_fx.Scope()).Visitors, all.Sum(r => r.Count));
        Assert.True(all.Zip(all.Skip(1)).All(p => p.First.Count >= p.Second.Count));
    }

    [Theory]
    [InlineData("27 page requests within 10 s", "20+ page requests within 10 s")]
    [InlineData("Fetched 5 pages but never CSS or images", "Fetched 3+ pages but never CSS or images")]
    [InlineData("Claims Samsung Internet 12, which was over 8 months out of date on 2026-11-01, and loaded no CSS or images",
        "Claims an out-of-date Samsung Internet and loaded no CSS or images")]
    [InlineData("Browser agent, but only 1 page and nothing else loaded",
        "Browser agent, but only a page or two and nothing else loaded")]
    [InlineData("Asked for /.env, which scanners probe for", "Asked for /.env, which scanners probe for")]
    public void Reasons_that_differ_only_in_a_number_are_one_reason(string reason, string group) =>
        Assert.Equal(group, Analytics.ReasonGroup(reason));

    [Fact]
    public void Visitors_are_busiest_first_and_add_up()
    {
        var t = _a.Totals(_fx.Scope());
        var all = _a.Visitors(_fx.Scope(), null, 0, 100_000);
        Assert.Equal(t.Visitors, all.Count);
        Assert.Equal(t.Requests, all.Sum(v => v.Requests));
        Assert.Equal(t.PageViews, all.Sum(v => v.Pages));
        Assert.True(all.Zip(all.Skip(1)).All(p => p.First.Requests >= p.Second.Requests));
        Assert.All(all, v => Assert.True(v.FirstUtc <= v.LastUtc));

        var page2 = _a.Visitors(_fx.Scope(), null, 10, 10);
        Assert.Equal(all.Skip(10).Take(10).Select(v => v.VisitorId), page2.Select(v => v.VisitorId));

        var bots = _a.Visitors(_fx.Scope(people: true), VisitorLabel.KnownBot, 0, 1000);
        Assert.NotEmpty(bots);
        Assert.All(bots, v => Assert.Equal(VisitorLabel.KnownBot, v.Label));
        Assert.All(_a.Visitors(_fx.Scope(people: true), null, 0, 1000), v => Assert.True(VisitorLabels.IsPeople(v.Label)));
    }

    [Fact]
    public void Errors_list_pages_by_status_and_how_many_came_from_bots()
    {
        var t = _a.Totals(_fx.Scope());
        var errors = _a.Errors(_fx.Scope(), 1000);
        Assert.All(errors, e => Assert.True(e.Status >= 400));
        Assert.Equal(t.Errors, errors.Sum(e => e.Count));
        Assert.Equal(t.ProbeErrors, errors.Sum(e => e.FromBots));
        var probe = errors.Single(e => e.Page == "/wp-login.php");
        Assert.Equal(404, probe.Status);
        Assert.Equal(probe.Count, probe.FromBots);
        Assert.Contains(errors, e => e.Page == "/api/chat" && e.Status == 500);
        Assert.DoesNotContain(_a.Errors(_fx.Scope(people: true), 1000), e => e.Page == "/wp-login.php");
    }

    [Fact]
    public void Browser_versions_count_visits()
    {
        var people = _fx.Scope(people: true);
        var versions = _a.BrowserVersions(people, 1000);
        Assert.Equal(_a.Totals(people).Visits, versions.Sum(v => v.Visits));
        Assert.Contains(versions, v => v.Browser == "Chrome" && v.Version.Length > 0);
        Assert.Contains(versions, v => v.Browser == "Safari" && v.Version == "18.1");
        Assert.Equal(3, _a.BrowserVersions(people, 3).Count);
    }

    [Fact]
    public void Hours_and_weekdays_add_up_to_visits()
    {
        var la = TimeZoneInfo.FindSystemTimeZoneById(OperatingSystem.IsWindows() ? "Pacific Standard Time" : "America/Los_Angeles");
        var visits = _a.Totals(_fx.Scope()).Visits;
        foreach (var zone in new[] { TimeZoneInfo.Utc, la })
        {
            var hours = _a.VisitsByHour(_fx.Scope(), zone);
            var days = _a.VisitsByWeekday(_fx.Scope(), zone);
            Assert.Equal(24, hours.Length);
            Assert.Equal(7, days.Length);
            Assert.Equal(visits, hours.Sum());
            Assert.Equal(visits, days.Sum());
        }
        // Nov 1-4 2026 is Sunday to Wednesday in UTC; nothing on Thu-Sat.
        var utc = _a.VisitsByWeekday(_fx.Scope(), TimeZoneInfo.Utc);
        Assert.Equal(0, utc[3] + utc[4] + utc[5]);
        Assert.True(utc[6] > 0 && utc[0] > 0);
        // Los Angeles is behind UTC, so its Saturday picks up early visits.
        Assert.True(_a.VisitsByWeekday(_fx.Scope(), la)[5] > 0);
    }

    [Fact]
    public void Landing_pages_are_where_visits_started()
    {
        var people = _fx.Scope(people: true);
        var landing = _a.LandingPages(people, 50);
        Assert.Contains(landing, p => p.Name == "/");
        Assert.All(landing, p => Assert.DoesNotContain("/assets/", p.Name));
        Assert.True(landing.Sum(p => p.Count) <= _a.Totals(people).Visits);
        Assert.Equal(3, _a.LandingPages(people, 3).Count);
    }

    [Fact]
    public void New_and_returning_add_up_to_visits()
    {
        var all = _a.NewVsReturning(_fx.Scope());
        var t = _a.Totals(_fx.Scope());
        Assert.Equal(t.Visits, all.New + all.Returning);
        Assert.Equal(t.Visitors, all.New); // every visitor's first visit is new
        Assert.True(all.Returning > 0);

        // Within a later window, visitors first seen earlier are returning.
        var late = new QueryScope { SiteId = _fx.Site.Id, FromUtc = new DateTime(2026, 11, 3), ToUtc = new DateTime(2026, 11, 5) };
        var l = _a.NewVsReturning(late);
        Assert.Equal(_a.Totals(late).Visits, l.New + l.Returning);
        Assert.True(l.New < _a.Totals(late).Visitors);
    }
}

/// <summary>Tests that change labels or files get their own data.</summary>
public class InsightsOwnDataTests
{
    private const string Agent = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/142.0.0.0+Safari/537.36";

    [Fact]
    public void Overrides_are_honoured_everywhere()
    {
        using var fx = new Fixture(days: 2);
        fx.Store.Import(fx.Source.Id);
        var a = new Analytics(fx.Store);
        var bot = a.Visitors(fx.Scope(), VisitorLabel.KnownBot, 0, 1).Single();
        var before = a.LabelBreakdown(fx.Scope());
        var botsBefore = a.TopBots(fx.Scope(), 50);

        fx.Store.SetLabelOverride(bot.VisitorId, VisitorLabel.Person);
        var after = a.LabelBreakdown(fx.Scope());
        Assert.Equal(before.Single(x => x.Label == VisitorLabel.KnownBot).Requests - bot.Requests,
            after.Single(x => x.Label == VisitorLabel.KnownBot).Requests);
        Assert.Equal(before.Single(x => x.Label == VisitorLabel.Person).Visitors + 1,
            after.Single(x => x.Label == VisitorLabel.Person).Visitors);
        Assert.Equal(botsBefore.Sum(b => b.Requests) - bot.Requests, a.TopBots(fx.Scope(), 50).Sum(b => b.Requests));
        Assert.Contains(a.Reasons(fx.Scope(), VisitorLabel.Person, 50), r => r.Name == "Label set by hand" && r.Count == 1);
        var row = a.Visitors(fx.Scope(people: true), null, 0, 10_000).Single(v => v.VisitorId == bot.VisitorId);
        Assert.True(row.Overridden);
        Assert.Equal(VisitorLabel.Person, row.Label);

        // And back again: clearing the override restores the classifier's label.
        fx.Store.SetLabelOverride(bot.VisitorId, null);
        Assert.Equal(before, a.LabelBreakdown(fx.Scope()));
    }

    [Fact]
    public void Hours_follow_daylight_saving_per_visit()
    {
        using var fx = new Fixture(days: 2);
        var file = Directory.GetFiles(fx.Logs).OrderBy(f => f).First();
        // 08:30 UTC is 01:30 PDT; 09:30 UTC is 01:30 PST (clocks went back
        // at 09:00 UTC on Sunday 1 Nov 2026). 05:00 UTC on Monday is still
        // Sunday evening in Los Angeles.
        File.AppendAllText(file,
            $"2026-11-01 08:30:00 192.0.2.10 GET /about/ - 443 - 198.51.100.250 {Agent} - 200 0 0 9\r\n" +
            $"2026-11-01 09:30:00 192.0.2.10 GET /about/ - 443 - 198.51.100.250 {Agent} - 200 0 0 9\r\n" +
            $"2026-11-02 05:00:00 192.0.2.10 GET /about/ - 443 - 198.51.100.250 {Agent} - 200 0 0 9\r\n");
        fx.Store.Import(fx.Source.Id);
        var a = new Analytics(fx.Store);
        var only = fx.Scope(false, new FilterDefinition { Field = FilterField.Ip, Value = "198.51.100.250", Action = FilterAction.ShowOnly });
        var la = TimeZoneInfo.FindSystemTimeZoneById(OperatingSystem.IsWindows() ? "Pacific Standard Time" : "America/Los_Angeles");

        var hours = a.VisitsByHour(only, la);
        Assert.Equal(2, hours[1]);
        Assert.Equal(1, hours[21]);
        Assert.Equal(3, hours.Sum());
        var days = a.VisitsByWeekday(only, la);
        Assert.Equal(3, days[6]); // all Sunday in Los Angeles
        var utc = a.VisitsByWeekday(only, TimeZoneInfo.Utc);
        Assert.Equal(2, utc[6]);
        Assert.Equal(1, utc[0]); // Monday in UTC

        var nr = a.NewVsReturning(only);
        Assert.Equal((1L, 2L), nr);
        Assert.Equal("/about/", a.LandingPages(only, 5).Single().Name);
    }
}
