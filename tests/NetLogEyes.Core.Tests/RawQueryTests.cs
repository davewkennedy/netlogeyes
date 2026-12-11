using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Tests;

// The raw log's query language (REQUIREMENTS 10.10): parsing, errors,
// the SQL it makes, and its results checked against the raw rows and the
// existing filters, which reach the same data another way.

public class RawQueryParserTests
{
    private static RawQueryNode Ok(string text)
    {
        var p = RawQuery.Parse(text);
        Assert.True(p.Ok, p.Error?.Message);
        return p.Query!;
    }

    private static RawQueryError Bad(string text)
    {
        var p = RawQuery.Parse(text);
        Assert.False(p.Ok);
        return p.Error!;
    }

    // The tree as text, to check its shape.
    private static string Shape(RawQueryNode n) => n switch
    {
        RawQueryAnd a => $"and({Shape(a.Left)}, {Shape(a.Right)})",
        RawQueryOr o => $"or({Shape(o.Left)}, {Shape(o.Right)})",
        RawQueryNot x => $"not({Shape(x.Inner)})",
        RawQueryCondition c => $"{c.Column.Name} {c.Op} {string.Join("|", c.Values.Select(v => v.Text))}",
        _ => "?",
    };

    [Theory]
    [InlineData("status = 1 or status = 2 and status = 3", "or(status Equal 1, and(status Equal 2, status Equal 3))")]
    [InlineData("status = 1 and status = 2 or status = 3", "or(and(status Equal 1, status Equal 2), status Equal 3)")]
    [InlineData("(status = 1 or status = 2) and status = 3", "and(or(status Equal 1, status Equal 2), status Equal 3)")]
    [InlineData("not status = 1 and status = 2", "and(not(status Equal 1), status Equal 2)")]
    [InlineData("not (status = 1 and status = 2)", "not(and(status Equal 1, status Equal 2))")]
    [InlineData("agent not like '%bot%'", "not(agent Like %bot%)")]
    [InlineData("STATUS >= 400 AND Page LIKE '/blog/%'", "and(status GreaterOrEqual 400, page Like /blog/%)")]
    [InlineData("uri contains wp- or ua contains curl or ref = ''", "or(or(page Contains wp-, agent Contains curl), referrer Equal )")]
    [InlineData("server ip = 192.0.2.10", "server ip Equal 192.0.2.10")]
    [InlineData("Server_IP = 192.0.2.10", "server ip Equal 192.0.2.10")]
    [InlineData("time taken > 100", "ms Greater 100")]
    [InlineData("status in (301, 302,404)", "status In 301|302|404")]
    [InlineData("label in (likely bot, 'known bot')", "label In likely bot|known bot")]
    [InlineData("page = \"it's\" or page = 'it''s'", "or(page Equal it's, page Equal it's)")]
    [InlineData("status <> 200", "status NotEqual 200")]
    [InlineData("status=200", "status Equal 200")]
    [InlineData("ip in (198.51.100., 203.0.113.0/24, 2001:db8::1)", "ip In 198.51.100.|203.0.113.0/24|2001:db8::1")]
    public void Parses_with_the_usual_precedence(string text, string shape) => Assert.Equal(shape, Shape(Ok(text)));

    [Theory]
    // text, position, length, start of the message
    [InlineData("", 0, 1, "Type a condition")]
    [InlineData("stauts = 404", 0, 6, "There is no column \"stauts\". Did you mean status?")]
    [InlineData("status = ", 9, 1, "Expected a value after =")]
    [InlineData("status 404", 7, 3, "Expected a comparison")]
    [InlineData("status = abc", 9, 3, "status needs a whole number")]
    [InlineData("status = 404 page = '/'", 13, 4, "Expected and, or or the end")]
    [InlineData("page = '/blog", 7, 6, "This text is never closed")]
    [InlineData("(status = 404", 0, 1, "This ( is never closed")]
    [InlineData("status = 404)", 12, 1, "This ) has no ( to close")]
    [InlineData("status in 404", 10, 3, "Expected ( after in")]
    [InlineData("status in (404 405)", 15, 3, "Expected , or )")]
    [InlineData("time like '2026%'", 5, 4, "Time can't use like")]
    [InlineData("time >= 'yesterday'", 8, 11, "\"yesterday\" isn't a date")]
    [InlineData("ip = 198.51.100", 5, 10, "\"198.51.100\" isn't a whole address")]
    [InlineData("label = robot", 8, 5, "\"robot\" isn't a label")]
    [InlineData("status = 404 and", 16, 1, "Expected a column name")]
    [InlineData("and status = 404", 0, 3, "Expected a column name here")]
    [InlineData("status ! 404", 7, 1, "Use != ")]
    [InlineData("()", 0, 2, "Empty brackets")]
    [InlineData("ip < 198.51.100.", 5, 11, "< and > need a whole address")]
    public void Errors_say_where_and_why(string text, int position, int length, string message)
    {
        var e = Bad(text);
        Assert.StartsWith(message, e.Message);
        Assert.Equal((position, length), (e.Position, e.Length));
    }

    [Theory]
    [InlineData("stauts", "status")]
    [InlineData("pgae", "page")]
    [InlineData("refferer", "referrer")]
    [InlineData("agnet", "agent")]
    [InlineData("usr", "user")]
    [InlineData("xyzzy", null)]
    public void Unknown_columns_get_a_suggestion(string typed, string? suggestion)
    {
        var e = Bad($"{typed} = 1");
        Assert.Equal(suggestion, e.Suggestion);
        if (suggestion is null) Assert.DoesNotContain("Did you mean", e.Message);
    }

    [Fact]
    public void Every_raw_column_has_a_query_name_and_every_name_finds_its_column()
    {
        Assert.Equal(Enum.GetValues<RawColumn>().OrderBy(c => c), RawQuery.Columns.Select(c => c.Column).OrderBy(c => c));
        foreach (var c in RawQuery.Columns)
        {
            Assert.Same(c, RawQuery.FindColumn(c.Name));
            Assert.Same(c, RawQuery.FindColumn(c.Column.ToString()));
            foreach (var a in c.Aliases) Assert.Same(c, RawQuery.FindColumn(a));
            Assert.NotEmpty(c.Examples);
            foreach (var e in c.Examples) Ok(e); // the examples parse
        }
        Assert.Same(RawQuery.FindColumn("page"), RawQuery.FindColumn("uri"));
        Assert.Same(RawQuery.FindColumn("agent"), RawQuery.FindColumn("ua"));
        Assert.Same(RawQuery.FindColumn("referrer"), RawQuery.FindColumn("ref"));
    }

    [Fact]
    public void Times_are_spans_in_the_display_zone()
    {
        var c = (RawQueryCondition)Ok("time = '2026-11-02'");
        Assert.Equal((new DateTime(2026, 11, 2), new DateTime(2026, 11, 3)), c.Values[0].LocalTime);
        c = (RawQueryCondition)Ok("time < '2026-11-02 14:30'");
        Assert.Equal((new DateTime(2026, 11, 2, 14, 30, 0), new DateTime(2026, 11, 2, 14, 31, 0)), c.Values[0].LocalTime);
        c = (RawQueryCondition)Ok("time >= 2026-11-02T14:30:05");
        Assert.Equal(TimeSpan.FromSeconds(1), c.Values[0].LocalTime!.Value.End - c.Values[0].LocalTime!.Value.Start);
    }

    [Fact]
    public void Error_positions_point_into_the_text()
    {
        const string text = "status >= 400 and pgae like '/blog/%'";
        var e = Bad(text);
        Assert.Equal("pgae", text.Substring(e.Position, e.Length));
    }

    [Fact]
    public void Condition_positions_cover_their_text()
    {
        const string text = "status >= 400 and  page like 'it''s'";
        var and = (RawQueryAnd)Ok(text);
        Assert.Equal("status >= 400", text.Substring(and.Left.Position, and.Left.Length));
        Assert.Equal("page like 'it''s'", text.Substring(and.Right.Position, and.Right.Length));
        Assert.Equal(text, text.Substring(and.Position, and.Length));
    }

    [Fact]
    public void A_filter_file_skips_a_bad_query_and_keeps_a_good_one()
    {
        var json = """
            { "netlogeyesFilters": 1, "filters": [
              { "field": "RawQuery", "value": "status >= 400", "action": "ShowOnly", "lifetime": "AlwaysOn" },
              { "field": "RawQuery", "value": "stauts >= 400", "action": "ShowOnly", "lifetime": "AlwaysOn" }
            ] }
            """;
        var load = FilterFile.Parse(json, skipBadItems: true);
        Assert.Single(load.Filters);
        Assert.Equal("status >= 400", load.Filters[0].Value);
        var skip = Assert.Single(load.Skipped);
        Assert.Equal(2, skip.Index);
        Assert.Contains("Did you mean status?", skip.Reason);
        Assert.True(load.ReadOnlyBecauseOfProblems);
        Assert.NotNull(FilterFile.Parse(json).Error); // strict: the whole file
    }

    [Fact]
    public void A_query_chip_reads_as_a_condition()
    {
        var f = new FilterDefinition { Field = FilterField.RawQuery, Value = "status >= 400" };
        Assert.Equal("Where status >= 400", f.ToString());
        f.Action = FilterAction.Hide;
        Assert.Equal("Not (status >= 400)", f.ToString());
    }
}

public class RawQueryResultTests : IClassFixture<ImportedFixture>
{
    private readonly Fixture _fx;
    private readonly RawLog _raw;
    private readonly List<RawRow> _rows;

    public RawQueryResultTests(ImportedFixture f)
    {
        _fx = f.Fx;
        _raw = new RawLog(_fx.Store);
        _rows = _raw.Rows(new RawLogQuery { Scope = _fx.Scope(), Limit = 10_000_000 }).ToList();
    }

    private static FilterDefinition Q(string text, FilterAction action = FilterAction.ShowOnly) =>
        new() { Field = FilterField.RawQuery, Value = text, Action = action };

    private static FilterDefinition F(FilterField field, string value, FilterAction action = FilterAction.ShowOnly) =>
        new() { Field = field, Value = value, Action = action };

    private long Count(params FilterDefinition[] filters) => _raw.Count(_fx.Scope(false, filters));

    private List<long> Ids(QueryScope scope) =>
        _raw.Rows(new RawLogQuery { Scope = scope, Limit = 10_000_000 }).Select(r => r.Id).OrderBy(x => x).ToList();

    private List<long> Ids(Func<RawRow, bool> where) => _rows.Where(where).Select(r => r.Id).OrderBy(x => x).ToList();

    private void Same(string query, Func<RawRow, bool> where)
    {
        var expected = Ids(where);
        Assert.NotEmpty(expected);                  // a test that matches nothing proves nothing
        Assert.NotEqual(_rows.Count, expected.Count); // ...or everything
        Assert.Equal(expected, Ids(_fx.Scope(false, Q(query))));
        // Hidden, it is exactly the rest.
        Assert.Equal(_rows.Count - expected.Count, Count(Q(query, FilterAction.Hide)));
    }

    private static bool Like(string? s, string pattern) => RawQuery.LikeMatcher(pattern)(s ?? "");

    [Fact]
    public void Matches_the_rows_it_describes()
    {
        Same("status >= 400", r => r.Status >= 400);
        Same("status = 4xx", r => r.Status is >= 400 and <= 499);
        Same("status != 200", r => r.Status != 200);
        Same("status in (404, 500, 503)", r => r.Status is 404 or 500 or 503);
        Same("status like '4%'", r => r.Status.ToString().StartsWith('4'));
        Same("page like '/blog/%'", r => r.Page.StartsWith("/blog/", StringComparison.OrdinalIgnoreCase));
        Same("page like '/blog/*'", r => r.Page.StartsWith("/blog/", StringComparison.OrdinalIgnoreCase));
        Same("page = '/RESUME/'", r => r.Page.Equals("/resume/", StringComparison.OrdinalIgnoreCase));
        Same("uri contains 'wp-'", r => r.Page.Contains("wp-", StringComparison.OrdinalIgnoreCase));
        Same("not agent like '%bot%'", r => !Like(r.Agent, "%bot%"));
        Same("ua contains 'BOT'", r => r.Agent.Contains("bot", StringComparison.OrdinalIgnoreCase));
        Same("referrer = ''", r => r.Referrer is null);
        Same("ref != ''", r => r.Referrer is not null);
        Same("ref contains 'google'", r => r.Referrer?.Contains("google", StringComparison.OrdinalIgnoreCase) == true);
        Same("query != ''", r => r.Query is not null);
        Same("method = get", r => r.Method == "GET");
        Same("method in (post, head)", r => r.Method is "POST" or "HEAD");
        Same("method like 'p%'", r => r.Method.StartsWith('P'));
        Same("ms > 50", r => r.TimeTakenMs > 50);
        Same("ms != 50", r => r.TimeTakenMs != 50);
        Same("ip = 203.0.113.0/24", r => r.Ip.StartsWith("203.0.113.", StringComparison.Ordinal));
        Same("ip in (192.0.2., 198.51.100.)", r => r.Ip.StartsWith("192.0.2.", StringComparison.Ordinal) || r.Ip.StartsWith("198.51.100.", StringComparison.Ordinal));
        Same("ip contains '.113.'", r => r.Ip.Contains(".113.", StringComparison.Ordinal));
        Same("ip >= 198.51.100.0", r => IpRange.CompareKeys(IpRange.SortKey(r.Ip), IpRange.SortKey("198.51.100.0")) >= 0);
        Same("label = person", r => r.Label == VisitorLabel.Person);
        Same("label in (likely bot, known bot)", r => r.Label >= VisitorLabel.LikelyBot);
        Same("label >= 'likely bot'", r => r.Label >= VisitorLabel.LikelyBot);
        Same("label like '%bot'", r => r.Label >= VisitorLabel.LikelyBot);
        Same("browser = firefox", r => r.Browser == "Firefox");
        Same("os = Windows or device = Phone", r => r.Os == "Windows" || r.Device == "Phone");
        Same("status >= 400 and page like '/%' and not agent like '%bot%'",
            r => r.Status >= 400 && !Like(r.Agent, "%bot%"));
        Same("(status = 404 or status = 500) and not (label = person)",
            r => r.Status is 404 or 500 && r.Label != VisitorLabel.Person);
    }

    [Fact]
    public void Matches_the_filters_that_say_the_same()
    {
        Assert.Equal(Ids(_fx.Scope(false, F(FilterField.Status, "4xx"))), Ids(_fx.Scope(false, Q("status = 4xx"))));
        Assert.Equal(Ids(_fx.Scope(false, F(FilterField.Page, "/blog/*"))), Ids(_fx.Scope(false, Q("page like '/blog/%'"))));
        Assert.Equal(Ids(_fx.Scope(false, F(FilterField.Ip, "203.0.113.0/24"))), Ids(_fx.Scope(false, Q("ip = 203.0.113.0/24"))));
        Assert.Equal(Ids(_fx.Scope(false, F(FilterField.Label, "*bot"))), Ids(_fx.Scope(false, Q("label like '*bot'"))));
        Assert.Equal(Ids(_fx.Scope(false, F(FilterField.Referrer, ""))), Ids(_fx.Scope(false, Q("referrer = ''"))));
        Assert.Equal(Ids(_fx.Scope(false, F(FilterField.Agent, "*bot*", FilterAction.Hide))),
            Ids(_fx.Scope(false, Q("agent like '%bot%'", FilterAction.Hide))));
        // People only is label <= unsure.
        Assert.Equal(Ids(_fx.Scope(true)), Ids(_fx.Scope(false, Q("label <= unsure"))));
        // Two show-only queries narrow each other; written with "or" they widen.
        Assert.Equal(Ids(r => r.Status >= 400 && r.Method == "GET"),
            Ids(_fx.Scope(false, Q("status >= 400"), Q("method = GET"))));
        Assert.Equal(Count(Q("status >= 400 or method = GET")), _rows.Count(r => r.Status >= 400 || r.Method == "GET"));
    }

    [Theory]
    // The generator logs every line with server address 192.0.2.10.
    [InlineData("server ip = 192.0.2.10", true)]
    [InlineData("server ip = 192.0.2.11", false)]
    [InlineData("server ip != 192.0.2.10", false)]
    [InlineData("server ip = 192.0.2.0/24", true)]
    [InlineData("server ip = 192.0.2.8/30", true)]  // .8 to .11
    [InlineData("server ip = 192.0.2.0/29", false)] // .0 to .7
    [InlineData("server ip = 192.0.2.0/28", true)]  // .0 to .15
    [InlineData("server ip = 192.0.2.10/32", true)]
    [InlineData("server ip = 192.0.2.11/32", false)]
    [InlineData("server ip = 192.0.2.10/31", true)]
    [InlineData("server ip = 192.0.2.0/25", true)]
    [InlineData("server ip = 192.0.2.128/25", false)]
    [InlineData("server ip = 192.0.2.0/22", true)]  // 192.0.0-3.x
    [InlineData("server ip = 198.51.100.0/22", false)]
    [InlineData("server ip = 0.0.0.0/0", true)]
    [InlineData("server ip = 2001:db8::/32", false)]
    [InlineData("server ip = 192.0.2.", true)]
    [InlineData("server ip = 192.0.2.1*", true)]
    [InlineData("server ip = 198.51.100.", false)]
    [InlineData("server ip in (198.51.100.7, 192.0.2.10)", true)]
    [InlineData("server ip < 192.0.2.11", true)]
    [InlineData("server ip > 192.0.2.10", false)]
    [InlineData("server ip >= 192.0.2.10", true)]
    [InlineData("server ip contains '.2.1'", true)]
    public void Server_addresses_match_like_client_addresses(string query, bool all)
    {
        Assert.Equal(all ? _rows.Count : 0, Count(Q(query)));
        // The same pattern on the client address column agrees with IpRange.
        if (RawQuery.Parse(query).Query is RawQueryCondition { Op: RawQueryOp.Equal } c)
            Assert.Equal(all, c.Values[0].Ip!.Contains("192.0.2.10"));
    }

    [Fact]
    public void Works_everywhere_a_filter_does()
    {
        var a = new Analytics(_fx.Store);
        var q = _fx.Scope(false, Q("status = 404"));
        Assert.Equal(_rows.Count(r => r.Status == 404), a.Totals(q).Requests);
        Assert.All(a.StatusBreakdown(q), s => Assert.Equal(404, s.Status));
        Assert.Equal(0, a.Totals(_fx.Scope(false, Q("stauts = 404"))).Requests); // can't parse: matches nothing
    }

    [Fact]
    public void Values_are_parameters_never_sql()
    {
        const string evil = "'; drop table requests; --";
        foreach (var text in new[]
                 {
                     "method = '''; drop table requests; --'", "page = '''; drop table requests; --'",
                     "host like '%''; drop table requests; --'", "user in ('a', '''; drop table requests; --')",
                     "ms > 1; drop table requests", "page = \"x\"\" or 1=1 --\"",
                 })
        {
            var parse = RawQuery.Parse(text);
            if (!parse.Ok) continue; // refused is safe too
            var (sql, args) = new FilterSql(_fx.Store).Where(_fx.Scope(false, Q(text)));
            Assert.DoesNotContain("drop", sql, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("1=1", sql, StringComparison.Ordinal);
            Assert.Equal(0, Count(Q(text)));
        }
        Assert.False(RawQuery.Parse("ms > 1; drop table requests").Ok);
        var (s, a) = new FilterSql(_fx.Store).Where(_fx.Scope(false, Q("method = '''; drop table requests; --'")));
        Assert.Contains(a, x => Equals(x.Item2, evil));
        Assert.Equal(_rows.Count, _raw.Count(_fx.Scope())); // still all there
    }

    [Fact]
    public void Times_are_read_in_the_display_zone()
    {
        var tokyo = TimeZoneInfo.CreateCustomTimeZone("test+9", TimeSpan.FromHours(9), "test+9", "test+9");
        DateTime Local(RawRow r, TimeZoneInfo z) => TimeZoneInfo.ConvertTimeFromUtc(r.TimestampUtc, z);
        var day = new DateTime(2026, 11, 2);

        foreach (var zone in new[] { TimeZoneInfo.Utc, tokyo })
        {
            QueryScope S(string text) => new()
            {
                SiteId = _fx.Site.Id, Filters = new[] { Q(text) }, TimeZone = zone,
            };
            var expected = Ids(r => Local(r, zone).Date == day);
            Assert.NotEmpty(expected);
            Assert.Equal(expected, Ids(S("time = '2026-11-02'")));
            Assert.Equal(Ids(r => Local(r, zone) < day.AddHours(14)), Ids(S("time < '2026-11-02 14:00'")));
            Assert.Equal(Ids(r => Local(r, zone) < day.AddHours(14).AddMinutes(1)), Ids(S("time <= '2026-11-02 14:00'")));
            Assert.Equal(Ids(r => Local(r, zone) >= day.AddHours(14).AddMinutes(1)), Ids(S("time > '2026-11-02 14:00'")));
            Assert.Equal(Ids(r => Local(r, zone).Date != day), Ids(S("time != 2026-11-02")));
            Assert.Equal(Ids(r => Local(r, zone).Date == day || Local(r, zone).Date == day.AddDays(2)),
                Ids(S("time in (2026-11-02, 2026-11-04)")));
        }
        // The two zones disagree about which lines fall on that day.
        Assert.NotEqual(
            Ids(new QueryScope { SiteId = _fx.Site.Id, Filters = new[] { Q("time = 2026-11-02") }, TimeZone = TimeZoneInfo.Utc }),
            Ids(new QueryScope { SiteId = _fx.Site.Id, Filters = new[] { Q("time = 2026-11-02") }, TimeZone = tokyo }));
    }

    [Fact]
    public void A_local_time_skipped_by_daylight_saving_is_read_as_the_next_that_exists()
    {
        // A zone that jumps from 02:00 to 03:00 on the first Sunday of November.
        var rule = TimeZoneInfo.AdjustmentRule.CreateAdjustmentRule(new DateTime(2000, 1, 1), new DateTime(2099, 12, 31),
            TimeSpan.FromHours(1),
            TimeZoneInfo.TransitionTime.CreateFloatingDateRule(new DateTime(1, 1, 1, 2, 0, 0), 11, 1, DayOfWeek.Sunday),
            TimeZoneInfo.TransitionTime.CreateFloatingDateRule(new DateTime(1, 1, 1, 3, 0, 0), 3, 1, DayOfWeek.Sunday));
        var zone = TimeZoneInfo.CreateCustomTimeZone("test-dst", TimeSpan.Zero, "test-dst", "std", "dst", new[] { rule });
        var gap = new DateTime(2026, 11, 1, 2, 30, 0);
        Assert.True(zone.IsInvalidTime(gap));
        var q = new QueryScope { SiteId = _fx.Site.Id, Filters = new[] { Q("time >= '2026-11-01 02:30'") }, TimeZone = zone };
        var from = TimeZoneInfo.ConvertTimeToUtc(new DateTime(2026, 11, 1, 3, 0, 0), zone);
        Assert.Equal(Ids(r => r.TimestampUtc >= from), Ids(q));
    }
}
