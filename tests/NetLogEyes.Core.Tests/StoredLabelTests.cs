using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Tests;

// Schema 3: each request carries its visitor's effective label, and each
// visit its exit page, so queries needn't join visitors. These tests hold
// the copy to the original: after overrides, after Recheck, and after an
// older database is upgraded.

public class StoredLabelTests
{
    internal static Fixture Make() => new Fixture(days: 3, seed: 17).Then(fx => fx.Store.Import(fx.Source.Id));

    // Some overrides in each direction, and one set then cleared.
    internal static void Override(Fixture fx)
    {
        var v = new Analytics(fx.Store).Visitors(fx.Scope(), null, 0, 10_000);
        var bots = v.Where(x => x.Label >= VisitorLabel.LikelyBot).ToList();
        var people = v.Where(x => x.Label <= VisitorLabel.Unsure).ToList();
        fx.Store.SetLabelOverride(bots[0].VisitorId, VisitorLabel.Person);
        fx.Store.SetLabelOverride(bots[1].VisitorId, VisitorLabel.Unsure);
        fx.Store.SetLabelOverride(people[0].VisitorId, VisitorLabel.KnownBot);
        fx.Store.SetLabelOverride(people[1].VisitorId, VisitorLabel.LikelyBot);
        fx.Store.SetLabelOverride(people[1].VisitorId, null);
    }

    internal static long Scalar(LogStore s, string sql, params (string, object?)[] args)
    {
        using var cmd = s.Cmd(sql, args);
        return (long)cmd.ExecuteScalar()!;
    }

    // The copy matches the visitor's label on every line.
    internal static void AssertInStep(LogStore s) => Assert.Equal(0L, Scalar(s, """
        SELECT COUNT(*) FROM requests r JOIN visitors v ON v.id = r.visitor_id
        WHERE r.label IS NOT COALESCE(v.override_label, v.label)
        """));

    // Every visit's exit page is its last page view, by the join.
    internal static void AssertExitsRight(LogStore s) => Assert.Equal(0L, Scalar(s, """
        SELECT COUNT(*) FROM visits vi
        WHERE vi.exit_uri_id IS NOT (
            SELECT p.uri_id FROM requests p WHERE p.visit_id = vi.id AND p.is_page = 1 ORDER BY p.ts DESC, p.id DESC LIMIT 1)
        """));

    [Fact]
    public void Overrides_change_the_stored_label_at_once()
    {
        using var fx = Make();
        AssertInStep(fx.Store);
        AssertExitsRight(fx.Store);
        Override(fx);
        AssertInStep(fx.Store);
        Assert.Equal(3L, Scalar(fx.Store, "SELECT COUNT(*) FROM visitors WHERE override_label IS NOT NULL")); // one was cleared
    }

    [Fact]
    public void Queries_match_the_join_they_replace()
    {
        using var fx = Make();
        Override(fx);
        var a = new Analytics(fx.Store);
        const string join = "FROM requests r JOIN visitors v ON v.id = r.visitor_id WHERE r.site_id = @s";
        const string label = "COALESCE(v.override_label, v.label)";
        var s = ("@s", (object?)fx.Site.Id);

        var t = a.Totals(fx.Scope());
        Assert.Equal(Scalar(fx.Store, $"SELECT SUM({label} >= 2) {join}", s), t.BotRequests);
        Assert.Equal(Scalar(fx.Store, $"SELECT COUNT(DISTINCT CASE WHEN {label} <= 1 THEN r.visit_id END) {join}", s), t.PeopleVisits);
        var p = a.Totals(fx.Scope(true));
        Assert.Equal(Scalar(fx.Store, $"SELECT COUNT(*) {join} AND {label} <= 1", s), p.Requests);

        foreach (var lc in a.LabelBreakdown(fx.Scope()))
            Assert.Equal(Scalar(fx.Store, $"SELECT COUNT(*) {join} AND {label} = @l", s, ("@l", (int)lc.Label)), lc.Requests);
        foreach (var sc in a.StatusBreakdown(fx.Scope()))
            Assert.Equal(Scalar(fx.Store, $"SELECT COUNT(*) {join} AND r.status = @st AND {label} >= 2", s, ("@st", sc.Status)), sc.FromBots);

        var knownBots = new FilterDefinition { Field = FilterField.Label, Value = "Known bot", Action = FilterAction.ShowOnly };
        Assert.Equal(Scalar(fx.Store, $"SELECT COUNT(*) {join} AND {label} = 3", s), new RawLog(fx.Store).Count(fx.Scope(false, knownBots)));

        var exits = a.ExitPages(fx.Scope(), 1000);
        using var cmd = fx.Store.Cmd("""
            SELECT u.text, COUNT(*) FROM (
                SELECT uri_id, ROW_NUMBER() OVER (PARTITION BY visit_id ORDER BY ts DESC, id DESC) AS rn
                FROM requests WHERE is_page = 1) x JOIN uris u ON u.id = x.uri_id
            WHERE x.rn = 1 GROUP BY u.text
            """);
        var expected = new Dictionary<string, long>();
        using (var r = cmd.ExecuteReader())
            while (r.Read()) expected[r.GetString(0)] = r.GetInt64(1);
        Assert.Equal(expected.OrderBy(x => x.Key, StringComparer.Ordinal), exits.Select(e => new KeyValuePair<string, long>(e.Name, e.Count)).OrderBy(x => x.Key, StringComparer.Ordinal));
    }

    // Everything every screen shows, as text, for comparing two databases.
    internal static string Everything(Fixture fx, LogStore store)
    {
        var a = new Analytics(store);
        var raw = new RawLog(store);
        var zone = TimeZoneInfo.Utc;
        DateOnly d0 = new(2026, 10, 31), d1 = new(2026, 11, 4);
        var scopes = new[]
        {
            fx.Scope(), fx.Scope(true),
            fx.Scope(false, new FilterDefinition { Field = FilterField.Label, Value = "*bot", Action = FilterAction.ShowOnly }),
            fx.Scope(true, new FilterDefinition { Field = FilterField.Page, Value = "/assets/*", Action = FilterAction.Hide }),
        };
        var parts = new List<object>();
        foreach (var q in scopes)
        {
            parts.AddRange(new object[]
            {
                a.Totals(q), a.VisitsPerDay(q, zone, d0, d1), a.TopPages(q, 50), a.Sources(q, 50), a.ReferrerHosts(q, 50),
                a.AgentBreakdown(q, "browser", 50), a.AgentBreakdown(q, "os", 50), a.AgentBreakdown(q, "device", 50),
                a.LabelBreakdown(q), a.TopBots(q, 50), a.Reasons(q, null, 50), a.Reasons(q, VisitorLabel.LikelyBot, 50),
                a.Visitors(q, null, 0, 5000), a.Visitors(q, VisitorLabel.Person, 0, 5000), a.Errors(q, 100),
                a.BrowserVersions(q, 50), a.VisitsByHour(q, zone), a.VisitsByWeekday(q, zone), a.LandingPages(q, 50),
                a.NewVsReturning(q), a.ExitPages(q, 50), a.ReferrerUrls(q, 50), a.SearchTerms(q, 50),
                a.PageDetail(q, "/")!, a.PageDetail(q, "/projects/")!, a.StatusBreakdown(q), a.ErrorsPerDay(q, zone, d0, d1),
                a.BrokenLinks(q, 50), a.ServerErrors(q, 50), a.NotFoundByPeople(q, 50),
                raw.Count(q), raw.DistinctValues(q, RawColumn.Label),
                raw.Rows(new RawLogQuery { Scope = q, SortBy = RawColumn.Label, Limit = 300 }),
            });
        }
        parts.Add(a.RecentAddresses(fx.Site.Id, 50));
        return JsonSerializer.Serialize(parts);
    }

    [Fact]
    public void An_older_database_upgrades_through_recheck_to_the_same_answers()
    {
        using var fx = Make();
        Override(fx);
        var before = Everything(fx, fx.Store);
        var path = fx.Store.Path;
        fx.Store.Dispose();

        // What a version 2 database looks like: no copies, older rules stamp.
        using (var db = new SqliteConnection($"Data Source={path};Pooling=False"))
        {
            db.Open();
            using var cmd = db.CreateCommand();
            cmd.CommandText = """
                ALTER TABLE requests DROP COLUMN label; ALTER TABLE visits DROP COLUMN exit_uri_id;
                UPDATE meta SET value = '2' WHERE key = 'schema';
                UPDATE meta SET value = '2' WHERE key LIKE 'rules:%';
                """;
            cmd.ExecuteNonQuery();
        }

        using var store = new LogStore(path);
        Assert.Equal(Schema.Version, store.SchemaVersion);
        Assert.True(store.NeedsRecheck(fx.Site.Id)); // the app shows "Updating..." and runs Recheck
        store.Recheck(fx.Site.Id);
        Assert.False(store.NeedsRecheck(fx.Site.Id));
        AssertInStep(store);
        AssertExitsRight(store);
        Assert.Equal(before, Everything(fx, store));
    }

    [Fact]
    public void Recheck_keeps_overrides_in_the_copy()
    {
        using var fx = Make();
        Override(fx);
        var before = Everything(fx, fx.Store);
        fx.Store.Exec("UPDATE requests SET label = 1; UPDATE visits SET exit_uri_id = NULL;");
        fx.Store.Recheck(fx.Site.Id);
        AssertInStep(fx.Store);
        AssertExitsRight(fx.Store);
        Assert.Equal(before, Everything(fx, fx.Store));
    }
}
