using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Tests;

public class RecheckTests
{
    private const string Ua = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/142.0.0.0+Safari/537.36";

    /// <summary>
    /// Generated logs plus a reader of a post whose URL the old probe rules
    /// mistook for a scanner's ("/shell" was a substring match).
    /// </summary>
    private static Fixture Make()
    {
        return new Fixture(days: 3, seed: 21).Then(fx =>
        {
            var file = Directory.GetFiles(fx.Logs).OrderBy(f => f).First();
            File.AppendAllText(file,
                $"2026-11-01 23:50:00 192.0.2.10 GET /blog/shell-scripting/ - 443 - 198.51.100.252 {Ua} - 200 0 0 9\r\n" +
                $"2026-11-01 23:50:01 192.0.2.10 GET /assets/css/site.css - 443 - 198.51.100.252 {Ua} https://example.com/blog/shell-scripting/ 200 0 0 2\r\n");
        });
    }

    /// <summary>Every table Recheck is responsible for, row by row.</summary>
    private static List<string> Tables(LogStore s)
    {
        var rows = new List<string>();
        foreach (var sql in new[]
        {
            "SELECT * FROM requests ORDER BY id",
            "SELECT * FROM agents ORDER BY id",
            "SELECT * FROM visitors ORDER BY id",
            "SELECT * FROM visits ORDER BY id",
            "SELECT id, name, own_hosts FROM sites ORDER BY id",
        })
        {
            rows.Add(sql);
            using var cmd = s.Cmd(sql);
            using var r = cmd.ExecuteReader();
            while (r.Read())
                rows.Add(string.Join('|', Enumerable.Range(0, r.FieldCount).Select(i => r.IsDBNull(i) ? "∅" : r.GetValue(i).ToString())));
        }
        return rows;
    }

    /// <summary>What a database imported under older rules could look like.</summary>
    private static void MakeOld(Fixture fx)
    {
        var s = fx.Store;
        // Old probe rule: the shell-scripting post was a probe, not a page.
        s.Exec("""
            UPDATE requests SET is_probe = 1, is_page = 0
            WHERE uri_id IN (SELECT id FROM uris WHERE text = '/blog/shell-scripting/')
            """);
        s.Exec("UPDATE requests SET is_asset = 1 - is_asset WHERE id % 7 = 0");
        s.Exec("UPDATE requests SET is_page = 1 - is_page WHERE id % 11 = 0");
        s.Exec("UPDATE requests SET visit_id = NULL WHERE id % 13 = 0");
        // An older parser.
        s.Exec("UPDATE agents SET browser = 'Old', browser_version = '1', kind = 0, bot_name = NULL WHERE id % 3 = 0");
        // Labels, counts and visits from the old rules.
        s.Exec("UPDATE visitors SET label = 2, reason = 'Asked for /blog/shell-scripting/, which scanners probe for', pages = 0 WHERE id % 2 = 0");
        s.Exec("UPDATE visitors SET first_ts = 0, requests = 1 WHERE id % 5 = 0");
        s.Exec("DELETE FROM visits WHERE visitor_id % 4 = 0");
        s.Exec("UPDATE sites SET own_hosts = 'stale.example'");
        // A visitor whose requests were removed before removal cleaned up.
        s.Exec("INSERT INTO ips(text) VALUES ('192.0.2.200')");
        s.Exec("INSERT INTO visitors(site_id, ip_id, agent_id, label) VALUES (@s, (SELECT MAX(id) FROM ips), 1, 0)", ("@s", fx.Site.Id));
        // Imported before rules versions were stamped.
        s.Exec("DELETE FROM meta WHERE key LIKE 'rules:%'");
    }

    [Fact]
    public void Recheck_gives_exactly_what_a_fresh_import_gives()
    {
        using var fresh = Make();
        fresh.Store.Import(fresh.Source.Id);
        Assert.False(fresh.Store.NeedsRecheck(fresh.Site.Id));

        using var old = Make();
        old.Store.Import(old.Source.Id);
        MakeOld(old);
        Assert.True(old.Store.NeedsRecheck(old.Site.Id));
        Assert.NotEqual(Tables(fresh.Store), Tables(old.Store));

        var steps = new List<RecheckProgress>();
        var result = old.Store.Recheck(old.Site.Id, new SyncProgress<RecheckProgress>(steps.Add));
        Assert.False(old.Store.NeedsRecheck(old.Site.Id));
        Assert.Equal(Tables(fresh.Store), Tables(old.Store));
        Assert.True(result.RequestsChanged > 0);
        Assert.True(result.AgentsChanged > 0);
        Assert.True(result.VisitorsRechecked > 0);
        Assert.Equal("Done", steps[^1].Step);

        // The reader of the shell-scripting post is a person again.
        var only = old.Scope(false, new Filtering.FilterDefinition { Field = Filtering.FilterField.Ip, Value = "198.51.100.252" });
        Assert.Equal(VisitorLabel.Person, new Analytics(old.Store).Visitors(only, null, 0, 1).Single().Label);

        // Nothing left to do: a second run changes nothing.
        var again = old.Store.Recheck(old.Site.Id);
        Assert.Equal(0, again.RequestsChanged);
        Assert.Equal(0, again.AgentsChanged);
        Assert.Equal(Tables(fresh.Store), Tables(old.Store));
    }

    [Fact]
    public void Overrides_survive_a_recheck()
    {
        using var fresh = Make();
        fresh.Store.Import(fresh.Source.Id);
        using var old = Make();
        old.Store.Import(old.Source.Id);
        MakeOld(old);

        // A person marked as a bot, and a bot marked as a person.
        foreach (var s in new[] { fresh.Store, old.Store })
        {
            s.SetLabelOverride(1, VisitorLabel.KnownBot);
            s.SetLabelOverride(2, VisitorLabel.Person);
        }
        old.Store.Recheck(old.Site.Id);
        Assert.Equal(Tables(fresh.Store), Tables(old.Store));
        using var cmd = old.Store.Cmd("SELECT override_label FROM visitors WHERE id IN (1, 2) ORDER BY id");
        using var r = cmd.ExecuteReader();
        Assert.True(r.Read());
        Assert.Equal((int)VisitorLabel.KnownBot, r.GetInt32(0));
        Assert.True(r.Read());
        Assert.Equal((int)VisitorLabel.Person, r.GetInt32(0));
    }

    [Fact]
    public void A_cancelled_recheck_is_done_again_next_time()
    {
        using var fresh = Make();
        fresh.Store.Import(fresh.Source.Id);
        using var old = Make();
        old.Store.Import(old.Source.Id);
        MakeOld(old);

        // Stop once the request kinds are fixed, with visitors still old.
        using var cts = new CancellationTokenSource();
        var stopper = new SyncProgress<RecheckProgress>(p =>
        {
            if (p.Step == "Sorting people from bots") cts.Cancel();
        });
        Assert.ThrowsAny<OperationCanceledException>(() => old.Store.Recheck(old.Site.Id, stopper, cts.Token));
        Assert.True(old.Store.NeedsRecheck(old.Site.Id));

        old.Store.Recheck(old.Site.Id);
        Assert.False(old.Store.NeedsRecheck(old.Site.Id));
        Assert.Equal(Tables(fresh.Store), Tables(old.Store));
    }

    [Fact]
    public void A_cancelled_import_is_rechecked_and_then_finished()
    {
        using var fresh = Make();
        fresh.Store.Import(fresh.Source.Id);

        using var fx = Make();
        fx.Store.Import(fx.Source.Id); // current
        Assert.False(fx.Store.NeedsRecheck(fx.Site.Id));
        // New files arrive; the import is stopped after the first of them,
        // before any visitor was reclassified.
        var extra = Path.Combine(fx.Folder, "extra");
        Testing.FakeLogGenerator.Generate(extra, new DateOnly(2026, 11, 4), 2, seed: 3);
        foreach (var f in Directory.GetFiles(extra)) File.Copy(f, Path.Combine(fx.Logs, Path.GetFileName(f)));
        using var cts = new CancellationTokenSource();
        // Reported as file 4 starts; the check before file 5 stops it.
        var stop = new SyncProgress<ImportProgress>(p => { if (p.FileIndex == 4) cts.Cancel(); });
        Assert.ThrowsAny<OperationCanceledException>(() => fx.Store.Import(fx.Source.Id, stop, cts.Token));
        Assert.True(fx.Store.NeedsRecheck(fx.Site.Id));

        fx.Store.Recheck(fx.Site.Id);
        Assert.False(fx.Store.NeedsRecheck(fx.Site.Id));
        fx.Store.Import(fx.Source.Id);
        Assert.False(fx.Store.NeedsRecheck(fx.Site.Id));

        // The same as importing everything in one go.
        foreach (var f in Directory.GetFiles(extra)) File.Copy(f, Path.Combine(fresh.Logs, Path.GetFileName(f)));
        fresh.Store.Import(fresh.Source.Id);
        Assert.Equal(Tables(fresh.Store), Tables(fx.Store));
    }

    [Fact]
    public void Versions_are_kept_per_site()
    {
        using var fx = new Fixture(days: 1);
        Assert.False(fx.Store.NeedsRecheck(fx.Site.Id)); // no data, nothing to do
        fx.Store.Import(fx.Source.Id);
        Assert.False(fx.Store.NeedsRecheck(fx.Site.Id));

        var other = fx.Store.GetOrCreateSite("example.org");
        Assert.False(fx.Store.NeedsRecheck(other.Id));

        // An old stamp, and an import into the outdated site, which only
        // reclassifies what it touches: still needs the full recheck.
        fx.Store.SetRulesVersion(fx.Site.Id, LogStore.RulesVersion - 1);
        Assert.True(fx.Store.NeedsRecheck(fx.Site.Id));
        fx.Store.Import(fx.Source.Id);
        Assert.True(fx.Store.NeedsRecheck(fx.Site.Id));
        fx.Store.Recheck(fx.Site.Id);
        Assert.False(fx.Store.NeedsRecheck(fx.Site.Id));
    }

    /// <summary>Reports at once, on the calling thread (Progress&lt;T&gt; posts later).</summary>
    private sealed class SyncProgress<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }
}
