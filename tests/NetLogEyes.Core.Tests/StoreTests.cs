using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;
using NetLogEyes.Core.Testing;

namespace NetLogEyes.Core.Tests;

/// <summary>A temporary folder of generated logs and a fresh database.</summary>
public sealed class Fixture : IDisposable
{
    public string Folder { get; } = Path.Combine(Path.GetTempPath(), "nle-test-" + Guid.NewGuid().ToString("N")[..8]);
    public string Logs => Path.Combine(Folder, "logs");
    public LogStore Store { get; }
    public SiteInfo Site { get; }
    public SourceInfo Source { get; }

    public Fixture(int days = 10, int seed = 7)
    {
        try
        {
            FakeLogGenerator.Generate(Logs, new DateOnly(2026, 11, 1), days, seed);
            Store = new LogStore(Path.Combine(Folder, "test.db"));
            Site = Store.GetOrCreateSite("example.com");
            Source = Store.AddSource(Site.Id, Logs);
        }
        catch
        {
            // No one gets a fixture to dispose, so clean up here.
            Store?.Dispose();
            DeleteFolder();
            throw;
        }
    }

    /// <summary>
    /// Runs more setup (append lines, import...), disposing the fixture if
    /// it throws: a helper that returns the fixture would otherwise leak
    /// its folder and database in %TEMP%.
    /// </summary>
    public Fixture Then(Action<Fixture> setup)
    {
        try { setup(this); return this; }
        catch { Dispose(); throw; }
    }

    public QueryScope Scope(bool people = false, params FilterDefinition[] filters) =>
        new() { SiteId = Site.Id, Group = people ? VisitorGroup.People : VisitorGroup.All, Filters = filters };

    public void Dispose()
    {
        Store.Dispose();
        DeleteFolder();
    }

    private void DeleteFolder()
    {
        // Pooled connections (tests that open their own) and a slow virus
        // scanner can hold test.db for a moment; try a few times.
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        for (int i = 0; i < 5 && Directory.Exists(Folder); i++)
        {
            try { Directory.Delete(Folder, true); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Thread.Sleep(100 * (i + 1)); }
        }
    }
}

public class StoreTests
{
    [Fact]
    public void Imports_once_then_only_new_lines()
    {
        using var fx = new Fixture();
        var first = fx.Store.Import(fx.Source.Id);
        Assert.Equal(10, first.FilesRead);
        Assert.True(first.NewLines > 1000);
        Assert.Equal(0, first.SkippedLines);

        var again = fx.Store.Import(fx.Source.Id);
        Assert.Equal(0, again.NewLines);
        Assert.Equal(10, again.FilesSkipped);

        // The server appends to today's file.
        var last = Directory.GetFiles(fx.Logs).OrderBy(f => f).Last();
        File.AppendAllText(last,
            "2026-11-10 23:59:59 192.0.2.10 GET /late/ - 443 - 198.51.100.200 Mozilla/5.0+(Windows+NT+10.0)+Chrome/131.0 - 200 0 0 9\r\n" +
            "2026-11-10 23:59:59 192.0.2.10 GET /unfinished");
        var more = fx.Store.Import(fx.Source.Id);
        Assert.Equal(1, more.NewLines);

        var totals = new Analytics(fx.Store).Totals(fx.Scope());
        Assert.Equal(first.NewLines + 1, totals.Requests);
    }

    [Fact]
    public void Original_line_comes_back_exactly()
    {
        using var fx = new Fixture(days: 1);
        fx.Store.Import(fx.Source.Id);
        var text = fx.Store.OriginalLine(1);
        var firstDataLine = File.ReadLines(Directory.GetFiles(fx.Logs)[0]).First(l => !l.StartsWith('#'));
        Assert.Equal(firstDataLine, text);
    }

    [Fact]
    public void Labels_bots_and_people()
    {
        using var fx = new Fixture();
        fx.Store.Import(fx.Source.Id);
        var labels = new Dictionary<string, VisitorLabel>();
        using (var cmd = fx.Store.Cmd("SELECT a.text, i.text, v.label FROM visitors v JOIN agents a ON a.id = v.agent_id JOIN ips i ON i.id = v.ip_id"))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) labels[r.GetString(0) + "|" + r.GetString(1)] = (VisitorLabel)r.GetInt32(2);

        Assert.All(labels.Where(kv => kv.Key.Contains("Googlebot")), kv => Assert.Equal(VisitorLabel.KnownBot, kv.Value));
        Assert.All(labels.Where(kv => kv.Key.StartsWith("python-requests")), kv => Assert.Equal(VisitorLabel.LikelyBot, kv.Value));
        // Scanners use a Chrome agent but probe for /wp-login.php and /.env.
        var scanners = labels.Where(kv => kv.Key.Contains("|203.0.113.1") && kv.Key.Contains("Chrome")).ToList();
        Assert.NotEmpty(scanners);
        Assert.All(scanners, kv => Assert.Equal(VisitorLabel.LikelyBot, kv.Value));
        // Most browser visitors load CSS and images, so they are people.
        var browsers = labels.Where(kv => kv.Key.StartsWith("Mozilla/5.0 (") && !kv.Key.Contains("compatible")).ToList();
        Assert.True(browsers.Count(kv => kv.Value == VisitorLabel.Person) > browsers.Count * 0.8);
    }

    [Fact]
    public void People_only_and_bot_share()
    {
        using var fx = new Fixture();
        fx.Store.Import(fx.Source.Id);
        var a = new Analytics(fx.Store);
        var all = a.Totals(fx.Scope());
        var people = a.Totals(fx.Scope(people: true));
        Assert.True(all.BotRequests > 0);
        Assert.True(people.Requests < all.Requests);
        Assert.Equal(all.BotRequests, people.BotRequests);
        Assert.True(people.Visits > 0 && people.Visits == people.PeopleVisits);
    }

    [Fact]
    public void Filters_hide_show_only_and_scope()
    {
        using var fx = new Fixture();
        fx.Store.Import(fx.Source.Id);
        var a = new Analytics(fx.Store);
        var all = a.Totals(fx.Scope()).Requests;

        var hideRange = new FilterDefinition { Field = FilterField.Ip, Value = "203.0.113.0/24", Action = FilterAction.Hide };
        var hidden = a.Totals(fx.Scope(false, hideRange)).Requests;
        Assert.InRange(hidden, 1, all - 1);

        var onlyPage = new FilterDefinition { Field = FilterField.Page, Value = "/blog/example-post/", Action = FilterAction.ShowOnly };
        var pages = a.TopPages(fx.Scope(false, onlyPage), 10);
        Assert.Single(pages);
        Assert.Equal("/blog/example-post/", pages[0].Name);

        // Two show-only values on one field widen; a hide narrows.
        var onlyAbout = new FilterDefinition { Field = FilterField.Page, Value = "/about/", Action = FilterAction.ShowOnly };
        Assert.Equal(2, a.TopPages(fx.Scope(false, onlyPage, onlyAbout), 10).Count);

        // Raw-log-only filters don't touch the charts.
        var rawOnly = new FilterDefinition { Field = FilterField.Ip, Value = "203.0.113.0/24", Action = FilterAction.Hide, Scope = FilterScope.RawLogOnly };
        Assert.Equal(all, a.Totals(fx.Scope(false, rawOnly)).Requests);
        Assert.Equal(hidden, a.Totals(new QueryScope { SiteId = fx.Site.Id, Filters = new[] { rawOnly }, ForRawLog = true }).Requests);

        // Disabled filters do nothing.
        var off = new FilterDefinition { Field = FilterField.Ip, Value = "203.0.113.0/24", Action = FilterAction.Hide, Enabled = false };
        Assert.Equal(all, a.Totals(fx.Scope(false, off)).Requests);

        // Wildcards and status classes.
        var blog = new FilterDefinition { Field = FilterField.Page, Value = "/blog/*", Action = FilterAction.ShowOnly };
        Assert.All(a.TopPages(fx.Scope(false, blog), 10), p => Assert.StartsWith("/blog/", p.Name));
        var errors = new FilterDefinition { Field = FilterField.Status, Value = "4xx", Action = FilterAction.ShowOnly };
        var e = a.Totals(fx.Scope(false, errors));
        Assert.Equal(e.Requests, e.Errors);
    }

    [Fact]
    public void Sources_count_visits_and_filter_whole_visits()
    {
        using var fx = new Fixture();
        fx.Store.Import(fx.Source.Id);
        var a = new Analytics(fx.Store);
        var sources = a.Sources(fx.Scope(people: true), 10);
        Assert.Contains(sources, s => s.Name == "LinkedIn");
        Assert.Contains(sources, s => s.Name == "Direct / none");
        Assert.DoesNotContain(sources, s => s.Name == "Other sites" && s.Count > sources.Sum(x => x.Count) / 2);
        // The site's own host is recognised and never listed as a referrer.
        Assert.Contains("example.com", fx.Store.Sites()[0].OwnHosts);
        Assert.DoesNotContain(a.ReferrerHosts(fx.Scope(people: true), 20), h => h.Name == "example.com");

        var linkedIn = sources.First(s => s.Name == "LinkedIn").Count;
        var only = new FilterDefinition { Field = FilterField.ReferrerGroup, Value = "LinkedIn", Action = FilterAction.ShowOnly };
        var t = a.Totals(fx.Scope(true, only));
        Assert.Equal(linkedIn, a.Sources(fx.Scope(true, only), 10).Single().Count);
        // Whole visits match, so later pages of those visits count too.
        Assert.True(t.PageViews >= t.Visits);
    }

    [Fact]
    public void Days_follow_the_chosen_time_zone()
    {
        using var fx = new Fixture(days: 3);
        fx.Store.Import(fx.Source.Id);
        var a = new Analytics(fx.Store);
        var utc = a.VisitsPerDay(fx.Scope(), TimeZoneInfo.Utc, new DateOnly(2026, 10, 31), new DateOnly(2026, 11, 3));
        Assert.Equal(0, utc[0].People + utc[0].Bots); // Oct 31: nothing in UTC
        var la = TimeZoneInfo.FindSystemTimeZoneById(OperatingSystem.IsWindows() ? "Pacific Standard Time" : "America/Los_Angeles");
        var local = a.VisitsPerDay(fx.Scope(), la, new DateOnly(2026, 10, 31), new DateOnly(2026, 11, 3));
        Assert.True(local[0].People + local[0].Bots > 0); // early-UTC visits fall on Oct 31 in Los Angeles
        Assert.Equal(utc.Sum(d => d.People + d.Bots), local.Sum(d => d.People + d.Bots));
    }
}

public class TotalsTests
{
    [Fact]
    public void Bot_share_is_of_all_requests_even_when_bots_are_hidden()
    {
        var shown = new Totals(100, 10, 5, 5, 5, 3, 0, 0, 40);
        var hidden = new Totals(60, 10, 5, 5, 5, 3, 0, 0, 40, HiddenRequests: 40);
        Assert.Equal(0.4, shown.BotShare, 3);
        Assert.Equal(0.4, hidden.BotShare, 3);
    }
}

public class OwnHostTests
{
    [Fact]
    public void Subdomains_and_localhost_count_as_the_site_itself()
    {
        using var fx = new Fixture(days: 3);
        var file = Directory.GetFiles(fx.Logs).OrderBy(f => f).Last();
        const string ua = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/131.0.0.0+Safari/537.36";
        File.AppendAllText(file,
            $"2026-11-03 23:00:00 192.0.2.10 GET /blog/ - 443 - 198.51.100.240 {ua} https://preview.example.com/blog/ 200 0 0 9\r\n" +
            $"2026-11-03 23:00:01 192.0.2.10 GET /about/ - 443 - 198.51.100.241 {ua} http://localhost:8080/ 200 0 0 9\r\n");
        fx.Store.Import(fx.Source.Id);
        var own = fx.Store.Sites()[0].OwnHosts;
        Assert.Contains("example.com", own);
        Assert.Contains(own, h => h.StartsWith("preview.example.com"));
        Assert.Contains(own, h => h.StartsWith("localhost"));
        var hosts = new Analytics(fx.Store).ReferrerHosts(fx.Scope(), 50);
        Assert.DoesNotContain(hosts, h => h.Name.Contains("example.com") || h.Name.StartsWith("localhost"));
    }

    [Theory]
    [InlineData("localhost", true)]
    [InlineData("localhost:8080", true)]
    [InlineData("127.0.0.1", true)]
    [InlineData("app.localhost", true)]
    [InlineData("localhost.example.org", false)]
    public void Recognises_loopback_hosts(string host, bool expected) =>
        Assert.Equal(expected, LogStore.IsLoopback(host));
}
