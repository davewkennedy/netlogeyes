using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;
using Xunit;

namespace NetLogEyes.Core.Tests;

/// <summary>REQUIREMENTS 7.7: trap paths. Example paths only.</summary>
public class TrapPathTests
{
    private static readonly string[] Traps = { "/example-trap/", "/example-trap-2" };

    [Theory]
    [InlineData("/example-trap/", "/example-trap/")]
    [InlineData("/example-trap", "/example-trap/")]
    [InlineData("/example-trap/db.zip", "/example-trap/")]
    [InlineData("/EXAMPLE-Trap/a/b/c.sql", "/example-trap/")]
    [InlineData("//example-trap//x", "/example-trap/")]
    [InlineData("/example-trap-2", "/example-trap-2")]
    [InlineData("/example-trap-2/", "/example-trap-2")]
    [InlineData("/example-trap-2/list.html", "/example-trap-2")]
    [InlineData("/example-trap-3/", null)]
    [InlineData("/example-trapx", null)]
    [InlineData("/example-other", null)]
    [InlineData("/example-trap-2.html", null)]
    [InlineData("/blog/example-trap/", null)]
    [InlineData("/", null)]
    [InlineData("", null)]
    public void Matches_whole_segments_ignoring_case(string uri, string? trap) =>
        Assert.Equal(trap, TrapPaths.Match(uri, Traps));

    [Theory]
    [InlineData("/example-trap/", "/example-trap/")]
    [InlineData("  example-trap/  ", "/example-trap/")]
    [InlineData("Disallow: /example-trap/", "/example-trap/")]
    [InlineData("disallow:/example-trap/*", "/example-trap/")]
    [InlineData("/example-trap-2$", "/example-trap-2")]
    [InlineData("//a//b/", "/a/b/")]
    [InlineData("", null)]
    [InlineData("   ", null)]
    [InlineData("# decoys", null)]
    public void Lines_are_normalized(string line, string? path)
    {
        Assert.Null(TrapPaths.Problem(line));
        Assert.Equal(path, TrapPaths.Normalize(line));
    }

    [Theory]
    [InlineData("/")]
    [InlineData("Disallow: /")]
    [InlineData("/*")]
    [InlineData("https://example.com/example-trap/")]
    [InlineData("/old-*/x")]
    [InlineData("/a?b=1")]
    [InlineData("/two words/")]
    public void Bad_lines_say_why(string line)
    {
        Assert.NotNull(TrapPaths.Problem(line));
        Assert.Throws<ArgumentException>(() => TrapPaths.Normalize(line));
    }

    private const string Chrome = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/142.0.0.0+Safari/537.36";
    private const string Googlebot = "Mozilla/5.0+(compatible;+Googlebot/2.1;++http://www.google.com/bot.html)";

    private static string Line(string time, string ip, string agent, string uri, int status = 200) =>
        $"2026-11-02 {time} 192.0.2.10 GET {uri} - 443 - {ip} {agent} - {status} 0 0 9\r\n";

    // A person-like visitor (a page and its CSS) who also tried a trap; a
    // named bot that tried it; a person who asked for a near miss.
    private static Fixture Site() => new Fixture(days: 2, seed: 4).Then(fx =>
    {
        var file = Directory.GetFiles(fx.Logs).OrderBy(f => f).Last();
        File.AppendAllText(file,
            Line("23:50:00", "203.0.113.71", Chrome, "/about/") +
            Line("23:50:01", "203.0.113.71", Chrome, "/assets/css/site.css") +
            Line("23:50:30", "203.0.113.71", Chrome, "/Example-Trap/site.zip", 404) +
            Line("23:51:00", "203.0.113.72", Googlebot, "/example-trap/") +
            Line("23:52:00", "203.0.113.73", Chrome, "/about/") +
            Line("23:52:01", "203.0.113.73", Chrome, "/assets/css/site.css") +
            Line("23:52:30", "203.0.113.73", Chrome, "/example-trap-2/", 404));
        fx.Store.Import(fx.Source.Id);
    });

    private static VisitorRow Visitor(Fixture fx, string ip) =>
        new Analytics(fx.Store).Visitors(fx.Scope(false, new FilterDefinition { Field = FilterField.Ip, Value = ip }), null, 0, 5).Single();

    private static long RequestsLabelled(Fixture fx, string ip, VisitorLabel label)
    {
        using var cmd = fx.Store.Cmd("""
            SELECT COUNT(*) FROM requests r JOIN ips i ON i.id = r.ip_id WHERE i.text = @ip AND r.label = @l
            """, ("@ip", ip), ("@l", (int)label));
        return (long)cmd.ExecuteScalar()!;
    }

    [Fact]
    public void A_trap_makes_a_visitor_a_likely_bot_and_says_which()
    {
        using var fx = Site();
        Assert.Equal(VisitorLabel.Person, Visitor(fx, "203.0.113.71").Label);
        Assert.Empty(fx.Store.TrapPaths(fx.Site.Id));

        int relabelled = fx.Store.SetTrapPaths(fx.Site.Id, new[] { "# decoys", "Disallow: /example-trap/", "", "/EXAMPLE-TRAP/" });
        Assert.Equal(new[] { "/example-trap/" }, fx.Store.TrapPaths(fx.Site.Id));
        Assert.Equal(1, relabelled); // the person; the named bot was looked at but stays Known

        var caught = Visitor(fx, "203.0.113.71");
        Assert.Equal(VisitorLabel.LikelyBot, caught.Label);
        Assert.Equal("Requested a trap path (/example-trap/)", caught.Reason);
        Assert.Equal(3, RequestsLabelled(fx, "203.0.113.71", VisitorLabel.LikelyBot));
        Assert.Equal(VisitorLabel.KnownBot, Visitor(fx, "203.0.113.72").Label);   // Known stays Known
        Assert.Equal(VisitorLabel.Person, Visitor(fx, "203.0.113.73").Label);     // /example-trap-2/ is not under it
        Assert.False(fx.Store.NeedsRecheck(fx.Site.Id));
        Assert.Equal(0, fx.Store.SetTrapPaths(fx.Site.Id, new[] { "/example-trap/" })); // no change, no work
    }

    [Fact]
    public void Changing_the_list_relabels_past_visitors()
    {
        using var fx = Site();
        fx.Store.SetTrapPaths(fx.Site.Id, new[] { "/example-trap/" });
        Assert.Equal(VisitorLabel.LikelyBot, Visitor(fx, "203.0.113.71").Label);

        // Taken off the list: back to what the other rules say.
        Assert.Equal(1, fx.Store.SetTrapPaths(fx.Site.Id, Array.Empty<string>()));
        Assert.Empty(fx.Store.TrapPaths(fx.Site.Id));
        var back = Visitor(fx, "203.0.113.71");
        Assert.Equal(VisitorLabel.Person, back.Label);
        Assert.DoesNotContain("trap", back.Reason);
        Assert.Equal(0, RequestsLabelled(fx, "203.0.113.71", VisitorLabel.LikelyBot));

        // A different trap catches a different visitor.
        fx.Store.SetTrapPaths(fx.Site.Id, new[] { "/example-trap-2" });
        Assert.Equal(VisitorLabel.Person, Visitor(fx, "203.0.113.71").Label);
        Assert.Equal("Requested a trap path (/example-trap-2)", Visitor(fx, "203.0.113.73").Reason);

        // A full recheck and a later import use the list too.
        fx.Store.Recheck(fx.Site.Id);
        Assert.Equal(VisitorLabel.LikelyBot, Visitor(fx, "203.0.113.73").Label);
        var file = Directory.GetFiles(fx.Logs).OrderBy(f => f).Last();
        File.AppendAllText(file, Line("23:59:00", "203.0.113.74", Chrome, "/about/") +
            Line("23:59:01", "203.0.113.74", Chrome, "/assets/css/site.css") +
            Line("23:59:02", "203.0.113.74", Chrome, "/example-trap-2/keys.txt", 404));
        fx.Store.Import(fx.Source.Id);
        Assert.Equal("Requested a trap path (/example-trap-2)", Visitor(fx, "203.0.113.74").Reason);
    }

    [Fact]
    public void A_label_set_by_hand_still_wins()
    {
        using var fx = Site();
        var id = Visitor(fx, "203.0.113.71").VisitorId;
        fx.Store.SetLabelOverride(id, VisitorLabel.Person);
        fx.Store.SetTrapPaths(fx.Site.Id, new[] { "/example-trap/" });
        var v = Visitor(fx, "203.0.113.71");
        Assert.True(v.Overridden);
        Assert.Equal(VisitorLabel.Person, v.Label);
        Assert.Equal(3, RequestsLabelled(fx, "203.0.113.71", VisitorLabel.Person));
    }

    /// <summary>
    /// Relabel timing on a big generated database. Set NLE_TRAP_PERF to a
    /// scratch folder (it is built there once, about 1.3 M lines, and kept
    /// for reruns); without it the test does nothing.
    /// </summary>
    [Fact]
    public void Relabel_timing_on_a_big_site()
    {
        if (Environment.GetEnvironmentVariable("NLE_TRAP_PERF") is not { Length: > 0 } folder) return;
        var db = Path.Combine(folder, "big.db");
        bool fresh = !File.Exists(db);
        using var store = new LogStore(db);
        var site = store.GetOrCreateSite("example.com");
        if (fresh)
        {
            var logs = Path.Combine(folder, "logs");
            Testing.FakeLogGenerator.Generate(logs, new DateOnly(2025, 12, 1), 365, 3, peoplePerDay: 440);
            store.Import(store.AddSource(site.Id, logs).Id);
        }
        using (var c = store.Cmd("SELECT COUNT(*) FROM requests"))
            Console.WriteLine($"TRAP-PERF {(long)c.ExecuteScalar()!:N0} requests");
        void Time(string what, Func<int> run)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            int n = run();
            Console.WriteLine($"TRAP-PERF {what}: {n:N0} visitors relabelled in {sw.ElapsedMilliseconds:N0} ms");
        }
        store.SetTrapPaths(site.Id, Array.Empty<string>());
        Time("add a trap nobody asked for", () => store.SetTrapPaths(site.Id, new[] { "/example-trap/" }));
        Time("add a trap a few asked for (/resmue)", () => store.SetTrapPaths(site.Id, new[] { "/example-trap/", "/resmue" }));
        Time("remove it again", () => store.SetTrapPaths(site.Id, new[] { "/example-trap/" }));
        Time("add a trap on /projects/", () => store.SetTrapPaths(site.Id, new[] { "/example-trap/", "/projects/" }));
        Time("add a trap on /blog/ (most visitors)", () => store.SetTrapPaths(site.Id, new[] { "/example-trap/", "/projects/", "/blog/" }));
        Time("clear the list", () => store.SetTrapPaths(site.Id, Array.Empty<string>()));
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var r = store.Recheck(site.Id);
        Console.WriteLine($"TRAP-PERF full Recheck for comparison: {r.VisitorsRechecked:N0} visitors in {sw.ElapsedMilliseconds:N0} ms");
    }

    [Fact]
    public void Traps_are_per_site_and_a_bad_line_saves_nothing()
    {
        using var fx = Site();
        var other = fx.Store.GetOrCreateSite("example.org");
        fx.Store.SetTrapPaths(other.Id, new[] { "/example-trap/" });
        Assert.Empty(fx.Store.TrapPaths(fx.Site.Id));
        Assert.Equal(VisitorLabel.Person, Visitor(fx, "203.0.113.71").Label);
        Assert.Throws<ArgumentException>(() => fx.Store.SetTrapPaths(fx.Site.Id, new[] { "/example-trap/", "/" }));
        Assert.Empty(fx.Store.TrapPaths(fx.Site.Id));
    }
}
