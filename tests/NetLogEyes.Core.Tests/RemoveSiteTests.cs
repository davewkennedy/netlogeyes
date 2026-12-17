using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Signatures;
using NetLogEyes.Core.Storage;
using NetLogEyes.Core.Testing;

namespace NetLogEyes.Core.Tests;

// Removing a site (REQUIREMENTS 5.9). What is left is held to a database
// that never had the site, by what it says rather than by its ids; a removal
// that stops half-way is held to the database before it. Both ways of
// removing the lines are held to that: deleting them, and copying the other
// sites' lines into a new table (for a site with most of the lines).
public sealed class RemoveSiteTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "nle-test-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly List<LogStore> _open = new();

    public void Dispose()
    {
        foreach (var s in _open) s.Dispose();
        for (int i = 0; i < 5 && Directory.Exists(_folder); i++)
        {
            try { Directory.Delete(_folder, true); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Thread.Sleep(100 * (i + 1)); }
        }
    }

    // ---------- three sites that share some visitors and have their own ----------

    private static readonly string[] Names = { "one.example", "two.example", "three.example" };

    private static CveMatcher Signatures() => new(new[]
    {
        CveMatcherTests.Sig("CVE-2021-0010", "Critical", "/shared-hole.php"),
        CveMatcherTests.Sig("CVE-2021-0020", "High", "/hole-of-*", "run=*"),
        CveMatcherTests.Sig("CVE-2021-0030", "High", "/shared-door.php", "run=*"),
    }, "one");

    /// <summary>The site's log folder, made once: days from the 1st, lines only it has, and one everybody has.</summary>
    private string Logs(string site, int days = 3)
    {
        var folder = Path.Combine(_folder, site);
        if (Directory.Exists(folder)) return folder;
        int n = Array.IndexOf(Names, site) + 1;
        FakeLogGenerator.Generate(folder, new DateOnly(2026, 11, 1), days, seed: 30 + n, peoplePerDay: n == 2 ? 60 : 12);
        File.AppendAllText(Directory.GetFiles(folder).Order().Last(),
            $"2026-11-03 23:50:0{n} 192.0.2.1 GET /only-on-{site}/ id={site} 443 - 2001:db8::{n} Only/{n}.0 https://from.example/{site} 200 0 0 5\r\n" +
            $"2026-11-03 23:51:0{n} 192.0.2.1 GET /hole-of-{site} run=shared 443 - 2001:db8::{n} Only/{n}.0 - 404 0 0 5\r\n" +
            $"2026-11-03 23:51:3{n} 192.0.2.1 GET /shared-door.php run={site} 443 - 2001:db8::{n} Only/{n}.0 - 404 0 0 5\r\n" +
            $"2026-11-03 23:52:0{n} 192.0.2.1 GET /shared-hole.php - 443 - 2001:db8::99 Shared/1.0 - 404 0 0 5\r\n");
        return folder;
    }

    private LogStore Open(string? path = null)
    {
        Directory.CreateDirectory(_folder);
        var s = new LogStore(path ?? Path.Combine(_folder, Guid.NewGuid().ToString("N")[..8] + ".db")) { Cves = Signatures() };
        s.EnsureCves();
        _open.Add(s);
        return s;
    }

    /// <summary>
    /// A database with these sites. Each site's logs come in two parts, all
    /// the sites' first parts before any second, so their lines are mixed.
    /// </summary>
    private LogStore With(params string[] sites) => Make(new[] { true, false }, sites);

    /// <summary>The same, one site after the other: what only the last has got the highest ids.</summary>
    private LogStore InTurn(params string[] sites) => Make(new[] { false }, sites);

    private LogStore Make(bool[] parts, string[] sites)
    {
        var s = Open();
        s.SetFlags(new[]
        {
            new VisitorFlag("2001:db8::99", null, VisitorLabel.Person),   // on every site
            new VisitorFlag("2001:db8::2", "Only/2.0", VisitorLabel.KnownBot),
        });
        foreach (var site in sites)
        {
            var info = s.GetOrCreateSite(site);
            var logs = s.AddSource(info.Id, Logs(site));
            s.SetAutoImport(logs.Id, true);
            s.SetTrapPaths(info.Id, new[] { $"/only-on-{site}/" });
        }
        foreach (var part in parts)
            foreach (var site in sites)
            {
                var files = Directory.GetFiles(Logs(site)).Order().ToList();
                var later = files.Skip(1).ToList();
                if (part) foreach (var f in later) File.Move(f, f + ".later");
                try { s.Import(s.Sources(Site(s, site)).Single().Id); }
                finally { if (part) foreach (var f in later) File.Move(f + ".later", f); }
            }
        return s;
    }

    private static long Site(LogStore s, string name) => s.Sites().Single(x => x.Name == name).Id;

    // ---------- what a database says, whatever its ids ----------

    private static List<string> Rows(LogStore s, string sql)
    {
        var list = new List<string>();
        using var cmd = s.Cmd(sql);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(string.Join(" | ", Enumerable.Range(0, r.FieldCount).Select(i =>
                r.IsDBNull(i) ? "-" : r.GetValue(i) is byte[] b ? Convert.ToHexString(b) : Convert.ToString(r.GetValue(i), System.Globalization.CultureInfo.InvariantCulture))));
        list.Sort(StringComparer.Ordinal);
        return list;
    }

    private static List<string> Content(LogStore s)
    {
        var all = new List<string>();
        void Add(string title, string sql)
        {
            all.Add("=== " + title);
            all.AddRange(Rows(s, sql));
        }
        Add("sites", "SELECT name, own_hosts FROM sites");
        Add("folders", "SELECT s.name, o.path, o.format FROM sources o LEFT JOIN sites s ON s.id = o.site_id");
        Add("files", """
            SELECT s.name, f.name, f.offset, f.line_no, f.state, f.fields FROM files f
            LEFT JOIN sources o ON o.id = f.source_id LEFT JOIN sites s ON s.id = o.site_id
            """);
        Add("lines", """
            SELECT s.name, f.name, r.line_no, r.offset, r.length, r.ts, r.method, u.text, r.query_id IS NULL, q.text, i.text, a.text,
                r.referer_id IS NULL, rf.text, r.status, r.substatus, r.win32, r.time_taken, r.server_ip, r.port, r.username, r.host,
                r.bytes_sent, r.bytes_received, r.extra, r.is_page, r.is_asset, r.is_probe, r.label, vi.text, va.text, v.site_id = r.site_id,
                first.line_no, first.ts
            FROM requests r LEFT JOIN sites s ON s.id = r.site_id LEFT JOIN files f ON f.id = r.file_id
            LEFT JOIN uris u ON u.id = r.uri_id LEFT JOIN queries q ON q.id = r.query_id LEFT JOIN ips i ON i.id = r.ip_id
            LEFT JOIN agents a ON a.id = r.agent_id LEFT JOIN referers rf ON rf.id = r.referer_id
            LEFT JOIN visitors v ON v.id = r.visitor_id LEFT JOIN ips vi ON vi.id = v.ip_id LEFT JOIN agents va ON va.id = v.agent_id
            LEFT JOIN visits t ON t.id = r.visit_id LEFT JOIN requests first ON first.id = t.id
            """);
        Add("visitors", """
            SELECT s.name, i.text, a.text, v.label, v.reason, v.override_label, v.requests, v.pages, v.assets, v.first_ts, v.last_ts
            FROM visitors v LEFT JOIN sites s ON s.id = v.site_id LEFT JOIN ips i ON i.id = v.ip_id LEFT JOIN agents a ON a.id = v.agent_id
            """);
        Add("visits", """
            SELECT s.name, i.text, a.text, t.start_ts, t.end_ts, t.requests, t.pages, e.text, rf.text, x.text
            FROM visits t LEFT JOIN visitors v ON v.id = t.visitor_id LEFT JOIN sites s ON s.id = v.site_id
            LEFT JOIN ips i ON i.id = v.ip_id LEFT JOIN agents a ON a.id = v.agent_id LEFT JOIN uris e ON e.id = t.entry_uri_id
            LEFT JOIN uris x ON x.id = t.exit_uri_id LEFT JOIN referers rf ON rf.id = t.entry_referer_id
            """);
        Add("addresses", "SELECT text, sort_key FROM ips");
        Add("pages", "SELECT text, type, threat FROM uris");
        Add("queries", "SELECT text, threat FROM queries");
        Add("agents", "SELECT text, browser, browser_version, os, device, kind, bot_name FROM agents");
        Add("referrers", "SELECT text, host, category FROM referers");
        Add("flags", "SELECT ip, ip_key, agent, label FROM flags");
        Add("CVEs", """
            SELECT u.text, c.query_id = 0, q.text, c.method, c.cves, c.severity
            FROM cve_targets c LEFT JOIN uris u ON u.id = c.uri_id LEFT JOIN queries q ON q.id = c.query_id
            """);
        Add("matched up to the newest line", "SELECT value = (SELECT MAX(id) FROM requests) FROM meta WHERE key = 'cve_upto'");
        Add("per site", "SELECT s.name, m.key = 'traps:' || s.id, m.value FROM meta m JOIN sites s ON m.key IN ('rules:' || s.id, 'traps:' || s.id)");
        Add("per folder", "SELECT o.path, m.key = 'auto-import:' || o.id FROM meta m JOIN sources o ON m.key IN ('auto-import:' || o.id, 'import-status:' || o.id)");
        // Anything else by id would be a leftover of something that is gone.
        Add("other settings", """
            SELECT key, CASE WHEN key = 'cve_upto' THEN '' ELSE value END FROM meta m
            WHERE NOT EXISTS (SELECT 1 FROM sites s WHERE m.key IN ('rules:' || s.id, 'traps:' || s.id))
              AND NOT EXISTS (SELECT 1 FROM sources o WHERE m.key IN ('auto-import:' || o.id, 'import-status:' || o.id))
            """);
        Add("definitions", "SELECT type, name, tbl_name, sql FROM sqlite_master");
        Add("sound", "SELECT * FROM pragma_integrity_check");
        Add("links", "SELECT * FROM pragma_foreign_key_check");
        return all;
    }

    private sealed class SyncProgress(Action<RecheckProgress> report) : IProgress<RecheckProgress>
    {
        public void Report(RecheckProgress value) => report(value);
    }

    private const string Deleting = "Removing its lines", Copying = "Copying the other sites' lines",
        Indexing = "Building the indexes again", Visitors = "Removing its visitors",
        Texts = "Removing the addresses and pages no other site has";

    private static long Count(LogStore s, string where = "1") => long.Parse(Rows(s, $"SELECT COUNT(*) FROM requests WHERE {where}").Single());

    // ---------- the tests ----------

    [Theory]
    [InlineData("one.example", false)]
    [InlineData("one.example", true)]
    [InlineData("two.example", false)]   // the biggest by far
    [InlineData("two.example", true)]
    [InlineData("three.example", false)]
    [InlineData("three.example", true)]
    public void What_is_left_is_what_a_database_without_the_site_has(string gone, bool byCopy)
    {
        var s = With(Names);
        s.RemoveByCopyForTests = byCopy;
        long lines = Count(s, $"site_id = {Site(s, gone)}"), kept = Count(s) - lines;
        var steps = new List<RecheckProgress>();
        var r = s.RemoveSite(Site(s, gone), new SyncProgress(steps.Add));
        Assert.Equal((gone, 1, lines), (r.Name, r.Folders, r.Lines));
        if (byCopy) Assert.Contains(steps, p => p.Step == Copying && p.Done == kept && p.Total == kept);
        else Assert.Contains(steps, p => p.Step == Deleting && p.Done == lines && p.Total == lines);
        Assert.DoesNotContain(steps, p => p.Step == (byCopy ? Deleting : Copying));
        Assert.Equal("Saving", steps[^1].Step);

        var never = With(Names.Where(n => n != gone).ToArray());
        Assert.Equal(Content(never), Content(s));

        // And it goes on like that one: new lines, and an import that finds none.
        File.AppendAllText(Directory.GetFiles(Logs(Names.First(n => n != gone))).Order().Last(),
            "2026-11-03 23:59:00 192.0.2.1 GET /hole-of-later run=later 443 - 2001:db8::77 Later/1.0 https://later.example/ 200 0 0 5\r\n");
        foreach (var x in new[] { s, never })
            foreach (var site in x.Sites())
                x.Import(x.Sources(site.Id).Single().Id);
        Assert.Equal(Content(never), Content(s));
        foreach (var site in s.Sites()) Assert.False(s.NeedsRecheck(site.Id));
    }

    /// <summary>The Attacks screen of a site, as text: every row and total.</summary>
    private static string Attacks(LogStore s, string site)
    {
        var q = new QueryScope { SiteId = Site(s, site) };
        var a = new Analytics(s).Attacks(q, q);
        return string.Join("\n", a.Cves
            .Select(c => $"{c.Cve} {c.Severity} {c.Requests} {c.Addresses} {c.Answered} {c.FirstUtc:O} {c.LastUtc:O} {string.Join(";", c.Cells)}")
            .Concat(a.Threats.Select(t => $"{t.Threat} {t.Requests} {t.Addresses} {t.Answered} {t.FirstUtc:O} {t.LastUtc:O}"))
            .Append($"{a.CveRequests} {a.SeveralCves} {a.ThreatRequests} {a.Hidden}"));
    }

    // The Attacks screen keeps nothing of its own to clean up: it reads the
    // lines through an index on requests, which deleting keeps up to date
    // and copying builds again with the others (Schema.RequestsIndexes).
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void The_Attacks_screen_keeps_its_index_and_is_as_without_the_site(bool byCopy)
    {
        var s = With(Names);
        s.RemoveByCopyForTests = byCopy;
        s.RemoveSite(Site(s, "two.example"));
        Assert.True(s.HasAttackIndex);
        Assert.False(s.NeedsAttackIndex);
        var never = With("one.example", "three.example");
        foreach (var site in new[] { "one.example", "three.example" })
        {
            var left = Attacks(s, site);
            Assert.Contains("CVE-2021-0030 High 1 1 0", left);   // its own probe of the shared door
            Assert.Equal(Attacks(never, site), left);
        }
    }

    [Fact]
    public void A_site_with_most_of_the_lines_is_removed_by_copying_the_rest()
    {
        foreach (var gone in Names)
        {
            var s = With(Names);
            long lines = Count(s, $"site_id = {Site(s, gone)}");
            bool most = lines * 2 > Count(s);
            Assert.Equal(gone == "two.example", most);
            var steps = new List<RecheckProgress>();
            s.RemoveSite(Site(s, gone), new SyncProgress(steps.Add));
            Assert.Contains(steps, p => p.Step == (most ? Copying : Deleting));
            Assert.DoesNotContain(steps, p => p.Step == (most ? Deleting : Copying));
        }
    }

    [Fact]
    public void A_site_with_no_lines_goes_at_once()
    {
        var s = With("one.example", "two.example");
        var without = Content(s);
        // Never had a folder; and one whose folder was removed.
        var empty = s.GetOrCreateSite("empty.example");
        s.SetTrapPaths(empty.Id, new[] { "/trap/" });
        var emptied = s.GetOrCreateSite("emptied.example");
        s.Import(s.AddSource(emptied.Id, Logs("one.example")).Id);
        s.RemoveSource(s.Sources(emptied.Id).Single().Id);

        var steps = new List<RecheckProgress>();
        s.FreeSpaceForTests = 0;   // nothing to work on, so no room needed
        foreach (var site in new[] { empty, emptied })
        {
            var r = s.RemoveSite(site.Id, new SyncProgress(steps.Add));
            Assert.Equal((site.Name, 0, 0L), (r.Name, r.Folders, r.Lines));
        }
        Assert.Empty(steps);   // it looked through no lines and no texts
        Assert.Equal(without, Content(s));
    }

    [Fact]
    public void The_last_site_can_go_too()
    {
        var s = With("one.example");
        s.RemoveSite(Site(s, "one.example"));
        Assert.Empty(s.Sites());
        foreach (var table in new[] { "requests", "visits", "visitors", "files", "sources", "ips", "uris", "queries", "agents", "referers", "cve_targets" })
            Assert.Equal(new[] { "0" }, Rows(s, $"SELECT COUNT(*) FROM {table}"));
        Assert.Equal(2, s.Flags().Count);
        Assert.False(s.NeedsCves);
    }

    [Fact]
    public void Added_again_under_the_same_name_it_is_what_it_was()
    {
        var s = With("one.example", "two.example");
        var before = Content(s);
        var old = Site(s, "two.example");
        s.RemoveSite(old);
        var again = s.GetOrCreateSite("two.example");
        Assert.Equal(old, again.Id);   // the same id even: nothing of the old one may be left on it
        Assert.Empty(s.TrapPaths(again.Id));
        var source = s.AddSource(again.Id, Logs("two.example"));
        Assert.False(source.AutoImport);
        Assert.Null(source.LastImport);
        s.SetAutoImport(source.Id, true);
        s.SetTrapPaths(again.Id, new[] { "/only-on-two.example/" });
        s.Import(source.Id);
        Assert.Equal(before, Content(s));   // the user's flags are back on its visitors too
    }

    [Fact]
    public void Ids_used_again_carry_nothing_over()
    {
        var s = InTurn("one.example", "two.example");
        var screens = new Analytics(s);   // the app keeps one open, with the addresses it has looked up
        IpEntry Entry(string ip) => new(ip);
        IpSummary Seen(long site, string ip) => screens.IpSummaries(
            new QueryScope { SiteId = site, FromUtc = DateTime.MinValue, ToUtc = DateTime.MaxValue }, new[] { Entry(ip) }).Single();
        var one = Site(s, "one.example");
        Assert.Equal(3, Seen(Site(s, "two.example"), "2001:db8::2").Requests);
        var ids = Rows(s, "SELECT id FROM ips");

        s.RemoveSite(Site(s, "two.example"));
        // As many new addresses as went, so they take the same ids: a page,
        // query and method with no CVE where the probes' were.
        int went = ids.Count - Rows(s, "SELECT id FROM ips").Count;
        Assert.True(went > 10);
        var folder = Path.Combine(_folder, "other");
        Directory.CreateDirectory(folder);
        File.WriteAllLines(Path.Combine(folder, "u_ex261105.log"), File.ReadLines(Directory.GetFiles(Logs("one.example")).Order().First()).Take(4)
            .Concat(Enumerable.Range(1, went).Select(i => $"2026-11-05 10:00:00 192.0.2.1 GET /new/{i} q={i} 443 - 2001:db8:1::{i:x} New/{i}.0 - 200 0 0 5")));
        var other = s.GetOrCreateSite("other.example");
        s.Import(s.AddSource(other.Id, folder).Id);
        Assert.Equal(ids, Rows(s, "SELECT id FROM ips"));

        Assert.Equal(0, Seen(other.Id, "2001:db8::2").Requests);
        Assert.Equal(1, Seen(other.Id, "2001:db8:1::1").Requests);
        Assert.Equal(3, Seen(one, "2001:db8::1").Requests);
        var raw = new RawLog(s).Rows(new RawLogQuery
        {
            Scope = new QueryScope { SiteId = other.Id, FromUtc = DateTime.MinValue, ToUtc = DateTime.MaxValue }, Limit = 10_000,
        });
        Assert.Equal(went, raw.Count);
        Assert.All(raw, r => Assert.Equal(("", ""), (r.Cve, r.Threat)));
        Assert.Empty(Rows(s, "SELECT 1 FROM cve_targets WHERE uri_id NOT IN (SELECT id FROM uris)"));
    }

    [Fact]
    public void Lines_an_older_build_adds_afterwards_are_still_matched_with_the_CVEs()
    {
        var s = InTurn("one.example", "two.example");
        s.RemoveSite(Site(s, "two.example"));
        Assert.False(s.NeedsCves);
        // An older build adds a line without matching it: the newest id is
        // lower than before the removal.
        s.Exec("INSERT INTO uris(text, type, threat) VALUES ('/hole-of-old-build', 'Page', '')");
        s.Exec("INSERT INTO queries(text, threat) VALUES ('run=1', '')");
        var columns = string.Join(", ", Rows(s, "SELECT name FROM pragma_table_info('requests') WHERE name NOT IN ('id', 'uri_id', 'query_id')"));
        s.Exec($"INSERT INTO requests({columns}, uri_id, query_id) SELECT {columns}, (SELECT MAX(id) FROM uris), (SELECT MAX(id) FROM queries) FROM requests LIMIT 1");
        Assert.True(s.NeedsCves);
        s.EnsureCves();
        Assert.Contains(Rows(s, "SELECT u.text FROM cve_targets c JOIN uris u ON u.id = c.uri_id"), t => t == "/hole-of-old-build");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Stopped_at_any_step_the_site_is_still_whole(bool byCopy)
    {
        var s = With(Names);
        s.RemoveByCopyForTests = byCopy;
        var id = Site(s, "two.example");
        var before = Content(s);
        var ids = Rows(s, "SELECT * FROM requests");
        var steps = new HashSet<string>();
        for (int at = 1; ; at++)
        {
            using var stop = new CancellationTokenSource();
            int reports = 0;
            string step = "";
            // Stopped at its at-th report. The last is "Saving": from there on it is done.
            var progress = new SyncProgress(p => { if (++reports == at) { step = p.Step; stop.Cancel(); } });
            try { s.RemoveSite(id, progress, stop.Token); }
            catch (OperationCanceledException)
            {
                steps.Add(step);
                Assert.Equal(before, Content(s));
                Assert.Equal(ids, Rows(s, "SELECT * FROM requests"));
                continue;
            }
            Assert.Equal("Saving", step);
            break;
        }
        Assert.Equal((byCopy ? new[] { Copying, Indexing, Visitors, Texts } : new[] { Deleting, Visitors, Texts }).Order(), steps.Order());
        Assert.DoesNotContain(s.Sites(), x => x.Id == id);
        Assert.Equal(Content(With("one.example", "three.example")), Content(s));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Killed_before_it_is_saved_the_site_is_still_whole(bool byCopy)
    {
        var s = With("one.example", "two.example");
        s.RemoveByCopyForTests = byCopy;
        var before = Content(s);
        var copy = Path.Combine(_folder, "killed.db");
        // The files on disk just before the commit are what a crash leaves.
        s.RemoveSite(Site(s, "two.example"), new SyncProgress(p =>
        {
            if (p.Step != "Saving") return;
            foreach (var end in new[] { "", "-wal" })
            {
                using var from = new FileStream(s.Path + end, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var to = File.Create(copy + end);
                from.CopyTo(to);
            }
        }));
        Assert.Equal(before, Content(Open(copy)));
        Assert.NotEqual(before, Content(s));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Short_of_disk_space_it_says_so_and_changes_nothing(bool byCopy)
    {
        var s = With("one.example", "two.example");
        s.RemoveByCopyForTests = byCopy;
        var before = Content(s);
        s.FreeSpaceForTests = 1024 * 1024;
        var e = Assert.Throws<IOException>(() => s.RemoveSite(Site(s, "two.example")));
        Assert.Matches(@"^There isn't enough free disk space to remove two\.example: it takes about \d+ MB while it works, and 1 MB is free\.$", e.Message);
        Assert.Equal(before, Content(s));
    }

    [Fact]
    public void An_import_that_waited_for_the_removal_stores_nothing()
    {
        var s = With("one.example", "two.example");
        var without = Content(With("one.example"));
        var source = s.Sources(Site(s, "two.example")).Single();
        File.AppendAllText(Directory.GetFiles(Logs("two.example")).Order().Last(),
            "2026-11-03 23:59:30 192.0.2.1 GET /new/ - 443 - 2001:db8::2 Only/2.0 - 200 0 0 5\r\n");
        // Two automatic imports have read their new lines when the site goes:
        // one is stopped, as the app does, and one isn't.
        var prepared = s.PlanImport(source.Id).ReadNew();
        s.RemoveSite(source.SiteId);
        using var stopped = new CancellationTokenSource();
        stopped.Cancel();
        Assert.Throws<OperationCanceledException>(() => s.Import(prepared, null, stopped.Token));
        Assert.Equal(source.Id.ToString(), Assert.Throws<SourceGoneException>(() => s.Import(prepared)).Message.Split(' ')[^1]);
        Assert.Throws<SourceGoneException>(() => s.SetAutoImport(source.Id, true));
        Assert.Equal(without, Content(s));   // no status for a folder that is gone either
        // The same after removing only a folder.
        var one = s.Sources(Site(s, "one.example")).Single();
        prepared = s.PlanImport(one.Id).ReadNew();
        s.RemoveSource(one.Id);
        Assert.Throws<SourceGoneException>(() => s.Import(prepared));
        Assert.Empty(Rows(s, "SELECT key FROM meta WHERE key LIKE 'import-status:%'"));
    }

    [Fact]
    public void A_site_that_is_not_there_is_refused()
    {
        var s = With("one.example");
        var before = Content(s);
        Assert.Throws<ArgumentException>(() => s.RemoveSite(99));
        Assert.Equal(before, Content(s));
    }
}
