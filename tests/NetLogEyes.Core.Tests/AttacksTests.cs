using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Signatures;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Tests;

// The Attacks screen (REQUIREMENTS 15) and the CVE and Threat filters, which
// find their lines through the attack index. Made-up signatures, and probe
// lines from reserved test addresses added to generated logs.
public class AttacksTests
{
    internal static CveMatcher Signatures() => new(new[]
    {
        CveMatcherTests.Sig("CVE-2021-0010", "Critical", "/cgi-bin/../etc/passwd"),
        CveMatcherTests.Sig("CVE-2021-0011", "High", "/cgi-bin/*/etc/passwd"),
        CveMatcherTests.Sig("CVE-2018-0020", "Medium", "/index.php", "do=go&id=*"),
        CveMatcherTests.Sig("CVE-2022-0030", "High", "/upload.ashx", null, "POST"),
        CveMatcherTests.Sig("CVE-2023-0050", "Low", "/vuln.php", "cmd=*"),
    }, "attacks");

    private const string SqlPath = "/0'XOR(if(now()=sysdate(),sleep(8*1),0))XOR'Z";
    private const string XssQuery = "c=%3Cscript%3Ealert(1)%3C/script%3E";

    // One day each: date, then "time method path query client status".
    internal static readonly (string Day, string[] Lines)[] Probes =
    {
        ("2026-11-01", new[]
        {
            "10:00:01 GET /cgi-bin/.%2e/etc/passwd - 198.51.100.10 404",   // CVE-2021-0010 and -0011
            "10:00:02 GET /cgi-bin/x/etc/passwd - 198.51.100.11 200",      // CVE-2021-0011 alone, answered
            "10:00:03 GET /index.php do=go&id=7 198.51.100.11 200",        // CVE-2018-0020, with a query string
            "10:00:04 POST /upload.ashx - 198.51.100.12 500",              // CVE-2022-0030
            "10:00:05 GET /upload.ashx - 198.51.100.12 404",               // nothing: the CVE wants POST
            "10:00:06 GET /shop.php id=1+UNION+SELECT+pwd+FROM+users 203.0.113.20 200", // SQL injection
            "10:00:07 GET /vuln.php cmd=whoami 203.0.113.21 200",          // CVE-2023-0050 and Command injection
        }),
        ("2026-11-02", new[]
        {
            "11:00:01 GET /cgi-bin/.%2e/etc/passwd - 198.51.100.13 404",
            $"11:00:02 GET {SqlPath} - 203.0.113.22 404",                  // a threat in the path
            $"11:00:03 GET {SqlPath} a=1 203.0.113.22 404",                // ... with a clean query string
            $"11:00:04 GET {SqlPath} {XssQuery} 203.0.113.23 404",         // the path's threat comes first
            $"11:00:05 GET /search {XssQuery} 203.0.113.23 200",           // a threat in the query string
        }),
        ("2026-11-03", new[]
        {
            "12:00:01 GET /index.php do=go&id=8 198.51.100.14 404",
            "12:00:02 GET /shop.php id=1+UNION+SELECT+pwd+FROM+users 203.0.113.24 404",
        }),
    };

    internal static Fixture WithProbes() => new Fixture(days: 3, seed: 5).Then(f =>
    {
        f.Store.Cves = Signatures();
        var files = Directory.GetFiles(f.Logs).OrderBy(x => x).ToList();
        for (int i = 0; i < Probes.Length; i++)
            File.AppendAllLines(files[i], Probes[i].Lines.Select(l => l.Split(' ')).Select(p =>
                $"{Probes[i].Day} {p[0]} 192.0.2.1 {p[1]} {p[2]} {p[3]} 443 - {p[4]} curl/8.0 - {p[5]} 0 0 5"));
        f.Store.Import(f.Source.Id);
    });

    private static AttackSummary Attacks(Fixture fx, QueryScope q) => new Analytics(fx.Store).Attacks(q, q);

    private static CveAttack Cve(AttackSummary s, string cve) => s.Cves.Single(c => c.Cve == cve);
    private static ThreatAttack Threat(AttackSummary s, string threat) => s.Threats.Single(t => t.Threat == threat);

    private static DateTime At(string day, string time) =>
        DateTime.SpecifyKind(DateTime.Parse($"{day}T{time}", System.Globalization.CultureInfo.InvariantCulture), DateTimeKind.Utc);

    private static FilterDefinition F(FilterField field, string value, FilterAction action = FilterAction.ShowOnly) =>
        new() { Field = field, Value = value, Action = action };

    [Fact]
    public void A_line_with_several_CVEs_counts_toward_each()
    {
        using var fx = WithProbes();
        var s = Attacks(fx, fx.Scope());
        Assert.Equal(new[] { "CVE-2021-0011", "CVE-2018-0020", "CVE-2021-0010", "CVE-2022-0030", "CVE-2023-0050" },
            s.Cves.Select(c => c.Cve));   // busiest first, then by name

        var both = Cve(s, "CVE-2021-0010");
        Assert.Equal((2L, 2L, 0L), (both.Requests, both.Addresses, both.Answered));
        Assert.Equal(new[] { "CVE-2021-0010, CVE-2021-0011" }, both.Cells);
        Assert.Equal("Critical", both.Severity);
        Assert.Equal("Made-up flaw in CVE-2021-0010", both.Name);
        Assert.Equal(At("2026-11-01", "10:00:01"), both.FirstUtc);
        Assert.Equal(At("2026-11-02", "11:00:01"), both.LastUtc);

        var one = Cve(s, "CVE-2021-0011");
        Assert.Equal((3L, 3L, 1L), (one.Requests, one.Addresses, one.Answered));
        Assert.Equal(new[] { "CVE-2021-0010, CVE-2021-0011", "CVE-2021-0011" }, one.Cells);
        Assert.Equal("High", one.Severity);

        var query = Cve(s, "CVE-2018-0020");
        Assert.Equal((2L, 2L, 1L, "Medium"), (query.Requests, query.Addresses, query.Answered, query.Severity));
        Assert.Equal((1L, 0L), (Cve(s, "CVE-2022-0030").Requests, Cve(s, "CVE-2022-0030").Answered));
        Assert.Equal(1L, Cve(s, "CVE-2023-0050").Answered);
        Assert.Equal(new[] { 0, 1, 2, 1, 3 }, new[] { "CVE-2021-0010", "CVE-2021-0011", "CVE-2018-0020", "CVE-2022-0030",
            "CVE-2023-0050" }.Select(c => Cve(s, c).SeverityRank));

        // Seven lines, two of them with two CVEs: nine in the list.
        Assert.Equal(7, s.CveRequests);
        Assert.Equal(2, s.SeveralCves);
        Assert.Equal(9, s.Cves.Sum(c => c.Requests));
        Assert.Equal(0, s.Hidden);
    }

    [Fact]
    public void The_threat_list_has_the_attack_lines_with_no_CVE()
    {
        using var fx = WithProbes();
        var s = Attacks(fx, fx.Scope());
        // The command injection line matches CVE-2023-0050, so it's in the CVE list only.
        Assert.Equal(new[] { "SQL injection", "Cross-site scripting" }, s.Threats.Select(t => t.Threat));
        var sql = Threat(s, "SQL injection");
        Assert.Equal((5L, 4L, 1L), (sql.Requests, sql.Addresses, sql.Answered));
        Assert.Equal(At("2026-11-01", "10:00:06"), sql.FirstUtc);
        Assert.Equal(At("2026-11-03", "12:00:02"), sql.LastUtc);
        Assert.Equal((1L, 1L), (Threat(s, "Cross-site scripting").Requests, Threat(s, "Cross-site scripting").Answered));
        Assert.Equal(6, s.ThreatRequests);

        // The same lines the raw log shows for them.
        foreach (var t in s.Threats)
            Assert.Equal(t.Requests, new RawLog(fx.Store).Count(fx.Scope(false, F(FilterField.Threat, t.Threat), F(FilterField.Cve, ""))));
    }

    [Fact]
    public void Each_row_has_the_raw_log_lines_of_its_cells()
    {
        using var fx = WithProbes();
        var s = Attacks(fx, fx.Scope());
        foreach (var c in s.Cves)
            Assert.Equal(c.Requests, new RawLog(fx.Store).Count(fx.Scope(false, c.Cells.Select(v => F(FilterField.Cve, v)).ToArray())));
    }

    [Fact]
    public void The_date_range_and_filters_narrow_it()
    {
        using var fx = WithProbes();
        var day2 = fx.Scope().With(fromUtc: At("2026-11-02", "00:00:00"), toUtc: At("2026-11-03", "00:00:00"));
        var s = Attacks(fx, day2);
        Assert.Equal(new[] { "CVE-2021-0010", "CVE-2021-0011" }, s.Cves.Select(c => c.Cve));
        Assert.All(s.Cves, c => Assert.Equal(1, c.Requests));
        Assert.Equal((3L, 1L), (Threat(s, "SQL injection").Requests, Threat(s, "Cross-site scripting").Requests));

        s = Attacks(fx, fx.Scope(false, F(FilterField.Ip, "198.51.100.11", FilterAction.Hide)));
        Assert.Equal(2, Cve(s, "CVE-2021-0011").Requests);
        Assert.Equal(1, Cve(s, "CVE-2018-0020").Requests);

        s = Attacks(fx, fx.Scope(false, F(FilterField.Cve, "CVE-2021-0010, CVE-2021-0011", FilterAction.Hide)));
        Assert.DoesNotContain(s.Cves, c => c.Cve == "CVE-2021-0010");
        Assert.Equal(1, Cve(s, "CVE-2021-0011").Requests);

        s = Attacks(fx, fx.Scope(false, F(FilterField.Status, "404")));
        Assert.Equal(0, s.Cves.Sum(c => c.Answered) + s.Threats.Sum(t => t.Answered));
        Assert.Equal(4, Threat(s, "SQL injection").Requests);

        s = Attacks(fx, fx.Scope(false, F(FilterField.Threat, "SQL injection", FilterAction.Hide)));
        Assert.Equal(new[] { "Cross-site scripting" }, s.Threats.Select(t => t.Threat));
    }

    [Fact]
    public void People_only_hides_attack_lines_and_says_how_many()
    {
        using var fx = WithProbes();
        var rows = new RawLog(fx.Store).Rows(new RawLogQuery { Scope = fx.Scope(), Limit = 1_000_000 }).ToList();
        // One prober made a person, so each group has some.
        fx.Store.SetLabelOverride(rows.First(r => r.Ip == "198.51.100.10").VisitorId, VisitorLabel.Person);
        fx.Store.SetLabelOverride(rows.First(r => r.Ip == "203.0.113.20").VisitorId, VisitorLabel.Person);

        long AttackLines(VisitorGroup g) => new RawLog(fx.Store)
            .Rows(new RawLogQuery { Scope = fx.Scope().With(group: g), Limit = 1_000_000 })
            .Count(r => r.Cve != "" || r.Threat != "");
        long all = AttackLines(VisitorGroup.All), people = AttackLines(VisitorGroup.People);
        Assert.InRange(people, 2, all - 1);

        var p = Attacks(fx, fx.Scope().With(group: VisitorGroup.People));
        Assert.Equal(people, p.CveRequests + p.ThreatRequests);
        Assert.Equal(all - people, p.Hidden);
        Assert.Equal(1, Cve(p, "CVE-2021-0010").Requests);

        var b = Attacks(fx, fx.Scope().With(group: VisitorGroup.Bots));
        Assert.Equal(all - people, b.CveRequests + b.ThreatRequests);
        Assert.Equal(people, b.Hidden);
    }

    [Fact]
    public void An_empty_database_has_no_attacks()
    {
        using var fx = new Fixture(days: 1, seed: 5);
        var s = Attacks(fx, fx.Scope());
        Assert.Empty(s.Cves);
        Assert.Empty(s.Threats);
        Assert.Equal((0L, 0L, 0L, 0L), (s.CveRequests, s.SeveralCves, s.ThreatRequests, s.Hidden));
    }

    [Fact]
    public void A_site_with_no_attacks_has_an_empty_list()
    {
        using var fx = new Fixture(days: 1, seed: 5).Then(f => f.Store.Import(f.Source.Id));
        fx.Store.Cves = Signatures();
        var s = Attacks(fx, fx.Scope());
        Assert.Empty(s.Cves);
        Assert.Equal(0, s.CveRequests);
    }

    // ---------------------------------------------------------------- index

    private const string Index = Schema.AttackIndexName;

    [Fact]
    public void Without_the_index_every_answer_is_the_same()
    {
        using var fx = WithProbes();
        var scopes = new List<QueryScope>
        {
            fx.Scope(),
            fx.Scope(true),
            fx.Scope().With(fromUtc: At("2026-11-02", "00:00:00")),
            fx.Scope(false, F(FilterField.Status, "404")),
            fx.Scope(false, F(FilterField.Cve, "CVE-2021-0011"), F(FilterField.Cve, "CVE-2021-0010, CVE-2021-0011")),
            fx.Scope(true, F(FilterField.Threat, "SQL injection"), F(FilterField.Threat, "Cross-site scripting")),
        };
        var filters = new[]
        {
            F(FilterField.Cve, "CVE-2021-0011"), F(FilterField.Cve, "CVE-2021-0010, CVE-2021-0011"),
            F(FilterField.Cve, "*0011*"), F(FilterField.Cve, ""), F(FilterField.Cve, "", FilterAction.Hide),
            F(FilterField.Cve, "CVE-2018-0020", FilterAction.Hide), F(FilterField.CveSeverity, "high"),
            F(FilterField.CveSeverity, "*i*"), F(FilterField.CveSeverity, "", FilterAction.Hide),
            F(FilterField.Threat, "SQL injection"), F(FilterField.Threat, "sql injection", FilterAction.Hide),
            F(FilterField.Threat, ""), F(FilterField.Threat, "", FilterAction.Hide), F(FilterField.Threat, "*script*"),
            F(FilterField.Threat, "Command injection"), F(FilterField.Threat, "nothing like it"),
            F(FilterField.RawQuery, "cve = 'CVE-2021-0011'"), F(FilterField.RawQuery, "severity in (Critical, Medium)"),
            F(FilterField.RawQuery, "not cve = '' and threat = ''"),
        };
        string Answers()
        {
            var a = new List<string>();
            foreach (var q in scopes)
            {
                var s = Attacks(fx, q);
                a.Add(string.Join("; ", s.Cves.Select(c => $"{c.Cve} {c.Requests} {c.Addresses} {c.Answered} {c.FirstUtc:O} {c.LastUtc:O} [{string.Join("|", c.Cells)}]")));
                a.Add(string.Join("; ", s.Threats.Select(t => $"{t.Threat} {t.Requests} {t.Addresses} {t.Answered} {t.FirstUtc:O} {t.LastUtc:O}")));
                a.Add($"{s.CveRequests} {s.SeveralCves} {s.ThreatRequests} {s.Hidden}");
                foreach (var f in filters)
                {
                    a.Add($"{f.Field} {f.Action} '{f.Value}': {new RawLog(fx.Store).Count(q.With(filters: q.Filters.Append(f).ToList()))}");
                    var rows = new RawLog(fx.Store).Rows(new RawLogQuery { Scope = q.With(filters: q.Filters.Append(f).ToList()), Limit = 50 });
                    a.Add(string.Join(",", rows.Select(r => r.Id)));
                }
            }
            return string.Join("\n", a);
        }
        Assert.True(fx.Store.HasAttackIndex);
        var with = Answers();
        fx.Store.Exec($"DROP INDEX {Index}");
        Assert.True(fx.Store.NeedsAttackIndex);
        var without = Answers();
        Assert.Equal(without, with);
        Assert.Contains("CVE-2021-0011 3 3 1", with);   // the answers aren't all empty
    }

    [Fact]
    public void A_new_database_has_the_index_and_an_older_one_gets_it_with_progress()
    {
        using var fx = WithProbes();
        Assert.False(fx.Store.NeedsAttackIndex);   // made empty: added at once

        // What an older version's database looks like: lines, no index.
        fx.Store.Exec($"DROP INDEX {Index}");
        var path = fx.Store.Path;
        fx.Store.Dispose();
        using var store = new LogStore(path);
        Assert.True(store.NeedsAttackIndex);       // opening it doesn't wait for the index
        var steps = new List<RecheckProgress>();
        store.EnsureAttackIndex(new SyncProgress<RecheckProgress>(steps.Add));
        Assert.False(store.NeedsAttackIndex);
        Assert.Equal(2, steps.Count);
        Assert.StartsWith("Indexing ", steps[0].Step);
        Assert.Equal((0L, 1L, 1L), (steps[0].Done, steps[1].Done, steps[1].Total));

        store.Cves = Signatures();
        Assert.Equal(7, new Analytics(store).Attacks(Scope(store), Scope(store)).CveRequests);
        // Nothing more to do.
        steps.Clear();
        store.EnsureAttackIndex(new SyncProgress<RecheckProgress>(steps.Add));
        Assert.Empty(steps);
    }

    private static QueryScope Scope(LogStore store) => new() { SiteId = store.Sites().Single().Id };

    [Fact]
    public void Closing_the_app_stops_adding_the_index()
    {
        using var fx = WithProbes();
        fx.Store.Exec($"DROP INDEX {Index}");
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.ThrowsAny<OperationCanceledException>(() => fx.Store.EnsureAttackIndex(null, cts.Token));
        Assert.True(fx.Store.NeedsAttackIndex);
        fx.Store.EnsureAttackIndex();
        Assert.False(fx.Store.NeedsAttackIndex);
    }

    [Fact]
    public void The_lines_are_found_through_the_index()
    {
        using var fx = WithProbes();
        // The plans of the statements that find attack lines: a search of
        // the index for each target, never a pass over every line.
        using var cmd = fx.Store.Cmd($"""
            EXPLAIN QUERY PLAN SELECT r.id FROM cve_targets t CROSS JOIN {FilterSql.ByAttackIndex}
            WHERE r.query_id IS NULLIF(t.query_id, 0) AND r.uri_id = t.uri_id AND r.method = t.method
            """);
        var plan = new List<string>();
        using (var r = cmd.ExecuteReader())
            while (r.Read()) plan.Add(r.GetString(3));
        Assert.Contains(plan, p => p.Contains($"SEARCH r USING INDEX {Index} (query_id=? AND uri_id=?)"));
    }

    [Fact]
    public void Lines_to_show_are_read_by_their_ids()
    {
        using var fx = WithProbes();
        string Sql(params FilterDefinition[] f) => new FilterSql(fx.Store).Where(fx.Scope(false, f)).Sql;
        // A set of lines to show (two cells of a CVE are one set): read by id.
        Assert.StartsWith(" FROM requests r NOT INDEXED WHERE ",
            Sql(F(FilterField.Cve, "CVE-2021-0011"), F(FilterField.Cve, "CVE-2021-0010, CVE-2021-0011")));
        Assert.StartsWith(" FROM requests r NOT INDEXED WHERE ", Sql(F(FilterField.Threat, "SQL injection"), F(FilterField.Page, "/x")));
        // Every line but some (Hide, or "no CVE" picked): through the site index as before.
        Assert.StartsWith(" FROM requests r WHERE ", Sql(F(FilterField.Cve, "CVE-2021-0011", FilterAction.Hide)));
        Assert.StartsWith(" FROM requests r WHERE ", Sql(F(FilterField.Cve, ""), F(FilterField.Cve, "CVE-2021-0011")));
        Assert.StartsWith(" FROM requests r WHERE ", Sql(F(FilterField.Page, "/x")));
        // And the joins other queries add still go in.
        Assert.Contains("NOT INDEXED JOIN visitors v", FilterSql.InsertJoins(Sql(F(FilterField.Threat, "SQL injection")), FilterSql.VisitorJoin));
    }

    // Progress<T> reports on the thread pool; this one reports at once.
    private sealed class SyncProgress<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }
}
