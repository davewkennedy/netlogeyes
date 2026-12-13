using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Tests;

internal static class FlagTestExtensions
{
    /// <summary>Labels one exact visitor by hand (null = Auto), as the Bots screen does.</summary>
    public static void SetLabelOverride(this LogStore s, long visitorId, VisitorLabel? label)
    {
        string ip, agent;
        using (var cmd = s.Cmd("SELECT i.text, a.text FROM visitors v JOIN ips i ON i.id = v.ip_id JOIN agents a ON a.id = v.agent_id WHERE v.id = @id", ("@id", visitorId)))
        using (var r = cmd.ExecuteReader())
        {
            Assert.True(r.Read());
            (ip, agent) = (r.GetString(0), r.GetString(1));
        }
        var flag = new VisitorFlag(ip, agent, label ?? default);
        s.SetFlags(label is null ? VisitorFlags.Remove(s.Flags(), flag) : VisitorFlags.Set(s.Flags(), flag));
    }
}

// REQUIREMENTS 7.5, 7.6: every visitor is in exactly one group.
public class VisitorGroupTests
{
    [Fact]
    public void People_and_bots_add_up_to_all()
    {
        using var fx = StoredLabelTests.Make();
        StoredLabelTests.Override(fx);
        var a = new Analytics(fx.Store);
        QueryScope Of(VisitorGroup g) => new() { SiteId = fx.Site.Id, Group = g };
        Totals all = a.Totals(Of(VisitorGroup.All)), people = a.Totals(Of(VisitorGroup.People)), bots = a.Totals(Of(VisitorGroup.Bots));
        Assert.True(people.Requests > 0 && bots.Requests > 0);
        Assert.Equal(all.Requests, people.Requests + bots.Requests);
        Assert.Equal(all.Visitors, people.Visitors + bots.Visitors);
        Assert.Equal(all.Visits, people.Visits + bots.Visits);
        Assert.Equal(all.BotRequests, bots.Requests);
        Assert.Equal(0, bots.PeopleVisits);
        // The bot share is of all traffic, whichever group is shown.
        Assert.Equal(all.BotShare, people.BotShare, 10);
        Assert.Equal(all.BotShare, bots.BotShare, 10);

        var labels = a.LabelBreakdown(Of(VisitorGroup.Bots)).ToDictionary(l => l.Label, l => l.Visitors);
        Assert.True(labels[VisitorLabel.Unsure] > 0);
        Assert.Equal(people.Visitors, labels[VisitorLabel.Person]);
        Assert.Equal(bots.Visitors, labels[VisitorLabel.Unsure] + labels[VisitorLabel.LikelyBot] + labels[VisitorLabel.KnownBot]);
        Assert.All(a.Visitors(Of(VisitorGroup.Bots), null, 0, 10_000), v => Assert.NotEqual(VisitorLabel.Person, v.Label));
        Assert.All(a.Visitors(Of(VisitorGroup.People), null, 0, 10_000), v => Assert.Equal(VisitorLabel.Person, v.Label));
    }

    [Fact]
    public void Missing_pages_people_asked_for_are_the_same_in_every_group()
    {
        using var fx = StoredLabelTests.Make();
        var a = new Analytics(fx.Store);
        var all = a.NotFoundByPeople(new QueryScope { SiteId = fx.Site.Id }, 100);
        Assert.Equal(all, a.NotFoundByPeople(new QueryScope { SiteId = fx.Site.Id, Group = VisitorGroup.Bots }, 100));
    }
}

// REQUIREMENTS 7.8: flags for every site.
public class VisitorFlagTests
{
    private const string Chrome = "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0";

    private static string Line(string ip, string agent, string page = "/") =>
        $"2026-11-01 10:00:00 192.0.2.10 GET {page} - 443 - {ip} {agent.Replace(' ', '+')} - 200 0 0 9\r\n";

    private static SourceInfo AddSite(Fixture fx, string name, params string[] lines)
    {
        var dir = Path.Combine(fx.Folder, name);
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "u_ex261101.log"), "#Software: test\r\n#Version: 1.0\r\n"
            + "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\r\n"
            + string.Concat(lines));
        return fx.Store.AddSource(fx.Store.GetOrCreateSite(name).Id, dir);
    }

    private static VisitorRow Row(Fixture fx, SourceInfo s, string ip, string agent) =>
        new Analytics(fx.Store).Visitors(new QueryScope { SiteId = s.SiteId }, null, 0, 1000).Single(v => v.Ip == ip && v.Agent == agent);

    [Fact]
    public void A_flag_applies_to_every_site_and_to_sites_added_later()
    {
        using var fx = new Fixture(days: 1);
        const string ip = "198.51.100.77";
        var one = AddSite(fx, "one", Line(ip, Chrome), Line(ip, "curl/8.0"));
        var two = AddSite(fx, "two", Line(ip, Chrome), Line("198.51.100.78", Chrome));
        fx.Store.Import(one.Id);
        fx.Store.Import(two.Id);

        Assert.Equal(2, fx.Store.SetFlags(new[] { new VisitorFlag(ip, Chrome, VisitorLabel.KnownBot) }));
        foreach (var s in new[] { one, two })
        {
            var v = Row(fx, s, ip, Chrome);
            Assert.Equal((VisitorLabel.KnownBot, true, false), (v.Label, v.Overridden, v.FlaggedByIp));
        }
        Assert.False(Row(fx, one, ip, "curl/8.0").Overridden);          // another agent at the address
        Assert.False(Row(fx, two, "198.51.100.78", Chrome).Overridden); // another address
        StoredLabelTests.AssertInStep(fx.Store);

        var three = AddSite(fx, "three", Line(ip, Chrome));
        fx.Store.Import(three.Id);
        Assert.Equal(VisitorLabel.KnownBot, Row(fx, three, ip, Chrome).Label);
        StoredLabelTests.AssertInStep(fx.Store);
        fx.Store.Recheck(three.SiteId);
        Assert.Equal(VisitorLabel.KnownBot, Row(fx, three, ip, Chrome).Label);

        // Setting the same list again changes nothing; clearing it, everything.
        Assert.Equal(0, fx.Store.SetFlags(fx.Store.Flags()));
        Assert.Equal(3, fx.Store.SetFlags(Array.Empty<VisitorFlag>()));
        Assert.False(Row(fx, one, ip, Chrome).Overridden);
        StoredLabelTests.AssertInStep(fx.Store);
    }

    [Fact]
    public void A_whole_ip_flag_covers_every_agent_but_the_exact_flag_wins()
    {
        using var fx = new Fixture(days: 1);
        const string ip = "198.51.100.77";
        var one = AddSite(fx, "one", Line(ip, Chrome), Line(ip, "curl/8.0"));
        fx.Store.Import(one.Id);
        var flags = new[]
        {
            new VisitorFlag(ip, null, VisitorLabel.KnownBot),
            new VisitorFlag(ip, Chrome, VisitorLabel.Person),
        };
        foreach (var order in new[] { flags, flags.Reverse().ToArray() })
        {
            fx.Store.SetFlags(order);
            var exact = Row(fx, one, ip, Chrome);
            var other = Row(fx, one, ip, "curl/8.0");
            Assert.Equal((VisitorLabel.Person, false), (exact.Label, exact.FlaggedByIp));
            Assert.Equal((VisitorLabel.KnownBot, true), (other.Label, other.FlaggedByIp));
        }
        // New agents at the address, on another site too.
        var two = AddSite(fx, "two", Line(ip, "wget/1.0"), Line(ip, Chrome));
        fx.Store.Import(two.Id);
        Assert.Equal(VisitorLabel.KnownBot, Row(fx, two, ip, "wget/1.0").Label);
        Assert.Equal(VisitorLabel.Person, Row(fx, two, ip, Chrome).Label);
        // Without the exact flag the address's takes over.
        fx.Store.SetFlags(VisitorFlags.Remove(fx.Store.Flags(), flags[1]));
        Assert.Equal((VisitorLabel.KnownBot, true), (Row(fx, two, ip, Chrome).Label, Row(fx, two, ip, Chrome).FlaggedByIp));
        StoredLabelTests.AssertInStep(fx.Store);
    }

    [Fact]
    public void Labels_set_per_site_by_an_older_version_are_found_once()
    {
        using var fx = new Fixture(days: 1);
        const string ip = "198.51.100.77";
        var one = AddSite(fx, "one", Line(ip, Chrome));
        fx.Store.Import(one.Id);
        fx.Store.Exec("UPDATE visitors SET override_label = 3");
        Assert.Equal(new[] { new VisitorFlag(ip, Chrome, VisitorLabel.KnownBot) }, fx.Store.OverridesBeforeFlags());
        fx.Store.SetFlags(fx.Store.OverridesBeforeFlags());
        Assert.Empty(fx.Store.OverridesBeforeFlags());
        Assert.Equal(VisitorLabel.KnownBot, Row(fx, one, ip, Chrome).Label);
    }

    [Fact]
    public void A_missing_file_is_not_an_empty_one()
    {
        using var fx = StoredLabelTests.Make();
        var file = new FlagFile(Path.Combine(Path.GetTempPath(), "nle-flags-" + Guid.NewGuid().ToString("N") + ".csv"));
        var flags = new[]
        {
            new VisitorFlag("198.51.100.1", null, VisitorLabel.KnownBot), new VisitorFlag("198.51.100.2", "made up", VisitorLabel.Person),
        };
        fx.Store.SetFlags(flags);
        Assert.Equal(2, file.LoadOr(fx.Store).Count);   // gone: the database's copy
        try
        {
            file.Save(flags.Take(1).ToList());
            Assert.Single(file.LoadOr(fx.Store));       // there: what it says
            file.Save(Array.Empty<VisitorFlag>());
            Assert.Empty(file.LoadOr(fx.Store));
        }
        finally { File.Delete(file.Path); }
    }

    [Fact]
    public void The_file_round_trips_every_agent()
    {
        var agents = new[]
        {
            Chrome, "", "a, \"quoted\" agent", "=cmd|' /C calc'!A0", "+1", "-", "@x", "'=x", "''=x", "'quoted'", " padded ", "\tTab", "Müller 机器人", "*",
        };
        var flags = agents.Select((a, i) => new VisitorFlag("198.51.100.5", a, (VisitorLabel)(i % 4)))
            .Append(new VisitorFlag("198.51.100.5", null, VisitorLabel.Person))
            .Append(new VisitorFlag("2001:db8::1", null, VisitorLabel.KnownBot)).ToList();
        var text = FlagFile.Format(flags);
        Assert.Equal(flags, FlagFile.Parse(text));
        Assert.DoesNotContain(text.Split("\r\n"), l => l.Contains(",=") || l.Contains(",+") || l.Contains(",@")); // no formulas

        var path = Path.Combine(Path.GetTempPath(), "nle-flags-" + Guid.NewGuid().ToString("N")[..8], "visitor-flags.csv");
        try
        {
            var file = new FlagFile(path);
            Assert.Empty(file.Load());   // no file yet
            file.Save(flags);
            Assert.Equal(flags, file.Load());
            Assert.Equal(new[] { path }, Directory.GetFiles(Path.GetDirectoryName(path)!));
        }
        finally { Directory.Delete(Path.GetDirectoryName(path)!, true); }
    }

    [Fact]
    public void A_file_edited_by_hand_is_read()
    {
        // Other column order, an extra column, other case, LF only, blank lines, a repeat.
        var flags = FlagFile.Parse("Label,ip,Covers,note,user_agent\nknown bot, 198.51.100.5 ,IP,mine,\n\nPerson,198.51.100.6,visitor,,curl/8.0\n,,,,\nKnownBot,198.51.100.5,ip,again,");
        Assert.Equal(new[] { new VisitorFlag("198.51.100.5", null, VisitorLabel.KnownBot), new VisitorFlag("198.51.100.6", "curl/8.0", VisitorLabel.Person) }, flags);
    }

    [Theory]
    [InlineData("", "empty")]
    [InlineData("a,b\n1,2", "isn't a visitor flags file")]
    [InlineData("ip,covers,user_agent,label\n198.51.100,ip,,Person", "Line 2: \"198.51.100\" isn't an IP")]
    [InlineData("ip,covers,user_agent,label\n198.51.100.5,all,,Person", "Line 2: covers should be")]
    [InlineData("ip,covers,user_agent,label\n198.51.100.5,ip,curl,Person", "Line 2: it covers the whole ip")]
    [InlineData("ip,covers,user_agent,label\n\n198.51.100.5,ip,,Robot", "Line 3: \"Robot\" isn't a label")]
    [InlineData("ip,covers,user_agent,label\n198.51.100.5,ip", "Line 2: it has too few")]
    [InlineData("ip,covers,user_agent,label\n198.51.100.5,ip,,Person\n198.51.100.5,ip,,Unsure", "Line 3: it gives the same visitor as line 2")]
    [InlineData("ip,covers,user_agent,label\n198.51.100.5,visitor,\"curl,Person\n", "Line 2: a quoted cell")]
    [InlineData("ip;covers;user_agent;label\n198.51.100.5;ip;;Person", "isn't a visitor flags file")]
    public void A_file_that_cannot_be_read_says_where(string text, string expected) =>
        Assert.Contains(expected, Assert.Throws<InvalidDataException>(() => FlagFile.Parse(text)).Message);

    [Fact]
    public void Importing_keeps_the_users_flag_unless_they_choose_the_files()
    {
        VisitorFlag F(string last, VisitorLabel l, string? agent = "curl") => new("198.51.100." + last, agent, l);
        var mine = new[] { F("1", VisitorLabel.Person), F("2", VisitorLabel.Person), F("3", VisitorLabel.KnownBot) };
        var theirs = new[]
        {
            F("1", VisitorLabel.Person), F("2", VisitorLabel.KnownBot), F("3", VisitorLabel.Unsure),
            F("1", VisitorLabel.KnownBot, null), F("4", VisitorLabel.LikelyBot),
        };
        var import = VisitorFlags.Compare(mine, theirs);
        Assert.Equal(1, import.Same);
        Assert.Equal(2, import.New.Count);   // a whole-IP flag doesn't conflict with an exact one
        Assert.Equal(2, import.Conflicts.Count);

        Assert.Equal(mine.Concat(import.New), VisitorFlags.Merge(mine, import, Array.Empty<FlagConflict>()));
        var merged = VisitorFlags.Merge(mine, import, import.Conflicts.Take(1));
        Assert.Equal(VisitorLabel.KnownBot, merged[1].Label);
        Assert.Equal(VisitorLabel.KnownBot, merged[2].Label);
    }

    [Fact]
    public void Two_spellings_of_an_ipv6_address_are_one()
    {
        var a = new VisitorFlag("2001:db8::1", null, VisitorLabel.Person);
        var b = new VisitorFlag("2001:DB8:0:0::1", null, VisitorLabel.KnownBot);
        Assert.True(a.Covers(b));
        Assert.Equal(new[] { b }, VisitorFlags.Set(new[] { a }, b));
    }
}
