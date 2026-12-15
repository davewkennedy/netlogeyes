using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Service.Tests;

/// <summary>A scratch folder, removed afterwards.</summary>
public sealed class Scratch : IDisposable
{
    public string Dir { get; } = Directory.CreateTempSubdirectory("nle-svc-").FullName;
    public string P(params string[] parts) => Path.Combine(new[] { Dir }.Concat(parts).ToArray());

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(Dir, true); } catch (IOException) { }
    }
}

public class LogFoldersTests
{
    [Fact]
    public void Finds_log_sub_folders_two_levels_down_in_name_order()
    {
        using var s = new Scratch();
        // LogFiles\W3SVC2 and W3SVC1 hold logs; deep\a\b\c is too far down.
        foreach (var d in new[] { "W3SVC2", "W3SVC1", "empty", "deep/a/b/c", "nested/x" })
            Directory.CreateDirectory(s.P(d.Split('/')));
        File.WriteAllText(s.P("W3SVC2", "u_ex261201.log"), "");
        File.WriteAllText(s.P("W3SVC1", "ex261201.log"), "");
        File.WriteAllText(s.P("nested", "x", "u_ex261201.log"), "");
        File.WriteAllText(s.P("deep", "a", "b", "c", "u_ex261201.log"), "");
        File.WriteAllText(s.P("empty", "notes.txt"), "");

        Assert.False(LogFolders.HasLogFiles(s.Dir));
        Assert.True(LogFolders.HasLogFiles(s.P("W3SVC1")));
        var found = LogFolders.SubFoldersWithLogs(s.Dir).Select(f => Path.GetRelativePath(s.Dir, f).Replace('\\', '/')).ToList();
        Assert.Equal(new[] { "nested/x", "W3SVC1", "W3SVC2" }, found);
    }

    [Fact]
    public void A_missing_folder_has_no_logs()
    {
        Assert.False(LogFolders.HasLogFiles(Path.Combine(Path.GetTempPath(), "nle-no-such-" + Guid.NewGuid())));
        Assert.Empty(LogFolders.SubFoldersWithLogs(Path.Combine(Path.GetTempPath(), "nle-no-such-" + Guid.NewGuid())));
    }

    [Fact]
    public async Task Adding_folders_makes_the_site_and_sources()
    {
        using var s = new Scratch();
        Directory.CreateDirectory(s.P("a"));
        Directory.CreateDirectory(s.P("b"));
        using var data = new DataService(s.P("test.db"));
        var (site, ids) = await LogFolders.AddAsync(data, "example.test", new[] { s.P("a"), s.P("b") });
        Assert.Equal("example.test", site.Name);
        Assert.Equal(2, ids.Count);
        var sources = await data.RunAsync(d => d.Store.Sources(site.Id));
        Assert.Equal(ids.OrderBy(i => i), sources.Select(x => x.Id).OrderBy(i => i));
    }
}

public class FlagServiceTests
{
    [Fact]
    public async Task Flags_change_export_and_compare()
    {
        using var s = new Scratch();
        using var data = new DataService(s.P("test.db"));
        var flags = new FlagService(data, s.P("visitor-flags.csv"));
        var (start, dropped) = await flags.StartAsync();
        Assert.Empty(start);
        Assert.Equal(0, dropped);

        var bot = new VisitorFlag("198.51.100.7", null, VisitorLabel.KnownBot);
        var now = await flags.ChangeAsync(l => VisitorFlags.Set(l, bot));
        Assert.Single(now);
        Assert.True(File.Exists(flags.Path));
        Assert.Single(await data.RunAsync(d => d.Store.Flags()));

        Assert.Equal(1, await flags.ExportAsync(s.P("out.csv")));
        var same = await flags.CompareFileAsync(s.P("out.csv"));
        Assert.Empty(same.New);
        Assert.Empty(same.Conflicts);
        Assert.Equal(1, same.Same);
    }

    [Fact]
    public async Task A_broken_flags_file_is_not_written_over()
    {
        using var s = new Scratch();
        File.WriteAllText(s.P("visitor-flags.csv"), "not,a,flags\nfile");
        using var data = new DataService(s.P("test.db"));
        var flags = new FlagService(data, s.P("visitor-flags.csv"));
        await Assert.ThrowsAsync<InvalidDataException>(() => flags.ChangeAsync(l => l));
        Assert.Equal("not,a,flags\nfile", File.ReadAllText(s.P("visitor-flags.csv")));
    }
}

public class WatchAlertsTests
{
    [Fact]
    public void Watched_needs_an_open_and_alerts_on_and_starts_after_a_dismissal()
    {
        var t0 = new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);
        var s = new AppSettings
        {
            IpLastOpened = new() { ["198.51.100.1"] = t0, ["198.51.100.2"] = t0, ["198.51.100.3"] = t0 },
            IpAlerts = new() { ["198.51.100.2"] = false },
            IpAlertsDismissed = new() { ["198.51.100.3"] = t0.AddDays(2) },
        };
        var entries = new[] { "198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4" }.Select(a => new IpEntry(a));
        var w = WatchAlerts.Watched(entries, s);
        Assert.Equal(new[] { "198.51.100.1", "198.51.100.3" }, w.Select(x => x.Entry.Address));
        Assert.Equal(t0, w[0].SinceUtc);
        Assert.Equal(t0.AddDays(2), w[1].SinceUtc);
        Assert.False(WatchAlerts.AlertsOn(s, "198.51.100.2"));
        Assert.True(WatchAlerts.AlertsOn(s, "198.51.100.9"));
    }

    [Fact]
    public void Fold_ignores_case_and_the_last_key_wins()
    {
        var map = WatchAlerts.Fold(new[] { KeyValuePair.Create("2001:DB8::1", 1), KeyValuePair.Create("2001:db8::1", 2) });
        Assert.Equal(2, Assert.Single(map).Value);
        Assert.True(map.ContainsKey("2001:Db8::1"));
    }
}
