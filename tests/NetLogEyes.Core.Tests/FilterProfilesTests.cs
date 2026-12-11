using NetLogEyes.Core.Filtering;

namespace NetLogEyes.Core.Tests;

public sealed class FilterProfilesTests : IDisposable
{
    private readonly string _config = Path.Combine(Path.GetTempPath(), "nle-profiles-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly FilterProfiles _p;

    public FilterProfilesTests() => _p = new FilterProfiles(_config);

    public void Dispose()
    {
        try { Directory.Delete(_config, true); } catch (DirectoryNotFoundException) { }
    }

    private string Profiles => Path.Combine(_config, "filters", "profiles");

    private static FilterDefinition F(string value, FilterLifetime life = FilterLifetime.AlwaysOn) =>
        new() { Field = FilterField.Ip, Value = value, Action = FilterAction.Hide, Lifetime = life };

    [Fact]
    public void Nothing_is_touched_until_asked()
    {
        Assert.Empty(_p.List());
        Assert.False(Directory.Exists(_config));
        Assert.Equal(Path.Combine(_config, "filters", "all-profiles.json"), _p.AllProfilesPath);
    }

    [Fact]
    public void First_start_makes_an_empty_default()
    {
        Assert.Contains("Default", _p.EnsureReady());
        Assert.Equal(new[] { "Default" }, _p.List().Select(p => p.Name));
        Assert.Empty(_p.Load("Default").Filters);
        Assert.Null(_p.EnsureReady()); // second start: nothing to do
        Assert.Empty(_p.LoadAllProfiles().Filters);
        Assert.Null(_p.LoadAllProfiles().Error);
    }

    [Fact]
    public void An_old_filter_file_becomes_default_and_is_kept_as_bak()
    {
        Directory.CreateDirectory(_config);
        var old = Path.Combine(_config, "filters.json");
        // One entry the app can't use: it must survive for the user to fix.
        var text = """
            { "filters": [
                { "field": "Ip", "value": "192.0.2.1", "lifetime": "AlwaysOn", "label": "Me" },
                { "field": "Ip", "value": "198.51.100", "lifetime": "AlwaysOn" }
            ] }
            """;
        File.WriteAllText(old, text);
        File.WriteAllText(old + ".bak", "an older backup");

        var said = _p.EnsureReady();
        Assert.Contains("Default", said);
        Assert.False(File.Exists(old));
        Assert.Equal(text, File.ReadAllText(old + ".bak"));
        Assert.Equal(text, File.ReadAllText(Path.Combine(Profiles, "Default.json")));
        var load = _p.Load("default"); // any case
        Assert.Equal(new[] { "192.0.2.1" }, load.Filters.Select(f => f.Value));
        Assert.Single(load.Skipped);
        Assert.True(load.ReadOnlyBecauseOfProblems);
        Assert.Single(_p.List());
    }

    [Fact]
    public void A_half_done_migration_keeps_the_existing_default()
    {
        _p.EnsureReady();
        _p.Save("Default", new[] { F("192.0.2.5") });
        File.WriteAllText(Path.Combine(_config, "filters.json"), """{ "filters": [] }""");
        Assert.Contains("filters.json.bak", _p.EnsureReady());
        Assert.Equal("192.0.2.5", _p.Load("Default").Filters.Single().Value);
    }

    [Fact]
    public void Save_and_load_round_trip_without_session_filters()
    {
        _p.EnsureReady();
        _p.Save("Default", new[] { F("192.0.2.1"), F("192.0.2.2", FilterLifetime.Session), F("192.0.2.3", FilterLifetime.OnDemand) });
        var load = _p.Load("Default");
        Assert.Equal(new[] { "192.0.2.1", "192.0.2.3" }, load.Filters.Select(f => f.Value));
        Assert.False(load.ReadOnlyBecauseOfProblems);
        Assert.Empty(Directory.GetFiles(Profiles, "*.tmp"));

        _p.SaveAllProfiles(new[] { F("203.0.113.9") });
        Assert.Equal("203.0.113.9", _p.LoadAllProfiles().Filters.Single().Value);
        Assert.NotNull(_p.Load("Nope").Error);
    }

    [Theory]
    [InlineData("", "needs a name")]
    [InlineData("   ", "needs a name")]
    [InlineData("a/b", "can't contain /")]
    [InlineData("what?", "can't contain ?")]
    [InlineData("a:b*c", "can't contain : *")]
    [InlineData(" Bots", "space")]
    [InlineData("Bots ", "space")]
    [InlineData("Bots.", "full stop")]
    [InlineData("CON", "Windows keeps")]
    [InlineData("nul", "Windows keeps")]
    [InlineData("com1.txt", "Windows keeps")]
    [InlineData("LPT9", "Windows keeps")]
    [InlineData("default", "already a profile named \"Default\"")]
    public void Bad_names_are_refused_with_a_reason(string name, string reason)
    {
        _p.EnsureReady();
        Assert.Contains(reason, _p.NameProblem(name));
        var e = Assert.Throws<ArgumentException>(() => _p.Create(name));
        Assert.Contains(reason, e.Message);
    }

    [Theory]
    [InlineData("Bots")]
    [InlineData("Console")]
    [InlineData("Work (old)")]
    [InlineData("v1.2 Été – ünïcode")]
    public void Good_names_are_fine(string name)
    {
        _p.EnsureReady();
        Assert.Null(_p.NameProblem(name));
        Assert.Equal(name, _p.Create(name).Name);
        Assert.Contains(_p.List(), p => p.Name == name);
    }

    [Fact]
    public void Free_names_count_up()
    {
        _p.EnsureReady();
        Assert.Equal("Bots", _p.FreeName("Bots"));
        _p.Create("Bots");
        Assert.Equal("bots (2)", _p.FreeName("bots")); // the spelling asked for, numbered
        _p.Create("Bots (2)");
        Assert.Equal("Bots (3)", _p.FreeName("Bots"));
        Assert.Equal("Bots (3)", _p.FreeName("Bots (2)"));
        Assert.Equal("a-b", _p.FreeName("a:b"));
        Assert.Equal("con profile", _p.FreeName("con"));
        Assert.Equal("Default (2)", _p.FreeName(""));
        Assert.Null(_p.NameProblem(_p.FreeName(new string('x', 300))));
    }

    [Fact]
    public void Rename_duplicate_and_delete()
    {
        _p.EnsureReady();
        _p.Save("Default", new[] { F("192.0.2.1") });
        _p.Create("Work");

        Assert.Equal("Home", _p.Rename("Default", "Home").Name);
        Assert.Equal(new[] { "Home", "Work" }, _p.List().Select(p => p.Name));
        Assert.Equal("192.0.2.1", _p.Load("Home").Filters.Single().Value);
        Assert.Throws<ArgumentException>(() => _p.Rename("Home", "WORK"));
        Assert.Equal("HOME", _p.Rename("home", "HOME").Name); // case only
        Assert.Equal(new[] { "HOME", "Work" }, _p.List().Select(p => p.Name));

        var copy = _p.Duplicate("HOME", "Copy");
        Assert.Equal("192.0.2.1", _p.Load(copy.Name).Filters.Single().Value);
        Assert.Throws<ArgumentException>(() => _p.Duplicate("HOME", "copy"));
        Assert.Throws<ArgumentException>(() => _p.Duplicate("Nope", "Other"));

        _p.Delete("Copy");
        _p.Delete("work");
        Assert.Equal(new[] { "HOME" }, _p.List().Select(p => p.Name));
        var deleted = Directory.GetFiles(Path.Combine(_config, "filters", "deleted"));
        Assert.Equal(2, deleted.Length);
        Assert.Contains(deleted, d => Path.GetFileName(d).StartsWith("Copy-") && d.EndsWith("Z.json"));

        var last = Assert.Throws<InvalidOperationException>(() => _p.Delete("HOME"));
        Assert.Contains("only profile", last.Message);
        Assert.Single(_p.List());

        // The same name deleted twice in one second keeps both copies.
        _p.Create("Temp"); _p.Delete("Temp");
        _p.Create("Temp"); _p.Delete("Temp");
        Assert.Equal(4, Directory.GetFiles(Path.Combine(_config, "filters", "deleted")).Length);
    }

    [Fact]
    public void Export_then_import_makes_a_new_profile()
    {
        _p.EnsureReady();
        _p.Save("Default", new[] { F("192.0.2.1"), F("198.51.100.0/24", FilterLifetime.OnDemand) });
        var outside = Path.Combine(_config, "elsewhere");
        Directory.CreateDirectory(outside);
        var file = Path.Combine(outside, "Default.json");
        _p.Export("Default", file);
        _p.Export("Default", file); // again, over the first

        var imported = _p.Import(file);
        Assert.Equal("Default (2)", imported.Name);
        Assert.Equal(_p.Load("Default").Filters.Select(f => (f.Field, f.Value, f.Action, f.Lifetime)),
            _p.Load(imported.Name).Filters.Select(f => (f.Field, f.Value, f.Action, f.Lifetime)));
    }

    [Fact]
    public void Import_is_strict_and_drops_session_filters()
    {
        _p.EnsureReady();
        var dir = Path.Combine(_config, "in");
        Directory.CreateDirectory(dir);

        var bad = Path.Combine(dir, "Friend.json");
        File.WriteAllText(bad, """{ "filters": [ { "field": "Ip", "value": "198.51.100", "lifetime": "AlwaysOn" } ] }""");
        var e = Assert.Throws<InvalidDataException>(() => _p.Import(bad));
        Assert.Contains("198.51.100.", e.Message);
        File.WriteAllText(bad, "{ not json");
        Assert.Throws<InvalidDataException>(() => _p.Import(bad));
        Assert.Single(_p.List()); // nothing made
        Assert.Throws<FileNotFoundException>(() => _p.Import(Path.Combine(dir, "missing.json")));

        // (A file named con.json can't exist on Windows; FreeName covers that name.)
        var good = Path.Combine(dir, "Session only.json");
        FilterFile.Save(good, new[] { F("192.0.2.1") });
        File.WriteAllText(good, File.ReadAllText(good).Replace("\"AlwaysOn\"", "\"Session\""));
        var p = _p.Import(good);
        Assert.Equal("Session only", p.Name);
        Assert.Empty(_p.Load(p.Name).Filters);
    }

    [Fact]
    public void Hand_made_files_differing_only_in_case_are_both_listed()
    {
        _p.EnsureReady();
        _p.Save("Default", new[] { F("192.0.2.1") });
        // Only possible where file names are case-sensitive (Linux).
        var other = Path.Combine(Profiles, "DEFAULT.json");
        if (File.Exists(other)) return;
        FilterFile.Save(other, new[] { F("192.0.2.2") });
        Assert.Equal(2, _p.List().Count);
        Assert.Equal("192.0.2.1", _p.Load("Default").Filters.Single().Value); // exact spelling first
        Assert.Equal("192.0.2.2", _p.Load("DEFAULT").Filters.Single().Value);
        Assert.NotNull(_p.NameProblem("default"));
    }
}
