using NetLogEyes.Core.Filtering;

namespace NetLogEyes.Core.Tests;

public sealed class SavedQueriesTests : IDisposable
{
    private readonly string _config = Path.Combine(Path.GetTempPath(), "nle-test-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly SavedQueries _q;

    public SavedQueriesTests() => _q = new SavedQueries(_config);

    public void Dispose()
    {
        try { Directory.Delete(_config, true); } catch (DirectoryNotFoundException) { }
    }

    private IReadOnlyList<SavedQuery> All => _q.Load().Queries;

    [Fact]
    public void Save_rename_delete()
    {
        Assert.Empty(All);
        Assert.False(File.Exists(_q.Path)); // nothing written until a change
        _q.Save("Errors", "status >= 400");
        _q.Save("Slow pages", "time taken > 1000");
        _q.Save("errors", "status >= 500"); // same name, other case: replaced
        Assert.Equal(new[] { new SavedQuery("Errors", "status >= 500"), new SavedQuery("Slow pages", "time taken > 1000") }, All);
        Assert.Equal(Path.Combine(_config, "filters", "saved-queries.json"), _q.Path);

        _q.Rename("slow pages", "Slow");
        Assert.Equal(new[] { "Errors", "Slow" }, All.Select(x => x.Name));
        Assert.Contains("already", Assert.Throws<ArgumentException>(() => _q.Rename("Slow", "ERRORS")).Message);
        _q.Rename("Slow", "SLOW"); // its own name in another case is fine
        _q.Delete("errors");
        Assert.Equal(new[] { "SLOW" }, All.Select(x => x.Name));
        Assert.Throws<ArgumentException>(() => _q.Delete("Nope"));
    }

    [Fact]
    public void Bad_names_and_queries_are_refused_plainly()
    {
        Assert.Equal("Give the query a name.", Assert.Throws<ArgumentException>(() => _q.Save("  ", "status = 200")).Message.Split(" (")[0]);
        Assert.NotNull(_q.NameProblem(new string('x', SavedQueries.MaxNameLength + 1)));
        Assert.NotNull(_q.NameProblem("two\nlines"));
        var e = Assert.Throws<ArgumentException>(() => _q.Save("Bad", "stauts = 200"));
        Assert.StartsWith("That query can't be saved: There is no column \"stauts\". Did you mean status?", e.Message);
        Assert.False(File.Exists(_q.Path));
    }

    [Fact]
    public void A_hand_edited_file_loads_what_it_can_and_keeps_the_rest()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_q.Path)!);
        File.WriteAllText(_q.Path, """
            {
              // written by hand
              "netlogeyesSavedQueries": 1,
              "queries": [
                { "name": "Good", "query": "status = 404" },
                { "name": "Typo", "query": "stauts = 404" },
                { "name": "good", "query": "status = 500" },
                { "query": "status = 1" },
                { "name": "Deep", "query": "((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((status = 1))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))" },
                "not an object",
              ],
            }
            """);
        var load = _q.Load();
        Assert.Null(load.Error);
        Assert.Equal(new[] { new SavedQuery("Good", "status = 404") }, load.Queries);
        Assert.Equal(new[] { 2, 3, 4, 5, 6 }, load.Skipped.Select(s => s.Index));
        Assert.Contains("stauts", load.Skipped[0].Reason);
        Assert.Contains("used earlier", load.Skipped[1].Reason);
        Assert.Contains("name", load.Skipped[2].Reason);
        Assert.Contains("brackets or nots", load.Skipped[3].Reason);

        // A change keeps the entries it can't use, for the user to fix.
        _q.Save("New", "method = 'POST'");
        var again = _q.Load();
        Assert.Equal(new[] { "Good", "New" }, again.Queries.Select(x => x.Name));
        Assert.Equal(5, again.Skipped.Count);
        // Saving under a bad entry's name fixes it.
        _q.Save("Typo", "status = 404");
        Assert.Equal(new[] { "Good", "Typo", "New" }, _q.Load().Queries.Select(x => x.Name));
    }

    [Fact]
    public void A_broken_file_is_reported_and_never_overwritten()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_q.Path)!);
        File.WriteAllText(_q.Path, "{\n  \"queries\": [\n    oops\n  ]\n}");
        var load = _q.Load();
        Assert.Empty(load.Queries);
        Assert.Equal("The saved queries can't be used: line 3: unexpected text. The file was not changed.", load.Error);
        Assert.Throws<InvalidOperationException>(() => _q.Save("X", "status = 200"));
        Assert.Contains("oops", File.ReadAllText(_q.Path));
    }

    [Fact]
    public void Export_and_import()
    {
        _q.Save("Errors", "status >= 400");
        _q.Save("Bots", "label = 'Known bot'");
        var file = Path.Combine(_config, "out", "mine.json");
        _q.Export(file, new[] { "errors" });
        Assert.Contains("\"netlogeyesSavedQueries\": 1", File.ReadAllText(file));

        var result = _q.Import(file);
        Assert.Equal(new[] { "Errors (2)" }, result.Added);
        Assert.Equal(new[] { "Errors", "Bots", "Errors (2)" }, All.Select(x => x.Name));

        _q.Export(file);
        var other = new SavedQueries(Path.Combine(_config, "elsewhere"));
        Assert.Equal(new[] { "Errors", "Bots", "Errors (2)" }, other.Import(file).Added);

        File.WriteAllText(file, "[1, 2");
        var e = Assert.Throws<InvalidDataException>(() => _q.Import(file));
        Assert.StartsWith("mine.json isn't a saved-queries file that can be used (", e.Message);
        File.WriteAllText(file, """{ "queries": [ { "name": "Typo", "query": "stauts = 1" }, { "name": "Fine", "query": "status = 1" } ] }""");
        var partial = _q.Import(file);
        Assert.Equal(new[] { "Fine" }, partial.Added);
        Assert.Single(partial.Skipped);
    }

    [Fact]
    public void A_broken_entrys_name_is_taken_too()
    {
        // Peggy round 4, CHECK 5: [A broken, B ok]; renaming B to A would
        // hide B (skipped as a repeat) and put A's hand-written text at risk.
        Directory.CreateDirectory(Path.GetDirectoryName(_q.Path)!);
        const string file = """
            { "netlogeyesSavedQueries": 1,
              "queries": [
                { "name": "A", "query": "stauts = 404" },
                { "name": "B", "query": "status = 404" } ] }
            """;
        File.WriteAllText(_q.Path, file);
        Assert.Contains("can't be used (entry 1)", _q.NameProblem("a", except: "B"));
        Assert.Contains("can't be used", _q.NameProblem(" A "));
        var e = Assert.Throws<ArgumentException>(() => _q.Rename("B", "a"));
        Assert.Contains("fix or delete it first", e.Message);
        Assert.Equal(file, File.ReadAllText(_q.Path)); // untouched
        Assert.Equal(new[] { "B" }, All.Select(q => q.Name));

        // Usable names still clash as before; a case-only rename is fine.
        Assert.Equal("There is already a saved query named \"B\".", _q.NameProblem("b"));
        _q.Rename("B", "b");
        Assert.Equal(new[] { "b" }, All.Select(q => q.Name));
        Assert.Null(_q.NameProblem("C"));

        // Once the broken one is deleted its name is free.
        _q.Delete("A");
        _q.Rename("b", "A");
        Assert.Equal(new[] { "A" }, All.Select(q => q.Name));
    }
}
