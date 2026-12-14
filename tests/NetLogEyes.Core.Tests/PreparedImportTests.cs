using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;
using NetLogEyes.Core.Testing;

namespace NetLogEyes.Core.Tests;

/// <summary>Imports whose files are read outside the store's queue. Generated logs only.</summary>
public sealed class PreparedImportTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "nle-test-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly string _made, _logs;
    private readonly LogStore _store, _plain;
    private readonly long _source, _plainSource;

    public PreparedImportTests()
    {
        _made = Path.Combine(_dir, "made");
        _logs = Path.Combine(_dir, "logs");
        Directory.CreateDirectory(_logs);
        FakeLogGenerator.Generate(_made, new DateOnly(2026, 11, 1), 8, seed: 5);
        (_store, _source) = Open("test.db");
        (_plain, _plainSource) = Open("plain.db");
    }

    private (LogStore, long) Open(string name)
    {
        var s = new LogStore(Path.Combine(_dir, name));
        return (s, s.AddSource(s.GetOrCreateSite("example.com").Id, _logs).Id);
    }

    public void Dispose()
    {
        _store.Dispose();
        _plain.Dispose();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        for (int i = 0; i < 5 && Directory.Exists(_dir); i++)
        {
            try { Directory.Delete(_dir, true); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Thread.Sleep(100 * (i + 1)); }
        }
    }

    private string[] Days => Directory.GetFiles(_made).OrderBy(f => f, StringComparer.Ordinal).ToArray();
    private string Target(string made) => Path.Combine(_logs, Path.GetFileName(made));

    // Copies a generated file in, as one last written long ago.
    private void Old(string made)
    {
        File.Copy(made, Target(made));
        File.SetLastWriteTimeUtc(Target(made), DateTime.UtcNow.AddDays(-30));
    }

    private ImportResult Prepared() => _store.Import(_store.PlanImport(_source).ReadNew());

    // Everything an import stores, as text.
    private static List<string> Stored(LogStore s)
    {
        var list = new List<string>();
        using var cmd = s.Cmd("""
            SELECT f.name, r.line_no, r.offset, r.length, r.ts, r.method, u.text, q.text, i.text, a.text, r.status,
                   r.is_page, r.label, r.extra
            FROM requests r JOIN files f ON f.id = r.file_id JOIN uris u ON u.id = r.uri_id
            LEFT JOIN queries q ON q.id = r.query_id JOIN ips i ON i.id = r.ip_id JOIN agents a ON a.id = r.agent_id
            ORDER BY f.name, r.offset
            """);
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(string.Join('|', Enumerable.Range(0, r.FieldCount).Select(c => r.GetValue(c))));
        return list;
    }

    private void SameAsPlain()
    {
        _plain.Import(_plainSource);
        Assert.Equal(Stored(_plain), Stored(_store));
    }

    [Fact]
    public void It_stores_what_a_plain_import_stores_as_files_grow_rotate_and_shrink()
    {
        var bytes = File.ReadAllBytes(Days[0]);
        var first = Target(Days[0]);
        foreach (var cut in new[] { 10, bytes.Length / 3, bytes.Length / 2, bytes.Length })
        {
            File.WriteAllBytes(first, bytes[..cut]);   // mostly cut mid-line
            Assert.Null(Prepared().Problem);
            SameAsPlain();
        }
        Old(Days[1]);
        Old(Days[2]);
        Assert.Equal(2, Prepared().FilesRead);
        SameAsPlain();

        File.WriteAllBytes(first, bytes[..(bytes.Length / 4)]);
        Assert.Contains(Prepared().Warnings, w => w.Contains("got shorter"));
        SameAsPlain();
        Assert.NotEmpty(Stored(_store));
    }

    [Fact]
    public void Only_files_that_could_have_something_new_are_opened()
    {
        foreach (var d in Days) Old(d);
        var r = Prepared();
        Assert.Equal((Days.Length, 0), (r.FilesRead, r.FilesSkipped));

        var plan = _store.PlanImport(_source);
        r = _store.Import(plan.ReadNew());
        Assert.Equal(ImportPlan.NewestOpened, plan.Opened);
        Assert.Equal((0, Days.Length, 0L), (r.FilesRead, r.FilesSkipped, r.NewLines));

        // An old file that has grown is found by its length.
        using (var f = new FileStream(Target(Days[0]), FileMode.Append)) f.Write(File.ReadAllBytes(Days[0]));
        File.SetLastWriteTimeUtc(Target(Days[0]), DateTime.UtcNow.AddDays(-30));
        plan = _store.PlanImport(_source);
        r = _store.Import(plan.ReadNew());
        Assert.Equal(ImportPlan.NewestOpened + 1, plan.Opened);
        Assert.Equal((1, Days.Length - 1), (r.FilesRead, r.FilesSkipped));
        SameAsPlain();
    }

    [Fact]
    public void Lines_imported_by_someone_else_meanwhile_are_not_stored_twice_or_lost()
    {
        var bytes = File.ReadAllBytes(Days[0]);
        var target = Target(Days[0]);
        File.WriteAllBytes(target, bytes[..(bytes.Length / 2)]);
        Prepared();

        File.WriteAllBytes(target, bytes[..(bytes.Length * 3 / 4)]);
        var waiting = _store.PlanImport(_source).ReadNew();
        File.WriteAllBytes(target, bytes);
        _store.Import(_source);                       // gets to the end first
        var r = _store.Import(waiting);               // holds less than is stored
        Assert.DoesNotContain(r.Warnings, w => w.Contains("got shorter"));
        Assert.Equal(0, r.NewLines);
        SameAsPlain();
    }

    [Fact]
    public void Past_the_memory_limit_the_files_are_read_during_the_import()
    {
        foreach (var d in Days) Old(d);
        var plan = _store.PlanImport(_source);
        plan.MemoryLimit = new FileInfo(Days[0]).Length + 10;
        var prepared = plan.ReadNew();
        Assert.Contains(prepared.Files, f => f.Bytes is null);
        Assert.Contains(prepared.Files, f => f.Bytes is not null);
        Assert.Equal(Days.Length, _store.Import(prepared).FilesRead);
        SameAsPlain();
    }

    [Fact]
    public void A_locked_file_and_a_missing_folder_are_reported_as_before()
    {
        Old(Days[0]);
        Old(Days[1]);
        using (new FileStream(Target(Days[1]), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var r = Prepared();
            Assert.Equal(1, r.FilesRead);
            Assert.Contains("locked", r.Problem);
        }
        Assert.Null(Prepared().Problem);
        SameAsPlain();

        Directory.Delete(_logs, true);
        Assert.Contains("Folder not found", Prepared().Problem);
        Assert.Contains("Folder not found", _store.Sources(_store.Sites()[0].Id)[0].LastImport!.Error);
        Assert.NotEmpty(Stored(_store));
    }

    [Fact]
    public void A_failure_while_reading_is_thrown_by_the_import_and_recorded()
    {
        var failed = new PreparedImport(_source) { Failure = new IOException("the share went away") };
        Assert.Throws<IOException>(() => _store.Import(failed));
        Assert.Equal("the share went away", _store.Sources(_store.Sites()[0].Id)[0].LastImport!.Error);
    }
}

/// <summary>The raw log's value lists on their own read-only connection.</summary>
public sealed class RawLogValuesTests : IDisposable
{
    private readonly Fixture _fx = new(days: 3, seed: 11);
    private readonly RawLog _raw;
    private readonly RawLogValues _values;

    public RawLogValuesTests()
    {
        _fx.Store.Import(_fx.Source.Id);
        _raw = new RawLog(_fx.Store);
        _values = new RawLogValues(_fx.Store.Path);
    }

    public void Dispose()
    {
        _values.Dispose();
        _fx.Dispose();
    }

    private static FilterDefinition F(FilterField field, string value, FilterAction action = FilterAction.ShowOnly) =>
        new() { Field = field, Value = value, Action = action };

    [Fact]
    public void Every_column_gives_the_same_lists_as_the_main_connection()
    {
        // Filters that need temporary tables, a query filter included.
        var filtered = _fx.Scope().With(forRawLog: true, filters: new[]
        {
            F(FilterField.Page, "*a*"), F(FilterField.Ip, "203.0.113.0/24", FilterAction.Hide),
            F(FilterField.RawQuery, "page LIKE '%a%' AND status < 500"),
        });
        int seen = 0;
        foreach (var scope in new[] { _fx.Scope(), filtered })
            foreach (var column in Enum.GetValues<RawColumn>().Where(c => c != RawColumn.Time))
            {
                var expected = _raw.DistinctValues(scope, column);
                Assert.Equal(expected, _values.DistinctValues(scope, column));
                Assert.Equal(_raw.Search(scope, column, "a"), _values.Search(scope, column, "a"));
                seen += expected.Count;
            }
        Assert.True(seen > 50);
    }

    [Fact]
    public void A_list_is_remembered_until_the_database_changes()
    {
        var scope = _fx.Scope();
        var first = _values.DistinctValues(scope, RawColumn.Status);
        Assert.Same(first, _values.DistinctValues(_fx.Scope(), RawColumn.Status));
        Assert.Equal(1, _values.Queries);
        foreach (var text in new[] { "a", "ab", "abc" }) _values.Search(scope, RawColumn.Page, text);
        Assert.Equal(2, _values.Queries);             // one look for the whole word

        // Another filter is another list.
        _values.DistinctValues(scope.With(filters: new[] { F(FilterField.Method, "GET") }), RawColumn.Status);
        Assert.Equal(3, _values.Queries);

        _fx.Store.Exec("UPDATE requests SET status = 418 WHERE id = (SELECT MIN(id) FROM requests)");
        Assert.Contains(_values.DistinctValues(scope, RawColumn.Status)!, v => v.Value == "418");
        Assert.Equal(4, _values.Queries);
    }

    [Fact]
    public void When_something_must_be_worked_out_first_the_main_store_is_asked()
    {
        _fx.Store.Exec("UPDATE uris SET threat = NULL");
        Assert.Null(_values.DistinctValues(_fx.Scope(), RawColumn.Threat));
        Assert.NotNull(_values.DistinctValues(_fx.Scope(), RawColumn.Status));
        var expected = _raw.DistinctValues(_fx.Scope(), RawColumn.Threat);   // works it out
        Assert.Equal(expected, _values.DistinctValues(_fx.Scope(), RawColumn.Threat));
    }

    [Fact]
    public void A_list_can_be_read_while_an_import_is_being_stored()
    {
        using var tx = _fx.Store.Connection.BeginTransaction();
        _fx.Store.Exec("UPDATE requests SET status = 418", tx);
        Assert.DoesNotContain(_values.DistinctValues(_fx.Scope(), RawColumn.Status)!, v => v.Value == "418");
        tx.Commit();
        Assert.Equal("418", Assert.Single(_values.DistinctValues(_fx.Scope(), RawColumn.Status)!).Value);
    }
}
