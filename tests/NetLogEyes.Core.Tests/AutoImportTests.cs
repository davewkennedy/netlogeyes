using System.Text;
using NetLogEyes.Core.Storage;
using NetLogEyes.Core.Testing;
using Xunit;

namespace NetLogEyes.Core.Tests;

/// <summary>REQUIREMENTS 5.8: automatic import. Generated logs only.</summary>
public sealed class AutoImportTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "nle-test-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly string _made, _logs;
    private readonly LogStore _store;
    private readonly SiteInfo _site;
    private readonly SourceInfo _source;

    public AutoImportTests()
    {
        _made = Path.Combine(_dir, "made");
        _logs = Path.Combine(_dir, "logs");
        Directory.CreateDirectory(_logs);
        FakeLogGenerator.Generate(_made, new DateOnly(2026, 11, 1), 2, seed: 5);
        _store = new LogStore(Path.Combine(_dir, "test.db"));
        _site = _store.GetOrCreateSite("example.com");
        _source = _store.AddSource(_site.Id, _logs);
    }

    public void Dispose()
    {
        _store.Dispose();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        for (int i = 0; i < 5 && Directory.Exists(_dir); i++)
        {
            try { Directory.Delete(_dir, true); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Thread.Sleep(100 * (i + 1)); }
        }
    }

    private string[] Days => Directory.GetFiles(_made).OrderBy(f => f, StringComparer.Ordinal).ToArray();

    // What a fresh import of the whole of the given files stores: the
    // (file, line) of every request.
    private static List<(string, long)> Reference(params string[] files)
    {
        var dir = Path.Combine(Path.GetTempPath(), "nle-test-" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "logs"));
            foreach (var f in files) File.Copy(f, Path.Combine(dir, "logs", Path.GetFileName(f)));
            using var s = new LogStore(Path.Combine(dir, "ref.db"));
            var src = s.AddSource(s.GetOrCreateSite("example.com").Id, Path.Combine(dir, "logs"));
            s.Import(src.Id);
            return Rows(s);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { Directory.Delete(dir, true); } catch (IOException) { }
        }
    }

    private static List<(string, long)> Rows(LogStore s)
    {
        var list = new List<(string, long)>();
        using var cmd = s.Cmd("SELECT f.name, r.offset FROM requests r JOIN files f ON f.id = r.file_id ORDER BY f.name, r.offset");
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add((r.GetString(0), r.GetInt64(1)));
        return list;
    }

    [Fact]
    public void A_file_growing_mid_line_is_imported_whole_lines_only()
    {
        var day = Days[0];
        var bytes = File.ReadAllBytes(day);
        var target = Path.Combine(_logs, Path.GetFileName(day));
        // Cut points that fall mid-line (never just after a newline), then the end.
        var rng = new Random(3);
        var cuts = Enumerable.Range(0, 12).Select(_ => rng.Next(1, bytes.Length)).Where(c => bytes[c - 1] != '\n')
            .Order().Distinct().Append(bytes.Length).ToList();
        // The web server's way: one writer, the file open the whole time,
        // others may only read.
        using (var writer = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
        {
            int at = 0;
            foreach (var cut in cuts)
            {
                writer.Write(bytes, at, cut - at);
                writer.Flush();
                at = cut;
                var result = _store.Import(_source.Id);
                Assert.Null(result.Problem);
                int complete = Array.LastIndexOf(bytes, (byte)'\n', cut - 1) + 1;
                var rows = Rows(_store);
                // Every stored line ends before the last newline written...
                Assert.All(rows, row => Assert.True(row.Item2 < complete));
                // ...no line is stored twice...
                Assert.Equal(rows.Count, rows.Distinct().Count());
                // ...and every complete line is there.
                Assert.Equal(Reference(day).Where(x => x.Item2 < complete), rows);
            }
        }
        Assert.Equal(Reference(day), Rows(_store));
    }

    [Fact]
    public void New_files_and_a_rotation_are_picked_up()
    {
        var (day1, day2) = (Days[0], Days[1]);
        var first = File.ReadAllBytes(day1);
        int half = Array.IndexOf(first, (byte)'\n', first.Length / 2) + 10; // mid-line
        var target1 = Path.Combine(_logs, Path.GetFileName(day1));
        File.WriteAllBytes(target1, first[..half]);
        Assert.Equal(1, _store.Import(_source.Id).FilesRead);

        // Midnight: the old file gets its last lines and a new one starts.
        using (var f = new FileStream(target1, FileMode.Append, FileAccess.Write, FileShare.Read))
            f.Write(first, half, first.Length - half);
        File.Copy(day2, Path.Combine(_logs, Path.GetFileName(day2)));
        var r = _store.Import(_source.Id);
        Assert.Equal(2, r.FilesRead);
        Assert.Equal(Reference(day1, day2), Rows(_store));
        Assert.Equal(0, _store.Import(_source.Id).NewLines);
    }

    [Fact]
    public void A_locked_file_is_skipped_and_read_next_time()
    {
        foreach (var d in Days) File.Copy(d, Path.Combine(_logs, Path.GetFileName(d)));
        var lockedName = Path.GetFileName(Days[1]);
        ImportResult r;
        using (new FileStream(Path.Combine(_logs, lockedName), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            r = _store.Import(_source.Id);
        Assert.Equal(1, r.FilesRead);
        Assert.Contains(lockedName, r.Problem);
        var status = _store.Sources(_site.Id).Single().LastImport!;
        Assert.Equal(r.Problem, status.Error);
        Assert.Equal(r.NewLines, status.NewLines);

        var again = _store.Import(_source.Id);
        Assert.Null(again.Problem);
        Assert.Null(_store.Sources(_site.Id).Single().LastImport!.Error);
        Assert.Equal(Reference(Days), Rows(_store));
    }

    [Fact]
    public void Settings_and_status_are_kept_per_source()
    {
        Assert.False(_store.Sources(_site.Id).Single().AutoImport);
        Assert.Null(_store.Sources(_site.Id).Single().LastImport);
        _store.SetAutoImport(_source.Id, true);
        var other = _store.AddSource(_store.GetOrCreateSite("example.org").Id, Path.Combine(_dir, "missing"));
        Assert.True(_store.GetAutoImport(_source.Id));
        Assert.Equal(new[] { _source.Id }, _store.AutoImportSources().Select(s => s.Id));

        var before = DateTime.UtcNow.AddSeconds(-1);
        File.Copy(Days[0], Path.Combine(_logs, Path.GetFileName(Days[0])));
        var r = _store.Import(_source.Id);
        var s = _store.Sources(_site.Id).Single().LastImport!;
        Assert.InRange(s.Utc, before, DateTime.UtcNow.AddSeconds(1));
        Assert.Equal(r.NewLines, s.NewLines);
        Assert.True(s.NewLines > 0);
        Assert.Null(s.Error);

        _store.Import(other.Id);
        Assert.StartsWith("Folder not found", _store.Sources(other.SiteId).Single().LastImport!.Error);

        _store.SetAutoImport(_source.Id, false);
        Assert.Empty(_store.AutoImportSources());
        _store.SetAutoImport(_source.Id, true);
        _store.RemoveSource(_source.Id);
        Assert.Empty(_store.AutoImportSources());
        using var cmd = _store.Cmd("SELECT COUNT(*) FROM meta WHERE key IN ('auto-import:' || @id, 'import-status:' || @id)", ("@id", _source.Id.ToString()));
        Assert.Equal(0L, (long)cmd.ExecuteScalar()!);
    }

    // ---------- the watcher ----------

    private static async Task Until(Func<bool> condition, int seconds = 15)
    {
        var end = DateTime.UtcNow.AddSeconds(seconds);
        while (!condition())
        {
            if (DateTime.UtcNow > end) throw new TimeoutException("condition not met in time");
            await Task.Delay(25);
        }
    }

    private SourceWatcher Watch(Func<CancellationToken, Task> import, SourceWatcherOptions options) =>
        new(_source.Id, _logs, n => n.EndsWith(".log", StringComparison.OrdinalIgnoreCase), import, options);

    [Fact]
    public async Task A_burst_of_writes_is_one_import()
    {
        var path = Path.Combine(_logs, "u_ex261101.log");
        File.WriteAllText(path, "");
        using var w = Watch(_ => Task.CompletedTask,
            new SourceWatcherOptions { Debounce = TimeSpan.FromSeconds(1), MaxDelay = TimeSpan.FromSeconds(30), Poll = TimeSpan.FromHours(1) });
        var lines = File.ReadAllLines(Days[0]);
        foreach (var line in lines.Take(40)) File.AppendAllText(path, line + "\r\n");
        await Until(() => w.Imports >= 1);
        await Task.Delay(2500);
        Assert.Equal(1, w.Imports);
    }

    [Fact]
    public async Task A_log_that_never_goes_quiet_is_still_imported()
    {
        var path = Path.Combine(_logs, "u_ex261101.log");
        using var w = Watch(_ => Task.CompletedTask,
            new SourceWatcherOptions { Debounce = TimeSpan.FromSeconds(2), MaxDelay = TimeSpan.FromMilliseconds(500), Poll = TimeSpan.FromHours(1) });
        var lines = File.ReadAllLines(Days[0]);
        var end = DateTime.UtcNow.AddSeconds(4);
        for (int i = 0; DateTime.UtcNow < end; i++)
        {
            File.AppendAllText(path, lines[i % lines.Length] + "\r\n");
            await Task.Delay(100);
        }
        // Quiet for 2 s never happened; the 0.5 s limit made it import anyway.
        Assert.True(w.Imports >= 2, $"{w.Imports} imports");
    }

    [Fact]
    public async Task The_poll_finds_changes_without_events()
    {
        using var w = Watch(_ => Task.CompletedTask,
            new SourceWatcherOptions { UseEvents = false, Debounce = TimeSpan.FromMilliseconds(50), Poll = TimeSpan.FromMilliseconds(200) });
        await Task.Delay(600);
        Assert.Equal(0, w.Imports); // nothing changed, nothing imported
        File.Copy(Days[0], Path.Combine(_logs, Path.GetFileName(Days[0]))); // a new file
        await Until(() => w.Imports == 1);
        File.AppendAllText(Path.Combine(_logs, Path.GetFileName(Days[0])), "#Comment: grown\r\n"); // a grown one
        await Until(() => w.Imports == 2);
        File.WriteAllText(Path.Combine(_logs, "notes.txt"), "not a log");
        await Task.Delay(600);
        Assert.Equal(2, w.Imports);
    }

    [Fact]
    public async Task Changes_during_an_import_mean_one_more_never_two_at_once()
    {
        int running = 0, most = 0;
        var release = new SemaphoreSlim(0);
        using var w = Watch(async ct =>
            {
                int now = Interlocked.Increment(ref running);
                lock (this) most = Math.Max(most, now);
                await release.WaitAsync(ct);
                Interlocked.Decrement(ref running);
            },
            new SourceWatcherOptions { UseEvents = false, Debounce = TimeSpan.FromMilliseconds(20), Poll = TimeSpan.FromHours(1) });
        w.Poke();
        await Until(() => w.Imports == 1);
        for (int i = 0; i < 5; i++) { w.Poke(); await Task.Delay(30); }
        await Task.Delay(300);
        Assert.Equal(1, w.Imports); // still waiting on the first
        release.Release();
        await Until(() => w.Imports == 2);
        release.Release();
        await Task.Delay(300);
        Assert.Equal(2, w.Imports);
        Assert.Equal(1, most);
    }

    [Fact]
    public async Task A_failing_import_is_reported_and_watching_goes_on()
    {
        var failures = new List<Exception>();
        int calls = 0;
        using var w = Watch(_ => ++calls == 1 ? throw new IOException("example failure") : Task.CompletedTask,
            new SourceWatcherOptions { UseEvents = false, Debounce = TimeSpan.FromMilliseconds(20), Poll = TimeSpan.FromHours(1) });
        w.ImportFailed += (_, e) => { lock (failures) failures.Add(e); };
        w.Poke();
        await Until(() => w.Imports == 1 && failures.Count == 1);
        w.Poke();
        await Until(() => w.Imports == 2);
        Assert.Single(failures);
        w.Dispose();
        await w.Completion.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task Watching_imports_a_growing_log_end_to_end()
    {
        var gate = new SemaphoreSlim(1, 1); // stands in for DataService's one-at-a-time
        using var w = new SourceWatcher(_source, async ct =>
            {
                await gate.WaitAsync(ct);
                try { await Task.Run(() => _store.Import(_source.Id, null, ct), ct); }
                finally { gate.Release(); }
            },
            new SourceWatcherOptions { Debounce = TimeSpan.FromMilliseconds(200), Poll = TimeSpan.FromMilliseconds(500) });
        var bytes = File.ReadAllBytes(Days[0]);
        var target = Path.Combine(_logs, Path.GetFileName(Days[0]));
        int half = Array.IndexOf(bytes, (byte)'\n', bytes.Length / 2) + 7;
        using (var writer = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
        {
            writer.Write(bytes, 0, half);
            writer.Flush();
            int complete = Array.LastIndexOf(bytes, (byte)'\n', half - 1) + 1;
            int firstPart = Reference(Days[0]).Count(x => x.Item2 < complete);
            await Until(() => Count() == firstPart);
            writer.Write(bytes, half, bytes.Length - half);
            writer.Flush();
        }
        var all = Reference(Days[0]);
        await Until(() => Count() == all.Count);
        await gate.WaitAsync();
        Assert.Equal(all, Rows(_store));
        gate.Release();

        long Count()
        {
            if (!gate.Wait(0)) return -1;
            try
            {
                using var c = _store.Cmd("SELECT COUNT(*) FROM requests");
                return (long)c.ExecuteScalar()!;
            }
            finally { gate.Release(); }
        }
    }

    // ---------- Peggy round 4: CHECK 3 and CHECK 4 ----------

    [Fact]
    public async Task A_locked_file_is_imported_once_released_without_other_changes()
    {
        // Plain Task callback: the watcher notices the lock itself.
        var name = Path.GetFileName(Days[0]);
        var path = Path.Combine(_logs, name);
        File.Copy(Days[0], path);
        var gate = new SemaphoreSlim(1, 1);
        var locked = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        using var w = new SourceWatcher(_source, async ct =>
            {
                await gate.WaitAsync(ct);
                try { await Task.Run(() => _store.Import(_source.Id, null, ct), ct); }
                finally { gate.Release(); }
            },
            new SourceWatcherOptions { UseEvents = false, Debounce = TimeSpan.FromMilliseconds(50), Poll = TimeSpan.FromMilliseconds(300) });
        try
        {
            w.Poke();
            await Until(() => w.Imports == 1 && Status()?.Error != null);
            Assert.Contains(name, Status()!.Error);
            await Task.Delay(1000);
            Assert.Equal(1, w.Imports); // still locked: no import every poll
        }
        finally { locked.Dispose(); }
        // Released; nothing else changes. The next poll picks it up.
        await Until(() => w.Imports == 2 && Status() is { Error: null });
        await gate.WaitAsync();
        Assert.Equal(Reference(Days[0]), Rows(_store));
        gate.Release();

        ImportStatus? Status()
        {
            if (!gate.Wait(0)) return null;
            try { return _store.Sources(_site.Id).Single().LastImport; }
            finally { gate.Release(); }
        }
    }

    [Fact]
    public async Task An_import_with_a_problem_is_tried_again_at_the_next_poll()
    {
        // A result callback: a Problem means a retry even if the folder
        // looks the same, e.g. a file locked only while it was read.
        int calls = 0;
        using var w = new SourceWatcher(_source.Id, _logs, n => n.EndsWith(".log", StringComparison.OrdinalIgnoreCase),
            async _ =>
            {
                await Task.Yield();
                bool first = Interlocked.Increment(ref calls) == 1;
                return new ImportResult(0, 0, 0, 0, 0, [], TimeSpan.Zero)
                    { Problem = first ? "example.log was locked by another program" : null };
            },
            new SourceWatcherOptions { UseEvents = false, Debounce = TimeSpan.FromMilliseconds(20), Poll = TimeSpan.FromMilliseconds(200) });
        w.Poke();
        await Until(() => w.Imports == 2);
        await Task.Delay(800);
        Assert.Equal(2, w.Imports); // the second went well: no more
    }

    [Fact]
    public async Task A_failed_file_watcher_is_made_again_and_an_import_follows()
    {
        using var w = Watch(_ => Task.CompletedTask,
            new SourceWatcherOptions { Debounce = TimeSpan.FromMilliseconds(50), Poll = TimeSpan.FromHours(1) });
        Assert.True(w.EventsOn);
        Assert.Equal(1, w.Arms);
        w.SimulateError(); // as a buffer overflow would
        await Until(() => w.Arms == 2 && w.EventsOn && w.Imports == 1);
        // The new one works: with no poll for an hour, only events can
        // bring this import.
        File.Copy(Days[0], Path.Combine(_logs, Path.GetFileName(Days[0])));
        await Until(() => w.Imports >= 2);
    }

    [Fact]
    public async Task A_deleted_and_remade_folder_is_watched_again()
    {
        using var w = Watch(_ => Task.CompletedTask,
            new SourceWatcherOptions { Debounce = TimeSpan.FromMilliseconds(50), Poll = TimeSpan.FromMilliseconds(300) });
        Assert.True(w.EventsOn);
        Directory.Delete(_logs, true);
        await Until(() => !w.EventsOn);
        for (int i = 0; ; i++)
        {
            // Windows may hold a deleted folder's name for a moment.
            try { Directory.CreateDirectory(_logs); break; }
            catch (Exception e) when (i < 20 && e is IOException or UnauthorizedAccessException) { await Task.Delay(100); }
        }
        await Until(() => w.EventsOn && w.Arms >= 2);
        int before = w.Imports;
        File.Copy(Days[0], Path.Combine(_logs, Path.GetFileName(Days[0])));
        await Until(() => w.Imports > before);
    }

    [Fact]
    public async Task An_unexpected_exception_is_reported_and_the_loop_goes_on()
    {
        bool fail = false;
        File.WriteAllText(Path.Combine(_logs, "readme.txt"), "not a log");   // so the listing asks about a name
        var failures = new List<Exception>();
        int imports = 0;
        using var w = new SourceWatcher(_source.Id, _logs,
            n => fail ? throw new InvalidOperationException("test fault") : n.EndsWith(".log", StringComparison.OrdinalIgnoreCase),
            _ => { Interlocked.Increment(ref imports); return Task.CompletedTask; },
            new SourceWatcherOptions
            {
                UseEvents = false, Debounce = TimeSpan.FromMilliseconds(20), Poll = TimeSpan.FromMilliseconds(100),
                AfterFault = TimeSpan.FromMilliseconds(200),
            });
        w.WatchFailed += (_, e) => { lock (failures) failures.Add(e); };
        fail = true;   // the next poll's folder listing throws
        await Until(() => { lock (failures) return failures.Count > 0; });
        fail = false;
        File.Copy(Days[0], Path.Combine(_logs, Path.GetFileName(Days[0])));
        await Until(() => Volatile.Read(ref imports) > 0);
        Assert.False(w.Completion.IsCompleted);
        Assert.IsType<InvalidOperationException>(failures[0]);
    }

    [Fact]
    public async Task A_remade_folder_is_watched_again_within_seconds_not_at_the_next_poll()
    {
        using var w = Watch(_ => Task.CompletedTask,
            new SourceWatcherOptions { Debounce = TimeSpan.FromMilliseconds(50), Poll = TimeSpan.FromHours(1) });
        Assert.True(w.EventsOn);
        Directory.Delete(_logs, true);
        await Until(() => !w.EventsOn);
        for (int i = 0; ; i++)
        {
            try { Directory.CreateDirectory(_logs); break; }
            catch (Exception e) when (i < 20 && e is IOException or UnauthorizedAccessException) { await Task.Delay(100); }
        }
        // No poll for an hour: only the short check while missing brings it back.
        await Until(() => w.EventsOn && w.Arms >= 2, seconds: 6);
        int before = w.Imports;
        File.Copy(Days[0], Path.Combine(_logs, Path.GetFileName(Days[0])));
        await Until(() => w.Imports > before);
    }
}
