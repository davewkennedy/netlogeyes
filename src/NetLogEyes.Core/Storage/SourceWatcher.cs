namespace NetLogEyes.Core.Storage;

// CONTRACT for automatic import (REQUIREMENTS 5.8). Implemented by Dale;
// the app side (a checkbox per source on Log sources, status text, running
// the imports) is Bobby's.
//
// Settings and status, on LogStore:
//   void SetAutoImport(long sourceId, bool on)        5.8.1, stored in the DB
//   bool GetAutoImport(long sourceId)
//   IReadOnlyList<SourceInfo> AutoImportSources()     every site's, to start
//   SourceInfo.AutoImport, SourceInfo.LastImport       filled by Sources()
//   ImportStatus(DateTime Utc, long NewLines, string? Error)
//       5.8.6: written by every Import, manual or automatic. Error is the
//       exception's message, "Folder not found: ...", or "x.log was locked
//       by another program; it will be read next time"; null when all
//       went well. LastImport is null until the first import.
//   ImportResult.Problem: the same text as Error, for the import just run.
//
// Import itself already stores complete lines only and resumes after the
// last newline (5.8.3); it opens files sharing read, write and delete.
//
// Watching:
//   var w = new SourceWatcher(source, ct => data.RunAsync(d => d.Store.Import(source.Id, null, ct)));
//   w.ImportFailed += (watcher, e) => ...;   // optional; Import has
//                                            // already stored the error
//   w.Poke();      // import soon, e.g. on start-up or when turned on
//   w.Dispose();   // when turned off, the source removed or the app closes
//
// One watcher per source with automatic import on. It calls the import
// callback after the folder changes: a FileSystemWatcher sees most
// changes at once, and a poll every 30 s catches the rest (network shares
// drop events; a file still being written may report no change). A burst
// of writes is one import: it waits for 2 s of quiet, but never more than
// 15 s after the first change, since a busy server's log is never quiet.
// One import at a time per watcher: changes during an import mean exactly
// one more import after it. Running the callback through
// DataService.RunAsync keeps it from overlapping any other import or a
// Recheck. The callback runs on a pool thread, never the UI thread.

/// <summary>Timings for a <see cref="SourceWatcher"/>; the defaults suit a real server.</summary>
public sealed record SourceWatcherOptions
{
    /// <summary>Quiet time after the last change before importing.</summary>
    public TimeSpan Debounce { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>Longest wait after the first change, quiet or not.</summary>
    public TimeSpan MaxDelay { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>How often the folder is looked at, events or not.</summary>
    public TimeSpan Poll { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Use FileSystemWatcher events as well as polling (tests turn it off).</summary>
    public bool UseEvents { get; init; } = true;
}

/// <summary>
/// Watches one source's folder and runs an import when it has new data
/// (REQUIREMENTS 5.8.2). See the contract at the top of this file.
/// </summary>
public sealed class SourceWatcher : IDisposable
{
    // The newest few files are opened to read their true length: a folder
    // listing can lag behind a file being written. Older ones don't grow.
    private const int NewestChecked = 3;

    private readonly Func<string, bool> _matches;
    private readonly Func<CancellationToken, Task> _import;
    private readonly SourceWatcherOptions _options;
    private readonly FileSystemWatcher? _fsw;
    private readonly CancellationTokenSource _stop = new();
    private readonly SemaphoreSlim _wake = new(0, 1);
    private readonly object _gate = new();
    private readonly Task _loop;
    private bool _dirty;
    private DateTime _firstChange, _lastChange;
    private int _imports;

    public SourceWatcher(SourceInfo source, Func<CancellationToken, Task> import, SourceWatcherOptions? options = null)
        : this(source.Id, source.Path, LogStore.Readers.First(r => r.Format == source.Format).Matches, import, options)
    {
    }

    /// <param name="matches">Which file names in the folder are logs.</param>
    public SourceWatcher(long sourceId, string folder, Func<string, bool> matches,
        Func<CancellationToken, Task> import, SourceWatcherOptions? options = null)
    {
        SourceId = sourceId;
        Folder = folder;
        _matches = matches;
        _import = import;
        _options = options ?? new SourceWatcherOptions();
        if (_options.UseEvents)
        {
            try
            {
                _fsw = new FileSystemWatcher(folder)
                {
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.Size | NotifyFilters.LastWrite,
                    IncludeSubdirectories = false,
                };
                _fsw.Created += OnEvent;
                _fsw.Changed += OnEvent;
                _fsw.Renamed += OnEvent;
                _fsw.EnableRaisingEvents = true;
            }
            catch (Exception e) when (e is ArgumentException or IOException or PlatformNotSupportedException)
            {
                // A folder that is missing or can't be watched: the poll
                // still notices when it appears or changes.
                _fsw?.Dispose();
                _fsw = null;
            }
        }
        var baseline = Snapshot();
        _loop = Task.Run(() => Loop(baseline, _stop.Token));
    }

    public long SourceId { get; }
    public string Folder { get; }

    /// <summary>Imports run so far (for tests and diagnostics).</summary>
    public int Imports => Volatile.Read(ref _imports);

    /// <summary>The watching loop; ends after Dispose (for tests).</summary>
    internal Task Completion => _loop;

    /// <summary>An import callback threw; the watcher carries on.</summary>
    public event Action<SourceWatcher, Exception>? ImportFailed;

    /// <summary>Asks for an import soon, as if the folder had changed.</summary>
    public void Poke() => Changed();

    private void OnEvent(object sender, FileSystemEventArgs e)
    {
        if (_matches(e.Name ?? "")) Changed();
    }

    private void Changed()
    {
        lock (_gate)
        {
            var now = DateTime.UtcNow;
            if (!_dirty) _firstChange = now;
            _dirty = true;
            _lastChange = now;
        }
        Wake();
    }

    private void Wake()
    {
        try { if (_wake.CurrentCount == 0) _wake.Release(); }
        catch (SemaphoreFullException) { /* already awake */ }
        catch (ObjectDisposedException) { /* disposed */ }
    }

    private async Task Loop(Dictionary<string, long> seen, CancellationToken ct)
    {
        var nextPoll = DateTime.UtcNow + _options.Poll;
        while (!ct.IsCancellationRequested)
        {
            TimeSpan wait;
            bool run = false;
            var now = DateTime.UtcNow;
            lock (_gate)
            {
                if (_dirty)
                {
                    var due = Min(_lastChange + _options.Debounce, _firstChange + _options.MaxDelay);
                    wait = due - now;
                    if (wait <= TimeSpan.Zero)
                    {
                        _dirty = false;
                        run = true;
                    }
                }
                else wait = nextPoll - now;
            }
            if (run)
            {
                // What the import is about to see; a change after this
                // point is new and means one more import.
                seen = Snapshot();
                nextPoll = DateTime.UtcNow + _options.Poll;
                try
                {
                    Interlocked.Increment(ref _imports);
                    await _import(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception e)
                {
                    ImportFailed?.Invoke(this, e);
                }
                continue;
            }
            if (wait > TimeSpan.Zero)
            {
                var timeout = Min(wait, nextPoll - now);
                if (timeout < TimeSpan.Zero) timeout = TimeSpan.Zero;
                try { await _wake.WaitAsync(timeout, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
            }
            if (DateTime.UtcNow >= nextPoll)
            {
                nextPoll = DateTime.UtcNow + _options.Poll;
                var now2 = Snapshot();
                if (!Same(seen, now2)) Changed();
                seen = now2;
            }
        }
    }

    private static TimeSpan Min(TimeSpan a, TimeSpan b) => a < b ? a : b;
    private static DateTime Min(DateTime a, DateTime b) => a < b ? a : b;

    // File name -> length, for the log files in the folder. Errors (the
    // folder gone, a file locked) just leave that entry out or unchanged.
    private Dictionary<string, long> Snapshot()
    {
        var result = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var files = new DirectoryInfo(Folder).EnumerateFiles().Where(f => _matches(f.Name))
                .OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase).ToList();
            for (int i = 0; i < files.Count; i++)
            {
                long length = files[i].Length;
                if (i >= files.Count - NewestChecked)
                {
                    try
                    {
                        using var s = new FileStream(files[i].FullName, FileMode.Open, FileAccess.Read,
                            FileShare.ReadWrite | FileShare.Delete);
                        length = s.Length;
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
                }
                result[files[i].Name] = length;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return result;
    }

    private static bool Same(Dictionary<string, long> a, Dictionary<string, long> b) =>
        a.Count == b.Count && a.All(kv => b.TryGetValue(kv.Key, out var v) && v == kv.Value);

    /// <summary>Stops watching. An import already running is asked to stop
    /// (its token is cancelled) but not waited for.</summary>
    public void Dispose()
    {
        if (_stop.IsCancellationRequested) return;
        _stop.Cancel();
        _fsw?.Dispose();
        Wake();
    }
}
