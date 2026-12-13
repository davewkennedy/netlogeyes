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
// The callback may return Task<ImportResult?> (as above) or plain Task.
// Returning the result is better: an import with a Problem (a file locked,
// the folder gone) is tried again at the next poll even if nothing in the
// folder seems to change. With plain Task the watcher can only notice a
// locked file itself, when it can't open it either.
//
// One watcher per source with automatic import on. It calls the import
// callback after the folder changes: a FileSystemWatcher sees most
// changes at once, and a poll every 30 s catches the rest (network shares
// drop events; a file still being written may report no change). If the
// FileSystemWatcher fails (its buffer overflowed, the folder was deleted)
// it is made again as soon as the folder is there, and an import follows
// in case changes were missed; until then the poll does the work. A burst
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

    /// <summary>The wait after an unexpected exception in the loop, before it goes on (tests shorten it).</summary>
    internal TimeSpan AfterFault { get; init; } = TimeSpan.FromSeconds(5);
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

    // The length recorded for a file that couldn't be opened (locked), so
    // that it counts as changed once it can be.
    private const long Unreadable = -1;

    private readonly Func<string, bool> _matches;
    private readonly Func<CancellationToken, Task<ImportResult?>> _import;
    private readonly SourceWatcherOptions _options;
    private readonly CancellationTokenSource _stop = new();
    private readonly SemaphoreSlim _wake = new(0, 1);
    private readonly object _gate = new();
    private readonly Task _loop;
    private FileSystemWatcher? _fsw;          // under _gate
    private bool _rearm;                      // under _gate: the watcher failed
    private bool _eventSeen;                  // under _gate: since the last poll
    private bool _dirty;
    private bool _retryAtPoll;                // loop only
    private DateTime _firstChange, _lastChange;
    private int _imports, _arms;

    public SourceWatcher(SourceInfo source, Func<CancellationToken, Task<ImportResult?>> import, SourceWatcherOptions? options = null)
        : this(source.Id, source.Path, LogStore.Readers.First(r => r.Format == source.Format).Matches, import, options)
    {
    }

    public SourceWatcher(SourceInfo source, Func<CancellationToken, Task> import, SourceWatcherOptions? options = null)
        : this(source, Wrap(import), options)
    {
    }

    /// <param name="matches">Which file names in the folder are logs.</param>
    public SourceWatcher(long sourceId, string folder, Func<string, bool> matches,
        Func<CancellationToken, Task> import, SourceWatcherOptions? options = null)
        : this(sourceId, folder, matches, Wrap(import), options)
    {
    }

    /// <param name="matches">Which file names in the folder are logs.</param>
    public SourceWatcher(long sourceId, string folder, Func<string, bool> matches,
        Func<CancellationToken, Task<ImportResult?>> import, SourceWatcherOptions? options = null)
    {
        SourceId = sourceId;
        Folder = folder;
        _matches = matches;
        _import = import;
        _options = options ?? new SourceWatcherOptions();
        Arm();
        var baseline = Snapshot(null);
        _loop = Task.Run(() => Loop(baseline, _stop.Token));
    }

    private static Func<CancellationToken, Task<ImportResult?>> Wrap(Func<CancellationToken, Task> import) =>
        async ct =>
        {
            await import(ct).ConfigureAwait(false);
            return null;
        };

    public long SourceId { get; }
    public string Folder { get; }

    /// <summary>Imports run so far (for tests and diagnostics).</summary>
    public int Imports => Volatile.Read(ref _imports);

    /// <summary>FileSystemWatchers made so far, the first included (for tests).</summary>
    internal int Arms => Volatile.Read(ref _arms);

    /// <summary>Whether a FileSystemWatcher is running now (for tests).</summary>
    internal bool EventsOn
    {
        get { lock (_gate) return _fsw != null; }
    }

    /// <summary>The watching loop; ends after Dispose (for tests).</summary>
    internal Task Completion => _loop;

    /// <summary>An import callback threw; the watcher carries on.</summary>
    public event Action<SourceWatcher, Exception>? ImportFailed;

    /// <summary>Asks for an import soon, as if the folder had changed.</summary>
    public void Poke() => Changed();

    private void OnEvent(object sender, FileSystemEventArgs e)
    {
        if (!_matches(e.Name ?? "")) return;
        lock (_gate) _eventSeen = true;
        Changed();
    }

    // The FileSystemWatcher's buffer overflowed or its folder went away:
    // events may have been lost and more may never come. Drop it; the loop
    // makes a new one when the folder is there, and imports in case.
    private void OnError(object sender, ErrorEventArgs e) => Fail((FileSystemWatcher)sender);

    /// <summary>Acts as if the running FileSystemWatcher had failed (for tests).</summary>
    internal void SimulateError()
    {
        FileSystemWatcher? fsw;
        lock (_gate) fsw = _fsw;
        if (fsw != null) Fail(fsw);
    }

    private void Fail(FileSystemWatcher fsw)
    {
        lock (_gate)
        {
            if (!ReferenceEquals(_fsw, fsw)) return; // already replaced
            _fsw = null;
            _rearm = true;
        }
        // Not disposed on its own event thread.
        Task.Run(fsw.Dispose);
        Changed();
    }

    // Starts a FileSystemWatcher if events are wanted and the folder can be
    // watched; otherwise the poll carries on alone.
    private void Arm()
    {
        if (!_options.UseEvents) return;
        FileSystemWatcher? fsw = null;
        try
        {
            fsw = new FileSystemWatcher(Folder)
            {
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.Size | NotifyFilters.LastWrite,
                IncludeSubdirectories = false,
            };
            fsw.Created += OnEvent;
            fsw.Changed += OnEvent;
            fsw.Renamed += OnEvent;
            fsw.Error += OnError;
            fsw.EnableRaisingEvents = true;
        }
        catch (Exception e) when (e is ArgumentException or IOException or PlatformNotSupportedException
                                      or UnauthorizedAccessException)
        {
            // A folder that is missing or can't be watched: the poll still
            // notices when it appears or changes, and arms again then.
            fsw?.Dispose();
            fsw = null;
        }
        FileSystemWatcher? old;
        lock (_gate)
        {
            if (_stop.IsCancellationRequested)
            {
                fsw?.Dispose();
                return;
            }
            old = _fsw;
            _fsw = fsw;
            _rearm = fsw == null;
            _eventSeen = false;
        }
        old?.Dispose();
        if (fsw != null) Interlocked.Increment(ref _arms);
    }

    private void Disarm()
    {
        FileSystemWatcher? old;
        lock (_gate)
        {
            old = _fsw;
            _fsw = null;
            _rearm = true;
        }
        old?.Dispose();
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

    // While the folder is missing it is looked for after this long, then
    // twice as long each time, up to the poll: soon after it comes back, it
    // is watched again (not at the next poll), and a dead network share
    // isn't asked every moment. Directory.Exists on an unreachable UNC path
    // can block for the SMB timeout (Peggy, post-push e401254).
    private static readonly TimeSpan MissingCheck = TimeSpan.FromSeconds(2);

    // Linux says nothing when the watched folder itself is deleted (Windows
    // reports an error): there, while events are on, the folder is looked
    // for this often, so it counts as missing soon and not at the next poll.
    private static readonly TimeSpan? GoneCheck = OperatingSystem.IsWindows() ? null : TimeSpan.FromSeconds(2);

    /// <summary>Something unexpected went wrong in the watching loop; it carries on after a short wait.</summary>
    public event Action<SourceWatcher, Exception>? WatchFailed;

    private async Task Loop(Dictionary<string, long> seen, CancellationToken ct)
    {
        var nextPoll = DateTime.UtcNow + _options.Poll;
        bool missing = false;
        var missingBackoff = MissingCheck;
        var nextMissingCheck = DateTime.MaxValue;
        var nextGoneCheck = GoneCheck is { } first && _options.UseEvents ? DateTime.UtcNow + first : DateTime.MaxValue;

        // The folder was found missing (here or by a poll): look again soon.
        void Missing()
        {
            missing = true;
            missingBackoff = MissingCheck;
            nextMissingCheck = DateTime.UtcNow + missingBackoff;
        }

        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (GoneCheck is { } every && DateTime.UtcNow >= nextGoneCheck)
                {
                    nextGoneCheck = DateTime.UtcNow + every;
                    // Asks for a new watcher, so the check below finds it missing.
                    if (!missing && EventsOn && !Directory.Exists(Folder)) Disarm();
                }
                bool rearm;
                lock (_gate) rearm = _rearm && _options.UseEvents;
                // The folder is looked for only when it matters: a failed
                // watcher to make again (an overflow, or the folder
                // deleted), or a missing folder's next look. Not every pass.
                if ((rearm && !missing) || (missing && DateTime.UtcNow >= nextMissingCheck))
                {
                    if (Directory.Exists(Folder))
                    {
                        // Back after being missing: look now (the poll
                        // imports what is there) rather than at the next poll.
                        if (missing) nextPoll = DateTime.UtcNow;
                        missing = false;
                        nextMissingCheck = DateTime.MaxValue;
                        if (rearm) Arm();
                    }
                    else if (!missing) Missing();
                    else
                    {
                        missingBackoff = Min(missingBackoff + missingBackoff, _options.Poll);
                        nextMissingCheck = DateTime.UtcNow + missingBackoff;
                    }
                }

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
                    // point is new and means one more import. A file that
                    // can't be opened is recorded as such, so that it counts
                    // as changed once it can be.
                    seen = Snapshot(seen);
                    nextPoll = DateTime.UtcNow + _options.Poll;
                    try
                    {
                        Interlocked.Increment(ref _imports);
                        var result = await _import(ct).ConfigureAwait(false);
                        // Something went wrong (a file locked, the folder
                        // gone): try again at the next poll, change or not.
                        _retryAtPoll = result?.Problem != null;
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        return;
                    }
                    catch (Exception e)
                    {
                        _retryAtPoll = false; // a throwing import isn't retried in a loop
                        ImportFailed?.Invoke(this, e);
                    }
                    continue;
                }
                if (wait > TimeSpan.Zero)
                {
                    var timeout = Min(wait, nextPoll - now);
                    if (missing) timeout = Min(timeout, nextMissingCheck - now);
                    timeout = Min(timeout, nextGoneCheck - now);
                    if (timeout < TimeSpan.Zero) timeout = TimeSpan.Zero;
                    try { await _wake.WaitAsync(timeout, ct).ConfigureAwait(false); }
                    catch (OperationCanceledException) { return; }
                }
                if (DateTime.UtcNow >= nextPoll)
                {
                    nextPoll = DateTime.UtcNow + _options.Poll;
                    bool there = Poll(ref seen);
                    if (!there && !missing) Missing();
                    else if (there && missing)
                    {
                        // The poll found it back (and armed a watcher).
                        missing = false;
                        nextMissingCheck = DateTime.MaxValue;
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception e)
            {
                // Unexpected (from Arm, say): said, and the loop goes on
                // after a short wait rather than dying silently.
                try { WatchFailed?.Invoke(this, e); }
                catch (Exception) { /* a handler's own failure mustn't stop watching */ }
                System.Diagnostics.Trace.WriteLine($"SourceWatcher {Folder}: {e}");
                try { await Task.Delay(_options.AfterFault, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
            }
        }
    }

    /// <returns>Whether the folder is there (looked at once per poll).</returns>
    private bool Poll(ref Dictionary<string, long> seen)
    {
        var now = Snapshot(seen);
        bool changed = !Same(seen, now);
        seen = now;
        bool exists = Directory.Exists(Folder);
        if (_options.UseEvents)
        {
            bool on, eventSeen;
            lock (_gate)
            {
                on = _fsw != null;
                eventSeen = _eventSeen;
                _eventSeen = false;
            }
            if (!exists)
            {
                if (on) Disarm(); // re-armed when the folder comes back
            }
            else if (!on || (changed && !eventSeen))
            {
                // Not running, or running but deaf: the folder changed
                // with no event (it was deleted and made again, or the
                // share dropped them). Make a new one.
                Arm();
            }
        }
        if (changed || _retryAtPoll)
        {
            _retryAtPoll = false;
            Changed();
        }
        return exists;
    }

    private static TimeSpan Min(TimeSpan a, TimeSpan b) => a < b ? a : b;
    private static DateTime Min(DateTime a, DateTime b) => a < b ? a : b;

    // File name -> length, for the log files in the folder. The newest few,
    // and any that are new or listed at a new length since `before` (none
    // for the first look), are opened: one that can't be (locked) is
    // recorded as Unreadable. A missing folder gives an empty list.
    private Dictionary<string, long> Snapshot(Dictionary<string, long>? before)
    {
        var result = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var files = new DirectoryInfo(Folder).EnumerateFiles().Where(f => _matches(f.Name))
                .OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase).ToList();
            for (int i = 0; i < files.Count; i++)
            {
                long length = files[i].Length;
                bool open = i >= files.Count - NewestChecked
                            || (before != null
                                && (!before.TryGetValue(files[i].Name, out var was) || was != length));
                if (open)
                {
                    try
                    {
                        using var s = new FileStream(files[i].FullName, FileMode.Open, FileAccess.Read,
                            FileShare.ReadWrite | FileShare.Delete);
                        length = s.Length;
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                    {
                        length = Unreadable;
                    }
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
        FileSystemWatcher? fsw;
        lock (_gate)
        {
            if (_stop.IsCancellationRequested) return;
            _stop.Cancel();
            fsw = _fsw;
            _fsw = null;
        }
        fsw?.Dispose();
        Wake();
    }
}
