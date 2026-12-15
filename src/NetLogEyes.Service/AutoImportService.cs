using NetLogEyes.Core.Storage;

namespace NetLogEyes.Service;

/// <summary>
/// Automatic import (REQUIREMENTS 5.8) without the screens: one watcher per
/// source with it on. Each watcher imports through <see cref="DataService"/>
/// and then raises <see cref="Imported"/>, on a pool thread, so a client can
/// catch its screens up. Watch, Unwatch and Stop are meant for one thread
/// (the client's); the events come from any.
/// </summary>
public sealed class AutoImportService : IDisposable
{
    private readonly DataService _data;
    private readonly Dictionary<long, SourceWatcher> _watchers = new();
    private readonly CancellationToken _shutdown;

    public AutoImportService(DataService data, CancellationToken shutdown = default)
    {
        _data = data;
        _shutdown = shutdown;
    }

    /// <summary>Timings for new watchers; the Shots tool shortens them.</summary>
    public SourceWatcherOptions Options { get; set; } = new();

    /// <summary>Watchers running.</summary>
    public int Count => _watchers.Count;

    public bool IsWatching(long sourceId) => _watchers.ContainsKey(sourceId);

    /// <summary>
    /// A watcher's import finished, or failed (result null, or the import
    /// threw). Raised unless the service is shutting down.
    /// </summary>
    public event Func<SourceInfo, ImportResult?, Task>? Imported;

    /// <summary>An import threw; the message goes on the folder's status line (5.8.6).</summary>
    public event Action<long, Exception>? ImportFailed;

    /// <summary>Start-up: a watcher for every source (any site) with automatic import on, each nudged once.</summary>
    public async Task StartAsync()
    {
        var sources = await _data.RunAsync(d => d.Store.AutoImportSources()).ConfigureAwait(false);
        foreach (var s in sources) Watch(s).Poke();
    }

    /// <summary>The source's watcher, made if there is none.</summary>
    public SourceWatcher Watch(SourceInfo source)
    {
        if (_watchers.TryGetValue(source.Id, out var running)) return running;
        var w = new SourceWatcher(source, ct => ImportAsync(source, ct), Options);
        w.ImportFailed += (_, e) => ImportFailed?.Invoke(source.Id, e);
        // Something unexpected in the watching loop (it carries on): logged.
        w.WatchFailed += (_, e) => AppLog.Write($"automatic import watcher for source {source.Id}: {e.GetType().Name}: {e.Message}");
        _watchers[source.Id] = w;
        return w;
    }

    public void Unwatch(long sourceId)
    {
        if (_watchers.Remove(sourceId, out var w)) w.Dispose();
    }

    /// <summary>
    /// Saves the choice and returns the source as stored (null: it was
    /// removed meanwhile, and its watcher stops). The watcher is the
    /// caller's to start or stop at the click, before this (5.8.1).
    /// </summary>
    public Task<SourceInfo?> SaveChoiceAsync(SourceInfo source, bool on) =>
        _data.RunAsync(d =>
        {
            d.Store.SetAutoImport(source.Id, on);
            return d.Store.Sources(source.SiteId).FirstOrDefault(s => s.Id == source.Id);
        });

    // A watcher's import, on a pool thread. Import has stored the outcome
    // (LastImport). Its result goes back to the watcher: one with a Problem
    // (a locked file, say) is tried again at the next poll.
    private async Task<ImportResult?> ImportAsync(SourceInfo source, CancellationToken ct)
    {
        if (_shutdown.IsCancellationRequested) return null;
        ImportResult? r = null;
        try
        {
            r = await _data.ImportAsync(source.Id, null, ct).ConfigureAwait(false);
        }
        finally
        {
            // Failed or not, the client hears how it went (5.8.6).
            if (!_shutdown.IsCancellationRequested && Imported is { } handler)
                await handler(source, r).ConfigureAwait(false);
        }
        return r;
    }

    /// <summary>Every watcher stops (the app is closing, or the Shots tool is done).</summary>
    public void Stop()
    {
        foreach (var w in _watchers.Values) w.Dispose();
        _watchers.Clear();
    }

    public void Dispose() => Stop();
}
