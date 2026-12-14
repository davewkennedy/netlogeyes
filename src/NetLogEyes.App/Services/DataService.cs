using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.Services;

/// <summary>
/// Owns the one database connection. SQLite connections aren't thread-safe,
/// so every use goes through <see cref="RunAsync{T}"/>, one at a time, off
/// the UI thread.
/// </summary>
public sealed class DataService : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);

    public DataService(string path)
    {
        Store = new LogStore(path);
        Analytics = new Analytics(Store);
        RawLog = new RawLog(Store);
        _values = new RawLogValues(path);
    }

    private readonly RawLogValues _values;
    private readonly SemaphoreSlim _valuesGate = new(1, 1);

    public LogStore Store { get; }
    public Analytics Analytics { get; }
    public RawLog RawLog { get; }

    public async Task<T> RunAsync<T>(Func<DataService, T> work)
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            return await Task.Run(() => work(this)).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// The raw log's value lists, on a connection of their own: they don't
    /// wait for the main queue. When that one can't give the list (null),
    /// <paramref name="otherwise"/> asks the main one.
    /// </summary>
    public async Task<T> ValuesAsync<T>(Func<RawLogValues, T?> work, Func<RawLog, T> otherwise) where T : class
    {
        await _valuesGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (await Task.Run(() => work(_values)).ConfigureAwait(false) is { } found) return found;
        }
        finally
        {
            _valuesGate.Release();
        }
        return await RunAsync(d => otherwise(d.RawLog)).ConfigureAwait(false);
    }

    /// <summary>
    /// Imports a source's new lines. The log files, often on a network
    /// share, are looked through and read outside the queue, so the screens
    /// only wait while the new lines are stored.
    /// </summary>
    public async Task<ImportResult> ImportAsync(long sourceId, IProgress<ImportProgress>? progress, CancellationToken ct)
    {
        var plan = await RunAsync(d => d.Store.PlanImport(sourceId)).ConfigureAwait(false);
        var prepared = await Task.Run(() => plan.ReadNew(ct), ct).ConfigureAwait(false);
        return await RunAsync(d => d.Store.Import(prepared, progress, ct)).ConfigureAwait(false);
    }

    public void Dispose() => Close(TimeSpan.FromSeconds(5));

    /// <summary>
    /// Closes the database once the work in hand lets go of it, waiting at
    /// most <paramref name="wait"/>. False = it didn't let go in time: the
    /// connection is left for the process exit to close (SQLite keeps the
    /// file consistent), so closing the app never hangs.
    /// </summary>
    public bool Close(TimeSpan wait)
    {
        if (_closed) return true;
        if (!_valuesGate.Wait(wait)) return false;
        if (!_gate.Wait(wait))
        {
            _valuesGate.Release();
            return false;
        }
        // The gates are kept: nothing may use the closed connection.
        _closed = true;
        _values.Dispose();
        Store.Dispose();
        return true;
    }

    private volatile bool _closed;
}
