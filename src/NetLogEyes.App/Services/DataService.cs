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
    }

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
        if (!_gate.Wait(wait)) return false;
        // The gate is kept: nothing may use the closed connection.
        _closed = true;
        Store.Dispose();
        return true;
    }

    private volatile bool _closed;
}
