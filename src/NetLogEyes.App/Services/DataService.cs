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

    public void Dispose()
    {
        _gate.Wait();
        Store.Dispose();
    }
}
