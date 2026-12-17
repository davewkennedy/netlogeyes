using System.Text;
using Microsoft.Data.Sqlite;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Analysis;

/// <summary>
/// The raw log's value lists (DistinctValues and Search) on a read-only
/// connection of their own, so a filter menu doesn't wait for an import or
/// a page refresh on the main one. Lists are remembered until the database
/// changes. Not thread-safe: one caller at a time, like the store.
/// </summary>
/// <remarks>
/// The methods return null when the lists can't be read this way: something
/// stored (types, threats, CVEs) has to be worked out first, which only the
/// main store can do. Ask that one instead.
/// </remarks>
public sealed class RawLogValues : IDisposable
{
    private const int MaxLists = 12, MaxRemembered = 100_000;
    private const int SqliteReadOnly = 8, SqliteCantOpen = 14;

    private readonly string _path;
    private LogStore? _store;
    private RawLog? _raw;
    private long _version = -1;
    private readonly Dictionary<string, IReadOnlyList<ValueCount>> _lists = new();
    private readonly Queue<string> _order = new();

    /// <param name="path">A database a LogStore has already opened (that one makes and upgrades the tables).</param>
    public RawLogValues(string path) => _path = path;

    /// <summary>Lists worked out rather than remembered (for tests).</summary>
    internal int Queries { get; private set; }

    /// <summary>As <see cref="RawLog.DistinctValues"/>, or null: see the class remarks.</summary>
    public IReadOnlyList<ValueCount>? DistinctValues(QueryScope scope, RawColumn column) =>
        Get("some", scope, column, r => r.DistinctValues(scope, column));

    /// <summary>As <see cref="RawLog.Search"/>, or null: see the class remarks.</summary>
    public IReadOnlyList<ValueCount>? Search(QueryScope scope, RawColumn column, string text, int limit = 200) =>
        // Every value is fetched once; each further letter typed only looks through them.
        Get("all", scope, column, r => r.AllValues(scope, column)) is { } all ? RawLog.Matching(all, text, limit) : null;

    private IReadOnlyList<ValueCount>? Get(string kind, QueryScope scope, RawColumn column,
        Func<RawLog, IReadOnlyList<ValueCount>> read)
    {
        try
        {
            if (_store is null)
            {
                _store = LogStore.OpenReadOnly(_path);
                _raw = new RawLog(_store);
            }
            long version = _store.DataVersion;
            if (version != _version) Forget();
            _version = version;
            var key = Key(kind, scope, column);
            if (_lists.TryGetValue(key, out var known)) return known;
            Queries++;
            // A commit while this runs makes the list newer than its version
            // says, which only means it is worked out again next time.
            var list = read(_raw!);
            if (list.Count <= MaxRemembered)
            {
                while (_order.Count >= MaxLists) _lists.Remove(_order.Dequeue());
                _lists[key] = list;
                _order.Enqueue(key);
            }
            return list;
        }
        catch (SqliteException e) when (e.SqliteErrorCode is SqliteReadOnly or SqliteCantOpen)
        {
            return null;
        }
    }

    private void Forget()
    {
        _lists.Clear();
        _order.Clear();
    }

    private static string Key(string kind, QueryScope s, RawColumn column)
    {
        var key = new StringBuilder();
        key.Append(kind).Append('|').Append(column).Append('|').Append(string.Join(",", s.Sites.Order()))
            .Append('|').Append(s.FromUtc.Ticks).Append('|').Append(s.ToUtc.Ticks)
            .Append('|').Append(s.Group).Append('|').Append(s.ForRawLog).Append('|').Append(s.TimeZone.Id);
        // Each value with its length, so none can look like the start of another filter.
        foreach (var f in s.Filters)
            key.Append('|').Append(f.Enabled).Append(' ').Append(f.Scope).Append(' ').Append(f.Action).Append(' ')
                .Append(f.Field).Append(' ').Append(f.Value.Length).Append(':').Append(f.Value);
        return key.ToString();
    }

    public void Dispose()
    {
        Forget();
        _store?.Dispose();
        _store = null;
    }
}
