using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Analysis;

// CONTRACT for milestone 2 (REQUIREMENTS 10). Written by Hank; implemented by
// the data builder; used by the UI builder. Change a signature only after
// telling Hank, who tells the other builder.

/// <summary>Columns of the raw log. Every stored field is one.</summary>
public enum RawColumn
{
    Time, Ip, Method, Page, Query, Status, SubStatus, Win32Status, TimeTaken,
    Referrer, Agent, Browser, BrowserVersion, Os, Device, Label,
    ServerIp, Port, UserName, Host, BytesSent, BytesReceived,
}

/// <summary>One log line as the raw log shows it.</summary>
public sealed record RawRow(
    long Id, DateTime TimestampUtc, string Ip, string Method, string Page, string? Query,
    int Status, int? SubStatus, int? Win32Status, int? TimeTakenMs, string? Referrer,
    string Agent, string Browser, string BrowserVersion, string Os, string Device,
    VisitorLabel Label, bool LabelOverridden, string Reason, long VisitorId,
    string? ServerIp, int? Port, string? UserName, string? Host, long? BytesSent, long? BytesReceived);

/// <summary>The expanded view of one line (REQUIREMENTS 10.7).</summary>
public sealed record RawDetail(
    RawRow Row,
    /// <summary>Every field in log order, named as in the #Fields header (incl. unknown ones).</summary>
    IReadOnlyList<KeyValuePair<string, string>> Fields,
    /// <summary>The original line exactly as written, or null if the file is gone or changed.</summary>
    string? OriginalLine,
    string FilePath, long LineNumber);

/// <summary>A distinct value of a column and how many lines have it.</summary>
public sealed record ValueCount(string Value, long Count);

public sealed class RawLogQuery
{
    /// <summary>The usual scope; the raw log sets ForRawLog = true itself.</summary>
    public required QueryScope Scope { get; init; }
    public RawColumn SortBy { get; init; } = RawColumn.Time;
    /// <summary>Newest first by default (10.1).</summary>
    public bool Descending { get; init; } = true;
    public int Offset { get; init; }
    public int Limit { get; init; } = 200;
}

/// <summary>Raw log queries. Same filters as every other screen.</summary>
public sealed class RawLog
{
    /// <summary>At or below this many distinct values a column gets a checkbox list (10.9.2).</summary>
    public const int CheckboxListMax = 50;

    private readonly LogStore _store;
    public RawLog(LogStore store) => _store = store;

    /// <summary>One page of lines, sorted.</summary>
    public IReadOnlyList<RawRow> Rows(RawLogQuery q) => throw new NotImplementedException();

    /// <summary>How many lines match (for the scroll bar / "N lines").</summary>
    public long Count(QueryScope scope) => throw new NotImplementedException();

    public RawDetail? Detail(long requestId) => throw new NotImplementedException();

    /// <summary>
    /// The column's distinct values with counts, most common first, at most
    /// CheckboxListMax + 1 (one extra tells the caller "too many: use search").
    /// The column's own filters are ignored so unticked values still show.
    /// </summary>
    public IReadOnlyList<ValueCount> DistinctValues(QueryScope scope, RawColumn column) =>
        throw new NotImplementedException();

    /// <summary>Values of one column containing <paramref name="text"/> (case-insensitive), with counts.</summary>
    public IReadOnlyList<ValueCount> Search(QueryScope scope, RawColumn column, string text, int limit = 200) =>
        throw new NotImplementedException();

    /// <summary>
    /// The filter field a column maps to, or null if the column can't be
    /// filtered yet. A filter on that field with value "*text*" is the
    /// "all N matches" checkbox (10.9.5).
    /// </summary>
    public static FilterField? FilterFieldFor(RawColumn column) => column switch
    {
        RawColumn.Ip => FilterField.Ip,
        RawColumn.Method => FilterField.Method,
        RawColumn.Page => FilterField.Page,
        RawColumn.Query => FilterField.Query,
        RawColumn.Status => FilterField.Status,
        RawColumn.Referrer => FilterField.Referrer,
        RawColumn.Agent => FilterField.Agent,
        RawColumn.Browser => FilterField.Browser,
        RawColumn.Os => FilterField.Os,
        RawColumn.Device => FilterField.Device,
        RawColumn.Label => FilterField.Label,
        _ => null,
    };
}
