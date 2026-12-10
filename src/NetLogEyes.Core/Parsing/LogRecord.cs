namespace NetLogEyes.Core.Parsing;

/// <summary>
/// One request from any log format, in a common shape. Readers for each
/// format (IIS W3C now, Apache later) fill in what their format has.
/// </summary>
public sealed class LogRecord
{
    public DateTime TimestampUtc { get; set; }
    public string Method { get; set; } = "";
    public string UriStem { get; set; } = "";
    public string? Query { get; set; }
    public string ClientIp { get; set; } = "";
    public string? UserAgent { get; set; }
    public string? Referrer { get; set; }
    public int Status { get; set; }
    public int? SubStatus { get; set; }
    public int? Win32Status { get; set; }
    public int? TimeTakenMs { get; set; }
    public string? ServerIp { get; set; }
    public int? ServerPort { get; set; }
    public string? UserName { get; set; }
    public string? Host { get; set; }
    public long? BytesSent { get; set; }
    public long? BytesReceived { get; set; }

    /// <summary>Fields this record had that have no column above.</summary>
    public Dictionary<string, string>? Extra { get; set; }

    /// <summary>Byte offset of the line in its file.</summary>
    public long Offset { get; set; }

    /// <summary>Length of the line in bytes, without the line ending.</summary>
    public int Length { get; set; }

    /// <summary>1-based line number in its file.</summary>
    public int LineNumber { get; set; }
}

/// <summary>Where a reader stopped, so the next import resumes there.</summary>
public sealed class ReadPosition
{
    /// <summary>Byte offset just after the last complete line read.</summary>
    public long Offset { get; set; }

    /// <summary>Number of complete lines read so far.</summary>
    public int LineNumber { get; set; }

    /// <summary>
    /// Format state needed to resume mid-file. For IIS this is the most
    /// recent "#Fields:" line.
    /// </summary>
    public string? State { get; set; }
}

/// <summary>Reads one log format.</summary>
public interface ILogReader
{
    /// <summary>Short name stored with each source, e.g. "iis-w3c".</summary>
    string Format { get; }

    /// <summary>True if the file name looks like this format's log.</summary>
    bool Matches(string fileName);

    /// <summary>
    /// Reads complete lines from <paramref name="position"/> onward and
    /// updates it. A last line with no line ending is left for next time,
    /// because the server may still be writing it.
    /// </summary>
    IEnumerable<LogRecord> Read(Stream stream, ReadPosition position, Action<string>? warn = null);

    /// <summary>Names of the fields in the order the file declares them.</summary>
    IReadOnlyList<string> FieldNames(ReadPosition position);
}
