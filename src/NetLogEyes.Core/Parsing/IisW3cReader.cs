using System.Globalization;

namespace NetLogEyes.Core.Parsing;

/// <summary>
/// Reads IIS W3C extended log files (u_exYYMMDD.log, u_exYYMMDD_x.log).
/// The column layout comes from each file's "#Fields:" line and may change
/// part-way through a file.
/// </summary>
public sealed class IisW3cReader : ILogReader
{
    public string Format => "iis-w3c";

    /// <summary>The default IIS field list, used if a file has no #Fields line.</summary>
    public const string DefaultFields =
        "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken";

    public bool Matches(string fileName)
    {
        var name = Path.GetFileName(fileName);
        return name.EndsWith(".log", StringComparison.OrdinalIgnoreCase)
            && (name.StartsWith("u_ex", StringComparison.OrdinalIgnoreCase)
                || name.StartsWith("ex", StringComparison.OrdinalIgnoreCase));
    }

    public IReadOnlyList<string> FieldNames(ReadPosition position) =>
        ParseFieldsLine(position.State ?? DefaultFields);

    public IEnumerable<LogRecord> Read(Stream stream, ReadPosition position, Action<string>? warn = null)
    {
        var fields = ParseFieldsLine(position.State ?? DefaultFields);
        var map = BuildMap(fields);
        foreach (var line in LineSplitter.Read(stream, position.Offset))
        {
            position.LineNumber++;
            position.Offset = line.Next;
            var text = line.Text;
            if (text.Length == 0) continue;
            if (text[0] == '#')
            {
                if (text.StartsWith("#Fields:", StringComparison.Ordinal))
                {
                    position.State = text;
                    fields = ParseFieldsLine(text);
                    map = BuildMap(fields);
                }
                continue;
            }
            var record = ParseLine(text, fields, map);
            if (record is null)
            {
                warn?.Invoke($"line {position.LineNumber}: could not read; skipped");
                continue;
            }
            record.Offset = line.Offset;
            record.Length = line.Length;
            record.LineNumber = position.LineNumber;
            yield return record;
        }
    }

    internal static List<string> ParseFieldsLine(string line) =>
        line.Substring("#Fields:".Length).Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();

    /// <summary>
    /// The W3C fields that have a column of their own (see BuildMap). Any
    /// other field is kept with its line in requests.extra.
    /// </summary>
    internal static readonly HashSet<string> KnownFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "date", "time", "cs-method", "cs-uri-stem", "cs-uri-query", "c-ip", "cs(user-agent)", "cs(referer)",
        "sc-status", "sc-substatus", "sc-win32-status", "time-taken", "s-ip", "s-port", "cs-username",
        "cs-host", "sc-bytes", "cs-bytes",
    };

    private sealed class FieldMap
    {
        public int Date = -1, Time = -1, Method = -1, Stem = -1, Query = -1, ClientIp = -1,
            Agent = -1, Referer = -1, Status = -1, SubStatus = -1, Win32 = -1, TimeTaken = -1,
            ServerIp = -1, Port = -1, User = -1, Host = -1, BytesSent = -1, BytesRecv = -1;
        public readonly List<int> Extra = new();
    }

    private static FieldMap BuildMap(List<string> fields)
    {
        var m = new FieldMap();
        for (int i = 0; i < fields.Count; i++)
        {
            switch (fields[i].ToLowerInvariant())
            {
                case "date": m.Date = i; break;
                case "time": m.Time = i; break;
                case "cs-method": m.Method = i; break;
                case "cs-uri-stem": m.Stem = i; break;
                case "cs-uri-query": m.Query = i; break;
                case "c-ip": m.ClientIp = i; break;
                case "cs(user-agent)": m.Agent = i; break;
                case "cs(referer)": m.Referer = i; break;
                case "sc-status": m.Status = i; break;
                case "sc-substatus": m.SubStatus = i; break;
                case "sc-win32-status": m.Win32 = i; break;
                case "time-taken": m.TimeTaken = i; break;
                case "s-ip": m.ServerIp = i; break;
                case "s-port": m.Port = i; break;
                case "cs-username": m.User = i; break;
                case "cs-host": m.Host = i; break;
                case "sc-bytes": m.BytesSent = i; break;
                case "cs-bytes": m.BytesRecv = i; break;
                default: m.Extra.Add(i); break;
            }
        }
        return m;
    }

    private static LogRecord? ParseLine(string text, List<string> fields, FieldMap m)
    {
        var parts = text.Split(' ');
        if (parts.Length != fields.Count) return null;
        string? Get(int i) => i < 0 || parts[i] == "-" ? null : parts[i];

        var date = Get(m.Date);
        var time = Get(m.Time);
        if (date is null || time is null) return null;
        if (!DateTime.TryParseExact(date + " " + time, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture,
                DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var ts))
            return null;
        if (!int.TryParse(Get(m.Status), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var status)) return null;

        var r = new LogRecord
        {
            TimestampUtc = DateTime.SpecifyKind(ts, DateTimeKind.Utc),
            Method = Get(m.Method) ?? "",
            UriStem = Get(m.Stem) ?? "",
            Query = Get(m.Query),
            ClientIp = Get(m.ClientIp) ?? "",
            UserAgent = Plus(Get(m.Agent)),
            Referrer = Get(m.Referer),
            Status = status,
            SubStatus = Int(Get(m.SubStatus)),
            Win32Status = Int(Get(m.Win32)),
            TimeTakenMs = Int(Get(m.TimeTaken)),
            ServerIp = Get(m.ServerIp),
            ServerPort = Int(Get(m.Port)),
            UserName = Get(m.User),
            Host = Get(m.Host),
            BytesSent = Long(Get(m.BytesSent)),
            BytesReceived = Long(Get(m.BytesRecv)),
        };
        if (m.Extra.Count > 0)
        {
            r.Extra = new Dictionary<string, string>();
            foreach (var i in m.Extra)
                if (parts[i] != "-") r.Extra[fields[i]] = parts[i];
        }
        return r;
    }

    // IIS writes spaces inside the user agent as '+'.
    private static string? Plus(string? s) => s?.Replace('+', ' ');
    private static int? Int(string? s) => int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : null;
    private static long? Long(string? s) => long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : null;
}
