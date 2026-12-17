using System.Text;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Parsing;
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
    /// <summary>Page, Image, Script... guessed from the path's extension (UriTypes), not a logged field.</summary>
    Type,
    /// <summary>An exploit attempt in the URL or query string (ThreatSignals); empty if none.</summary>
    Threat,
    /// <summary>The CVEs whose published probe the request looks like (CveMatcher); empty if none.</summary>
    Cve,
    /// <summary>The worst severity of those CVEs; empty if none.</summary>
    CveSeverity,
    /// <summary>The site the line was imported into: told apart when several are shown together (REQUIREMENTS 16.7).</summary>
    Site,
    /// <summary>The country of the address (Geo.CountryTable): a two-letter code, "LAN", or empty (REQUIREMENTS 6.7).</summary>
    Country,
}

/// <summary>One log line as the raw log shows it.</summary>
public sealed record RawRow(
    long Id, DateTime TimestampUtc, string Ip, string Method, string Page, string? Query,
    int Status, int? SubStatus, int? Win32Status, int? TimeTakenMs, string? Referrer,
    string Agent, string Browser, string BrowserVersion, string Os, string Device,
    VisitorLabel Label, bool LabelOverridden, string Reason, long VisitorId,
    string? ServerIp, int? Port, string? UserName, string? Host, long? BytesSent, long? BytesReceived)
{
    /// <summary>
    /// The line's fields outside the standard set (RawLog.ExtraFields lists
    /// their names), by name as in the #Fields line. Null when it has none;
    /// a field logged as "-" is left out.
    /// </summary>
    public IReadOnlyDictionary<string, string>? Extra { get; init; }

    /// <summary>
    /// What the line asked for (Page, Image, Script...), guessed from the
    /// page's extension: see <see cref="UriTypes"/>. Not a logged field.
    /// </summary>
    public string Type { get; init; } = UriTypes.Page;

    /// <summary>
    /// The exploit category the URL or query string looks like (see
    /// <see cref="ThreatSignals"/>): the path's, or the query's if the path
    /// is clean. Empty when neither looks like an attack. Not a logged field.
    /// </summary>
    public string Threat { get; init; } = "";

    /// <summary>
    /// The CVEs whose published probe the request looks like, as
    /// "CVE-2021-41773, CVE-2021-42013", worst first (see
    /// <see cref="Signatures.CveMatcher"/>). Empty if none. Not a logged field.
    /// </summary>
    public string Cve { get; init; } = "";

    /// <summary>The worst severity of those CVEs, or empty.</summary>
    public string CveSeverity { get; init; } = "";

    /// <summary>The name of the site the line was imported into (REQUIREMENTS 16.7).</summary>
    public string Site { get; init; } = "";

    /// <summary>The address's country: a two-letter code, "LAN", or empty (none, or not worked out).</summary>
    public string Country { get; init; } = "";
}

/// <summary>The expanded view of one line (REQUIREMENTS 10.7).</summary>
public sealed record RawDetail(
    RawRow Row,
    /// <summary>Every field in log order, named as in the #Fields header (incl. unknown ones).</summary>
    IReadOnlyList<KeyValuePair<string, string>> Fields,
    /// <summary>The original line exactly as written, or null if the file is gone or changed.</summary>
    string? OriginalLine,
    string FilePath, long LineNumber)
{
    /// <summary>The signatures behind the line's CVE column, worst first.</summary>
    public IReadOnlyList<Signatures.CveSignature> Cves { get; init; } = Array.Empty<Signatures.CveSignature>();
}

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

    /// <summary>
    /// The raw log's own time range (10.9.6), inside the scope's: lines at
    /// or after FromUtc and before ToUtc. Null = no limit from the raw log.
    /// See RawLogRange for quick choices.
    /// </summary>
    public DateTime? FromUtc { get; init; }
    /// <inheritdoc cref="FromUtc"/>
    public DateTime? ToUtc { get; init; }

    /// <summary>
    /// Scope narrowed to the time range, with ForRawLog set: pass it to
    /// DistinctValues and Search so their lists match the rows.
    /// </summary>
    public QueryScope ScopeInRange
    {
        get
        {
            static DateTime Utc(DateTime t) => DateTime.SpecifyKind(t, DateTimeKind.Utc);
            var from = FromUtc is { } f && Utc(f) > Scope.FromUtc ? Utc(f) : Scope.FromUtc;
            var to = ToUtc is { } t && Utc(t) < Scope.ToUtc ? Utc(t) : Scope.ToUtc;
            return Scope.With(forRawLog: true, fromUtc: from, toUtc: to);
        }
    }
}

/// <summary>Quick choices for the raw log's time range: (FromUtc, ToUtc), end excluded.</summary>
public static class RawLogRange
{
    /// <summary>The hour before <paramref name="nowUtc"/>.</summary>
    public static (DateTime FromUtc, DateTime ToUtc) LastHour(DateTime nowUtc) => LastHours(nowUtc, 1);

    /// <summary>The last <paramref name="hours"/> hours up to and including <paramref name="nowUtc"/>'s second.</summary>
    public static (DateTime FromUtc, DateTime ToUtc) LastHours(DateTime nowUtc, int hours)
    {
        var now = DateTime.SpecifyKind(nowUtc, DateTimeKind.Utc);
        return (now.AddHours(-hours), now.AddSeconds(1));
    }

    /// <summary>Today's calendar day in <paramref name="zone"/>, midnight to midnight.</summary>
    public static (DateTime FromUtc, DateTime ToUtc) Today(TimeZoneInfo zone, DateTime nowUtc) => Day(zone, nowUtc, 0);

    /// <summary>Yesterday's calendar day in <paramref name="zone"/>.</summary>
    public static (DateTime FromUtc, DateTime ToUtc) Yesterday(TimeZoneInfo zone, DateTime nowUtc) => Day(zone, nowUtc, -1);

    /// <summary>A calendar day in <paramref name="zone"/> (DST days are 23 or 25 hours long).</summary>
    public static (DateTime FromUtc, DateTime ToUtc) Day(TimeZoneInfo zone, DateOnly day) =>
        (Midnight(zone, day), Midnight(zone, day.AddDays(1)));

    private static (DateTime, DateTime) Day(TimeZoneInfo zone, DateTime nowUtc, int offset)
    {
        var local = TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(nowUtc, DateTimeKind.Utc), zone);
        return Day(zone, DateOnly.FromDateTime(local).AddDays(offset));
    }

    // Local midnight as UTC. Where the clocks jump at midnight (some zones
    // do) midnight doesn't exist; the day starts at the first real minute.
    private static DateTime Midnight(TimeZoneInfo zone, DateOnly day)
    {
        var t = day.ToDateTime(TimeOnly.MinValue, DateTimeKind.Unspecified);
        while (zone.IsInvalidTime(t)) t = t.AddMinutes(1);
        return TimeZoneInfo.ConvertTimeToUtc(t, zone);
    }
}

/// <summary>Raw log queries. Same filters as every other screen.</summary>
public sealed class RawLog
{
    /// <summary>At or below this many distinct values a column gets a checkbox list (10.9.2).</summary>
    public const int CheckboxListMax = 50;

    private readonly LogStore _store;
    public RawLog(LogStore store) => _store = store;

    /// <summary>One page of lines, sorted.</summary>
    public IReadOnlyList<RawRow> Rows(RawLogQuery q)
    {
        var (where, args) = new FilterSql(_store).Where(q.ScopeInRange);
        if (q.SortBy == RawColumn.Type) _store.EnsureUriTypes();
        if (q.SortBy == RawColumn.Threat) _store.EnsureThreat();
        if (q.SortBy is RawColumn.Cve or RawColumn.CveSeverity) _store.EnsureCves();
        var (sortExpr, sortJoin) = SortKey(q.SortBy);
        if (sortJoin is not null) where = FilterSql.InsertJoins(where, sortJoin);
        var dir = q.Descending ? "DESC" : "ASC";
        // Page through ids first, then fetch the text of just those lines.
        // Sorting by time walks the (site_id, ts) index backwards and stops
        // after one page, whatever the size of the database.
        using var cmd = _store.Cmd($"""
            SELECT {RowColumns} FROM (
                SELECT r.id AS rid, {sortExpr} AS sk {where}
                ORDER BY sk {dir}, r.id {dir} LIMIT @lim OFFSET @off
            ) g JOIN requests r ON r.id = g.rid {RowJoins}
            ORDER BY g.sk {dir}, g.rid {dir}
            """);
        FilterSql.Bind(cmd, args);
        cmd.Parameters.AddWithValue("@lim", Math.Max(0, q.Limit));
        cmd.Parameters.AddWithValue("@off", Math.Max(0, q.Offset));
        var list = new List<RawRow>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(ReadRow(r));
        return list;
    }

    /// <summary>
    /// The ids of the lines <see cref="Rows"/> would give for the same query
    /// (Offset and Limit included), in the same order: the first step of
    /// loading a big block (Load more, REQUIREMENTS 10.15). A sort that no
    /// index gives (by page, say) runs once for the whole block, and the
    /// lines' text is then read in parts with <see cref="RowsByIds"/>.
    /// </summary>
    public List<long> Ids(RawLogQuery q)
    {
        var (where, args) = new FilterSql(_store).Where(q.ScopeInRange);
        if (q.SortBy == RawColumn.Type) _store.EnsureUriTypes();
        if (q.SortBy == RawColumn.Threat) _store.EnsureThreat();
        if (q.SortBy is RawColumn.Cve or RawColumn.CveSeverity) _store.EnsureCves();
        var (sortExpr, sortJoin) = SortKey(q.SortBy);
        if (sortJoin is not null) where = FilterSql.InsertJoins(where, sortJoin);
        var dir = q.Descending ? "DESC" : "ASC";
        using var cmd = _store.Cmd($"SELECT r.id {where} ORDER BY {sortExpr} {dir}, r.id {dir} LIMIT @lim OFFSET @off");
        FilterSql.Bind(cmd, args);
        cmd.Parameters.AddWithValue("@lim", Math.Max(0, q.Limit));
        cmd.Parameters.AddWithValue("@off", Math.Max(0, q.Offset));
        var ids = new List<long>(Math.Clamp(q.Limit, 0, 1 << 16));
        using var r = cmd.ExecuteReader();
        while (r.Read()) ids.Add(r.GetInt64(0));
        return ids;
    }

    /// <summary>
    /// The lines with these ids, in the order given; an id no longer in the
    /// database is left out. With a <paramref name="pool"/>, text that many
    /// lines share (an agent, a page, an address) is read once and kept once.
    /// </summary>
    public List<RawRow> RowsByIds(IReadOnlyList<long> ids, RowPool? pool = null)
    {
        const int part = 2000;
        var found = new Dictionary<long, RawRow>(Math.Min(ids.Count, part));
        var list = new List<RawRow>(ids.Count);
        var sql = new StringBuilder();
        for (int i = 0; i < ids.Count; i += part)
        {
            int n = Math.Min(part, ids.Count - i);
            sql.Clear().Append("SELECT ").Append(RowColumns).Append(", ").Append(PoolColumns)
                .Append(" FROM requests r ").Append(RowJoins).Append(" WHERE r.id IN (");
            for (int k = 0; k < n; k++) sql.Append(k == 0 ? "" : ",").Append(ids[i + k]);
            sql.Append(')');
            found.Clear();
            using (var cmd = _store.Cmd(sql.ToString()))
            using (var r = cmd.ExecuteReader())
                while (r.Read())
                {
                    var row = ReadRow(r, pool);
                    found[row.Id] = row;
                }
            for (int k = 0; k < n; k++)
                if (found.TryGetValue(ids[i + k], out var row)) list.Add(row);
        }
        return list;
    }

    /// <summary>How many lines the query covers, within its time range (paging ignored).</summary>
    public long Count(RawLogQuery q) => Count(q.ScopeInRange);

    /// <summary>How many lines match (for the scroll bar / "N lines").</summary>
    public long Count(QueryScope scope)
    {
        var (where, args) = new FilterSql(_store).Where(scope.With(forRawLog: true));
        using var cmd = _store.Cmd($"SELECT COUNT(*) {where}");
        FilterSql.Bind(cmd, args);
        return (long)cmd.ExecuteScalar()!;
    }

    public RawDetail? Detail(long requestId)
    {
        RawRow row;
        string folder, name, format;
        string? storedFields, extra;
        long offset, lineNo;
        int length;
        using (var cmd = _store.Cmd($"""
            SELECT {RowColumns}, s.path, f.name, s.format, f.fields, r.offset, r.length, r.line_no, r.extra
            FROM requests r {RowJoins}
            JOIN files f ON f.id = r.file_id JOIN sources s ON s.id = f.source_id
            WHERE r.id = @id
            """, ("@id", requestId)))
        using (var r = cmd.ExecuteReader())
        {
            if (!r.Read()) return null;
            row = ReadRow(r);
            int c = RowColumnCount;
            folder = r.GetString(c);
            name = r.GetString(c + 1);
            format = r.GetString(c + 2);
            storedFields = r.IsDBNull(c + 3) ? null : r.GetString(c + 3);
            offset = r.GetInt64(c + 4);
            length = r.GetInt32(c + 5);
            lineNo = r.GetInt64(c + 6);
            extra = r.IsDBNull(c + 7) ? null : r.GetString(c + 7);
        }
        var path = Path.Combine(folder, name);

        // The line as it is on disk now, split by the #Fields line in force
        // where it sits. If the file is gone or no longer holds the same
        // line there, the fields come from what was stored at import.
        if (format == "iis-w3c" && ReadOriginal(path, offset, length) is { } original
            && Split(original.Line, original.Header, row) is { } fields)
            return new RawDetail(row, fields, original.Line, path, lineNo) { Cves = CvesOf(row) };
        return new RawDetail(row, FromStored(row, storedFields, extra), null, path, lineNo) { Cves = CvesOf(row) };
    }

    private IReadOnlyList<Signatures.CveSignature> CvesOf(RawRow row) =>
        row.Cve.Length == 0 ? Array.Empty<Signatures.CveSignature>() : _store.Cves.Match(row.Method, row.Page, row.Query);

    /// <summary>
    /// The column's distinct values with counts, most common first, at most
    /// CheckboxListMax + 1 (one extra tells the caller "too many: use search").
    /// The column's own filters are ignored so unticked values still show.
    /// </summary>
    public IReadOnlyList<ValueCount> DistinctValues(QueryScope scope, RawColumn column) =>
        Values(scope, column, CheckboxListMax + 1);

    /// <summary>Values of one column containing <paramref name="text"/> (case-insensitive), with counts.</summary>
    public IReadOnlyList<ValueCount> Search(QueryScope scope, RawColumn column, string text, int limit = 200)
    {
        // Matched in C# rather than with LIKE, which only folds ASCII case.
        // The values are grouped by id first, so this is over the distinct
        // values in scope, not over every line.
        return Matching(AllValues(scope, column), text, limit);
    }

    /// <summary>Every distinct value of the column with its count, most common first.</summary>
    internal IReadOnlyList<ValueCount> AllValues(QueryScope scope, RawColumn column) => Values(scope, column, null);

    internal static IReadOnlyList<ValueCount> Matching(IReadOnlyList<ValueCount> all, string text, int limit) =>
        all.Where(v => v.Value.Contains(text, StringComparison.OrdinalIgnoreCase)).Take(Math.Max(0, limit)).ToList();

    /// <summary>
    /// Names of the fields the site's logs have beyond the standard set
    /// (10.2), e.g. "cs-version" or "x-forwarded-for", in the order the
    /// #Fields lines give them. Each can be shown as a column from
    /// RawRow.Extra. Read from each file's latest #Fields line, so a field
    /// a file stopped logging part-way through is not listed (its values
    /// are still in Extra and Detail).
    /// </summary>
    public IReadOnlyList<string> ExtraFields(long siteId) => ExtraFields(new[] { siteId });

    /// <summary>The same for several sites shown together (16.3): any of their fields.</summary>
    public IReadOnlyList<string> ExtraFields(IReadOnlyList<long> siteIds)
    {
        var names = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var (sites, siteArgs) = FilterSql.SitesIn(siteIds, "s.site_id", "@s");
        using var cmd = _store.Cmd($"""
            SELECT f.fields FROM files f JOIN sources s ON s.id = f.source_id
            WHERE {sites} AND f.fields IS NOT NULL ORDER BY f.id
            """, siteArgs);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            foreach (var n in r.GetString(0).Split(' ', StringSplitOptions.RemoveEmptyEntries))
                if (!IisW3cReader.KnownFields.Contains(n) && seen.Add(n)) names.Add(n);
        return names;
    }

    // ---------- every row, for export ----------

    /// <summary>
    /// Every line in the query's scope and sort, ignoring Offset and Limit,
    /// read as the caller goes. Time order (the default) on one site streams
    /// straight off the (site_id, ts) index. Any other order, and several
    /// sites together (their lines are merged by time), first collects the
    /// sorted ids (8 bytes a line: about 10 MB for 1.3 M lines), then reads
    /// the rows in chunks. Nothing else may use the store until the
    /// enumeration ends, as with any open reader.
    /// </summary>
    internal IEnumerable<RawRow> AllRows(RawLogQuery q, CancellationToken ct = default)
    {
        var (where, args) = new FilterSql(_store).Where(q.ScopeInRange);
        var dir = q.Descending ? "DESC" : "ASC";
        if (q.SortBy == RawColumn.Time && q.ScopeInRange.Sites.Count == 1)
        {
            using var cmd = _store.Cmd($"""
                SELECT {RowColumns} {FilterSql.InsertJoins(where, RowJoins)}
                ORDER BY r.ts {dir}, r.id {dir}
                """);
            FilterSql.Bind(cmd, args);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                ct.ThrowIfCancellationRequested();
                yield return ReadRow(r);
            }
            yield break;
        }

        var ids = new List<long>();
        if (q.SortBy == RawColumn.Type) _store.EnsureUriTypes();
        if (q.SortBy == RawColumn.Threat) _store.EnsureThreat();
        if (q.SortBy is RawColumn.Cve or RawColumn.CveSeverity) _store.EnsureCves();
        var (sortExpr, sortJoin) = ExportSortKey(q.SortBy);
        if (sortJoin is not null) where = FilterSql.InsertJoins(where, sortJoin);
        using (var cmd = _store.Cmd($"SELECT r.id {where} ORDER BY {sortExpr} {dir}, r.id {dir}"))
        {
            FilterSql.Bind(cmd, args);
            using var r = cmd.ExecuteReader();
            while (r.Read()) ids.Add(r.GetInt64(0));
        }
        const int chunk = 2000;
        var rows = new Dictionary<long, RawRow>(chunk);
        for (int i = 0; i < ids.Count; i += chunk)
        {
            ct.ThrowIfCancellationRequested();
            var part = ids.GetRange(i, Math.Min(chunk, ids.Count - i));
            rows.Clear();
            using (var cmd = _store.Cmd($"SELECT {RowColumns} FROM requests r {RowJoins} WHERE r.id IN ({string.Join(',', part)})"))
            using (var r = cmd.ExecuteReader())
                while (r.Read())
                {
                    var row = ReadRow(r);
                    rows[row.Id] = row;
                }
            foreach (var id in part)
                if (rows.TryGetValue(id, out var row)) yield return row;
        }
    }

    // Like SortKey, but text held in the dictionary tables is replaced by
    // its rank in that table, worked out in C#, so SQLite sorts 1.3 M small
    // integers rather than 1.3 M copies of user agents (and, with temp
    // storage in memory, holds them all in RAM to do it).
    private (string Expr, string? Join) ExportSortKey(RawColumn c)
    {
        (string Table, string Text, string Ref)? dict = c switch
        {
            RawColumn.Ip => ("ips", "text", "r.ip_id"),
            RawColumn.Page => ("uris", "text", "r.uri_id"),
            RawColumn.Type => ("uris", "type", "r.uri_id"),
            RawColumn.Query => ("queries", "text", "r.query_id"),
            RawColumn.Referrer => ("referers", "text", "r.referer_id"),
            RawColumn.Agent => ("agents", "text", "r.agent_id"),
            RawColumn.Browser => ("agents", "browser", "r.agent_id"),
            RawColumn.BrowserVersion => ("agents", "browser_version", "r.agent_id"),
            RawColumn.Os => ("agents", "os", "r.agent_id"),
            RawColumn.Device => ("agents", "device", "r.agent_id"),
            _ => null,
        };
        if (dict is not { } d) return SortKey(c);

        // Addresses rank by value (ips.sort_key), everything else by text.
        var ranked = new List<(long Id, bool SameAsLast)>();
        if (c == RawColumn.Ip)
        {
            var keys = new List<(long Id, byte[] Key)>();
            using (var cmd = _store.Cmd("SELECT id, sort_key FROM ips"))
            using (var r = cmd.ExecuteReader())
                while (r.Read()) keys.Add((r.GetInt64(0), r.IsDBNull(1) ? [] : (byte[])r.GetValue(1)));
            keys.Sort((a, b) => IpRange.CompareKeys(a.Key, b.Key));
            for (int i = 0; i < keys.Count; i++)
                ranked.Add((keys[i].Id, i > 0 && IpRange.CompareKeys(keys[i].Key, keys[i - 1].Key) == 0));
        }
        else
        {
            var values = new List<(long Id, string Key)>();
            using (var cmd = _store.Cmd($"SELECT id, {d.Text} FROM {d.Table}"))
            using (var r = cmd.ExecuteReader())
                while (r.Read()) values.Add((r.GetInt64(0), r.IsDBNull(1) ? "" : NoCase(r.GetString(1))));
            values.Sort((a, b) => string.CompareOrdinal(a.Key, b.Key));
            for (int i = 0; i < values.Count; i++)
                ranked.Add((values[i].Id, i > 0 && values[i].Key == values[i - 1].Key));
        }

        _store.Exec("CREATE TEMP TABLE IF NOT EXISTS sort_rank(id INTEGER PRIMARY KEY, rk INTEGER NOT NULL)");
        _store.Exec("DELETE FROM sort_rank");
        using (var tx = _store.Connection.BeginTransaction())
        using (var ins = _store.Cmd("INSERT INTO sort_rank(id, rk) VALUES (@id, @rk)", tx, ("@id", 0L), ("@rk", 0L)))
        {
            ins.Prepare();
            long rank = 0;
            foreach (var (id, same) in ranked)
            {
                // Equal keys, equal rank, so ties fall back to the id.
                if (!same) rank++;
                ins.Parameters["@id"].Value = id;
                ins.Parameters["@rk"].Value = rank;
                ins.ExecuteNonQuery();
            }
            tx.Commit();
        }
        // A line with no query or referrer sorts first going up, as NULL does.
        return ("COALESCE(srk.rk, 0)", $"LEFT JOIN temp.sort_rank srk ON srk.id = {d.Ref}");
    }

    // SQLite's NOCASE: ASCII letters folded, everything else as is.
    private static string NoCase(string s)
    {
        var chars = s.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
            if (chars[i] is >= 'A' and <= 'Z') chars[i] = (char)(chars[i] + 32);
        return new string(chars);
    }

    // ---------- rows ----------

    private const string RowColumns = """
        r.id, r.ts, i.text, r.method, u.text, q.text, r.status, r.substatus, r.win32, r.time_taken, rf.text,
        a.text, a.browser, a.browser_version, a.os, a.device,
        COALESCE(v.override_label, v.label), v.override_label IS NOT NULL, v.reason, v.id,
        r.server_ip, r.port, r.username, r.host, r.bytes_sent, r.bytes_received, r.extra, u.type,
        u.threat, q.threat, ct.cves, ct.severity, sn.name, i.country
        """;
    private const int RowColumnCount = 34;
    // After RowColumns, for a RowPool: what the shared text is kept by.
    private const string PoolColumns = "r.ip_id, r.uri_id, r.agent_id, r.query_id, r.referer_id";

    private const string RowJoins = "JOIN visitors v ON v.id = r.visitor_id " + RowJoinsBesidesVisitor;

    private const string RowJoinsBesidesVisitor = """
        JOIN ips i ON i.id = r.ip_id JOIN uris u ON u.id = r.uri_id
        JOIN agents a ON a.id = r.agent_id LEFT JOIN queries q ON q.id = r.query_id
        LEFT JOIN referers rf ON rf.id = r.referer_id
        LEFT JOIN cve_targets ct ON ct.uri_id = r.uri_id AND ct.query_id = COALESCE(r.query_id, 0) AND ct.method = r.method
        JOIN sites sn ON sn.id = r.site_id
        """;

    private static RawRow ReadRow(Microsoft.Data.Sqlite.SqliteDataReader r) => ReadRow(r, null);

    // With a pool, the query also selected PoolColumns (from column 34).
    private static RawRow ReadRow(Microsoft.Data.Sqlite.SqliteDataReader r, RowPool? pool)
    {
        string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
        int? I(int i) => r.IsDBNull(i) ? null : r.GetInt32(i);
        long? L(int i) => r.IsDBNull(i) ? null : r.GetInt64(i);
        string? P(string? s) => s is null || pool is null ? s : pool.Text(s);
        // The text that comes from the dictionary tables, read once per id
        // with a pool (each read makes a new string).
        (string Text, string? Country) ip;
        (string Text, string? Type, string? Threat) uri;
        (string Text, string Browser, string Version, string Os, string Device) agent;
        (string? Text, string? Threat) query = (null, null);
        string? referrer = null, reason;
        if (pool is null)
        {
            ip = (r.GetString(2), S(33));
            uri = (r.GetString(4), S(27), S(28));
            agent = (r.GetString(11), r.GetString(12), r.GetString(13), r.GetString(14), r.GetString(15));
            query = (S(5), S(29));
            referrer = S(10);
            reason = S(18);
        }
        else
        {
            long ipId = r.GetInt64(34), uriId = r.GetInt64(35), agentId = r.GetInt64(36), visitorId = r.GetInt64(19);
            if (!pool.Ips.TryGetValue(ipId, out ip)) pool.Ips[ipId] = ip = (r.GetString(2), P(S(33)));
            if (!pool.Uris.TryGetValue(uriId, out uri)) pool.Uris[uriId] = uri = (r.GetString(4), P(S(27)), P(S(28)));
            if (!pool.Agents.TryGetValue(agentId, out agent))
                pool.Agents[agentId] = agent = (r.GetString(11), P(r.GetString(12))!, P(r.GetString(13))!, P(r.GetString(14))!, P(r.GetString(15))!);
            if (L(37) is { } queryId && !pool.Queries.TryGetValue(queryId, out query)) pool.Queries[queryId] = query = (S(5), P(S(29)));
            if (L(38) is { } refId && !pool.Referrers.TryGetValue(refId, out referrer)) pool.Referrers[refId] = referrer = S(10);
            if (!pool.Reasons.TryGetValue(visitorId, out reason)) pool.Reasons[visitorId] = reason = P(S(18));
        }
        return new RawRow(
            r.GetInt64(0), DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(1)).UtcDateTime, ip.Text,
            P(r.GetString(3))!, uri.Text, query.Text, r.GetInt32(6), I(7), I(8), I(9), referrer,
            agent.Text, agent.Browser, agent.Version, agent.Os, agent.Device,
            (VisitorLabel)r.GetInt32(16), r.GetInt64(17) == 1, reason ?? "", r.GetInt64(19),
            P(S(20)), I(21), P(S(22)), P(S(23)), L(24), L(25))
        {
            Extra = pool is null ? ExtraOf(S(26)) : pool.Extra(S(26)),
            Type = uri.Type ?? UriTypes.Of(uri.Text),
            // The path's threat, or the query's if the path is clean ('').
            Threat = uri.Threat is { Length: > 0 } pt ? pt : (query.Threat ?? ""),
            Cve = P(S(30)) ?? "",
            CveSeverity = P(S(31)) ?? "",
            Site = P(r.GetString(32))!,
            Country = ip.Country ?? "",
        };
    }

    /// <summary>The fields outside the standard set, from their stored JSON (for RowPool).</summary>
    internal static IReadOnlyDictionary<string, string>? ExtraFrom(string? json) => ExtraOf(json);

    private static IReadOnlyDictionary<string, string>? ExtraOf(string? json) =>
        json is null ? null : System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, string>>(json);

    // The sort key and the join it needs. Text sorts ignore case, so "about"
    // and "About" sit together.
    private static (string Expr, string? Join) SortKey(RawColumn c) => c switch
    {
        RawColumn.Time => ("r.ts", null),
        // Addresses by value (IPv4 then IPv6), not as text: see IpRange.SortKey.
        RawColumn.Ip => ("si.sort_key", "JOIN ips si ON si.id = r.ip_id"),
        RawColumn.Method => ("r.method COLLATE NOCASE", null),
        RawColumn.Page => ("su.text COLLATE NOCASE", "JOIN uris su ON su.id = r.uri_id"),
        RawColumn.Query => ("sq.text COLLATE NOCASE", "LEFT JOIN queries sq ON sq.id = r.query_id"),
        RawColumn.Status => ("r.status", null),
        RawColumn.SubStatus => ("r.substatus", null),
        RawColumn.Win32Status => ("r.win32", null),
        RawColumn.TimeTaken => ("r.time_taken", null),
        RawColumn.Referrer => ("srf.text COLLATE NOCASE", "LEFT JOIN referers srf ON srf.id = r.referer_id"),
        RawColumn.Agent => ("sa.text COLLATE NOCASE", "JOIN agents sa ON sa.id = r.agent_id"),
        RawColumn.Browser => ("sa.browser COLLATE NOCASE", "JOIN agents sa ON sa.id = r.agent_id"),
        RawColumn.BrowserVersion => ("sa.browser_version COLLATE NOCASE", "JOIN agents sa ON sa.id = r.agent_id"),
        RawColumn.Os => ("sa.os COLLATE NOCASE", "JOIN agents sa ON sa.id = r.agent_id"),
        RawColumn.Device => ("sa.device COLLATE NOCASE", "JOIN agents sa ON sa.id = r.agent_id"),
        RawColumn.Label => ("r.label", null),
        RawColumn.ServerIp => ("ip_key(r.server_ip)", null), // a few distinct values; worked out per line
        RawColumn.Port => ("r.port", null),
        RawColumn.UserName => ("r.username COLLATE NOCASE", null),
        RawColumn.Host => ("r.host COLLATE NOCASE", null),
        RawColumn.BytesSent => ("r.bytes_sent", null),
        RawColumn.BytesReceived => ("r.bytes_received", null),
        RawColumn.Type => ("su.type", "JOIN uris su ON su.id = r.uri_id"),
        // The effective threat (path's, else query's): needs both tables.
        RawColumn.Threat => ("COALESCE(NULLIF(tu.threat, ''), NULLIF(tq.threat, ''), '')",
            "JOIN uris tu ON tu.id = r.uri_id LEFT JOIN queries tq ON tq.id = r.query_id"),
        RawColumn.Cve => (FilterSql.CveExprSql("cves"), null),
        // By how bad, not by name; lines without a CVE are the least.
        RawColumn.CveSeverity => ($"CASE {FilterSql.CveExprSql("severity")} WHEN '' THEN -1 "
            + string.Concat(Signatures.CveMatcher.Severities.Select((s, i) => $"WHEN '{s}' THEN {Signatures.CveMatcher.Severities.Count - i} "))
            + "ELSE 0 END", null),
        RawColumn.Site => ("ssn.name COLLATE NOCASE", "JOIN sites ssn ON ssn.id = r.site_id"),
        RawColumn.Country => ("COALESCE(sc.country, '')", "JOIN ips sc ON sc.id = r.ip_id"),
        _ => throw new ArgumentOutOfRangeException(nameof(c)),
    };

    // ---------- distinct values ----------

    // How to list a column's values: group the lines by a cheap key (an id
    // or a number), then turn each key into its text. Grouping by id first
    // keeps the expensive text joins to one per distinct value.
    private static (string Key, string Value, string? Join) ValueKey(RawColumn c) => c switch
    {
        RawColumn.Time => ("r.ts", "strftime('%Y-%m-%d %H:%M:%S', g.k, 'unixepoch')", null),
        RawColumn.Ip => ("r.ip_id", "x.text", "JOIN ips x ON x.id = g.k"),
        RawColumn.Method => ("r.method", "g.k", null),
        RawColumn.Page => ("r.uri_id", "x.text", "JOIN uris x ON x.id = g.k"),
        RawColumn.Query => ("r.query_id", "x.text", "LEFT JOIN queries x ON x.id = g.k"),
        RawColumn.Status => ("r.status", "g.k", null),
        RawColumn.SubStatus => ("r.substatus", "g.k", null),
        RawColumn.Win32Status => ("r.win32", "g.k", null),
        RawColumn.TimeTaken => ("r.time_taken", "g.k", null),
        RawColumn.Referrer => ("r.referer_id", "x.text", "LEFT JOIN referers x ON x.id = g.k"),
        RawColumn.Agent => ("r.agent_id", "x.text", "JOIN agents x ON x.id = g.k"),
        RawColumn.Browser => ("r.agent_id", "x.browser", "JOIN agents x ON x.id = g.k"),
        RawColumn.BrowserVersion => ("r.agent_id", "x.browser_version", "JOIN agents x ON x.id = g.k"),
        RawColumn.Os => ("r.agent_id", "x.os", "JOIN agents x ON x.id = g.k"),
        RawColumn.Device => ("r.agent_id", "x.device", "JOIN agents x ON x.id = g.k"),
        RawColumn.Label => ("r.label", "g.k", null),
        RawColumn.ServerIp => ("r.server_ip", "g.k", null),
        RawColumn.Port => ("r.port", "g.k", null),
        RawColumn.UserName => ("r.username", "g.k", null),
        RawColumn.Host => ("r.host", "g.k", null),
        RawColumn.BytesSent => ("r.bytes_sent", "g.k", null),
        RawColumn.BytesReceived => ("r.bytes_received", "g.k", null),
        // Grouped by path first, so the type is looked up once per path.
        RawColumn.Type => ("r.uri_id", "x.type", "JOIN uris x ON x.id = g.k"),
        // Grouped by the effective threat itself (the joins are added to the
        // inner query by Values); there are only a handful of distinct values.
        RawColumn.Threat => ("COALESCE(NULLIF(tu.threat, ''), NULLIF(tq.threat, ''), '')", "g.k", null),
        RawColumn.Cve => (FilterSql.CveExprSql("cves"), "g.k", null),
        RawColumn.CveSeverity => (FilterSql.CveExprSql("severity"), "g.k", null),
        RawColumn.Site => ("r.site_id", "x.name", "JOIN sites x ON x.id = g.k"),
        // Grouped by address first, so the country is read once per address.
        RawColumn.Country => ("r.ip_id", "COALESCE(x.country, '')", "JOIN ips x ON x.id = g.k"),
        _ => throw new ArgumentOutOfRangeException(nameof(c)),
    };

    private List<ValueCount> Values(QueryScope scope, RawColumn column, int? limit)
    {
        // Ignore this column's own filters, so values the user has unticked
        // are still listed and can be ticked again.
        var field = FilterFieldFor(column);
        var filters = field is null ? scope.Filters : scope.Filters.Where(f => f.Field != field).ToList();
        var (where, args) = new FilterSql(_store).Where(scope.With(forRawLog: true, filters: filters));
        if (column == RawColumn.Type) _store.EnsureUriTypes();
        if (column == RawColumn.Threat) _store.EnsureThreat();
        if (column is RawColumn.Cve or RawColumn.CveSeverity) _store.EnsureCves();
        var (key, value, join) = ValueKey(column);
        // The threat key reads both dictionary tables, so join them into the
        // inner grouping query (grouped by the resolved threat, not an id).
        if (column == RawColumn.Threat)
            where = FilterSql.InsertJoins(where,
                "JOIN uris tu ON tu.id = r.uri_id LEFT JOIN queries tq ON tq.id = r.query_id");
        using var cmd = _store.Cmd($"""
            SELECT {value} AS val, SUM(g.n) AS n FROM (
                SELECT {key} AS k, COUNT(*) AS n {where} GROUP BY k
            ) g {join ?? ""}
            GROUP BY val ORDER BY n DESC, val {(limit is null ? "" : $"LIMIT {limit}")}
            """);
        FilterSql.Bind(cmd, args);
        var list = new List<ValueCount>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            // A missing value (no query, no referrer) is listed as empty
            // text; a filter on "" matches it (see FilterSql).
            string text = r.IsDBNull(0) ? "" : column == RawColumn.Label
                ? VisitorLabels.Display((VisitorLabel)r.GetInt32(0))
                : Convert.ToString(r.GetValue(0), System.Globalization.CultureInfo.InvariantCulture) ?? "";
            list.Add(new ValueCount(text, r.GetInt64(1)));
        }
        return list;
    }

    // ---------- the original line ----------

    /// <summary>
    /// The line at <paramref name="offset"/> and the #Fields line in force
    /// there (null if the file has none). Null if the file is gone or the
    /// bytes there are no longer a whole line.
    /// </summary>
    private (string Line, string? Header)? ReadOriginal(string path, long offset, int length)
    {
        try
        {
            if (!File.Exists(path)) return null;
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length < offset + length) return null;

            // The line must start a line and end where it ended at import.
            if (offset > 0)
            {
                var before = new byte[Math.Min(offset, 3)];
                fs.Seek(offset - before.Length, SeekOrigin.Begin);
                fs.ReadExactly(before);
                bool afterBom = offset == 3 && before is [0xEF, 0xBB, 0xBF];
                if (before[^1] != (byte)'\n' && !afterBom) return null;
            }
            var bytes = new byte[length];
            fs.Seek(offset, SeekOrigin.Begin);
            fs.ReadExactly(bytes);
            int after = fs.ReadByte();
            if (after is not ('\r' or '\n') || Array.IndexOf(bytes, (byte)'\n') >= 0) return null;
            var line = Encoding.UTF8.GetString(bytes);

            var headers = Headers(path, fs);
            string? header = null;
            foreach (var (start, text) in headers)
            {
                if (start >= offset) break;
                header = text;
            }
            return (line, header);
        }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }

    // Where each #Fields line of a file is, found once per file and then
    // only for bytes added since, so expanding line after line doesn't read
    // the file from the top each time. Not shared between threads, like
    // the LogStore this class reads.
    private sealed class HeaderScan
    {
        public long ScannedTo;
        public readonly List<(long Start, string Text)> Fields = new();
    }

    private readonly Dictionary<string, HeaderScan> _headerScans = new(StringComparer.OrdinalIgnoreCase);

    private List<(long Start, string Text)> Headers(string path, FileStream fs)
    {
        if (!_headerScans.TryGetValue(path, out var scan) || fs.Length < scan.ScannedTo)
        {
            if (_headerScans.Count >= 64) _headerScans.Clear();
            _headerScans[path] = scan = new HeaderScan();
        }
        if (scan.ScannedTo == fs.Length) return scan.Fields;

        // Only lines starting with '#' are decoded; IIS writes a header when
        // it starts a file or restarts, so there are a handful per file.
        var starts = new List<long>();
        var buf = new byte[1 << 16];
        long pos = scan.ScannedTo;
        bool lineStart = true; // ScannedTo is always the start of a line
        fs.Seek(pos, SeekOrigin.Begin);
        long lastLineStart = pos;
        int n;
        while ((n = fs.Read(buf, 0, buf.Length)) > 0)
        {
            for (int i = 0; i < n; i++)
            {
                if (lineStart && buf[i] == (byte)'#') starts.Add(pos + i);
                // A byte-order mark doesn't end the line start.
                lineStart = buf[i] == (byte)'\n' || (lineStart && pos + i < 3 && buf[i] is 0xEF or 0xBB or 0xBF);
                if (buf[i] == (byte)'\n') lastLineStart = pos + i + 1;
            }
            pos += n;
        }
        foreach (var s in starts)
        {
            if (s >= lastLineStart) break; // still being written: next time
            var text = ReadLineAt(fs, s);
            if (text.StartsWith("#Fields:", StringComparison.Ordinal)) scan.Fields.Add((s, text));
        }
        scan.ScannedTo = lastLineStart;
        return scan.Fields;
    }

    private static string ReadLineAt(FileStream fs, long start)
    {
        fs.Seek(start, SeekOrigin.Begin);
        var ms = new MemoryStream();
        int b;
        while ((b = fs.ReadByte()) >= 0 && b != '\n' && ms.Length < 1 << 16) ms.WriteByte((byte)b);
        var text = Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
        return text.TrimEnd('\r');
    }

    /// <summary>
    /// The line's fields by name, or null if it doesn't look like the line
    /// that was imported (wrong field count, time or address).
    /// </summary>
    private static List<KeyValuePair<string, string>>? Split(string line, string? header, RawRow row)
    {
        var names = IisW3cReader.ParseFieldsLine(header ?? IisW3cReader.DefaultFields);
        var parts = line.Split(' ');
        if (parts.Length != names.Count) return null;
        var fields = new List<KeyValuePair<string, string>>(names.Count);
        for (int i = 0; i < names.Count; i++) fields.Add(new(names[i], parts[i]));

        string? Get(string n) => fields.FirstOrDefault(f => f.Key.Equals(n, StringComparison.OrdinalIgnoreCase)).Value;
        if (Get("date") is { } d && Get("time") is { } t && d + " " + t != row.TimestampUtc.ToString(
                "yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture))
            return null;
        if (Get("c-ip") is { } ip && ip != row.Ip) return null;
        return fields;
    }

    /// <summary>The fields rebuilt from the database, written as IIS writes them.</summary>
    private static List<KeyValuePair<string, string>> FromStored(RawRow row, string? storedFields, string? extraJson)
    {
        var names = string.IsNullOrWhiteSpace(storedFields)
            ? IisW3cReader.ParseFieldsLine(IisW3cReader.DefaultFields)
            : storedFields.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
        var extra = extraJson is null ? null
            : System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, string>>(extraJson);
        var inv = System.Globalization.CultureInfo.InvariantCulture;
        string Dash(string? s) => string.IsNullOrEmpty(s) ? "-" : s;
        string Num(long? n) => n is null ? "-" : n.Value.ToString(inv);
        return names.Select(n => new KeyValuePair<string, string>(n, n.ToLowerInvariant() switch
        {
            "date" => row.TimestampUtc.ToString("yyyy-MM-dd", inv),
            "time" => row.TimestampUtc.ToString("HH:mm:ss", inv),
            "s-ip" => Dash(row.ServerIp),
            "cs-method" => Dash(row.Method),
            "cs-uri-stem" => Dash(row.Page),
            "cs-uri-query" => Dash(row.Query),
            "s-port" => Num(row.Port),
            "cs-username" => Dash(row.UserName),
            "c-ip" => Dash(row.Ip),
            // IIS writes the spaces in an agent as '+'.
            "cs(user-agent)" => Dash(row.Agent.Replace(' ', '+')),
            "cs(referer)" => Dash(row.Referrer),
            "sc-status" => Num(row.Status),
            "sc-substatus" => Num(row.SubStatus),
            "sc-win32-status" => Num(row.Win32Status),
            "time-taken" => Num(row.TimeTakenMs),
            "cs-host" => Dash(row.Host),
            "sc-bytes" => Num(row.BytesSent),
            "cs-bytes" => Num(row.BytesReceived),
            _ => extra?.GetValueOrDefault(n) ?? "-",
        })).ToList();
    }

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
        RawColumn.Type => FilterField.Type,
        RawColumn.Threat => FilterField.Threat,
        RawColumn.Cve => FilterField.Cve,
        RawColumn.CveSeverity => FilterField.CveSeverity,
        RawColumn.Country => FilterField.Country,
        _ => null,
    };
}
