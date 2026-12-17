using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Parsing;

namespace NetLogEyes.Core.Storage;

public sealed record SiteInfo(long Id, string Name, IReadOnlyList<string> OwnHosts);
public sealed record SourceInfo(long Id, long SiteId, string Path, string Format, int Files, long Lines)
{
    /// <summary>Import new lines automatically while the app is open (5.8.1).</summary>
    public bool AutoImport { get; init; }

    /// <summary>How the last import of this source went; null = never imported (5.8.6).</summary>
    public ImportStatus? LastImport { get; init; }
}

/// <summary>The outcome of a source's last import (REQUIREMENTS 5.8.6).</summary>
/// <param name="Utc">When it started.</param>
/// <param name="NewLines">Lines it stored (0 if it failed).</param>
/// <param name="Error">Why it failed or was incomplete (folder missing, a
/// file locked, an exception), or null if all went well.</param>
public sealed record ImportStatus(DateTime Utc, long NewLines, string? Error);

public sealed record ImportProgress(string File, int FileIndex, int FileCount, long NewLines);
public sealed record ImportResult(int FilesRead, int FilesSkipped, long NewLines, long SkippedLines,
    int VisitorsUpdated, IReadOnlyList<string> Warnings, TimeSpan Elapsed)
{
    /// <summary>What kept the import from being complete (folder missing,
    /// files locked), or null; the same text goes in ImportStatus.Error.</summary>
    public string? Problem { get; init; }
}

/// <summary>
/// The local database of imported requests. One file, SQLite.
/// Not thread-safe: use one instance per thread.
/// </summary>
public sealed partial class LogStore : IDisposable
{
    private readonly SqliteConnection _db;
    public static readonly IReadOnlyList<ILogReader> Readers = new ILogReader[] { new IisW3cReader() };

    public string Path { get; }

    public LogStore(string path)
    {
        Path = path;
        var dir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        _db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        _db.Open();
        Exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-65536;");
        // ip_key(text): IpRange.SortKey, for sorting address columns that
        // have no stored key (server_ip). NULL stays NULL, so it sorts first.
        _db.CreateFunction<string?, byte[]?>("ip_key", s => s is null ? null : IpRange.SortKey(s), isDeterministic: true);
        Exec(Schema.Create);
        Exec($"INSERT OR IGNORE INTO meta(key, value) VALUES ('schema', '{Schema.Version}');");
        // A new (or empty) database gets the attack index now, at no cost;
        // one with lines gets it from EnsureAttackIndex, which takes a while.
        if (!AnyLines) Exec(Schema.AttackIndex);
        Migrate();
    }

    private LogStore(SqliteConnection open, string path)
    {
        Path = path;
        _db = open;
    }

    /// <summary>
    /// A second, read-only connection to a database a LogStore already has
    /// open (that one makes and upgrades the tables). It can keep temporary
    /// tables; anything that would change the database throws.
    /// </summary>
    internal static LogStore OpenReadOnly(string path)
    {
        var db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path, Pooling = false, Mode = SqliteOpenMode.ReadOnly,
        }.ToString());
        try
        {
            db.Open();
            var store = new LogStore(db, path);
            store.Exec("PRAGMA temp_store=MEMORY; PRAGMA cache_size=-65536;");
            db.CreateFunction<string?, byte[]?>("ip_key", s => s is null ? null : IpRange.SortKey(s), isDeterministic: true);
            return store;
        }
        catch
        {
            db.Dispose();
            throw;
        }
    }

    /// <summary>A number that changes when another connection has changed the database.</summary>
    internal long DataVersion
    {
        get
        {
            using var cmd = Cmd("PRAGMA data_version");
            return (long)cmd.ExecuteScalar()!;
        }
    }

    /// <summary>The schema version this database is at (meta "schema").</summary>
    internal int SchemaVersion
    {
        get
        {
            using var cmd = Cmd("SELECT value FROM meta WHERE key = 'schema'");
            return int.TryParse(cmd.ExecuteScalar() as string, out var v) ? v : 0;
        }
    }

    // Brings a database made by an older version up to Schema.Version.
    // CREATE TABLE IF NOT EXISTS leaves old tables as they were, so each
    // step adds what its version added. Each step is quick: it touches
    // dictionary tables, not requests.
    private void Migrate()
    {
        bool hasKey = Columns("ips").Contains("sort_key");
        bool hasLabel = Columns("requests").Contains("label");
        bool hasExit = Columns("visits").Contains("exit_uri_id");
        bool hasType = Columns("uris").Contains("type");
        bool hasUriThreat = Columns("uris").Contains("threat");
        bool hasQueryThreat = Columns("queries").Contains("threat");
        bool hasCountry = Columns("ips").Contains("country");
        if (SchemaVersion >= Schema.Version && hasKey && hasLabel && hasExit && hasType
            && hasUriThreat && hasQueryThreat && hasCountry)
        {
            EnsureCountryIndex();
            EnsureUriTypes();
            EnsureThreat();
            EnsureCves();
            return;
        }
        using var tx = _db.BeginTransaction();
        if (!hasKey) Exec("ALTER TABLE ips ADD COLUMN sort_key BLOB", tx);
        FillIpSortKeys(tx);
        // Version 3. Adding a column with a constant default doesn't rewrite
        // the table, so this is instant even on millions of lines. The values
        // come from the Recheck that RulesVersion 3 asks for (with the app's
        // "Updating..." banner); until then every line counts as Unsure.
        // Filling a column added this way makes every row grow, which splits
        // pages all over the table: slow to fill and slower to read after.
        // So Recheck builds both tables again instead (RebuildTables).
        if (!hasLabel) Exec("ALTER TABLE requests ADD COLUMN label INTEGER NOT NULL DEFAULT 1", tx);
        if (!hasExit) Exec("ALTER TABLE visits ADD COLUMN exit_uri_id INTEGER", tx);
        // Version 4: the dictionary of paths only, filled just below.
        if (!hasType) Exec("ALTER TABLE uris ADD COLUMN type TEXT", tx);
        // Version 5: the threat signal on the path and query dictionaries,
        // filled by EnsureThreat below. NULL means not worked out yet.
        if (!hasUriThreat) Exec("ALTER TABLE uris ADD COLUMN threat TEXT", tx);
        if (!hasQueryThreat) Exec("ALTER TABLE queries ADD COLUMN threat TEXT", tx);
        // Version 7: the address's country, NULL until worked out
        // (FillCountries, with a country file).
        if (!hasCountry) Exec("ALTER TABLE ips ADD COLUMN country TEXT", tx);
        if (!hasLabel || !hasExit)
            Exec($"INSERT OR REPLACE INTO meta(key, value) VALUES ('{RebuildKey}', '1')", tx);
        Exec("INSERT OR REPLACE INTO meta(key, value) VALUES ('schema', @v)", tx, ("@v", Schema.Version.ToString()));
        tx.Commit();
        EnsureCountryIndex();
        EnsureUriTypes();
        EnsureThreat();
        EnsureCves();
    }

    // The Type column (UriTypes) is worked out per distinct path, not per
    // line: a site with 1.3 M lines has a few tens of thousands of paths.
    // Paths added by an import get theirs as they are added (Dictionaries).
    // This fills the ones an older version added, and every one again when
    // the rules change (meta "uri_types" is behind UriTypes.Version).
    // Also called before a Type filter, sort or value list is built: an
    // older build importing into the same database while this one is open
    // adds paths with no type (Peggy, type-column review MED 2). A partial
    // index on the untyped paths makes that check instant.
    internal void EnsureUriTypes()
    {
        FillUriTypes();
        // Made after the fill, so an upgrade doesn't index every path only
        // to take each one out again.
        if (_untypedIndex) return;
        Exec("CREATE INDEX IF NOT EXISTS ix_uris_untyped ON uris(id) WHERE type IS NULL");
        _untypedIndex = true;
    }

    private bool _untypedIndex;

    private void FillUriTypes()
    {
        using var check = Cmd("SELECT value FROM meta WHERE key = 'uri_types'");
        bool current = check.ExecuteScalar() as string == UriTypes.Version.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (current)
        {
            // Cheap: stops at the first path without a type, if any.
            using var any = Cmd("SELECT EXISTS (SELECT 1 FROM uris WHERE type IS NULL)");
            if ((long)any.ExecuteScalar()! == 0) return;
        }
        var paths = new List<(long Id, string Text)>();
        using (var cmd = Cmd(current ? "SELECT id, text FROM uris WHERE type IS NULL" : "SELECT id, text FROM uris"))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) paths.Add((r.GetInt64(0), r.GetString(1)));
        using var tx = _db.BeginTransaction();
        using (var set = Cmd("UPDATE uris SET type = @t WHERE id = @id AND type IS NOT @t", tx, ("@t", ""), ("@id", 0L)))
        {
            set.Prepare();
            foreach (var (id, text) in paths)
            {
                set.Parameters["@t"].Value = UriTypes.Of(text);
                set.Parameters["@id"].Value = id;
                set.ExecuteNonQuery();
            }
        }
        Exec("INSERT OR REPLACE INTO meta(key, value) VALUES ('uri_types', @v)", tx,
            ("@v", UriTypes.Version.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        tx.Commit();
    }

    // The Threat signal (ThreatSignals) is worked out per distinct URL and
    // query string, like the Type column. Unlike Type, nearly every value is
    // benign, so '' means "worked out, clean" and NULL means "not worked out
    // yet": that keeps the partial index on the un-worked rows tiny. Values
    // added by an import get theirs as they are added (Dictionaries). This
    // fills the ones an older version added, and every one again when the
    // rules change (meta "threat_rules" is behind ThreatSignals.Version).
    internal void EnsureThreat()
    {
        FillThreat();
        if (_unthreatIndex) return;
        Exec("CREATE INDEX IF NOT EXISTS ix_uris_unthreat ON uris(id) WHERE threat IS NULL");
        Exec("CREATE INDEX IF NOT EXISTS ix_queries_unthreat ON queries(id) WHERE threat IS NULL");
        // And the few that are threats, so the Attacks screen and the Threat
        // filter find them without reading every query string (0.2 s on
        // half a million).
        Exec("CREATE INDEX IF NOT EXISTS ix_uris_threat ON uris(threat) WHERE threat <> ''");
        Exec("CREATE INDEX IF NOT EXISTS ix_queries_threat ON queries(threat) WHERE threat <> ''");
        _unthreatIndex = true;
    }

    private bool _unthreatIndex;

    private void FillThreat()
    {
        using var check = Cmd("SELECT value FROM meta WHERE key = 'threat_rules'");
        bool current = check.ExecuteScalar() as string ==
            ThreatSignals.Version.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (current)
        {
            using var any = Cmd(
                "SELECT EXISTS (SELECT 1 FROM uris WHERE threat IS NULL) OR EXISTS (SELECT 1 FROM queries WHERE threat IS NULL)");
            if ((long)any.ExecuteScalar()! == 0) return;
        }
        var uris = ReadThreatRows("uris", current);
        var queries = ReadThreatRows("queries", current);
        using var tx = _db.BeginTransaction();
        WriteThreat("uris", uris, tx);
        WriteThreat("queries", queries, tx);
        Exec("INSERT OR REPLACE INTO meta(key, value) VALUES ('threat_rules', @v)", tx,
            ("@v", ThreatSignals.Version.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        tx.Commit();
    }

    private List<(long Id, string Text)> ReadThreatRows(string table, bool current)
    {
        var rows = new List<(long, string)>();
        using var cmd = Cmd(current
            ? $"SELECT id, text FROM {table} WHERE threat IS NULL"
            : $"SELECT id, text FROM {table}");
        using var r = cmd.ExecuteReader();
        while (r.Read()) rows.Add((r.GetInt64(0), r.GetString(1)));
        return rows;
    }

    private void WriteThreat(string table, List<(long Id, string Text)> rows, SqliteTransaction tx)
    {
        using var set = Cmd($"UPDATE {table} SET threat = @t WHERE id = @id AND threat IS NOT @t",
            tx, ("@t", ""), ("@id", 0L));
        set.Prepare();
        foreach (var (id, text) in rows)
        {
            set.Parameters["@t"].Value = ThreatSignals.Detect(text) ?? "";
            set.Parameters["@id"].Value = id;
            set.ExecuteNonQuery();
        }
    }

    private HashSet<string> Columns(string table)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var cmd = Cmd($"PRAGMA table_info({table})");
        using var r = cmd.ExecuteReader();
        while (r.Read()) set.Add(r.GetString(1));
        return set;
    }

    private void FillIpSortKeys(SqliteTransaction tx)
    {
        var missing = new List<(long Id, string Text)>();
        using (var cmd = Cmd("SELECT id, text FROM ips WHERE sort_key IS NULL", tx))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) missing.Add((r.GetInt64(0), r.GetString(1)));
        using var set = Cmd("UPDATE ips SET sort_key = @k WHERE id = @id", tx, ("@k", Array.Empty<byte>()), ("@id", 0L));
        foreach (var (id, text) in missing)
        {
            set.Parameters["@k"].Value = IpRange.SortKey(text);
            set.Parameters["@id"].Value = id;
            set.ExecuteNonQuery();
        }
    }

    internal SqliteConnection Connection => _db;

    public void Dispose() => _db.Dispose();

    // ---------- sites and sources ----------

    public SiteInfo GetOrCreateSite(string name)
    {
        Exec("INSERT OR IGNORE INTO sites(name) VALUES (@n)", ("@n", name));
        return Sites().First(s => s.Name == name);
    }

    public IReadOnlyList<SiteInfo> Sites()
    {
        var list = new List<SiteInfo>();
        using var cmd = Cmd("SELECT id, name, own_hosts FROM sites ORDER BY name");
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new SiteInfo(r.GetInt64(0), r.GetString(1),
                r.IsDBNull(2) ? Array.Empty<string>() : r.GetString(2).Split(',', StringSplitOptions.RemoveEmptyEntries)));
        return list;
    }

    public SourceInfo AddSource(long siteId, string folder, string format = "iis-w3c")
    {
        folder = System.IO.Path.GetFullPath(folder);
        Exec("INSERT OR IGNORE INTO sources(site_id, path, format) VALUES (@s, @p, @f)",
            ("@s", siteId), ("@p", folder), ("@f", format));
        return Sources(siteId).First(s => string.Equals(s.Path, folder, StringComparison.OrdinalIgnoreCase));
    }

    public IReadOnlyList<SourceInfo> Sources(long siteId)
    {
        var list = new List<SourceInfo>();
        // Lines = requests imported, not lines read: files.line_no also
        // counts the # header lines. Counting uses the file_id index only.
        using var cmd = Cmd("""
            SELECT s.id, s.site_id, s.path, s.format,
                (SELECT COUNT(*) FROM files f WHERE f.source_id = s.id),
                (SELECT COUNT(*) FROM requests r WHERE r.file_id IN (SELECT id FROM files f WHERE f.source_id = s.id))
            FROM sources s WHERE s.site_id = @s ORDER BY s.path
            """, ("@s", siteId));
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                list.Add(new SourceInfo(r.GetInt64(0), r.GetInt64(1), r.GetString(2), r.GetString(3), r.GetInt32(4), r.GetInt64(5)));
        return list.Select(s => s with { AutoImport = GetAutoImport(s.Id), LastImport = GetImportStatus(s.Id) }).ToList();
    }

    public void RemoveSource(long sourceId)
    {
        var (siteId, _, _) = SourceRow(sourceId);
        const string lines = "file_id IN (SELECT id FROM files WHERE source_id = @s)";
        var affected = VisitorsOf(lines, ("@s", sourceId));
        using (var tx = _db.BeginTransaction())
        {
            Exec($"DELETE FROM requests WHERE {lines}", tx, ("@s", sourceId));
            Exec("DELETE FROM files WHERE source_id = @s", tx, ("@s", sourceId));
            Exec("DELETE FROM sources WHERE id = @s", tx, ("@s", sourceId));
            Exec("DELETE FROM meta WHERE key IN (@a, @b)", tx, ("@a", AutoImportKey(sourceId)), ("@b", ImportStatusKey(sourceId)));
            tx.Commit();
        }
        AfterRemoval(siteId, affected);
    }

    /// <summary>The visitors who made the requests matching a condition on requests.</summary>
    private List<long> VisitorsOf(string condition, params (string, object?)[] args)
    {
        var list = new List<long>();
        using var cmd = Cmd($"SELECT DISTINCT visitor_id FROM requests WHERE {condition}", args);
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(r.GetInt64(0));
        return list;
    }

    // Requests were deleted. Their visitors' labels, visits, first and last
    // dates were worked out from those requests, so they are worked out
    // again from what is left; visitors with nothing left go, and the
    // site's own hosts are looked at again.
    private void AfterRemoval(long siteId, IReadOnlyCollection<long> visitors)
    {
        if (visitors.Count == 0) return;
        new VisitorClassifier(this).Reclassify(visitors);
        DropEmptyVisitors(visitors);
        DetectOwnHosts(siteId);
    }

    private void DropEmptyVisitors(IEnumerable<long> visitors)
    {
        using var tx = _db.BeginTransaction();
        using var visits = Cmd("""
            DELETE FROM visits WHERE visitor_id = @v AND NOT EXISTS (SELECT 1 FROM requests WHERE visitor_id = @v)
            """, tx, ("@v", 0L));
        using var drop = Cmd("""
            DELETE FROM visitors WHERE id = @v AND NOT EXISTS (SELECT 1 FROM requests WHERE visitor_id = @v)
            """, tx, ("@v", 0L));
        foreach (var v in visitors)
        {
            visits.Parameters["@v"].Value = v;
            visits.ExecuteNonQuery();
            drop.Parameters["@v"].Value = v;
            drop.ExecuteNonQuery();
        }
        tx.Commit();
    }

    // ---------- import ----------

    /// <summary>
    /// Reads new lines from every log file in the source folder. Lines
    /// already imported are skipped by byte offset, so re-importing is fast.
    /// </summary>
    /// <remarks>
    /// Only complete lines are stored: a file the web server is still
    /// writing may end part-way through a line, and that part is left for
    /// the next import, which starts at the byte after the last newline
    /// (REQUIREMENTS 5.8.3). Files are opened sharing read, write and
    /// delete, so the web server is never blocked; a file another program
    /// holds locked is skipped with a warning and read next time. Each
    /// import, manual or automatic, records its outcome for the source
    /// (<see cref="SourceInfo.LastImport"/>, 5.8.6).
    /// </remarks>
    public ImportResult Import(long sourceId, IProgress<ImportProgress>? progress = null, CancellationToken ct = default) =>
        Import(sourceId, null, progress, ct);

    private ImportResult Import(long sourceId, PreparedImport? prepared, IProgress<ImportProgress>? progress, CancellationToken ct)
    {
        // Before anything else: its folder may have been removed while this
        // waited, and another folder may have its id by now.
        ct.ThrowIfCancellationRequested();
        var started = DateTime.UtcNow;
        try
        {
            if (prepared?.Failure is { } failed) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(failed);
            var result = ImportFiles(sourceId, prepared, progress, ct);
            SetImportStatus(sourceId, new ImportStatus(started, result.NewLines, result.Problem));
            return result;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            try { SetImportStatus(sourceId, new ImportStatus(started, 0, e.Message)); }
            catch (Exception) { /* the database itself failed: the first error is the one to see */ }
            throw;
        }
    }

    private ImportResult ImportFiles(long sourceId, PreparedImport? prepared, IProgress<ImportProgress>? progress, CancellationToken ct)
    {
        var started = DateTime.UtcNow;
        var (siteId, folder, format) = SourceRow(sourceId);
        // The site is marked unchecked while the import runs and marked
        // current again only at the end, so an import that is cancelled or
        // fails before its visitors are reclassified gets a Recheck next
        // time. A site already behind on the rules stays behind: this
        // import only reclassifies the visitors it touches.
        bool current = prepared is not { Files.Count: 0 } && !NeedsRecheck(siteId);
        if (current) SetRulesVersion(siteId, 0);
        var reader = Readers.First(r => r.Format == format);
        var warnings = new List<string>();
        bool missing = prepared?.FolderMissing ?? !Directory.Exists(folder);
        var files = prepared?.Files
            ?? (missing ? new List<PreparedFile>()
                : Directory.EnumerateFiles(folder).Where(reader.Matches).OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                    .Select(f => new PreparedFile(f)).ToList());
        if (missing) warnings.Add($"Folder not found: {folder}");

        var dict = new Dictionaries(this);
        var cves = new CveImport(this);
        Dictionary<(long, long), long>? visitors = null;   // loaded once there is a line to store
        var touched = new HashSet<long>();
        var emptied = new List<long>();
        var locked = new List<string>();
        long newLines = 0, skippedLines = 0;
        int read = 0, skipped = prepared?.Unchanged ?? 0;

        using var insert = Cmd("""
            INSERT INTO requests(site_id, file_id, line_no, offset, length, ts, method, uri_id, query_id, ip_id,
                agent_id, referer_id, status, substatus, win32, time_taken, server_ip, port, username, host,
                bytes_sent, bytes_received, extra, is_page, is_asset, is_probe, visitor_id)
            VALUES (@site, @file, @line, @off, @len, @ts, @m, @uri, @q, @ip, @ag, @ref, @st, @sub, @w32, @tt,
                @sip, @port, @user, @host, @bs, @br, @extra, @page, @asset, @probe, @vis)
            """);
        var p = new Dictionary<string, SqliteParameter>();
        foreach (var n in new[] { "@site", "@file", "@line", "@off", "@len", "@ts", "@m", "@uri", "@q", "@ip", "@ag",
                     "@ref", "@st", "@sub", "@w32", "@tt", "@sip", "@port", "@user", "@host", "@bs", "@br",
                     "@extra", "@page", "@asset", "@probe", "@vis" })
            p[n] = insert.Parameters.Add(new SqliteParameter(n, null));
        insert.Prepare();

        for (int i = 0; i < files.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var path = files[i].Path;
            var name = System.IO.Path.GetFileName(path);
            Stream? stream = null;
            (long Id, ReadPosition Position) row = (0, null!);   // set with the stream
            if (files[i].Bytes is { } bytes)
            {
                // Only if nothing has read the file further since it was prepared.
                row = FileRow(sourceId, name);
                if (row.Position.Offset == files[i].KnownOffset) stream = new TailStream(bytes, files[i].Start);
            }
            try
            {
                if (files[i].Locked is { } why) throw new IOException(why);
                if (stream is null)
                {
                    stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    row = FileRow(sourceId, name);
                }
            }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
            {
                continue; // gone since the folder was listed (rotated or tidied away)
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                locked.Add(name);
                warnings.Add($"{name} is locked by another program; it will be read next time ({e.Message})");
                continue;
            }
            using var open = stream;
            var (fileId, position) = row;
            // The open file's own length: a folder listing (and FileInfo)
            // can lag behind a file another program is still writing.
            long length = stream.Length;
            if (length < position.Offset)
            {
                warnings.Add($"{name} got shorter since the last import; reading it again from the start");
                // Their visitors are worked out again below, with whatever
                // the file holds now; any left with no requests are dropped.
                var lost = VisitorsOf("file_id = @f", ("@f", fileId));
                touched.UnionWith(lost);
                emptied.AddRange(lost);
                Exec("DELETE FROM requests WHERE file_id = @f", ("@f", fileId));
                // Also forget the old position, in case the file is now empty
                // and is skipped below: otherwise every import warns again.
                Exec("UPDATE files SET offset = 0, line_no = 0, state = NULL WHERE id = @f", ("@f", fileId));
                position = new ReadPosition();
            }
            if (length == position.Offset) { skipped++; continue; }

            progress?.Report(new ImportProgress(name, i + 1, files.Count, newLines));
            visitors ??= LoadVisitors(siteId);
            using var tx = _db.BeginTransaction();
            insert.Transaction = tx;
            long fileLines = 0;
            {
                foreach (var rec in reader.Read(stream, position, w => { skippedLines++; if (warnings.Count < 200) warnings.Add($"{name} {w}"); }))
                {
                    long ip = dict.Ip(rec.ClientIp, tx);
                    long agent = dict.Agent(rec.UserAgent ?? "", tx);
                    var key = (ip, agent);
                    if (!visitors.TryGetValue(key, out var visitor))
                    {
                        visitor = InsertVisitor(siteId, ip, agent, tx);
                        visitors[key] = visitor;
                    }
                    touched.Add(visitor);
                    bool asset = RequestKinds.IsAsset(rec.UriStem);
                    bool probe = RequestKinds.IsProbe(rec.UriStem);
                    bool page = RequestKinds.IsPageView(rec.Method, rec.UriStem, rec.Status);

                    p["@site"].Value = siteId;
                    p["@file"].Value = fileId;
                    p["@line"].Value = rec.LineNumber;
                    p["@off"].Value = rec.Offset;
                    p["@len"].Value = rec.Length;
                    p["@ts"].Value = new DateTimeOffset(rec.TimestampUtc).ToUnixTimeSeconds();
                    p["@m"].Value = rec.Method;
                    long uri = dict.Uri(rec.UriStem, tx);
                    long? query = rec.Query is null ? null : dict.Query(rec.Query, tx);
                    p["@uri"].Value = uri;
                    p["@q"].Value = (object?)query ?? DBNull.Value;
                    cves.Add(uri, rec.UriStem, query, rec.Query, rec.Method, tx);
                    p["@ip"].Value = ip;
                    p["@ag"].Value = agent;
                    p["@ref"].Value = rec.Referrer is null ? DBNull.Value : dict.Referer(rec.Referrer, tx);
                    p["@st"].Value = rec.Status;
                    p["@sub"].Value = (object?)rec.SubStatus ?? DBNull.Value;
                    p["@w32"].Value = (object?)rec.Win32Status ?? DBNull.Value;
                    p["@tt"].Value = (object?)rec.TimeTakenMs ?? DBNull.Value;
                    p["@sip"].Value = (object?)rec.ServerIp ?? DBNull.Value;
                    p["@port"].Value = (object?)rec.ServerPort ?? DBNull.Value;
                    p["@user"].Value = (object?)rec.UserName ?? DBNull.Value;
                    p["@host"].Value = (object?)rec.Host ?? DBNull.Value;
                    p["@bs"].Value = (object?)rec.BytesSent ?? DBNull.Value;
                    p["@br"].Value = (object?)rec.BytesReceived ?? DBNull.Value;
                    p["@extra"].Value = rec.Extra is { Count: > 0 } ? JsonSerializer.Serialize(rec.Extra) : DBNull.Value;
                    p["@page"].Value = page ? 1 : 0;
                    p["@asset"].Value = asset ? 1 : 0;
                    p["@probe"].Value = probe ? 1 : 0;
                    p["@vis"].Value = visitor;
                    insert.ExecuteNonQuery();
                    fileLines++;
                }
            }
            Exec("""
                UPDATE files SET offset = @o, line_no = @l, state = @s, fields = @fl WHERE id = @id
                """, tx, ("@o", position.Offset), ("@l", position.LineNumber), ("@s", (object?)position.State ?? DBNull.Value),
                ("@fl", string.Join(' ', reader.FieldNames(position))), ("@id", fileId));
            cves.FileDone(tx);
            tx.Commit();
            newLines += fileLines;
            read++;
        }

        int updated = 0;
        if (touched.Count > 0)
        {
            progress?.Report(new ImportProgress("Sorting people from bots…", files.Count, files.Count, newLines));
            updated = new VisitorClassifier(this).Reclassify(touched);
            DropEmptyVisitors(emptied);
            DetectOwnHosts(siteId);
        }
        if (current) SetRulesVersion(siteId, RulesVersion);
        string? problem = missing || (prepared is null && !Directory.Exists(folder)) ? $"Folder not found: {folder}"
            : locked.Count == 1 ? $"{locked[0]} was locked by another program; it will be read next time"
            : locked.Count > 1 ? $"{locked.Count} files were locked by another program; they will be read next time"
            : null;
        return new ImportResult(read, skipped, newLines, skippedLines, updated, warnings, DateTime.UtcNow - started)
        {
            Problem = problem,
        };
    }

    private (long SiteId, string Path, string Format) SourceRow(long sourceId)
    {
        using var cmd = Cmd("SELECT site_id, path, format FROM sources WHERE id = @id", ("@id", sourceId));
        using var r = cmd.ExecuteReader();
        if (!r.Read()) throw new SourceGoneException(sourceId);
        return (r.GetInt64(0), r.GetString(1), r.GetString(2));
    }

    private (long Id, ReadPosition Position) FileRow(long sourceId, string name)
    {
        Exec("INSERT OR IGNORE INTO files(source_id, name) VALUES (@s, @n)", ("@s", sourceId), ("@n", name));
        using var cmd = Cmd("SELECT id, offset, line_no, state FROM files WHERE source_id = @s AND name = @n",
            ("@s", sourceId), ("@n", name));
        using var r = cmd.ExecuteReader();
        r.Read();
        return (r.GetInt64(0), new ReadPosition
        {
            Offset = r.GetInt64(1),
            LineNumber = r.GetInt32(2),
            State = r.IsDBNull(3) ? null : r.GetString(3),
        });
    }

    private Dictionary<(long, long), long> LoadVisitors(long siteId)
    {
        var map = new Dictionary<(long, long), long>();
        using var cmd = Cmd("SELECT ip_id, agent_id, id FROM visitors WHERE site_id = @s", ("@s", siteId));
        using var r = cmd.ExecuteReader();
        while (r.Read()) map[(r.GetInt64(0), r.GetInt64(1))] = r.GetInt64(2);
        return map;
    }

    private long InsertVisitor(long siteId, long ip, long agent, SqliteTransaction tx)
    {
        // A visitor the user has flagged gets their label from the start,
        // whichever site it was flagged on.
        using var cmd = Cmd($"INSERT INTO visitors(site_id, ip_id, agent_id, override_label) VALUES (@s, @i, @a, ({FlagFor("@i", "@a")})) RETURNING id", tx,
            ("@s", siteId), ("@i", ip), ("@a", agent));
        return (long)cmd.ExecuteScalar()!;
    }

    // Pages link to their own CSS, scripts and images, so the referrer on
    // asset requests is nearly always the site itself. Any host behind at
    // least 20% of asset referrers is treated as "this site".
    private void DetectOwnHosts(long siteId)
    {
        var hosts = new List<string>();
        using (var cmd = Cmd("""
            SELECT rf.host, COUNT(*) AS n FROM requests r JOIN referers rf ON rf.id = r.referer_id
            WHERE r.site_id = @s AND r.is_asset = 1 AND rf.host IS NOT NULL
            GROUP BY rf.host ORDER BY n DESC LIMIT 5
            """, ("@s", siteId)))
        using (var r = cmd.ExecuteReader())
        {
            var rows = new List<(string Host, long N)>();
            while (r.Read()) rows.Add((r.GetString(0), r.GetInt64(1)));
            long total = rows.Sum(x => x.N);
            hosts.AddRange(rows.Where(x => total > 0 && x.N * 5 >= total).Select(x => x.Host));
        }
        if (hosts.Count == 0)
        {
            // Nothing points at the site any more (its logs were removed):
            // forget the old answer rather than keep it.
            Exec("UPDATE sites SET own_hosts = NULL WHERE id = @s", ("@s", siteId));
            return;
        }

        // Subdomains of the site (preview.example.com) and the owner's own
        // machine (localhost) are the site too, not somewhere visits came from.
        var extra = new List<string>();
        using (var cmd = Cmd("SELECT DISTINCT host FROM referers WHERE host IS NOT NULL"))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                var h = r.GetString(0);
                if (hosts.Contains(h)) continue;
                if (IsLoopback(h) || hosts.Any(o => h.EndsWith("." + o, StringComparison.Ordinal))) extra.Add(h);
            }
        hosts.AddRange(extra.OrderBy(h => h, StringComparer.Ordinal));
        if (hosts.Count > 0)
            Exec("UPDATE sites SET own_hosts = @h WHERE id = @s", ("@h", string.Join(',', hosts)), ("@s", siteId));
    }

    internal static bool IsLoopback(string host)
    {
        var h = host.Split(':')[0];
        return h is "localhost" || h.StartsWith("127.", StringComparison.Ordinal)
            || h.EndsWith(".localhost", StringComparison.Ordinal) || host.StartsWith("[::1]", StringComparison.Ordinal);
    }

    // ---------- raw line ----------

    /// <summary>
    /// The original text of a request's line, read from its log file. Null if
    /// the file is no longer where it was imported from.
    /// </summary>
    public string? OriginalLine(long requestId)
    {
        using var cmd = Cmd("""
            SELECT s.path, f.name, r.offset, r.length FROM requests r
            JOIN files f ON f.id = r.file_id JOIN sources s ON s.id = f.source_id WHERE r.id = @id
            """, ("@id", requestId));
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        var path = System.IO.Path.Combine(r.GetString(0), r.GetString(1));
        if (!File.Exists(path)) return null;
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        fs.Seek(r.GetInt64(2), SeekOrigin.Begin);
        var buf = new byte[r.GetInt32(3)];
        fs.ReadExactly(buf);
        return System.Text.Encoding.UTF8.GetString(buf);
    }

    // ---------- helpers ----------

    internal SqliteCommand Cmd(string sql, params (string, object?)[] args) => Cmd(sql, null, args);

    internal SqliteCommand Cmd(string sql, SqliteTransaction? tx, params (string, object?)[] args)
    {
        var cmd = _db.CreateCommand();
        cmd.CommandText = sql;
        cmd.Transaction = tx;
        foreach (var (n, v) in args) cmd.Parameters.AddWithValue(n, v ?? DBNull.Value);
        return cmd;
    }

    internal int Exec(string sql, params (string, object?)[] args)
    {
        using var cmd = Cmd(sql, args);
        return cmd.ExecuteNonQuery();
    }

    internal int Exec(string sql, SqliteTransaction tx, params (string, object?)[] args)
    {
        using var cmd = Cmd(sql, tx, args);
        return cmd.ExecuteNonQuery();
    }

    /// <summary>Caches of the text dictionaries, filled as an import runs.</summary>
    private sealed class Dictionaries
    {
        private readonly LogStore _s;
        private readonly Dictionary<string, long> _ips, _uris, _queries, _agents, _referers;

        public Dictionaries(LogStore s)
        {
            _s = s;
            _ips = Load("ips"); _uris = Load("uris"); _queries = Load("queries");
            _agents = Load("agents"); _referers = Load("referers");
        }

        private Dictionary<string, long> Load(string table)
        {
            var d = new Dictionary<string, long>(StringComparer.Ordinal);
            using var cmd = _s.Cmd($"SELECT text, id FROM {table}");
            using var r = cmd.ExecuteReader();
            while (r.Read()) d[r.GetString(0)] = r.GetInt64(1);
            return d;
        }

        private long Get(Dictionary<string, long> d, string table, string text, SqliteTransaction tx)
        {
            if (d.TryGetValue(text, out var id)) return id;
            using var cmd = _s.Cmd($"INSERT INTO {table}(text) VALUES (@t) RETURNING id", tx, ("@t", text));
            id = (long)cmd.ExecuteScalar()!;
            d[text] = id;
            return id;
        }

        public long Ip(string t, SqliteTransaction tx)
        {
            if (_ips.TryGetValue(t, out var id)) return id;
            // Its country once, as it is added (none without a country file:
            // FillCountries gives it one when there is).
            var key = IpRange.SortKey(t);
            using var cmd = _s.Cmd("INSERT INTO ips(text, sort_key, country) VALUES (@t, @k, @c) RETURNING id", tx,
                ("@t", t), ("@k", key), ("@c", _s.Countries?.Lookup(key)));
            id = (long)cmd.ExecuteScalar()!;
            _ips[t] = id;
            return id;
        }
        public long Uri(string t, SqliteTransaction tx)
        {
            if (_uris.TryGetValue(t, out var id)) return id;
            using var cmd = _s.Cmd("INSERT INTO uris(text, type, threat) VALUES (@t, @y, @z) RETURNING id", tx,
                ("@t", t), ("@y", UriTypes.Of(t)), ("@z", ThreatSignals.Detect(t) ?? ""));
            id = (long)cmd.ExecuteScalar()!;
            _uris[t] = id;
            return id;
        }
        public long Query(string t, SqliteTransaction tx)
        {
            if (_queries.TryGetValue(t, out var id)) return id;
            using var cmd = _s.Cmd("INSERT INTO queries(text, threat) VALUES (@t, @z) RETURNING id", tx,
                ("@t", t), ("@z", ThreatSignals.Detect(t) ?? ""));
            id = (long)cmd.ExecuteScalar()!;
            _queries[t] = id;
            return id;
        }

        public long Agent(string t, SqliteTransaction tx)
        {
            if (_agents.TryGetValue(t, out var id)) return id;
            var a = UserAgentParser.Parse(t);
            using var cmd = _s.Cmd("""
                INSERT INTO agents(text, browser, browser_version, os, device, kind, bot_name)
                VALUES (@t, @b, @v, @o, @d, @k, @n) RETURNING id
                """, tx, ("@t", t), ("@b", a.Browser), ("@v", a.BrowserVersion), ("@o", a.Os), ("@d", a.Device),
                ("@k", (int)a.Kind), ("@n", a.BotName));
            id = (long)cmd.ExecuteScalar()!;
            _agents[t] = id;
            return id;
        }

        public long Referer(string t, SqliteTransaction tx)
        {
            if (_referers.TryGetValue(t, out var id)) return id;
            var host = RequestKinds.ReferrerHost(t);
            using var cmd = _s.Cmd("INSERT INTO referers(text, host, category) VALUES (@t, @h, @c) RETURNING id", tx,
                ("@t", t), ("@h", host), ("@c", RequestKinds.ReferrerCategory(host)));
            id = (long)cmd.ExecuteScalar()!;
            _referers[t] = id;
            return id;
        }
    }
}
