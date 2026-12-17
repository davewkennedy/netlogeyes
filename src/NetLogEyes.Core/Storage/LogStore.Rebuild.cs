using System.Globalization;

namespace NetLogEyes.Core.Storage;

// Building the requests and visits tables again, in one pass, when an
// upgrade added a column to them. ALTER TABLE ADD COLUMN only changes the
// table's definition; filling the column later rewrites every row a little
// longer, which splits pages across the whole table. On 1.3 M lines that
// made the first Recheck after the upgrade take 84 s and left queries slower
// than on a fresh import. Copying the rows in id order into a new table with
// the column already filled writes each page once, full, and the indexes
// built afterwards come out compact too.
public sealed partial class LogStore
{
    // Set in meta by Migrate when it adds a column to requests or visits;
    // cleared when the tables have been rebuilt.
    internal const string RebuildKey = "rebuild:tables";

    internal const long RebuildBatch = 250_000;

    // Room the rebuild may need beyond the database's used size twice over
    // (the new pages go to the write-ahead log first, then into the file).
    private const long RebuildMargin = 64L * 1024 * 1024;

    /// <summary>For tests: the free space to assume instead of asking the
    /// drive (null = ask the drive).</summary>
    internal long? FreeSpaceForTests { get; set; }

    internal bool RebuildPending
    {
        get
        {
            using var cmd = Cmd($"SELECT value FROM meta WHERE key = '{RebuildKey}'");
            return cmd.ExecuteScalar() is string v && v == "1";
        }
    }

    /// <summary>
    /// Rebuilds requests and visits if an upgrade asked for it. Returns a
    /// warning for the user if it had to be skipped for lack of disk space;
    /// the new columns are then filled in place by the steps after this,
    /// slower, and the rebuild is tried again on the next Recheck.
    /// </summary>
    /// <remarks>
    /// One transaction: if the app is stopped or the machine dies part-way,
    /// SQLite rolls it back on the next open, the old tables are still there
    /// with the flag and the rules stamp still unset, so the site still
    /// needs a recheck and the next one starts the rebuild over.
    /// </remarks>
    private string? RebuildTables(IProgress<RecheckProgress>? progress, CancellationToken ct)
    {
        if (!RebuildPending) return null;
        ct.ThrowIfCancellationRequested();

        long used = UsedBytes(), needed = 2 * used + RebuildMargin;
        long? free = FreeSpaceForTests ?? FreeSpace();
        if (free is long f && f < needed)
            return string.Create(CultureInfo.InvariantCulture,
                $"Not enough free disk space to rebuild the database's tables (about {Mb(needed)} MB needed, {Mb(f)} MB free), so it was updated in place. That takes longer, and some views may stay a little slower. Free some space and run Recheck again to rebuild it.");

        const string step = "Rebuilding the request table";
        long lo, hi;
        using (var cmd = Cmd("SELECT MIN(id), MAX(id) FROM requests"))
        using (var r = cmd.ExecuteReader())
        {
            r.Read();
            lo = r.IsDBNull(0) ? 0 : r.GetInt64(0);
            hi = r.IsDBNull(1) ? -1 : r.GetInt64(1);
        }
        long total = hi - lo + 1;
        progress?.Report(new RecheckProgress(step, 0, Math.Max(total, 1)));

        using (var tx = _db.BeginTransaction())
        {
            var copy = CopyInto(tx, "requests", Schema.RequestsTable, new()
            {
                ["label"] = "COALESCE(v.override_label, v.label, 1)",
            }, "LEFT JOIN visitors v ON v.id = o.visitor_id", batched: true);
            for (long from = lo; from <= hi; from += RebuildBatch)
            {
                if (ct.IsCancellationRequested) { tx.Rollback(); ct.ThrowIfCancellationRequested(); }
                progress?.Report(new RecheckProgress(step, from - lo, total));
                Exec(copy, tx, ("@lo", from), ("@hi", from + RebuildBatch));
            }
            Exec("DROP TABLE requests_old", tx);
            if (ct.IsCancellationRequested) { tx.Rollback(); ct.ThrowIfCancellationRequested(); }
            progress?.Report(new RecheckProgress("Rebuilding the request indexes", 0, 1));
            Exec(Schema.RequestsIndexes, tx);

            // Visits, for the same reason: the exit page column was added to
            // them. Recheck writes every visit again, and rows that come back
            // longer split pages too (that alone took over a minute on 1.3 M
            // lines). Filled here with what Recheck will write, they come
            // back the same size.
            if (ct.IsCancellationRequested) { tx.Rollback(); ct.ThrowIfCancellationRequested(); }
            progress?.Report(new RecheckProgress("Rebuilding the visits table", 0, 1));
            // Each visit's last page view, found in one pass over the page
            // views (a lookup per visit took twice as long).
            Exec("""
                CREATE TEMP TABLE rebuild_exits AS
                SELECT visit_id, uri_id FROM (
                    SELECT visit_id, uri_id,
                        ROW_NUMBER() OVER (PARTITION BY visit_id ORDER BY ts DESC, id DESC) AS rn
                    FROM requests WHERE is_page = 1 AND visit_id IS NOT NULL)
                WHERE rn = 1
                """, tx);
            Exec("CREATE UNIQUE INDEX temp.ix_rebuild_exits ON rebuild_exits(visit_id)", tx);
            Exec(CopyInto(tx, "visits", Schema.VisitsTable, new()
            {
                ["exit_uri_id"] = "x.uri_id",
            }, "LEFT JOIN rebuild_exits x ON x.visit_id = o.id", batched: false), tx);
            Exec("DROP TABLE rebuild_exits", tx);
            Exec("DROP TABLE visits_old", tx);
            Exec(Schema.VisitsIndexes, tx);

            Exec($"DELETE FROM meta WHERE key = '{RebuildKey}'", tx);
            tx.Commit();
        }
        // (No ANALYZE: a fresh database has no statistics, and the query
        // planner must choose the same plans on both.)
        Exec("PRAGMA wal_checkpoint(TRUNCATE)");
        progress?.Report(new RecheckProgress(step, Math.Max(total, 1), Math.Max(total, 1)));
        return null;
    }

    // Renames the table to <name>_old (dropping its indexes, whose names the
    // new ones take), creates it from the fresh definition, and returns the
    // INSERT that copies the rows across in id order. Columns in "computed"
    // get that expression (o = the old row) instead of the old value; only
    // rows that pass "filter" are copied.
    private string CopyInto(Microsoft.Data.Sqlite.SqliteTransaction tx, string table, string definition,
        Dictionary<string, string> computed, string join, bool batched, string? filter = null)
    {
        var oldColumns = ColumnsInOrder(table, tx).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var index in IndexNames(table, tx)) Exec($"DROP INDEX \"{index}\"", tx);
        Exec($"DROP TABLE IF EXISTS {table}_old", tx);
        Exec($"ALTER TABLE {table} RENAME TO {table}_old", tx);
        // The same text a fresh database is made from, so sqlite_master
        // ends up exactly as it would after a fresh import.
        Exec(definition, tx);

        var names = new List<string>();
        var values = new List<string>();
        foreach (var c in ColumnsInOrder(table, tx))
        {
            if (computed.TryGetValue(c, out var expression))
                values.Add(expression);
            else if (oldColumns.Contains(c))
                values.Add("o." + c);
            else
                continue; // a new column with a default
            names.Add(c);
        }
        var where = new List<string>();
        if (batched) where.Add("o.id >= @lo AND o.id < @hi");
        if (filter is not null) where.Add(filter);
        return $"""
            INSERT INTO {table} ({string.Join(", ", names)})
            SELECT {string.Join(", ", values)}
            FROM {table}_old o {join}
            {(where.Count > 0 ? "WHERE " + string.Join(" AND ", where) : "")}
            ORDER BY o.id
            """;
    }

    private List<string> IndexNames(string table, Microsoft.Data.Sqlite.SqliteTransaction tx)
    {
        var list = new List<string>();
        using var cmd = Cmd("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = @t AND sql IS NOT NULL", tx, ("@t", table));
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(r.GetString(0));
        return list;
    }

    private List<string> ColumnsInOrder(string table, Microsoft.Data.Sqlite.SqliteTransaction tx)
    {
        var list = new List<string>();
        using var cmd = Cmd($"PRAGMA table_info({table})", tx);
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(r.GetString(1));
        return list;
    }

    private long UsedBytes()
    {
        using var cmd = Cmd("SELECT (SELECT page_count FROM pragma_page_count()) - (SELECT freelist_count FROM pragma_freelist_count())");
        long pages = (long)cmd.ExecuteScalar()!;
        using var size = Cmd("PRAGMA page_size");
        return pages * (long)size.ExecuteScalar()!;
    }

    private long? FreeSpace()
    {
        try
        {
            var full = System.IO.Path.GetFullPath(Path);
            var root = System.IO.Path.GetPathRoot(full);
            var drive = OperatingSystem.IsWindows() && !string.IsNullOrEmpty(root)
                ? new DriveInfo(root)
                : new DriveInfo(System.IO.Path.GetDirectoryName(full) ?? "/");
            return drive.AvailableFreeSpace;
        }
        catch (Exception e) when (e is IOException or ArgumentException or UnauthorizedAccessException)
        {
            return null; // can't tell (a network share, say): go ahead
        }
    }

    private static long Mb(long bytes) => (bytes + 1024 * 1024 - 1) / (1024 * 1024);
}
