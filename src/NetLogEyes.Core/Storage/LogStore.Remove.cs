using System.Diagnostics;
using System.Globalization;
using Microsoft.Data.Sqlite;

namespace NetLogEyes.Core.Storage;

/// <summary>What <see cref="LogStore.RemoveSite"/> took away.</summary>
public sealed record RemoveSiteResult(string Name, int Folders, long Lines, TimeSpan Elapsed);

/// <summary>The folder is no longer in the database: it was removed, by itself or with its site.</summary>
public sealed class SourceGoneException(long sourceId) : ArgumentException($"No source with id {sourceId}");

// Removing a site (REQUIREMENTS 5.9): its lines, visits, visitors, folders
// and settings, then every text (address, page, query, agent, referrer) that
// nothing refers to any more. Ids are used again later, so nothing may be
// left pointing at one that is gone.
//
// All in one transaction. A site with at most half of the lines has them
// deleted in the order they are stored; for one with more, the other sites'
// lines are copied into a new table and the indexes built again (as
// RebuildTables does), as deleting a line costs about as much as copying
// one. Measured on a copy of a large real database: the site with most of
// the lines went in 28 s copying against 57 s deleting, one with a sixth of
// them in 17 s deleting against 59 s copying, and a small one in 11 s; the
// write-ahead log grew to about 40% of the database's size at most.
// Deleting through the site's own index, or in a transaction per batch,
// was several times slower.
public sealed partial class LogStore
{
    /// <summary>Ids looked through at a time: how often it reports and can be stopped (about 0.1 s).</summary>
    private const long RemoveBatch = 50_000;

    /// <summary>For tests and timing: true = always copy the other sites' lines, false = always delete; null = by share.</summary>
    internal bool? RemoveByCopyForTests { get; set; }

    /// <summary>Goes up when texts are deleted: whoever remembers their ids must look again.</summary>
    internal int TextsRemoved { get; private set; }

    /// <summary>
    /// Removes a site and everything imported for it. Its log files are not
    /// touched, so it can be added again while they are there. Visitor
    /// flags, filters and the IP list are for every site, and stay.
    /// </summary>
    /// <remarks>
    /// One transaction: stopped, failed or killed part-way, the site is
    /// still there, whole. The database file keeps its size; what is freed
    /// inside it is used by later imports.
    /// </remarks>
    /// <exception cref="ArgumentException">There is no such site.</exception>
    /// <exception cref="IOException">Not enough free disk space to work in.</exception>
    public RemoveSiteResult RemoveSite(long siteId, IProgress<RecheckProgress>? progress = null, CancellationToken ct = default)
    {
        var clock = Stopwatch.StartNew();
        string name;
        using (var cmd = Cmd("SELECT name FROM sites WHERE id = @s", ("@s", siteId)))
            name = cmd.ExecuteScalar() as string ?? throw new ArgumentException($"No site with id {siteId}");
        ct.ThrowIfCancellationRequested();
        var folders = new List<long>();
        using (var cmd = Cmd("SELECT id FROM sources WHERE site_id = @s", ("@s", siteId)))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) folders.Add(r.GetInt64(0));
        var (lines, first, last) = LinesOf(siteId);
        long all = lines > 0 ? (long)Cmd("SELECT COUNT(*) FROM requests").ExecuteScalar()! : 0;
        bool byCopy = lines > 0 && (RemoveByCopyForTests ?? lines > all - lines);
        if (lines > 0) CheckRoomToRemove(name, lines, all, byCopy);
        try
        {
            using var tx = _db.BeginTransaction();
            if (lines > 0 && byCopy) CopyOtherLines(siteId, all - lines, tx, progress, ct);
            else if (lines > 0) DeleteLines(siteId, lines, first, last, tx, progress, ct);

            ct.ThrowIfCancellationRequested();
            if (lines > 0) progress?.Report(new RecheckProgress("Removing its visitors", 0, 1));
            Exec("DELETE FROM visits WHERE visitor_id IN (SELECT id FROM visitors WHERE site_id = @s)", tx, ("@s", siteId));
            Exec("DELETE FROM visitors WHERE site_id = @s", tx, ("@s", siteId));
            Exec("DELETE FROM files WHERE source_id IN (SELECT id FROM sources WHERE site_id = @s)", tx, ("@s", siteId));
            foreach (var id in folders)
                Exec("DELETE FROM meta WHERE key IN (@a, @b)", tx, ("@a", AutoImportKey(id)), ("@b", ImportStatusKey(id)));
            Exec("DELETE FROM sources WHERE site_id = @s", tx, ("@s", siteId));
            Exec("DELETE FROM meta WHERE key IN (@r, @t)", tx, ("@r", RulesKey(siteId)), ("@t", TrapsKey(siteId)));
            Exec("DELETE FROM sites WHERE id = @s", tx, ("@s", siteId));
            if (lines > 0) DeleteUnusedTexts(tx, progress, ct);
            LowerCvesMatched(tx);

            ct.ThrowIfCancellationRequested();
            if (lines > 0) progress?.Report(new RecheckProgress("Saving", 0, 1));
            tx.Commit();
        }
        finally
        {
            // Into the database file now, not as part of some later import;
            // and after a failure (a full disk, say) the log's room comes back.
            if (lines > 0) Checkpoint();
        }
        return new RemoveSiteResult(name, folders.Count, lines, clock.Elapsed);
    }

    private (long Count, long First, long Last) LinesOf(long siteId)
    {
        using var cmd = Cmd("SELECT COUNT(*), COALESCE(MIN(id), 0), COALESCE(MAX(id), -1) FROM requests WHERE site_id = @s", ("@s", siteId));
        using var r = cmd.ExecuteReader();
        r.Read();
        return (r.GetInt64(0), r.GetInt64(1), r.GetInt64(2));
    }

    // Everything that changes goes to the write-ahead log until it is saved.
    // Deleting, that was about half of the site's share of the database when
    // measured. Copying writes the other sites' lines twice: to the log, then
    // into the file, which grows as the old pages are still in use then.
    private void CheckRoomToRemove(string name, long lines, long all, bool byCopy)
    {
        double share = lines / (double)Math.Max(1, all);
        long needed = (long)(UsedBytes() * (byCopy ? 2 * (1 - share) : share)) + RebuildMargin;
        if ((FreeSpaceForTests ?? FreeSpace()) is long free && free < needed)
            throw new IOException(string.Create(CultureInfo.InvariantCulture,
                $"There isn't enough free disk space to remove {name}: it takes about {Mb(needed)} MB while it works, and {Mb(free)} MB is free."));
    }

    private void DeleteLines(long siteId, long lines, long first, long last, SqliteTransaction tx,
        IProgress<RecheckProgress>? progress, CancellationToken ct)
    {
        const string step = "Removing its lines";
        // "+" keeps SQLite off the site's index: in id order, the lines and
        // their entries in the four indexes are next to each other on disk.
        using var delete = Cmd("DELETE FROM requests WHERE +site_id = @s AND id >= @lo AND id < @hi", tx,
            ("@s", siteId), ("@lo", 0L), ("@hi", 0L));
        delete.Prepare();
        long done = 0;
        for (long from = first; from <= last; from += RemoveBatch)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report(new RecheckProgress(step, done, lines));
            delete.Parameters["@lo"].Value = from;
            delete.Parameters["@hi"].Value = from + RemoveBatch;
            done += delete.ExecuteNonQuery();
        }
        progress?.Report(new RecheckProgress(step, done, lines));
    }

    // The other sites' lines, into a new table in id order; then the old one
    // goes, and the indexes are built again on what is left.
    private void CopyOtherLines(long siteId, long kept, SqliteTransaction tx,
        IProgress<RecheckProgress>? progress, CancellationToken ct)
    {
        const string step = "Copying the other sites' lines";
        long lo, hi;
        using (var range = Cmd("SELECT COALESCE(MIN(id), 0), COALESCE(MAX(id), -1) FROM requests", tx))
        using (var r = range.ExecuteReader())
        {
            r.Read();
            (lo, hi) = (r.GetInt64(0), r.GetInt64(1));
        }
        using var copy = Cmd(CopyInto(tx, "requests", Schema.RequestsTable, new(), "", batched: true, filter: "o.site_id <> @s"),
            tx, ("@s", siteId), ("@lo", 0L), ("@hi", 0L));
        copy.Prepare();
        long done = 0;
        for (long from = lo; from <= hi; from += RebuildBatch)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report(new RecheckProgress(step, done, kept));
            copy.Parameters["@lo"].Value = from;
            copy.Parameters["@hi"].Value = from + RebuildBatch;
            done += copy.ExecuteNonQuery();
        }
        progress?.Report(new RecheckProgress(step, done, kept));
        ct.ThrowIfCancellationRequested();
        progress?.Report(new RecheckProgress("Building the indexes again", 0, 1));
        Exec("DROP TABLE requests_old", tx);
        Exec(Schema.RequestsIndexes, tx);
    }

    // Texts no line, visitor or visit refers to. A line has the same address
    // and agent as its visitor, and there are far fewer visitors.
    private static readonly (string Table, string Used)[] TextUsers =
    {
        ("ips", "SELECT ip_id FROM visitors"),
        ("agents", "SELECT agent_id FROM visitors"),
        ("uris", """
            SELECT uri_id FROM requests
            UNION SELECT entry_uri_id FROM visits WHERE entry_uri_id IS NOT NULL
            UNION SELECT exit_uri_id FROM visits WHERE exit_uri_id IS NOT NULL
            """),
        ("queries", "SELECT query_id FROM requests WHERE query_id IS NOT NULL"),
        ("referers", """
            SELECT referer_id FROM requests WHERE referer_id IS NOT NULL
            UNION SELECT entry_referer_id FROM visits WHERE entry_referer_id IS NOT NULL
            """),
    };

    private void DeleteUnusedTexts(SqliteTransaction tx, IProgress<RecheckProgress>? progress, CancellationToken ct)
    {
        TextsRemoved++;
        for (int i = 0; i < TextUsers.Length; i++)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report(new RecheckProgress("Removing the addresses and pages no other site has", i, TextUsers.Length));
            Exec($"DELETE FROM {TextUsers[i].Table} WHERE id NOT IN ({TextUsers[i].Used})", tx);
        }
        // The CVEs of a page or query that is gone, or they would be those
        // of whatever gets its id next.
        Exec("""
            DELETE FROM cve_targets
            WHERE uri_id NOT IN (SELECT id FROM uris) OR (query_id <> 0 AND query_id NOT IN (SELECT id FROM queries))
            """, tx);
    }

    // The newest line matched with the CVE signatures (cve_upto) may be gone.
    // The next lines get the ids after the newest that is left, and must not
    // look matched already if an older build adds them.
    private void LowerCvesMatched(SqliteTransaction tx) =>
        Exec("""
            UPDATE meta SET value = MIN(CAST(value AS INTEGER), (SELECT COALESCE(MAX(id), 0) FROM requests)) WHERE key = @k
            """, tx, ("@k", CveUptoKey));

    private void Checkpoint()
    {
        try { Exec("PRAGMA wal_checkpoint(TRUNCATE)"); }
        catch (SqliteException) { /* it is done with a later commit, or when the database is closed */ }
    }
}
