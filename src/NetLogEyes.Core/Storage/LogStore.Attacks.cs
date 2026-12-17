using Microsoft.Data.Sqlite;

namespace NetLogEyes.Core.Storage;

// The Attacks screen (REQUIREMENTS 15) and the raw log's CVE and Threat
// filters find their lines through the attack index on requests(query_id,
// uri_id) (Schema.AttackIndex). Which CVE a line probes for, or which
// threat its path or query holds, depends only on its path, query and
// method, so the lines are a few lookups in the index instead of a pass
// over every line: on a large database, hundredths of a second instead of
// seconds. SQLite keeps the index up to date as lines are imported or
// removed, so nothing else has to.
public sealed partial class LogStore
{
    /// <summary>True when the requests table holds no line at all.</summary>
    internal bool AnyLines
    {
        get
        {
            using var cmd = Cmd("SELECT EXISTS (SELECT 1 FROM requests)");
            return (long)cmd.ExecuteScalar()! == 1;
        }
    }

    /// <summary>
    /// The attack index is there. Asked every time, not remembered: an
    /// older build's rebuild of the tables leaves it out, and the read-only
    /// connection of the value lists must see it once the main one adds it.
    /// </summary>
    internal bool HasAttackIndex
    {
        get
        {
            using var cmd = Cmd("SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = @n)",
                ("@n", Schema.AttackIndexName));
            return (long)cmd.ExecuteScalar()! == 1;
        }
    }

    /// <summary>
    /// A database an older version filled has no attack index yet: adding
    /// it reads every line (some seconds on a large database), so the app
    /// does it at start, with progress, rather than when the database is
    /// opened.
    /// </summary>
    public bool NeedsAttackIndex => !HasAttackIndex;

    /// <summary>
    /// Adds the attack index if it is missing. One statement: if the app
    /// closes part-way, nothing is kept and the next start does it again.
    /// </summary>
    /// <exception cref="OperationCanceledException">Stopped by <paramref name="ct"/>.</exception>
    public void EnsureAttackIndex(IProgress<RecheckProgress>? progress = null, CancellationToken ct = default)
    {
        if (HasAttackIndex) return;
        ct.ThrowIfCancellationRequested();
        long lines;
        using (var cmd = Cmd("SELECT COUNT(*) FROM requests")) lines = (long)cmd.ExecuteScalar()!;
        string step = $"Indexing {lines:N0} lines for the Attacks screen";
        progress?.Report(new RecheckProgress(step, 0, 1));
        // Closing the app stops the build at once instead of keeping the
        // window open until it ends: SQLite rolls the index back.
        var handle = _db.Handle;
        using (ct.Register(() => SQLitePCL.raw.sqlite3_interrupt(handle)))
        {
            try
            {
                Exec(Schema.AttackIndex);
            }
            catch (SqliteException e) when (e.SqliteErrorCode == 9 /* SQLITE_INTERRUPT */ && ct.IsCancellationRequested)
            {
                throw new OperationCanceledException("Adding the attack index was stopped.", e, ct);
            }
        }
        progress?.Report(new RecheckProgress(step, 1, 1));
    }
}
