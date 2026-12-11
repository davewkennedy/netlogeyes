using Microsoft.Data.Sqlite;
using NetLogEyes.Core.Analysis;

namespace NetLogEyes.Core.Storage;

// CONTRACT for trap paths (REQUIREMENTS 7.7). Implemented by Dale; the UI
// (a "Trap paths" box per site on Log sources) is Bobby's.
//
//   IReadOnlyList<string> LogStore.TrapPaths(long siteId)
//       The site's trap paths, normalized ("/example-trap/"), in the order
//       saved. Empty when none.
//   int LogStore.SetTrapPaths(long siteId, IEnumerable<string> lines)
//       Saves the list (one path per line; blank lines and # comments are
//       skipped; "Disallow: /x/" and "/x/*" are accepted as "/x/";
//       duplicates, ignoring case, are dropped) and relabels, right away,
//       every visitor of the site that asked for a path under a trap that
//       was added, removed or changed. Returns how many visitors got a
//       new label or reason. About 0.8 s for a trap a few dozen visitors
//       hit on 1.3 M lines; a trap nobody hit costs nothing.
//       Throws ArgumentException for a line TrapPaths.Problem objects to.
//       Runs on the caller's thread: call it off the UI thread.
//   string? TrapPaths.Problem(string line)   (NetLogEyes.Core.Analysis)
//       Why one line can't be a trap path, or null; for showing next to
//       the box before saving.
//
// A visitor caught by a trap is Likely bot with the reason "Requested a
// trap path (/example-trap/)". A Known bot stays Known, and a label set by
// hand still wins.
public sealed partial class LogStore
{
    private static string TrapsKey(long siteId) => $"traps:{siteId}";

    /// <summary>The site's trap paths, normalized, in the order saved.</summary>
    public IReadOnlyList<string> TrapPaths(long siteId) => ReadTrapPaths(siteId, null);

    internal IReadOnlyList<string> ReadTrapPaths(long siteId, SqliteTransaction? tx)
    {
        using var cmd = Cmd("SELECT value FROM meta WHERE key = @k", tx, ("@k", TrapsKey(siteId)));
        return cmd.ExecuteScalar() is string v
            ? v.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            : Array.Empty<string>();
    }

    /// <summary>
    /// Saves the site's trap paths and relabels the visitors the change
    /// affects (REQUIREMENTS 7.7.3). Returns how many visitors got a new
    /// label or reason.
    /// </summary>
    public int SetTrapPaths(long siteId, IEnumerable<string> lines)
    {
        var list = new List<string>();
        foreach (var line in lines)
            if (Analysis.TrapPaths.Normalize(line) is { } path && !list.Contains(path, StringComparer.OrdinalIgnoreCase))
                list.Add(path);
        var old = TrapPaths(siteId);
        // Only visitors under a trap that came or went can change; a trap
        // whose case changed changes its reason text, so is counted too.
        var changed = old.Except(list, StringComparer.Ordinal).Concat(list.Except(old, StringComparer.Ordinal)).ToList();

        // Marked unchecked while it runs, so a stop part-way leaves the
        // site needing a recheck (which relabels everything) on next start.
        bool current = !NeedsRecheck(siteId);
        if (current && changed.Count > 0) SetRulesVersion(siteId, 0);
        if (list.Count == 0) Exec("DELETE FROM meta WHERE key = @k", ("@k", TrapsKey(siteId)));
        else Exec("INSERT OR REPLACE INTO meta(key, value) VALUES (@k, @v)",
            ("@k", TrapsKey(siteId)), ("@v", string.Join('\n', list)));
        if (changed.Count == 0) return 0;

        int done = RelabelUnder(siteId, changed);
        if (current) SetRulesVersion(siteId, RulesVersion);
        return done;
    }

    // Reclassifies the site's visitors that asked for anything under the
    // given traps: the URL dictionary is matched in C#, then one pass over
    // the site's requests finds who asked.
    private int RelabelUnder(long siteId, IReadOnlyList<string> traps)
    {
        var visitors = new List<long>();
        using (var tx = _db.BeginTransaction())
        {
            Exec("CREATE TEMP TABLE IF NOT EXISTS trap_uris(id INTEGER PRIMARY KEY)", tx);
            Exec("DELETE FROM trap_uris", tx);
            var hits = new List<long>();
            using (var cmd = Cmd("SELECT id, text FROM uris", tx))
            using (var r = cmd.ExecuteReader())
                while (r.Read())
                    if (Analysis.TrapPaths.Match(r.GetString(1), traps) is not null) hits.Add(r.GetInt64(0));
            if (hits.Count > 0)
            {
                using var ins = Cmd("INSERT INTO trap_uris(id) VALUES (@id)", tx, ("@id", 0L));
                ins.Prepare();
                foreach (var id in hits)
                {
                    ins.Parameters["@id"].Value = id;
                    ins.ExecuteNonQuery();
                }
                using var who = Cmd("""
                    SELECT DISTINCT visitor_id FROM requests
                    WHERE +site_id = @s AND uri_id IN (SELECT id FROM trap_uris) ORDER BY visitor_id
                    """, tx, ("@s", siteId));
                using var r = who.ExecuteReader();
                while (r.Read()) visitors.Add(r.GetInt64(0));
            }
            tx.Commit();
        }
        return visitors.Count == 0 ? 0 : new VisitorClassifier(this).Relabel(visitors);
    }
}
