using Microsoft.Data.Sqlite;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.Core.Storage;

// The user's visitor flags (REQUIREMENTS 7.8). The CSV file is the record;
// the flags table is a copy of it, so that an import (the command line's
// too) can give a new visitor its flag as it is added, on any site.
// visitors.override_label and requests.label follow from the table.
public sealed partial class LogStore
{
    private const string FlagsKey = "flags";

    /// <summary>The flags as last given to <see cref="SetFlags"/>.</summary>
    public IReadOnlyList<VisitorFlag> Flags()
    {
        using var cmd = Cmd("SELECT ip, agent, label FROM flags ORDER BY id");
        return ReadFlags(cmd);
    }

    private static IReadOnlyList<VisitorFlag> ReadFlags(SqliteCommand cmd)
    {
        var list = new List<VisitorFlag>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(new VisitorFlag(r.GetString(0), r.IsDBNull(1) ? null : r.GetString(1), (VisitorLabel)r.GetInt32(2)));
        return list;
    }

    /// <summary>
    /// Labels set before flags were app-wide (one visitor on one site), in a
    /// database that has never been given a flag list; otherwise none. Where
    /// two sites disagree, the visitor seen last wins.
    /// </summary>
    public IReadOnlyList<VisitorFlag> OverridesBeforeFlags()
    {
        using (var known = Cmd("SELECT 1 FROM meta WHERE key = @k", ("@k", FlagsKey)))
            if (known.ExecuteScalar() is not null) return Array.Empty<VisitorFlag>();
        using var cmd = Cmd("""
            SELECT i.text, a.text, v.override_label FROM visitors v
            JOIN ips i ON i.id = v.ip_id JOIN agents a ON a.id = v.agent_id
            WHERE v.override_label IS NOT NULL ORDER BY v.last_ts, v.id
            """);
        IReadOnlyList<VisitorFlag> list = Array.Empty<VisitorFlag>();
        foreach (var f in ReadFlags(cmd)) list = VisitorFlags.Set(list, f);
        return list;
    }

    /// <summary>
    /// Makes these the user's flags, on every site: visitors they cover get
    /// their label, and visitors no longer covered go back to the automatic
    /// one. The requests' stored labels change in the same transaction, so
    /// every query sees the new labels at once. Returns how many visitors
    /// changed.
    /// </summary>
    public int SetFlags(IReadOnlyList<VisitorFlag> flags)
    {
        using var tx = _db.BeginTransaction();
        Exec("DELETE FROM flags", tx);
        foreach (var f in flags)
            Exec("INSERT INTO flags(ip, ip_key, agent, label) VALUES (@i, @k, @a, @l)", tx,
                ("@i", f.Ip), ("@k", IpRange.SortKey(f.Ip)), ("@a", f.Agent), ("@l", (int)f.Label));
        Exec("INSERT OR REPLACE INTO meta(key, value) VALUES (@k, '1')", tx, ("@k", FlagsKey));

        // Only visitors that had a flag, or whose address has one now, are
        // looked at, and only those whose flag changed are written.
        Exec("DROP TABLE IF EXISTS temp.flag_changes", tx);
        Exec($"""
            CREATE TEMP TABLE flag_changes AS
            SELECT x.id, x.want FROM (
                SELECT v.id, v.override_label AS was, ({FlagFor("v.ip_id", "v.agent_id")}) AS want
                FROM visitors v
                WHERE v.override_label IS NOT NULL
                   OR v.ip_id IN (SELECT i.id FROM ips i JOIN flags f ON f.ip_key = i.sort_key)
            ) x WHERE x.was IS NOT x.want
            """, tx);
        Exec("UPDATE visitors SET override_label = c.want FROM temp.flag_changes c WHERE visitors.id = c.id", tx);
        Exec("""
            UPDATE requests SET label = (SELECT COALESCE(v.override_label, v.label) FROM visitors v WHERE v.id = requests.visitor_id)
            WHERE visitor_id IN (SELECT id FROM temp.flag_changes)
            """, tx);
        int changed;
        using (var count = Cmd("SELECT COUNT(*) FROM temp.flag_changes", tx)) changed = (int)(long)count.ExecuteScalar()!;
        Exec("DROP TABLE temp.flag_changes", tx);
        tx.Commit();
        return changed;
    }

    // The flag's label for an address and agent (ids), or NULL: the exact
    // visitor's flag before the whole address's.
    private static string FlagFor(string ipId, string agentId) => $"""
        SELECT f.label FROM ips fi JOIN flags f ON f.ip_key = fi.sort_key
        WHERE fi.id = {ipId} AND (f.agent IS NULL OR f.agent = (SELECT fa.text FROM agents fa WHERE fa.id = {agentId}))
        ORDER BY f.agent IS NULL LIMIT 1
        """;
}
