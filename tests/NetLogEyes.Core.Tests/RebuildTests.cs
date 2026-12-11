using Microsoft.Data.Sqlite;
using NetLogEyes.Core.Storage;
using static NetLogEyes.Core.Tests.StoredLabelTests;

namespace NetLogEyes.Core.Tests;

// Upgrading to schema 3 adds requests.label; Recheck then builds the
// requests table again in one pass (LogStore.RebuildRequests) instead of
// filling the column row by row. These tests hold the rebuilt table to a
// fresh one: same definition, same rows, same answers, and safe to stop.

public class RebuildTests
{
    // Makes the fixture's database look like one from schema 2, and opens
    // it again with this version (which adds the column and asks for the
    // rebuild).
    private static LogStore Downgrade(Fixture fx)
    {
        var path = fx.Store.Path;
        fx.Store.Dispose();
        using (var db = new SqliteConnection($"Data Source={path};Pooling=False"))
        {
            db.Open();
            using var cmd = db.CreateCommand();
            cmd.CommandText = """
                ALTER TABLE requests DROP COLUMN label; ALTER TABLE visits DROP COLUMN exit_uri_id;
                UPDATE meta SET value = '2' WHERE key = 'schema';
                UPDATE meta SET value = '2' WHERE key LIKE 'rules:%';
                """;
            cmd.ExecuteNonQuery();
        }
        return new LogStore(path);
    }

    private static List<string> Rows(LogStore s, string sql)
    {
        var list = new List<string>();
        using var cmd = s.Cmd(sql);
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var cells = new object[r.FieldCount];
            r.GetValues(cells);
            list.Add(string.Join("|", cells.Select(c => c is DBNull ? "null" : Convert.ToString(c, System.Globalization.CultureInfo.InvariantCulture))));
        }
        return list;
    }

    private const string Definition =
        "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE tbl_name IN ('requests', 'visits') ORDER BY type, name";

    // Columns, indexes and foreign keys of every table, by PRAGMA, so text
    // differences in other tables' definitions (an added column is appended
    // as written) don't count.
    private static List<string> Shape(LogStore s)
    {
        var list = new List<string>();
        foreach (var table in Rows(s, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"))
        {
            list.Add("table " + table);
            list.AddRange(Rows(s, $"SELECT name, type, \"notnull\", dflt_value, pk FROM pragma_table_info('{table}')"));
            list.AddRange(Rows(s, $"SELECT name, \"unique\", origin, partial FROM pragma_index_list('{table}') ORDER BY name"));
            list.AddRange(Rows(s, $"SELECT \"table\", \"from\", \"to\" FROM pragma_foreign_key_list('{table}')"));
        }
        list.AddRange(Rows(s, "SELECT type, name FROM sqlite_master WHERE type IN ('trigger', 'view')"));
        return list;
    }

    private const string AllRequests = "SELECT * FROM requests ORDER BY id";
    private const string AllVisits = "SELECT * FROM visits ORDER BY id";

    [Fact]
    public void The_upgrade_rebuilds_requests_exactly_as_a_fresh_database_has_it()
    {
        using var fresh = Make();
        using var fx = Make();
        Override(fx);
        var rows = Rows(fx.Store, AllRequests);
        var visits = Rows(fx.Store, AllVisits);
        var before = Everything(fx, fx.Store);

        using var store = Downgrade(fx);
        Assert.True(store.RebuildPending);
        var result = store.Recheck(fx.Site.Id);
        Assert.Null(result.Warning);
        Assert.False(store.RebuildPending);
        Assert.False(store.NeedsRecheck(fx.Site.Id));

        Assert.Equal(Rows(fresh.Store, Definition), Rows(store, Definition));
        Assert.Equal(Shape(fresh.Store), Shape(store));
        Assert.Equal(new[] { "ok" }, Rows(store, "PRAGMA integrity_check"));
        Assert.Equal(rows, Rows(store, AllRequests)); // every line, every column, labels included
        Assert.Equal(visits, Rows(store, AllVisits)); // exit pages included
        AssertInStep(store);
        AssertExitsRight(store);
        Assert.Equal(before, Everything(fx, store));

        // Opening it again finds nothing more to do.
        store.Dispose();
        using var again = new LogStore(store.Path);
        Assert.False(again.RebuildPending);
        Assert.False(again.NeedsRecheck(fx.Site.Id));
    }

    [Fact]
    public void A_fresh_database_never_rebuilds()
    {
        using var fx = Make();
        Assert.False(fx.Store.RebuildPending);
        var id = Rows(fx.Store, "SELECT rootpage FROM sqlite_master WHERE name = 'requests'");
        fx.Store.Recheck(fx.Site.Id);
        Assert.Equal(id, Rows(fx.Store, "SELECT rootpage FROM sqlite_master WHERE name = 'requests'"));
    }

    [Fact]
    public void Short_of_disk_space_it_updates_in_place_with_a_warning_and_rebuilds_later()
    {
        using var fx = Make();
        Override(fx);
        var rows = Rows(fx.Store, AllRequests);
        var before = Everything(fx, fx.Store);

        using var store = Downgrade(fx);
        store.FreeSpaceForTests = 1024;
        var result = store.Recheck(fx.Site.Id);
        Assert.Contains("Not enough free disk space", result.Warning);
        Assert.True(store.RebuildPending); // tried again next time
        Assert.False(store.NeedsRecheck(fx.Site.Id));
        Assert.Equal(rows, Rows(store, AllRequests));
        Assert.Equal(before, Everything(fx, store));

        store.FreeSpaceForTests = null;
        Assert.Null(store.Recheck(fx.Site.Id).Warning);
        Assert.False(store.RebuildPending);
        Assert.Equal(rows, Rows(store, AllRequests));
    }

    [Fact]
    public void Stopped_part_way_the_old_table_is_untouched_and_the_next_recheck_starts_over()
    {
        using var fx = Make();
        Override(fx);
        var rows = Rows(fx.Store, AllRequests);
        var before = Everything(fx, fx.Store);

        var store = Downgrade(fx);
        var oldRows = Rows(store, AllRequests);
        var oldVisits = Rows(store, AllVisits);
        var oldDefinition = Rows(store, Definition);
        using var stop = new CancellationTokenSource();
        // The step reports once before the copy and once per batch; stopping
        // at the batch report lets the copy run and the old table go, and the
        // stop lands just before the indexes.
        int reports = 0;
        var progress = new SyncProgress(p =>
        {
            if (p.Step == "Rebuilding the request table" && ++reports == 2) stop.Cancel();
        });
        Assert.ThrowsAny<OperationCanceledException>(() => store.Recheck(fx.Site.Id, progress, stop.Token));
        store.Dispose();

        using var reopened = new LogStore(store.Path);
        Assert.True(reopened.RebuildPending);
        Assert.True(reopened.NeedsRecheck(fx.Site.Id));
        Assert.Equal(oldDefinition, Rows(reopened, Definition));
        Assert.Equal(oldRows, Rows(reopened, AllRequests));
        Assert.Equal(oldVisits, Rows(reopened, AllVisits));
        Assert.Empty(Rows(reopened, "SELECT name FROM sqlite_master WHERE name LIKE '%_old'"));

        reopened.Recheck(fx.Site.Id);
        Assert.False(reopened.RebuildPending);
        Assert.Equal(rows, Rows(reopened, AllRequests));
        Assert.Equal(before, Everything(fx, reopened));
    }

    private sealed class SyncProgress(Action<RecheckProgress> report) : IProgress<RecheckProgress>
    {
        public void Report(RecheckProgress value) => report(value);
    }
}
