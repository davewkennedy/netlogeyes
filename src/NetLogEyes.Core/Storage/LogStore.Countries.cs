using Microsoft.Data.Sqlite;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Geo;

namespace NetLogEyes.Core.Storage;

// Each address's country (REQUIREMENTS 6.7), worked out once and kept with
// the address in ips.country, so filters, sorting and the raw log read it
// like any other column. An import gives new addresses theirs as they are
// added (Dictionaries.Ip); FillCountries gives the rest theirs, in batches,
// when there is a country file: the addresses an older version added, the
// ones added while there was no file, and all of them again when the file
// changes (a newer month). Meta "geo_file" names the file they came from.
public sealed partial class LogStore
{
    private const string CountryFileKey = "geo_file";
    private const string CountryTodoIndex = "ix_ips_country_todo";

    /// <summary>The country file in use; null when there is none (addresses then get no country).</summary>
    public CountryTable? Countries { get; set; }

    // The addresses still to do, so finding them (and knowing there are
    // none) doesn't read the whole table. Tiny once they're done.
    private void EnsureCountryIndex() =>
        Exec($"CREATE INDEX IF NOT EXISTS {CountryTodoIndex} ON ips(id) WHERE country IS NULL");

    /// <summary>The file the addresses' countries came from (its name), or null.</summary>
    public string? CountryFile
    {
        get
        {
            using var cmd = Cmd("SELECT value FROM meta WHERE key = @k", ("@k", CountryFileKey));
            return cmd.ExecuteScalar() as string;
        }
    }

    /// <summary>
    /// Whether FillCountries has work: a country file is loaded, and some
    /// addresses have no country yet or got theirs from another file.
    /// </summary>
    public bool NeedsCountries => Countries is { } table && (CountryFile != table.FileName || CountriesToDo > 0);

    /// <summary>Addresses with no country worked out yet (as many as need doing, with another file).</summary>
    public long CountriesToDo
    {
        get
        {
            if (Countries is { } table && CountryFile != table.FileName) return AddressCount;
            using var cmd = Cmd("SELECT COUNT(*) FROM ips WHERE country IS NULL");
            return (long)cmd.ExecuteScalar()!;
        }
    }

    /// <summary>Every address in the database.</summary>
    public long AddressCount
    {
        get
        {
            using var cmd = Cmd("SELECT COUNT(*) FROM ips");
            return (long)cmd.ExecuteScalar()!;
        }
    }

    /// <summary>
    /// Gives up to <paramref name="batch"/> addresses their country from the
    /// file in use, and returns how many it did: 0 when all have one (or
    /// there is no file). With a file other than the one the countries came
    /// from, the first call forgets them all, so every address gets its
    /// country again. Stopped part way, the next calls carry on.
    /// </summary>
    public int FillCountries(int batch = 20_000)
    {
        if (Countries is not { } table) return 0;
        if (CountryFile != table.FileName)
        {
            using var reset = _db.BeginTransaction();
            Exec("UPDATE ips SET country = NULL WHERE country IS NOT NULL", reset);
            Exec("INSERT OR REPLACE INTO meta(key, value) VALUES (@k, @v)", reset, ("@k", CountryFileKey), ("@v", table.FileName));
            reset.Commit();
        }
        var todo = new List<(long Id, byte[] Key)>(batch);
        using (var cmd = Cmd("SELECT id, sort_key, text FROM ips WHERE country IS NULL ORDER BY id LIMIT @n", ("@n", batch)))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                todo.Add((r.GetInt64(0), r.IsDBNull(1) ? IpRange.SortKey(r.GetString(2)) : (byte[])r.GetValue(1)));
        if (todo.Count == 0) return 0;
        using var tx = _db.BeginTransaction();
        using (var set = Cmd("UPDATE ips SET country = @c WHERE id = @id", tx, ("@c", ""), ("@id", 0L)))
        {
            set.Prepare();
            foreach (var (id, key) in todo)
            {
                set.Parameters["@c"].Value = table.Lookup(key);
                set.Parameters["@id"].Value = id;
                set.ExecuteNonQuery();
            }
        }
        tx.Commit();
        return todo.Count;
    }

    /// <summary>Every address gets its country now (tests and the command line).</summary>
    public void FillAllCountries()
    {
        while (FillCountries() > 0) { }
    }
}
