using System.Globalization;
using System.Text.Json;

namespace NetLogEyes.Core.Storage;

// Automatic import settings and status (REQUIREMENTS 5.8). Both live in
// meta, keyed by source, so no schema change; RemoveSource and RemoveSite
// delete them.
// The contract for the app is at the top of SourceWatcher.cs.
public sealed partial class LogStore
{
    private static string AutoImportKey(long sourceId) => $"auto-import:{sourceId}";
    private static string ImportStatusKey(long sourceId) => $"import-status:{sourceId}";

    /// <summary>Turns automatic import on or off for a source (5.8.1).</summary>
    public void SetAutoImport(long sourceId, bool on)
    {
        SourceRow(sourceId); // throws for an unknown source
        if (on) Exec("INSERT OR REPLACE INTO meta(key, value) VALUES (@k, '1')", ("@k", AutoImportKey(sourceId)));
        else Exec("DELETE FROM meta WHERE key = @k", ("@k", AutoImportKey(sourceId)));
    }

    public bool GetAutoImport(long sourceId)
    {
        using var cmd = Cmd("SELECT value FROM meta WHERE key = @k", ("@k", AutoImportKey(sourceId)));
        return cmd.ExecuteScalar() is "1";
    }

    /// <summary>Every source, of every site, with automatic import on.</summary>
    public IReadOnlyList<SourceInfo> AutoImportSources() =>
        Sites().SelectMany(s => Sources(s.Id)).Where(s => s.AutoImport).ToList();

    /// <summary>How the source's last import went, or null if never (5.8.6).</summary>
    public ImportStatus? GetImportStatus(long sourceId)
    {
        using var cmd = Cmd("SELECT value FROM meta WHERE key = @k", ("@k", ImportStatusKey(sourceId)));
        if (cmd.ExecuteScalar() is not string json) return null;
        try
        {
            var s = JsonSerializer.Deserialize<StoredStatus>(json);
            return s is null ? null : new ImportStatus(
                DateTime.Parse(s.Utc, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal),
                s.NewLines, s.Error);
        }
        catch (Exception e) when (e is JsonException or FormatException)
        {
            return null;
        }
    }

    // Only for a folder that is there: an automatic import can finish after
    // its folder was removed, and ids are used again.
    private void SetImportStatus(long sourceId, ImportStatus status)
    {
        var json = JsonSerializer.Serialize(new StoredStatus(
            status.Utc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture), status.NewLines, status.Error));
        Exec("INSERT OR REPLACE INTO meta(key, value) SELECT @k, @v WHERE EXISTS (SELECT 1 FROM sources WHERE id = @id)",
            ("@k", ImportStatusKey(sourceId)), ("@v", json), ("@id", sourceId));
    }

    private sealed record StoredStatus(string Utc, long NewLines, string? Error);
}
