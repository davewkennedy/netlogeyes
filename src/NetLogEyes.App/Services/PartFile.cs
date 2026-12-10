namespace NetLogEyes.App.Services;

/// <summary>
/// Exports are written to "name.ext.part" and renamed when complete, so a
/// half-written file never looks finished. These helpers remove the part
/// file when an export stops, and never throw.
/// </summary>
public static class PartFile
{
    public static string For(string path) => path + ".part";

    public static void Delete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            AppLog.Write($"couldn't remove {path}: {e.Message}");
        }
    }
}
