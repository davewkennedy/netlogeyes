using NetLogEyes.Core;

namespace NetLogEyes.App.Services;

/// <summary>
/// A small text log in the data folder (app.log) for start and shutdown
/// timing, so a "won't close" report can be diagnosed. Never throws; kept
/// under about 64 KB by starting again when it grows past that.
/// </summary>
public static class AppLog
{
    private static readonly object Gate = new();

    public static string FilePath => Path.Combine(AppPaths.DataFolder, "app.log");

    public static void Write(string message)
    {
        try
        {
            lock (Gate)
            {
                Directory.CreateDirectory(AppPaths.DataFolder);
                var path = FilePath;
                if (File.Exists(path) && new FileInfo(path).Length > 64 * 1024) File.Delete(path);
                File.AppendAllText(path, $"{DateTime.UtcNow:yyyy-MM-dd'T'HH:mm:ss.fff'Z'} [{Environment.ProcessId}] {message}{Environment.NewLine}");
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Logging must never stop the app.
        }
    }
}
