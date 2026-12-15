using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Avalonia;
using NetLogEyes.Service;
using NetLogEyes.Core;

namespace NetLogEyes.App;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // One copy per database: two would fight over the same file and a
        // forgotten second copy looks like "it won't close".
        using var single = new Mutex(initiallyOwned: true, MutexName(AppPaths.Database), out bool first);
        if (!first)
        {
            AppLog.Write("second copy started; the first one is brought forward");
            if (!BringOtherCopyForward()) TellAlreadyRunning();
            return 0;
        }
        WriteOwner();
        try
        {
            BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }
        finally
        {
            try { File.Delete(OwnerFile); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            single.ReleaseMutex();
            AppLog.Write("exit");
        }
        return 0;
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();

    /// <summary>A mutex name for this database (per user session: "Local\").</summary>
    private static string MutexName(string database)
    {
        var full = Path.GetFullPath(database);
        if (OperatingSystem.IsWindows()) full = full.ToUpperInvariant();
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(full)))[..16];
        return (OperatingSystem.IsWindows() ? @"Local\" : "") + "NetLogEyes-" + hash;
    }

    // ------------------------------------------------- the copy already running

    // The copy holding a database writes its process id next to it, so a
    // second copy brings forward that one and not any NetLogEyes (another
    // copy may be open on another database via NETLOGEYES_DATA).
    private static string OwnerFile => AppPaths.Database + ".owner";

    private static void WriteOwner()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(OwnerFile))!);
            File.WriteAllText(OwnerFile, Environment.ProcessId.ToString());
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    private static bool BringOtherCopyForward()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            if (!int.TryParse(File.ReadAllText(OwnerFile).Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int pid)) return false;
            using var me = Process.GetCurrentProcess();
            using var p = Process.GetProcessById(pid);
            // A stale file can name a process id that is now something else.
            if (p.Id == me.Id || p.ProcessName != me.ProcessName || p.MainWindowHandle == IntPtr.Zero) return false;
            if (IsIconic(p.MainWindowHandle)) ShowWindow(p.MainWindowHandle, 9 /* SW_RESTORE */);
            return SetForegroundWindow(p.MainWindowHandle);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException
                                       or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    private static void TellAlreadyRunning()
    {
        const string text = "NetLogEyes is already running with this database. Switch to the open window.";
        if (OperatingSystem.IsWindows()) MessageBoxW(IntPtr.Zero, text, "NetLogEyes", 0x40 /* MB_ICONINFORMATION */);
        else Console.Error.WriteLine(text);
    }

    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr hWnd, int cmd);
    [DllImport("user32.dll")] private static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);
}
