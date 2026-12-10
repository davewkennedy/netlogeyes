using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Avalonia;
using NetLogEyes.App.Services;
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
        try
        {
            BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }
        finally
        {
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

    private static bool BringOtherCopyForward()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var me = Process.GetCurrentProcess();
            foreach (var p in Process.GetProcessesByName(me.ProcessName))
            {
                using (p)
                {
                    if (p.Id == me.Id || p.MainWindowHandle == IntPtr.Zero) continue;
                    if (IsIconic(p.MainWindowHandle)) ShowWindow(p.MainWindowHandle, 9 /* SW_RESTORE */);
                    return SetForegroundWindow(p.MainWindowHandle);
                }
            }
        }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
        }
        return false;
    }

    private static void TellAlreadyRunning()
    {
        const string text = "NetLogEyes is already running. Switch to the open window.";
        if (OperatingSystem.IsWindows()) MessageBoxW(IntPtr.Zero, text, "NetLogEyes", 0x40 /* MB_ICONINFORMATION */);
        else Console.Error.WriteLine(text);
    }

    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr hWnd, int cmd);
    [DllImport("user32.dll")] private static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);
}
