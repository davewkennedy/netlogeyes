using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using NetLogEyes.App.Services;
using NetLogEyes.Service;
using NetLogEyes.App.ViewModels;
using NetLogEyes.App.Views;
using NetLogEyes.Core;

namespace NetLogEyes.App;

public partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var data = new DataService(AppPaths.Database);
            var settings = AppSettings.Load(AppPaths.SettingsFile);
            var vm = new MainViewModel(data, settings);
            desktop.MainWindow = new MainWindow { DataContext = vm };
            AppLog.Write("start");
            var autoSave = SettingsAutoSave.Start(settings, AppPaths.SettingsFile);   // kept alive by the handler below
            desktop.ShutdownRequested += (_, _) =>
            {
                // Closing must never hang (Peggy, milestone 3): running work
                // (recheck, import, CSV, PDF) is cancelled, then the database
                // gets at most 5 s to be let go before the process just exits.
                var clock = System.Diagnostics.Stopwatch.StartNew();
                AppLog.Write("shutdown requested" + (vm.Busy ? " (busy)" : ""));
                vm.Shutdown();
                autoSave.Dispose();
                try { settings.Save(AppPaths.SettingsFile); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { AppLog.Write("settings not saved: " + e.Message); }
                bool closed = data.Close(TimeSpan.FromSeconds(5));
                AppLog.Write(closed
                    ? $"database closed after {clock.ElapsedMilliseconds} ms"
                    : $"database still busy after {clock.ElapsedMilliseconds} ms; exiting without closing it");
            };
            _ = vm.StartAsync();
        }
        base.OnFrameworkInitializationCompleted();
    }
}
