using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using NetLogEyes.App.Services;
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
            desktop.ShutdownRequested += (_, _) =>
            {
                vm.Shutdown();   // a running recheck stops; Dispose then waits for it to let go
                settings.Save(AppPaths.SettingsFile);
                data.Dispose();
            };
            _ = vm.StartAsync();
        }
        base.OnFrameworkInitializationCompleted();
    }
}
