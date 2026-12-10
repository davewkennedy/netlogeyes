using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using NetLogEyes.App.ViewModels;

namespace NetLogEyes.App.Views;

public partial class MainWindow : Window
{
    public MainWindow() => InitializeComponent();

    private async void AddFolder_Click(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel vm) return;
        var folders = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Choose the folder with your IIS log files",
            AllowMultiple = false,
        });
        if (folders.Count == 0 || folders[0].TryGetLocalPath() is not { } path) return;
        await vm.AddFolderAsync(path);
    }
}
