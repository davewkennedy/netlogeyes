using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using NetLogEyes.App.ViewModels;

namespace NetLogEyes.App.Views;

public partial class SitesView : UserControl
{
    public SitesView() => InitializeComponent();

    // Add a site: its name is typed, then its log folder chosen (5.6), as on Log sources.
    private async void AddFolder_Click(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not SitesViewModel vm || TopLevel.GetTopLevel(this) is not { } top) return;
        var folders = await top.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Choose the folder with the site's IIS log files",
            AllowMultiple = false,
        });
        if (folders.Count == 0 || folders[0].TryGetLocalPath() is not { } path) return;
        await vm.Main.AddFolderAsync(path);
    }
}
