using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using NetLogEyes.App.ViewModels;

namespace NetLogEyes.App.Views;

public partial class SettingsView : UserControl
{
    public SettingsView() => InitializeComponent();

    // Countries: a DB-IP file the user downloaded, checked and copied into the data folder (6.7).
    private async void ChooseCountryFile_Click(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not SettingsViewModel vm || TopLevel.GetTopLevel(this) is not { } top) return;
        var files = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Choose the DB-IP IP to Country Lite file (dbip-country-lite-yyyy-mm.csv.gz)",
            AllowMultiple = false,
            FileTypeFilter = new[]
            {
                new FilePickerFileType("DB-IP CSV file") { Patterns = new[] { "dbip-*.csv.gz", "dbip-*.csv" } },
                FilePickerFileTypes.All,
            },
        });
        if (files.Count == 0 || files[0].TryGetLocalPath() is not { } path) return;
        await vm.Main.UseCountryFileAsync(path);
    }

    /// <summary>Ctrl+F: the time zone search, when it's showing.</summary>
    public bool FocusSearch()
    {
        if (!ZoneSearchBox.IsEffectivelyVisible) return false;
        ZoneSearchBox.Focus();
        ZoneSearchBox.SelectAll();
        return true;
    }
}
