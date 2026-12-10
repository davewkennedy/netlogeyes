using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.VisualTree;
using NetLogEyes.App.ViewModels;

namespace NetLogEyes.App.Views;

public partial class MainWindow : Window
{
    // Popups (flyouts, context menus, combo box lists) that are open, and when
    // the last one closed: a press that dismisses a popup is not a click on
    // empty space. Tool tips don't count.
    private static int _openPopups;
    private static DateTime _lastPopupClosed;

    static MainWindow() => Popup.IsOpenProperty.Changed.AddClassHandler<Popup>((p, e) =>
    {
        if (p.Child is ToolTip) return;
        if (e.NewValue is true) _openPopups++;
        else
        {
            _openPopups = Math.Max(0, _openPopups - 1);
            _lastPopupClosed = DateTime.UtcNow;
        }
    });

    public MainWindow()
    {
        InitializeComponent();
        // Bubbling and unhandled only: buttons, boxes, scroll bars, rows and
        // lines handle their own presses, so they never get here.
        DataArea.AddHandler(PointerPressedEvent, DataArea_PointerPressed, RoutingStrategies.Bubble);
    }

    /// <summary>A left click on empty space clears the session filters (with Undo).</summary>
    private void DataArea_PointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (e.Handled || DataContext is not MainViewModel vm) return;
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) return;
        if (_openPopups > 0 || (DateTime.UtcNow - _lastPopupClosed).TotalMilliseconds < 400) return;
        if (e.Source is Visual source && OnSomethingClickable(source)) return;
        vm.ClearAllFilters();
    }

    /// <summary>
    /// Some controls (combo boxes, for one) act on release and leave the press
    /// unhandled: a press inside any of these is never "empty space".
    /// </summary>
    private bool OnSomethingClickable(Visual source) =>
        source.GetSelfAndVisualAncestors().TakeWhile(v => v != DataArea).Any(v => v is Button or ComboBox
            or TextBox or ScrollBar or Thumb or Slider or SelectableTextBlock or ToggleSwitch or MenuItem
            or ListBoxItem or Avalonia.Controls.ContextMenu);

    /// <summary>Clicking a chip turns it on or off (its tool tip says so).</summary>
    private void Chip_Pressed(object? sender, PointerPressedEventArgs e)
    {
        if (sender is not Control { DataContext: FilterChip chip } c
            || !e.GetCurrentPoint(c).Properties.IsLeftButtonPressed) return;
        e.Handled = true;
        chip.Enabled = !chip.Enabled;
    }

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
