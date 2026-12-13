using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.LogicalTree;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform.Storage;
using Avalonia.Styling;
using Avalonia.Threading;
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
        DataContextChanged += (_, _) =>
        {
            if (DataContext is not MainViewModel vm) return;
            Controls.ResizableTable.Saved = vm.TableColumns;
            ProvideServices(vm);
            // A menu item that changes the page (Add to IP Addresses) leaves no flyout behind.
            vm.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(MainViewModel.Page)) RecentButton.Flyout?.Hide(); };
        };
        // Esc and Ctrl+F first, before the focused control sees them.
        AddHandler(KeyDownEvent, Window_KeyDown, RoutingStrategies.Tunnel);
        // The mouse's back and forward buttons, wherever the pointer is (11.10).
        AddHandler(PointerPressedEvent, Window_SideButton, RoutingStrategies.Tunnel);
        // A dialog that opens takes the keyboard focus (and Tab cycles in it).
        foreach (var overlay in this.GetLogicalDescendants().OfType<Border>().Where(b => b.Classes.Contains("overlay")))
            overlay.PropertyChanged += (_, e) =>
            {
                if (e.Property == IsVisibleProperty && e.NewValue is true)
                    Dispatcher.UIThread.Post(() => FocusFirst(overlay), DispatcherPriority.Background);
            };
    }

    private static void FocusFirst(Control container) =>
        container.GetVisualDescendants().OfType<InputElement>()
            .FirstOrDefault(c => c.Focusable && c.IsEffectivelyEnabled && c.IsEffectivelyVisible && c is not ScrollViewer)
            ?.Focus(NavigationMethod.Tab);

    /// <summary>
    /// Esc closes the dialog on top (the Cancel or Close button's job);
    /// Ctrl+F goes to the search where the screen has one. (Ctrl+Z, Undo
    /// Clear filters, is a KeyBinding in MainWindow.axaml.)
    /// </summary>
    private void Window_KeyDown(object? sender, KeyEventArgs e)
    {
        if (DataContext is not MainViewModel vm) return;
        if (e.Key == Key.Escape && e.KeyModifiers == KeyModifiers.None)
        {
            if (vm.Confirm is not null) vm.ConfirmNoCommand.Execute(null);
            else if (vm.RawLog.CsvOpen) vm.RawLog.CloseCsvCommand.Execute(null);
            else if (vm.Pdf.IsOpen) vm.Pdf.CancelCommand.Execute(null);
            else return;   // flyouts and menus close themselves
            e.Handled = true;
        }
        else if (e.Key == Key.F && e.KeyModifiers == KeyModifiers.Control)
        {
            e.Handled = vm.IsSettings ? SettingsPage.FocusSearch() : vm.IsRawLog && RawLogPage.OpenSearch();
        }
    }

    // ---------------------------------------------- services for the view model

    /// <summary>File pickers, the clipboard and off-screen rendering, which need this window.</summary>
    public void ProvideServices(MainViewModel vm)
    {
        vm.PickSavePath = async (title, suggested, ext) =>
        {
            var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = title,
                SuggestedFileName = suggested,
                DefaultExtension = ext,
                ShowOverwritePrompt = true,
                FileTypeChoices = new[] { new FilePickerFileType(ext.ToUpperInvariant() + " file") { Patterns = new[] { "*." + ext } } },
            });
            return file?.TryGetLocalPath();
        };
        vm.PickOpenPath = async (title, ext) =>
        {
            var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = title,
                AllowMultiple = false,
                FileTypeFilter = new[]
                {
                    new FilePickerFileType(ext.ToUpperInvariant() + " file") { Patterns = new[] { "*." + ext } },
                    FilePickerFileTypes.All,
                },
            });
            return files.Count == 0 ? null : files[0].TryGetLocalPath();
        };
        vm.CopyText = async text => { if (Clipboard is { } c) await c.SetTextAsync(text); };
        vm.RenderLight = RenderLightAsync;
        vm.OpenFolder = async folder => await Launcher.LaunchDirectoryInfoAsync(new DirectoryInfo(folder));
        vm.OpenUrl = async url => await Launcher.LaunchUriAsync(new Uri(url));
    }

    /// <summary>
    /// Renders <paramref name="content"/> in the Light theme, whatever the
    /// app's theme (REQUIREMENTS 12.7), about 1,200 pixels wide, and
    /// returns a PNG. The control sits for a moment in an invisible canvas
    /// (Opacity 0), so it gets the app's styles and resources but is never
    /// seen; the bitmap renders it at full opacity.
    /// </summary>
    public async Task<byte[]?> RenderLightAsync(Control content, double width)
    {
        var scope = new ThemeVariantScope
        {
            RequestedThemeVariant = ThemeVariant.Light,
            Width = width,
            Child = new Border { Background = Brushes.White, Child = content },
        };
        RenderHost.Children.Add(scope);
        try
        {
            await Dispatcher.UIThread.InvokeAsync(() => { }, DispatcherPriority.Background);
            scope.Measure(new Size(width, double.PositiveInfinity));
            scope.Arrange(new Rect(0, 0, width, scope.DesiredSize.Height));
            scope.UpdateLayout();
            var size = scope.Bounds.Size;
            if (size.Width < 1 || size.Height < 1) return null;
            // About 1,200 px wide: crisp in print, not huge (Core's advice).
            double scale = Math.Max(1, 1200 / size.Width);
            using var bitmap = new RenderTargetBitmap(
                new PixelSize((int)Math.Ceiling(size.Width * scale), (int)Math.Ceiling(size.Height * scale)),
                new Vector(96 * scale, 96 * scale));
            bitmap.Render(scope);
            using var png = new MemoryStream();
            bitmap.Save(png);
            return png.ToArray();
        }
        finally
        {
            RenderHost.Children.Remove(scope);
        }
    }

    /// <summary>A recent visitor picked: its address goes in the Exclude box (8.8.2).</summary>
    private void Recent_Click(object? sender, RoutedEventArgs e)
    {
        if (sender is Control { DataContext: RecentAddressItem item } && DataContext is MainViewModel vm)
        {
            vm.PickRecent(item);
            RecentButton.Flyout?.Hide();
        }
    }

    /// <summary>Back and Forward; not while a dialog is open.</summary>
    private void Window_SideButton(object? sender, PointerPressedEventArgs e)
    {
        var kind = e.GetCurrentPoint(this).Properties.PointerUpdateKind;
        if (kind is not (PointerUpdateKind.XButton1Pressed or PointerUpdateKind.XButton2Pressed)) return;
        e.Handled = true;
        if (DataContext is not MainViewModel vm || vm.Confirm is not null || vm.RawLog.CsvOpen || vm.Pdf.IsOpen) return;
        if (kind == PointerUpdateKind.XButton1Pressed) vm.GoBack();
        else vm.GoForward();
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

    /// <summary>A press on the time chip is not a click on empty space.</summary>
    private void TimeChip_Pressed(object? sender, PointerPressedEventArgs e) => e.Handled = true;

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
