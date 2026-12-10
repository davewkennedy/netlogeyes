using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Input;
using Avalonia.VisualTree;
using NetLogEyes.App.ViewModels;

namespace NetLogEyes.App.Views;

public partial class RawLogView : UserControl
{
    private Button? _openHeading;

    public RawLogView() => InitializeComponent();

    private RawLogViewModel? Vm => DataContext as RawLogViewModel;

    /// <summary>A heading was clicked: its menu opens (the command builds it).</summary>
    private void Header_Click(object? sender, RoutedEventArgs e) => _openHeading = sender as Button;

    /// <summary>Sort, OK and the like close the heading menu.</summary>
    private void CloseMenu_Click(object? sender, RoutedEventArgs e) => _openHeading?.Flyout?.Hide();

    /// <summary>
    /// Click a line: expand or collapse it (REQUIREMENTS 10.7). Here a click
    /// means "show detail", not "filter"; handled, so it never clears filters.
    /// </summary>
    private void Line_Pressed(object? sender, PointerPressedEventArgs e)
    {
        if (sender is not Control { DataContext: RawRowVM row } c
            || !e.GetCurrentPoint(c).Properties.IsLeftButtonPressed) return;
        e.Handled = true;
        if (Vm is { } vm) _ = vm.ToggleAsync(row);
    }

    /// <summary>Clicks inside an open line (selecting text) are not "empty space".</summary>
    private void Detail_Pressed(object? sender, PointerPressedEventArgs e)
    {
        if (sender is Control c && e.GetCurrentPoint(c).Properties.IsLeftButtonPressed) e.Handled = true;
    }

    /// <summary>Right-click a cell: Show only / Hide that value. One menu, built when asked.</summary>
    private void Cell_ContextRequested(object? sender, ContextRequestedEventArgs e)
    {
        if (Vm is not { } vm) return;
        var cell = (e.Source as Visual)?.GetSelfAndVisualAncestors().OfType<Control>()
            .FirstOrDefault(c => c.DataContext is RawCellVM);
        if (cell?.DataContext is not RawCellVM data) return;
        var menu = new ContextMenu { ItemsSource = vm.CellMenu(data) };
        menu.Classes.Add("choices");
        menu.Open(cell);
        e.Handled = true;
    }
}
