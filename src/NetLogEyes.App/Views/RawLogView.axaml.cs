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

    /// <summary>Click a line: expand or collapse it (REQUIREMENTS 10.7).</summary>
    private void Line_Tapped(object? sender, TappedEventArgs e)
    {
        if (sender is Control { DataContext: RawRowVM row } && Vm is { } vm) _ = vm.ToggleAsync(row);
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
