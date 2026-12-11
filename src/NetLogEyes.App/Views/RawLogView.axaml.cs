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

    // Ctrl+F opens the first of these columns whose menu is a search (many
    // values, 10.9.3); one with few values has a checkbox list instead.
    private static readonly NetLogEyes.Core.Analysis.RawColumn[] SearchOrder =
    {
        NetLogEyes.Core.Analysis.RawColumn.Page, NetLogEyes.Core.Analysis.RawColumn.Agent,
        NetLogEyes.Core.Analysis.RawColumn.Referrer, NetLogEyes.Core.Analysis.RawColumn.Ip,
    };

    /// <summary>Ctrl+F: opens a column search (Page first) with the cursor in its box.</summary>
    public bool OpenSearch()
    {
        var headings = this.GetVisualDescendants().OfType<Button>()
            .Where(b => b.DataContext is RawColumnVM && b.Flyout is Flyout).ToList();
        var candidates = SearchOrder
            .Select(c => headings.FirstOrDefault(b => ((RawColumnVM)b.DataContext!).Column == c))
            .OfType<Button>().ToList();
        if (candidates.Count == 0) return false;
        _ = OpenSearchAsync(candidates);
        return true;
    }

    private async Task OpenSearchAsync(List<Button> candidates)
    {
        // Each menu learns its kind by loading its values: load them all
        // (without showing them), then open the first search.
        foreach (var b in candidates) ((RawColumnVM)b.DataContext!).OpenCommand.Execute(null);
        var until = DateTime.UtcNow.AddSeconds(10);
        Button? pick = null;
        while (DateTime.UtcNow < until)
        {
            var menus = candidates.Select(b => ((RawColumnVM)b.DataContext!).Menu).ToList();
            int first = menus.FindIndex(m => m is { Loading: false, IsSearch: true });
            // Settled once every column before the first search knows it's a list.
            if (first >= 0 && menus.Take(first).All(m => m is { Loading: false } && (m.IsList || m.HasMessage)))
            {
                pick = candidates[first];
                break;
            }
            if (menus.All(m => m is { Loading: false } && (m.IsList || m.IsSearch || m.HasMessage))) break;
            await Task.Delay(50);
        }
        pick ??= candidates[0];
        if (pick.Flyout is not Flyout flyout) return;
        _openHeading = pick;
        flyout.ShowAt(pick);
        // The box shows a moment after the menu opens.
        for (int i = 0; i < 40; i++)
        {
            var box = (flyout.Content as Control)?.GetVisualDescendants().OfType<TextBox>()
                .FirstOrDefault(t => t.IsEffectivelyVisible);
            if (box is not null) { box.Focus(); box.SelectAll(); return; }
            await Task.Delay(50);
        }
    }


    // The time column's range (10.9.6): applied, the menu closes.
    private void Quick_Click(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: AutoFilterViewModel menu, Tag: string which })
        {
            menu.Quick(which);
            _openHeading?.Flyout?.Hide();
        }
    }

    private void ApplyRange_Click(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: AutoFilterViewModel menu } && menu.ApplyRange()) _openHeading?.Flyout?.Hide();
    }

    private void ClearRange_Click(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: AutoFilterViewModel menu })
        {
            menu.ClearRange();
            _openHeading?.Flyout?.Hide();
        }
    }

    /// <summary>Sort, OK and the like close the heading menu.</summary>
    // Click runs before the button's Command. Hiding the flyout here at once
    // detached the menu before its command ran, so sort, OK and Clear did
    // nothing when clicked (Shots called the commands directly). Close it
    // after the command has run.
    private void CloseMenu_Click(object? sender, RoutedEventArgs e) =>
        Avalonia.Threading.Dispatcher.UIThread.Post(() => _openHeading?.Flyout?.Hide());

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
