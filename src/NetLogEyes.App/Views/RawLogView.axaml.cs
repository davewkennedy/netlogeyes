using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using NetLogEyes.App.ViewModels;

namespace NetLogEyes.App.Views;

public partial class RawLogView : UserControl
{
    private Button? _openHeading;

    public RawLogView()
    {
        InitializeComponent();
        // Tunnel: the box would take Up, Down and Tab for itself first.
        QueryText.AddHandler(KeyDownEvent, QueryKey, RoutingStrategies.Tunnel);
        // Suggestions follow the real caret (it moves after the text has changed).
        QueryText.PropertyChanged += (_, e) =>
        {
            if (e.Property == TextBox.CaretIndexProperty && Vm?.QueryBox is { } q) q.CaretMoved(QueryText.CaretIndex);
        };
        SuggestionList.AddHandler(PointerReleasedEvent, (_, e) =>
        {
            if ((e.Source as Visual)?.GetSelfAndVisualAncestors().OfType<ListBoxItem>().FirstOrDefault()?.DataContext
                is QuerySuggestion s && Vm?.QueryBox is { } q)
            {
                q.Accept(s);
                QueryText.Focus();
                QueryText.CaretIndex = q.Caret;
            }
        }, RoutingStrategies.Bubble, handledEventsToo: true);
        // The lines are the one place that scrolls; the headings only follow
        // them sideways. A wheel over the headings scrolls the lines, a
        // heading brought into view (a Tab to it) moves the lines to it, and
        // anything else that moves the headings is put back in step.
        HeadScroller.AddHandler(PointerWheelChangedEvent, HeadWheel, RoutingStrategies.Tunnel);
        HeadItems.AddHandler(RequestBringIntoViewEvent, HeadIntoView);
        HeadScroller.ScrollChanged += (_, _) =>
        {
            if (Math.Abs(HeadScroller.Offset.X - LinesScroller.Offset.X) > 0.1) Dispatcher.UIThread.Post(FollowLines, DispatcherPriority.Loaded);
        };
        // New lines came in (5.8.5): the line the user was on stays put.
        DataContextChanged += (_, _) =>
        {
            if (_watched is { } old) { old.ShowRowAt -= ShowRowAt; old.FirstVisibleRow = null; }
            _watched = Vm;
            if (_watched is { } now) { now.ShowRowAt += ShowRowAt; now.FirstVisibleRow = FirstVisibleRow; }
            if (_box is { } oldBox) oldBox.SavedPicked -= SavedPicked;
            _box = Vm?.QueryBox;
            if (_box is { } box) box.SavedPicked += SavedPicked;
        };
    }

    // ---- Saved queries: the Saved and Save... pop-ups.

    private QueryBoxViewModel? _box;

    private void SavedOpening(object? sender, EventArgs e)
    {
        if (Vm?.QueryBox is not { } q) return;
        q.SavedNote = null;
        q.LoadSaved();
    }

    /// <summary>A saved query was picked: the list closes, the caret goes to the end of the box.</summary>
    private void SavedPicked()
    {
        QuerySaved.Flyout?.Hide();
        QueryText.Focus();
        QueryText.CaretIndex = QueryText.Text?.Length ?? 0;
    }

    private void SaveOpening(object? sender, EventArgs e) => Vm?.QueryBox?.StartSave();

    private void SaveClick(object? sender, RoutedEventArgs e) => SaveNow();

    private void SaveNameKey(object? sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        e.Handled = true;
        SaveNow();
    }

    private void SaveNow()
    {
        if (Vm?.QueryBox is { } q && q.SaveQuery()) QuerySave.Flyout?.Hide();
    }

    private RawLogViewModel? _watched;

    /// <summary>The line container's top within the lines (scroll content), or null when not realized.</summary>
    private double? TopOf(long id) => LinesItems.GetRealizedContainers()
        .FirstOrDefault(c => c.DataContext is RawRowVM r && r.Row.Id == id) is { } c
        ? c.TranslatePoint(default, LinesItems)?.Y : null;

    /// <summary>The first line on screen, and its top relative to the top of the view.</summary>
    private (long Id, double Top)? FirstVisibleRow()
    {
        double y = LinesScroller.Offset.Y;
        (long Id, double Top)? best = null;
        foreach (var c in LinesItems.GetRealizedContainers())
        {
            if (c.DataContext is not RawRowVM r || c.TranslatePoint(default, LinesItems)?.Y is not { } top) continue;
            if (top + c.Bounds.Height <= y) continue;   // wholly above the view
            if (best is null || top - y < best.Value.Top) best = (r.Row.Id, top - y);
        }
        return best;
    }

    /// <summary>Puts a line back at the height it was (new lines came in, 5.8.5).</summary>
    private void ShowRowAt(long id, double top)
    {
        // Sideways it stays where it was (bringing a line into view would
        // scroll to the line's left end).
        double x = LinesScroller.Offset.X;
        void Place()
        {
            if (TopOf(id) is { } now) LinesScroller.Offset = new Vector(x, Math.Max(0, now - top));
        }
        int index = -1;
        if (Vm?.Rows is { } rows)
            for (int i = 0; i < rows.Count; i++)
                if (rows[i].Row.Id == id) { index = i; break; }
        if (index >= 0) LinesItems.ScrollIntoView(index);
        Place();
        // Again once the new lines are laid out (heights may change as they realize).
        Avalonia.Threading.Dispatcher.UIThread.Post(Place, Avalonia.Threading.DispatcherPriority.Loaded);
        Avalonia.Threading.Dispatcher.UIThread.Post(Place, Avalonia.Threading.DispatcherPriority.Background);
    }

    /// <summary>The query box's keys: suggestions first, then Enter applies, Up and Down recall (10.10.7).</summary>
    private void QueryKey(object? sender, KeyEventArgs e)
    {
        if (Vm?.QueryBox is not { } q) return;
        bool open = q.SuggestionsOpen && q.Suggestions.Count > 0;
        switch (e.Key)
        {
            case Key.Escape when open:
                q.CloseSuggestions();
                break;
            case Key.Tab when open:
            case Key.Enter when open && q.Navigated && q.SelectedSuggestion is not null:
                q.Accept();
                QueryText.CaretIndex = q.Caret;
                break;
            case Key.Enter:
                q.Apply();
                break;
            case Key.Down when open:
                q.MoveSelection(1);
                break;
            case Key.Up when open:
                q.MoveSelection(-1);
                break;
            case Key.Up:
                q.Recall(older: true);
                QueryText.CaretIndex = q.Caret;
                break;
            case Key.Down:
                q.Recall(older: false);
                QueryText.CaretIndex = q.Caret;
                break;
            default:
                return;
        }
        e.Handled = true;
    }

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


    // ------------------------------------------------ scrolling

    // The lines scroll both ways and the headings follow them sideways. The
    // headings' view is kept as wide as the lines' (their up-and-down bar
    // takes room on the right), so the two line up even scrolled to the end.
    private void Lines_ScrollChanged(object? sender, ScrollChangedEventArgs e) => FollowLines();

    private void FollowLines()
    {
        double bar = Math.Max(0, LinesScroller.Bounds.Width - LinesScroller.Viewport.Width);
        if (Math.Abs(HeadScroller.Margin.Right - bar) > 0.5)
        {
            HeadScroller.Margin = new Thickness(0, 0, bar, 0);
            Dispatcher.UIThread.Post(FollowLines, DispatcherPriority.Loaded);   // its view narrows at the next layout
        }
        if (Math.Abs(HeadScroller.Offset.X - LinesScroller.Offset.X) > 0.1)
            HeadScroller.Offset = new Vector(LinesScroller.Offset.X, 0);
    }

    /// <summary>A wheel over the headings scrolls the lines, as over the lines (Shift: sideways).</summary>
    private void HeadWheel(object? sender, PointerWheelEventArgs e)
    {
        var d = e.Delta;
        if (e.KeyModifiers == KeyModifiers.Shift && Math.Abs(d.X) < 1e-9) d = new Vector(d.Y, d.X);
        LinesScroller.Offset = new Vector(LinesScroller.Offset.X - d.X * 50, LinesScroller.Offset.Y - d.Y * 50);
        e.Handled = true;
    }

    /// <summary>A heading asked to be shown (focus): the lines scroll to it, and the headings follow.</summary>
    private void HeadIntoView(object? sender, RequestBringIntoViewEventArgs e)
    {
        if (e.TargetObject is not Visual target || target.TranslatePoint(e.TargetRect.TopLeft, HeadItems) is not { } at) return;
        e.Handled = true;
        double x = LinesScroller.Offset.X, view = LinesScroller.Viewport.Width;
        if (at.X + e.TargetRect.Width > x + view) x = at.X + e.TargetRect.Width - view;
        if (at.X < x) x = at.X;
        LinesScroller.Offset = new Vector(x, LinesScroller.Offset.Y);
    }

    // ------------------------------------------------ column resizing

    /// <summary>Dragging a heading's right edge resizes the column (cells follow; saved with the column).</summary>
    private void Grip_DragDelta(object? sender, VectorEventArgs e)
    {
        // The grip moves with the edge, so each delta is from where it is now.
        if (sender is Control { DataContext: RawColumnVM col }) col.SetWidth(col.Width + e.Vector.X);
    }

    /// <summary>Double-click the edge: the column fits its heading and the widest text on screen.</summary>
    private void Grip_DoubleTapped(object? sender, TappedEventArgs e)
    {
        if (sender is not Control { DataContext: RawColumnVM col }) return;
        e.Handled = true;
        AutoFit(col);
    }

    /// <summary>Fits a column to its heading and the lines loaded now (at most 200, so it's quick).</summary>
    public void AutoFit(RawColumnVM col)
    {
        double Measure(string text, TextBlock like)
        {
            var probe = new TextBlock
            {
                Text = text, FontFamily = like.FontFamily, FontSize = like.FontSize,
                FontWeight = like.FontWeight, Padding = like.Padding,
            };
            probe.Measure(Size.Infinity);
            return probe.DesiredSize.Width + like.Margin.Left + like.Margin.Right;
        }
        double widest = 0;
        foreach (var tb in this.GetVisualDescendants().OfType<TextBlock>())
        {
            if (tb.DataContext is RawCellVM cell && cell.Column == col && !string.IsNullOrEmpty(cell.Text))
                widest = Math.Max(widest, Measure(cell.Text, tb));
            else if (tb.DataContext == col && tb.Classes.Contains("th") && !string.IsNullOrEmpty(tb.Text))
                widest = Math.Max(widest, Measure(tb.Text, tb) + 40);   // room for the sort mark and funnel
        }
        if (widest > 0) col.SetWidth(widest + 16);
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
