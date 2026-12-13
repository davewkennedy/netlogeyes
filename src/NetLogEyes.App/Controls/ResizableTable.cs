using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Templates;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.VisualTree;

namespace NetLogEyes.App.Controls;

/// <summary>
/// A table whose columns can be resized (REQUIREMENTS 11.9). Wraps a panel
/// holding a heading Grid (Part="Head") and rows, each a Grid with the same
/// columns (Part="Row").
///
/// Until a column is dragged the table fills the width it is given, as the
/// grids say. The first drag fixes every column at the width it has then;
/// from there the widths are the user's, and the table scrolls sideways when
/// they don't fit. Widths are kept per table, by <see cref="TableKey"/>.
/// </summary>
public sealed class ResizableTable : ScrollViewer
{
    public const double MinColumn = 24, MaxColumn = 1600, MaxFit = 700, MinFlexible = 90;

    /// <summary>Every table's widths, by key: the settings' own dictionary, so a change is saved with them.</summary>
    public static Dictionary<string, List<double>> Saved { get; set; } = new();

    public static readonly AttachedProperty<string?> PartProperty =
        AvaloniaProperty.RegisterAttached<ResizableTable, Grid, string?>("Part");

    static ResizableTable() => PartProperty.Changed.AddClassHandler<Grid>((g, e) =>
    {
        if (e.NewValue is null) return;
        g.AttachedToVisualTree += (_, _) => g.FindAncestorOfType<ResizableTable>()?.Add(g);
        g.DetachedFromVisualTree += (_, _) => (g.GetValue(OwnerProperty) as ResizableTable)?.Remove(g);
    });

    // The table a grid joined: on leaving the tree its ancestors are gone.
    private static readonly AttachedProperty<object?> OwnerProperty =
        AvaloniaProperty.RegisterAttached<ResizableTable, Grid, object?>("Owner");
    // The columns as the view wrote them, to go back to.
    private static readonly AttachedProperty<GridLength[]?> OriginalProperty =
        AvaloniaProperty.RegisterAttached<ResizableTable, Grid, GridLength[]?>("Original");

    public static string? GetPart(Grid g) => g.GetValue(PartProperty);
    public static void SetPart(Grid g, string? value) => g.SetValue(PartProperty, value);

    private readonly HashSet<Grid> _rows = new();
    private Grid? _head;

    public ResizableTable()
    {
        HorizontalScrollBarVisibility = ScrollBarVisibility.Auto;
        VerticalScrollBarVisibility = ScrollBarVisibility.Disabled;
    }

    protected override Type StyleKeyOverride => typeof(ScrollViewer);

    /// <summary>The name the widths are saved under.</summary>
    public string TableKey { get; set; } = "";

    /// <summary>The user's widths, or null while the table sizes itself.</summary>
    public IReadOnlyList<double>? Widths =>
        _head is { } h && Saved.TryGetValue(TableKey, out var w) && w.Count == h.ColumnDefinitions.Count
            && w.All(x => x is >= 0 and <= MaxColumn) ? w : null;

    private void Add(Grid g)
    {
        g.SetValue(OwnerProperty, this);
        if (g.GetValue(OriginalProperty) is null) g.SetValue(OriginalProperty, g.ColumnDefinitions.Select(c => c.Width).ToArray());
        if (GetPart(g) == "Head")
        {
            _head = g;
            AddGrips(g);
            foreach (var r in _rows) Apply(r);
            InvalidateMeasure();
        }
        else _rows.Add(g);
        Apply(g);
    }

    private void Remove(Grid g)
    {
        _rows.Remove(g);
        if (_head == g) _head = null;
        g.SetValue(OwnerProperty, null);
    }

    private void Apply(Grid g)
    {
        if (Widths is { } w)
        {
            if (g.ColumnDefinitions.Count != w.Count) return;
            for (int i = 0; i < w.Count; i++) g.ColumnDefinitions[i].Width = new GridLength(w[i]);
        }
        else if (g.GetValue(OriginalProperty) is { } original)
            for (int i = 0; i < original.Length; i++) g.ColumnDefinitions[i].Width = original[i];
        // Cells measured for the old widths would hold a column to them.
        foreach (var c in g.Children) c.InvalidateMeasure();
        g.InvalidateMeasure();
        // Text wider than a narrowed column stops at its edge.
        foreach (var c in g.Children) if (c is not Thumb) c.ClipToBounds = Widths is not null || c is TextBlock;
    }

    private void ApplyAll()
    {
        if (_head is not null) Apply(_head);
        foreach (var r in _rows) Apply(r);
        InvalidateMeasure();
    }

    // Inside a sideways scroller a table would be as narrow as its text:
    // it is given the width on screen, or its columns' if that is more.
    protected override Size MeasureOverride(Size available)
    {
        if (Content is Control table && double.IsFinite(available.Width))
        {
            // Not resized: a column that shares what's left still needs enough to read.
            double own = _head is not { } h ? 0 : h.Margin.Left + h.Margin.Right
                + (Widths?.Sum() ?? h.GetValue(OriginalProperty)!.Sum(c => c.IsAbsolute ? c.Value : MinFlexible));
            bool scrolls = own > available.Width + 0.5;
            table.Width = Math.Max(available.Width, own);
            // Room for the scroll bar, so it isn't over the last row.
            table.Margin = new Thickness(0, 0, 0, scrolls ? 14 : 0);
        }
        return base.MeasureOverride(available);
    }

    // ---------- the grips ----------

    private void AddGrips(Grid head)
    {
        if (head.Children.OfType<Thumb>().Any()) return;
        head.Background ??= Avalonia.Media.Brushes.Transparent; // so the grips show when the pointer is on the headings
        for (int i = 0; i < head.ColumnDefinitions.Count; i++)
        {
            int column = i;
            bool last = i == head.ColumnDefinitions.Count - 1;
            var grip = new Thumb
            {
                Classes = { "tablegrip" }, Width = 9, HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Stretch, Margin = new Thickness(0, 0, last ? 0 : -5, 0), ZIndex = 1,
                Cursor = new Cursor(StandardCursorType.SizeWestEast),
                Template = new FuncControlTemplate<Thumb>((_, _) => new Border
                {
                    Background = Avalonia.Media.Brushes.Transparent,
                    Child = new Border { Classes = { "gripline" }, Width = 1, HorizontalAlignment = HorizontalAlignment.Center },
                }),
            };
            // No tooltip: near the window's bottom edge it opens over the grip
            // and takes the mouse press. The headings' menu says how instead.
            Grid.SetColumn(grip, i);
            grip.DragDelta += (_, e) => Resize(column, WidthNow(column) + e.Vector.X);
            grip.DoubleTapped += (_, e) => { e.Handled = true; Fit(column); };
            head.Children.Add(grip);
        }
        var how = new MenuItem { Header = "Drag a column's edge to resize it; double-click to fit", IsEnabled = false };
        var reset = new MenuItem { Header = "Reset column widths" };
        reset.Click += (_, _) => Reset();
        head.ContextMenu = new ContextMenu { Classes = { "choices" }, Items = { how, reset } };
        head.ContextMenu.Opening += (_, _) => reset.IsEnabled = Widths is not null;
    }

    private double WidthNow(int column) => Widths is { } w ? w[column] : _head!.ColumnDefinitions[column].ActualWidth;

    /// <summary>Sets one column's width; the others stay as they are on screen.</summary>
    public void Resize(int column, double width)
    {
        if (_head is not { } head || column < 0 || column >= head.ColumnDefinitions.Count) return;
        var w = Widths?.ToList() ?? head.ColumnDefinitions.Select(c => Math.Round(c.ActualWidth)).ToList();
        w[column] = Math.Round(Math.Clamp(width, MinColumn, MaxColumn));
        Saved[TableKey] = w;
        ApplyAll();
    }

    /// <summary>Makes a column as wide as its heading and the widest cell shown.</summary>
    public void Fit(int column)
    {
        if (_head is not { } head) return;
        double widest = 0;
        foreach (var g in _rows.Append(head))
            foreach (var c in g.Children.Where(c => c is not Thumb && Grid.GetColumn(c) == column))
            {
                // Measured with all the room it wants, then put back by the next layout.
                c.Measure(Size.Infinity);
                widest = Math.Max(widest, c.DesiredSize.Width);
                c.InvalidateMeasure();
                g.InvalidateMeasure();
            }
        if (widest > 0) Resize(column, Math.Min(widest + 12, MaxFit));
    }

    /// <summary>Back to filling the width on screen.</summary>
    public void Reset()
    {
        if (Saved.Remove(TableKey)) ApplyAll();
    }
}
