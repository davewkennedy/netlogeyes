using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.VisualTree;
using NetLogEyes.App.ViewModels;

namespace NetLogEyes.App.Controls;

/// <summary>
/// Attach to a row: a left press filters by the row's value (Show only;
/// Ctrl or Cmd adds to the field) and is marked handled, so it never counts
/// as a click on empty space (which clears filters).
/// </summary>
public static class RowClick
{
    public static readonly AttachedProperty<bool> EnabledProperty =
        AvaloniaProperty.RegisterAttached<Control, bool>("Enabled", typeof(RowClick));

    static RowClick() => EnabledProperty.Changed.AddClassHandler<Control>((c, e) =>
    {
        c.RemoveHandler(InputElement.PointerPressedEvent, Pressed);
        if (e.NewValue is true) c.AddHandler(InputElement.PointerPressedEvent, Pressed, RoutingStrategies.Bubble);
    });

    public static bool GetEnabled(Control c) => c.GetValue(EnabledProperty);
    public static void SetEnabled(Control c, bool value) => c.SetValue(EnabledProperty, value);

    private static void Pressed(object? sender, PointerPressedEventArgs e)
    {
        if (sender is not Control c || !e.GetCurrentPoint(c).Properties.IsLeftButtonPressed) return;
        // Rows are clickable even when they can't filter: a press on one is never "empty space".
        e.Handled = true;
        // A press on a control inside the row (the Bots screen's Override
        // drop-down, its open list, a button) belongs to that control, not
        // the row: filtering as well made one click do two things (David,
        // 2026-12-10).
        if (OnControlInside(c, e.Source)) return;
        if (c.DataContext is IFilterableRow row)
            row.Filter.Click(e.KeyModifiers.HasFlag(KeyModifiers.Control) || e.KeyModifiers.HasFlag(KeyModifiers.Meta));
    }

    /// <summary>
    /// True when the press started on an interactive control between the
    /// source and the row, or in a pop-up (a drop-down's list routes its
    /// presses through the drop-down to the row).
    /// </summary>
    internal static bool OnControlInside(Control row, object? source)
    {
        if (source is not Visual v) return false;
        if (TopLevel.GetTopLevel(v) is { } top && top != TopLevel.GetTopLevel(row)) return true;
        for (Visual? x = v; x is not null && x != row; x = x.GetVisualParent())
            if (x is ComboBox or ComboBoxItem or Avalonia.Controls.Primitives.ToggleButton or Button
                or TextBox or Slider or Avalonia.Controls.Primitives.Popup or Avalonia.Controls.Primitives.PopupRoot)
                return true;
        // A visual outside the row's own subtree (a pop-up's content) is not the row.
        return v != row && !row.IsVisualAncestorOf(v);
    }
}
