using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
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
        if (c.DataContext is IFilterableRow row)
            row.Filter.Click(e.KeyModifiers.HasFlag(KeyModifiers.Control) || e.KeyModifiers.HasFlag(KeyModifiers.Meta));
    }
}
