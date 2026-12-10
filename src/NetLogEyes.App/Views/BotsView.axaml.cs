using Avalonia.Controls;
using Avalonia.Input;
using NetLogEyes.App.ViewModels;

namespace NetLogEyes.App.Views;

public partial class BotsView : UserControl
{
    public BotsView() => InitializeComponent();

    /// <summary>A tile lists its visitors; the press is handled so it doesn't clear filters.</summary>
    private void Tile_Pressed(object? sender, PointerPressedEventArgs e)
    {
        if (sender is not Control { DataContext: LabelTile tile } c
            || !e.GetCurrentPoint(c).Properties.IsLeftButtonPressed) return;
        e.Handled = true;
        tile.ListCommand.Execute(null);
    }
}
