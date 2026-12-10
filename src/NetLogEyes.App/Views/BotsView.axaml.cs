using Avalonia.Controls;
using Avalonia.Input;
using NetLogEyes.App.ViewModels;

namespace NetLogEyes.App.Views;

public partial class BotsView : UserControl
{
    public BotsView() => InitializeComponent();

    private void Tile_Tapped(object? sender, TappedEventArgs e)
    {
        if (sender is Control { DataContext: LabelTile tile }) tile.ListCommand.Execute(null);
    }
}
