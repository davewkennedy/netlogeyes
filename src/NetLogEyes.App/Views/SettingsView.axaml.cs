using Avalonia.Controls;

namespace NetLogEyes.App.Views;

public partial class SettingsView : UserControl
{
    public SettingsView() => InitializeComponent();

    /// <summary>Ctrl+F: the time zone search, when it's showing.</summary>
    public bool FocusSearch()
    {
        if (!ZoneSearchBox.IsEffectivelyVisible) return false;
        ZoneSearchBox.Focus();
        ZoneSearchBox.SelectAll();
        return true;
    }
}
