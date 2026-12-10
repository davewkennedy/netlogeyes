using Avalonia.Data.Converters;
using Avalonia.Layout;
using Avalonia.Media;

namespace NetLogEyes.App.ViewModels;

/// <summary>Small value converters for the views.</summary>
public static class Converters
{
    public static readonly IValueConverter RightIfTrue =
        new FuncValueConverter<bool, HorizontalAlignment>(b => b ? HorizontalAlignment.Right : HorizontalAlignment.Left);

    public static readonly IValueConverter RightTextIfTrue =
        new FuncValueConverter<bool, TextAlignment>(b => b ? TextAlignment.Right : TextAlignment.Left);

    /// <summary>A dialog button: "Cancel" while working (stops it), "Close" otherwise.</summary>
    public static readonly IValueConverter CancelOrClose = new FuncValueConverter<bool, string>(busy => busy ? "Stop" : "Close");

    /// <summary>A folder under the user profile, shown short (%LOCALAPPDATA%\...).</summary>
    public static readonly IValueConverter ShortPath = new FuncValueConverter<string?, string>(p => p is null ? "" : SettingsViewModel.Short(p));
}
