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
}
