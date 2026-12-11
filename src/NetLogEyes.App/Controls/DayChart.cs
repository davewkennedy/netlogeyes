using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using NetLogEyes.Core.Analysis;

namespace NetLogEyes.App.Controls;

/// <summary>
/// Visits per day as stacked bars: people at the bottom, bots on top
/// (bots only when they aren't hidden). Hovering shows the day's numbers.
/// </summary>
public sealed class DayChart : Control
{
    public static readonly StyledProperty<IReadOnlyList<DayCount>?> DaysProperty =
        AvaloniaProperty.Register<DayChart, IReadOnlyList<DayCount>?>(nameof(Days));
    public static readonly StyledProperty<IBrush?> PeopleBrushProperty =
        AvaloniaProperty.Register<DayChart, IBrush?>(nameof(PeopleBrush), Brushes.Teal);
    public static readonly StyledProperty<IBrush?> BotBrushProperty =
        AvaloniaProperty.Register<DayChart, IBrush?>(nameof(BotBrush), Brushes.Orange);
    public static readonly StyledProperty<IBrush?> TextBrushProperty =
        AvaloniaProperty.Register<DayChart, IBrush?>(nameof(TextBrush), Brushes.Gray);
    public static readonly StyledProperty<IBrush?> LineBrushProperty =
        AvaloniaProperty.Register<DayChart, IBrush?>(nameof(LineBrush), Brushes.DimGray);

    static DayChart() =>
        AffectsRender<DayChart>(DaysProperty, PeopleBrushProperty, BotBrushProperty, TextBrushProperty, LineBrushProperty);

    public IReadOnlyList<DayCount>? Days { get => GetValue(DaysProperty); set => SetValue(DaysProperty, value); }
    public IBrush? PeopleBrush { get => GetValue(PeopleBrushProperty); set => SetValue(PeopleBrushProperty, value); }
    public IBrush? BotBrush { get => GetValue(BotBrushProperty); set => SetValue(BotBrushProperty, value); }
    public IBrush? TextBrush { get => GetValue(TextBrushProperty); set => SetValue(TextBrushProperty, value); }
    public IBrush? LineBrush { get => GetValue(LineBrushProperty); set => SetValue(LineBrushProperty, value); }

    /// <summary>What the two series are called in the hover line (the errors chart: "4xx", "5xx").</summary>
    public string PeopleName { get; set; } = "people";
    public string BotName { get; set; } = "bots";

    private int _hover = -1;
    private const double Left = 44, Bottom = 22, Top = 22;

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var days = Days;
        int i = -1;
        if (days is { Count: > 0 })
        {
            var x = e.GetPosition(this).X - Left;
            var w = (Bounds.Width - Left) / days.Count;
            if (x >= 0 && w > 0) i = Math.Min(days.Count - 1, (int)(x / w));
        }
        if (i != _hover) { _hover = i; InvalidateVisual(); }
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        _hover = -1;
        InvalidateVisual();
    }

    public override void Render(DrawingContext ctx)
    {
        var days = Days;
        var size = Bounds.Size;
        var text = TextBrush ?? Brushes.Gray;
        if (days is null || days.Count == 0 || size.Width < Left + 10 || size.Height < Top + Bottom + 10)
        {
            ctx.DrawText(Text("No data in this range", text), new Point(Left, Top));
            return;
        }

        long max = Math.Max(1, days.Max(d => d.People + d.Bots));
        long step = NiceStep(max);
        long top = (max + step - 1) / step * step;
        double plotH = size.Height - Top - Bottom, plotW = size.Width - Left;
        double barW = plotW / days.Count, gap = barW > 6 ? Math.Min(4, barW * 0.2) : 0;
        var line = new Pen(LineBrush ?? Brushes.DimGray, 1);

        for (long v = 0; v <= top; v += step)
        {
            double y = Top + plotH - plotH * v / top;
            ctx.DrawLine(line, new Point(Left, y), new Point(size.Width, y));
            var label = Text(v.ToString("N0", CultureInfo.CurrentCulture), text);
            ctx.DrawText(label, new Point(Left - 6 - label.Width, y - label.Height / 2));
        }

        for (int i = 0; i < days.Count; i++)
        {
            var d = days[i];
            double x = Left + i * barW + gap / 2, w = Math.Max(1, barW - gap);
            double hp = plotH * d.People / top, hb = plotH * d.Bots / top;
            double baseY = Top + plotH;
            if (hp > 0) ctx.FillRectangle(PeopleBrush ?? Brushes.Teal, new Rect(x, baseY - hp, w, hp));
            if (hb > 0) ctx.FillRectangle(BotBrush ?? Brushes.Orange, new Rect(x, baseY - hp - hb, w, hb));
            if (i == _hover)
                ctx.FillRectangle(new SolidColorBrush(Colors.White, 0.08), new Rect(Left + i * barW, Top, barW, plotH));
        }

        // Date labels: about one per 90 px.
        int every = Math.Max(1, (int)Math.Ceiling(90 / barW));
        for (int i = 0; i < days.Count; i += every)
        {
            var label = Text(days[i].Day.ToString("MMM d", CultureInfo.CurrentCulture), text);
            ctx.DrawText(label, new Point(Left + i * barW + barW / 2 - label.Width / 2, Top + plotH + 4));
        }

        if (_hover >= 0 && _hover < days.Count)
        {
            var d = days[_hover];
            var s = $"{d.Day:ddd MMM d, yyyy}   {PeopleName} {d.People:N0}" + (d.Bots > 0 ? $"   {BotName} {d.Bots:N0}" : "");
            ctx.DrawText(Text(s, text), new Point(Left, 0));
        }
    }

    private static FormattedText Text(string s, IBrush brush) =>
        new(s, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, Typeface.Default, 11, brush);

    internal static long NiceStep(long max)
    {
        double raw = max / 4.0;
        double mag = Math.Pow(10, Math.Floor(Math.Log10(Math.Max(1, raw))));
        double n = raw / mag;
        double nice = n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10;
        return Math.Max(1, (long)(nice * mag));
    }
}
