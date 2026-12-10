using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;

namespace NetLogEyes.App.Controls;

/// <summary>
/// A plain bar chart with a label under each bar, in the same style as
/// <see cref="DayChart"/>: visits by hour, visits by weekday. Hovering shows
/// the bar's number.
/// </summary>
public sealed class BarChart : Control
{
    public static readonly StyledProperty<IReadOnlyList<long>?> ValuesProperty =
        AvaloniaProperty.Register<BarChart, IReadOnlyList<long>?>(nameof(Values));
    public static readonly StyledProperty<IReadOnlyList<string>?> LabelsProperty =
        AvaloniaProperty.Register<BarChart, IReadOnlyList<string>?>(nameof(Labels));
    public static readonly StyledProperty<string> UnitProperty =
        AvaloniaProperty.Register<BarChart, string>(nameof(Unit), "visits");
    public static readonly StyledProperty<string> EmptyTextProperty =
        AvaloniaProperty.Register<BarChart, string>(nameof(EmptyText), "No data in this range");
    public static readonly StyledProperty<IBrush?> BarBrushProperty =
        AvaloniaProperty.Register<BarChart, IBrush?>(nameof(BarBrush), Brushes.Teal);
    public static readonly StyledProperty<IBrush?> TextBrushProperty =
        AvaloniaProperty.Register<BarChart, IBrush?>(nameof(TextBrush), Brushes.Gray);
    public static readonly StyledProperty<IBrush?> LineBrushProperty =
        AvaloniaProperty.Register<BarChart, IBrush?>(nameof(LineBrush), Brushes.DimGray);

    static BarChart() => AffectsRender<BarChart>(ValuesProperty, LabelsProperty, EmptyTextProperty,
        BarBrushProperty, TextBrushProperty, LineBrushProperty);

    public IReadOnlyList<long>? Values { get => GetValue(ValuesProperty); set => SetValue(ValuesProperty, value); }
    public IReadOnlyList<string>? Labels { get => GetValue(LabelsProperty); set => SetValue(LabelsProperty, value); }
    public string Unit { get => GetValue(UnitProperty); set => SetValue(UnitProperty, value); }
    public string EmptyText { get => GetValue(EmptyTextProperty); set => SetValue(EmptyTextProperty, value); }
    public IBrush? BarBrush { get => GetValue(BarBrushProperty); set => SetValue(BarBrushProperty, value); }
    public IBrush? TextBrush { get => GetValue(TextBrushProperty); set => SetValue(TextBrushProperty, value); }
    public IBrush? LineBrush { get => GetValue(LineBrushProperty); set => SetValue(LineBrushProperty, value); }

    private int _hover = -1;
    private const double Left = 44, Bottom = 20, Top = 22;

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var values = Values;
        int i = -1;
        if (values is { Count: > 0 })
        {
            var x = e.GetPosition(this).X - Left;
            var w = (Bounds.Width - Left) / values.Count;
            if (x >= 0 && w > 0) i = Math.Min(values.Count - 1, (int)(x / w));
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
        var values = Values;
        var labels = Labels;
        var size = Bounds.Size;
        var text = TextBrush ?? Brushes.Gray;
        if (values is null || values.Count == 0 || values.All(v => v == 0)
            || size.Width < Left + 10 || size.Height < Top + Bottom + 10)
        {
            ctx.DrawText(Text(EmptyText, text), new Point(0, Top));
            return;
        }

        long max = Math.Max(1, values.Max());
        long step = DayChart.NiceStep(max);
        long top = (max + step - 1) / step * step;
        double plotH = size.Height - Top - Bottom, plotW = size.Width - Left;
        double barW = plotW / values.Count, gap = barW > 6 ? Math.Min(6, barW * 0.25) : 0;
        var line = new Pen(LineBrush ?? Brushes.DimGray, 1);

        for (long v = 0; v <= top; v += step)
        {
            double y = Top + plotH - plotH * v / top;
            ctx.DrawLine(line, new Point(Left, y), new Point(size.Width, y));
            var label = Text(v.ToString("N0", CultureInfo.CurrentCulture), text);
            ctx.DrawText(label, new Point(Left - 6 - label.Width, y - label.Height / 2));
        }

        var bar = BarBrush ?? Brushes.Teal;
        for (int i = 0; i < values.Count; i++)
        {
            double x = Left + i * barW + gap / 2, w = Math.Max(1, barW - gap);
            double h = plotH * values[i] / top;
            if (h > 0) ctx.DrawRectangle(bar, null, new RoundedRect(new Rect(x, Top + plotH - h, w, h), 2, 2, 0, 0));
            if (i == _hover)
                ctx.FillRectangle(new SolidColorBrush(Colors.White, 0.08), new Rect(Left + i * barW, Top, barW, plotH));
        }

        if (labels is { Count: > 0 })
        {
            // Skip labels that wouldn't fit (24 hours on a narrow panel).
            double widest = labels.Max(l => Text(l, text).Width) + 6;
            int every = Math.Max(1, (int)Math.Ceiling(widest / barW));
            for (int i = 0; i < Math.Min(labels.Count, values.Count); i += every)
            {
                var label = Text(labels[i], text);
                ctx.DrawText(label, new Point(Left + i * barW + barW / 2 - label.Width / 2, Top + plotH + 4));
            }
        }

        if (_hover >= 0 && _hover < values.Count)
        {
            var name = labels is not null && _hover < labels.Count ? labels[_hover] : (_hover + 1).ToString();
            ctx.DrawText(Text($"{name}   {values[_hover]:N0} {Unit}", text), new Point(Left, 0));
        }
    }

    private static FormattedText Text(string s, IBrush brush) =>
        new(s, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, Typeface.Default, 11, brush);
}

/// <summary>
/// One bar split into coloured parts (device split, new vs returning),
/// like the Device panel in the approved mockup.
/// </summary>
public sealed class SegmentBar : Control
{
    public static readonly StyledProperty<IReadOnlyList<long>?> ValuesProperty =
        AvaloniaProperty.Register<SegmentBar, IReadOnlyList<long>?>(nameof(Values));
    public static readonly StyledProperty<IBrush?> Brush0Property =
        AvaloniaProperty.Register<SegmentBar, IBrush?>(nameof(Brush0), Brushes.Teal);
    public static readonly StyledProperty<IBrush?> Brush1Property =
        AvaloniaProperty.Register<SegmentBar, IBrush?>(nameof(Brush1), Brushes.CornflowerBlue);
    public static readonly StyledProperty<IBrush?> Brush2Property =
        AvaloniaProperty.Register<SegmentBar, IBrush?>(nameof(Brush2), Brushes.Gray);
    public static readonly StyledProperty<IBrush?> EmptyBrushProperty =
        AvaloniaProperty.Register<SegmentBar, IBrush?>(nameof(EmptyBrush), Brushes.DimGray);

    static SegmentBar() => AffectsRender<SegmentBar>(ValuesProperty, Brush0Property, Brush1Property,
        Brush2Property, EmptyBrushProperty);

    public IReadOnlyList<long>? Values { get => GetValue(ValuesProperty); set => SetValue(ValuesProperty, value); }
    public IBrush? Brush0 { get => GetValue(Brush0Property); set => SetValue(Brush0Property, value); }
    public IBrush? Brush1 { get => GetValue(Brush1Property); set => SetValue(Brush1Property, value); }
    /// <summary>The third and any later parts.</summary>
    public IBrush? Brush2 { get => GetValue(Brush2Property); set => SetValue(Brush2Property, value); }
    public IBrush? EmptyBrush { get => GetValue(EmptyBrushProperty); set => SetValue(EmptyBrushProperty, value); }

    public override void Render(DrawingContext ctx)
    {
        var r = new Rect(Bounds.Size);
        const double radius = 5;
        using (ctx.PushClip(new RoundedRect(r, radius)))
        {
            ctx.FillRectangle(EmptyBrush ?? Brushes.DimGray, r);
            var values = Values;
            long all = values?.Sum() ?? 0;
            if (values is null || all <= 0) return;
            double x = 0;
            for (int i = 0; i < values.Count; i++)
            {
                double w = r.Width * values[i] / all;
                var brush = i == 0 ? Brush0 : i == 1 ? Brush1 : Brush2;
                if (w > 0) ctx.FillRectangle(brush ?? Brushes.Gray, new Rect(x, 0, w, r.Height));
                x += w;
            }
        }
    }
}
