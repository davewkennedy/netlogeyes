using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Data.Converters;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using NetLogEyes.App.Services;
using NetLogEyes.App.ViewModels;

namespace NetLogEyes.App.Controls;

/// <summary>
/// Country flags, in the raw log only (REQUIREMENTS 6.7.14-16): a small flag
/// before a country's code in the Country column and in an opened line's
/// Country. Every other list, the exports and copied text stay text.
///
/// The flags are flag-icons 7.9.0 by Panayiotis Lipiridis (MIT; the licence
/// is with them in Assets/flags): its 4:3 drawings as 32 x 24 PNGs, one per
/// code, drawn at 16 x 12. That is twice the pixels, so they stay sharp at
/// 200%; at 100% they are scaled down with high-quality filtering. Every
/// code DB-IP gives has one (the ISO 3166-1 codes, Kosovo's XK and the EU)
/// but AP, Asia/Pacific, a region with no flag: see CountryFlagTests.
///
/// A flag is read and decoded the first time its code is drawn and then
/// kept: one bitmap per code (3 KB each, 251 at most), so a million lines
/// cost no more than a page. LAN, an empty code and one with no file get
/// none.
/// </summary>
public static class CountryFlags
{
    /// <summary>The size a flag is drawn at.</summary>
    public const double Width = 16, Height = 12;

    /// <summary>The gap between a flag and the code after it.</summary>
    public const double Gap = 5;

    private static readonly Dictionary<string, Bitmap?> Loaded = new(StringComparer.Ordinal);

    /// <summary>The flag for a code ("DE"), or null for LAN, "" and a code with no flag.</summary>
    public static Bitmap? For(string? code)
    {
        // Codes are two capital letters (CountryTable): anything else has none.
        if (code is not { Length: 2 } || !char.IsAsciiLetterUpper(code[0]) || !char.IsAsciiLetterUpper(code[1])) return null;
        lock (Loaded)
        {
            if (!Loaded.TryGetValue(code, out var flag)) Loaded[code] = flag = Load(code);
            return flag;
        }
    }

    /// <summary>How many flags have been decoded so far (they load as they're drawn; for checks).</summary>
    public static int Decoded
    {
        get { lock (Loaded) return Loaded.Values.Count(b => b is not null); }
    }

    /// <summary>Whether a code has a flag: an opened line shows one only then.</summary>
    public static readonly IValueConverter Has = new FuncValueConverter<string?, bool>(c => For(c) is not null);

    private static Bitmap? Load(string code)
    {
        var uri = new Uri($"avares://NetLogEyes/Assets/flags/{code.ToLowerInvariant()}.png");
        try
        {
            if (!AssetLoader.Exists(uri)) return null;
            using var stream = AssetLoader.Open(uri);
            return new Bitmap(stream);
        }
        catch (Exception e)
        {
            // A damaged file: the code shows without its flag (asked once).
            AppLog.Write($"Couldn't read the flag for {code}: {e.Message}");
            return null;
        }
    }

    /// <summary>
    /// Draws a flag at 16 x 12 with its top left at <paramref name="at"/>,
    /// on whole device pixels (a bitmap between pixels blurs), with a thin
    /// line over its edge in <paramref name="edge"/>: light on the dark
    /// theme, dark on the light one, so a white flag (Japan's) or a dark one
    /// still shows where it ends. Returns where it was drawn.
    /// </summary>
    public static Rect Draw(DrawingContext context, Bitmap flag, Point at, double scale, IBrush? edge)
    {
        double Snap(double v) => Math.Round(v * scale) / scale;
        var rect = new Rect(Snap(at.X), Snap(at.Y), Snap(Width), Snap(Height));
        using (context.PushRenderOptions(new RenderOptions { BitmapInterpolationMode = BitmapInterpolationMode.HighQuality }))
            context.DrawImage(flag, new Rect(flag.Size), rect);
        if (edge is not null)
        {
            // One device pixel wide (two at 200%), inside the flag.
            double line = Math.Max(1, Math.Round(scale)) / scale;
            context.DrawRectangle(null, new Pen(edge, line), rect.Deflate(line / 2));
        }
        return rect;
    }
}

/// <summary>
/// A cell of the raw log's Country column: the flag, then the code. A
/// TextBlock styled as one, so the cell styles apply as to its neighbours;
/// the flag is drawn in its left padding ("TextBlock.cell.flag" leaves the
/// room), centred on the line of text. A code with no flag keeps the room,
/// so the codes line up down the column. Still one visual per cell, as the
/// text cells are: lines scroll as quickly as before.
/// </summary>
public sealed class FlagTextBlock : TextBlock
{
    public static readonly StyledProperty<string?> CodeProperty =
        AvaloniaProperty.Register<FlagTextBlock, string?>(nameof(Code));

    public static readonly StyledProperty<IBrush?> EdgeBrushProperty =
        AvaloniaProperty.Register<FlagTextBlock, IBrush?>(nameof(EdgeBrush));

    static FlagTextBlock() => AffectsRender<FlagTextBlock>(CodeProperty, EdgeBrushProperty);

    /// <summary>The country whose flag is drawn ("DE"); none for LAN, "" or a code with no flag.</summary>
    public string? Code
    {
        get => GetValue(CodeProperty);
        set => SetValue(CodeProperty, value);
    }

    /// <summary>The line over the flag's edge (FlagEdgeBrush, one per theme).</summary>
    public IBrush? EdgeBrush
    {
        get => GetValue(EdgeBrushProperty);
        set => SetValue(EdgeBrushProperty, value);
    }

    /// <summary>Where the flag was last drawn in the cell; empty when it has none (for checks).</summary>
    public Rect FlagBounds { get; private set; }

    protected override Type StyleKeyOverride => typeof(TextBlock);

    protected override void RenderTextLayout(DrawingContext context, Point origin)
    {
        FlagBounds = default;
        if (CountryFlags.For(Code) is { } flag)
        {
            // In the room before the text, centred on its line.
            var at = new Point(origin.X - CountryFlags.Gap - CountryFlags.Width,
                origin.Y + (TextLayout.Height - CountryFlags.Height) / 2);
            FlagBounds = CountryFlags.Draw(context, flag, at, LayoutHelper.GetLayoutScale(this), EdgeBrush);
        }
        base.RenderTextLayout(context, origin);
    }
}

/// <summary>
/// A country's flag alone, 16 x 12 with its edge line: an opened line's
/// Country shows it before the code and name. No room for a code with no
/// flag.
/// </summary>
public sealed class FlagIcon : Control
{
    public static readonly StyledProperty<string?> CodeProperty =
        AvaloniaProperty.Register<FlagIcon, string?>(nameof(Code));

    public static readonly StyledProperty<IBrush?> EdgeBrushProperty =
        AvaloniaProperty.Register<FlagIcon, IBrush?>(nameof(EdgeBrush));

    static FlagIcon()
    {
        AffectsMeasure<FlagIcon>(CodeProperty);
        AffectsRender<FlagIcon>(CodeProperty, EdgeBrushProperty);
    }

    public string? Code
    {
        get => GetValue(CodeProperty);
        set => SetValue(CodeProperty, value);
    }

    public IBrush? EdgeBrush
    {
        get => GetValue(EdgeBrushProperty);
        set => SetValue(EdgeBrushProperty, value);
    }

    protected override Size MeasureOverride(Size availableSize) =>
        CountryFlags.For(Code) is null ? default : new Size(CountryFlags.Width, CountryFlags.Height);

    public override void Render(DrawingContext context)
    {
        if (CountryFlags.For(Code) is { } flag)
            CountryFlags.Draw(context, flag, default, LayoutHelper.GetLayoutScale(this), EdgeBrush);
    }
}

/// <summary>
/// Picks a raw log cell's template (RawLogView): the Country column's, a
/// FlagTextBlock, or the text one every other column uses. Chosen per cell
/// as a line comes on screen.
/// </summary>
public sealed class RawCellTemplate : IDataTemplate
{
    /// <summary>Every column but Country.</summary>
    public IDataTemplate? Text { get; set; }

    /// <summary>The Country column (not an extra field of that name).</summary>
    public IDataTemplate? Country { get; set; }

    public bool Match(object? data) => data is RawCellVM;

    public Control? Build(object? param) => (param is RawCellVM { IsCountry: true } ? Country : Text)?.Build(param);
}
