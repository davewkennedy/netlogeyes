using System.Reflection;
using System.Runtime.Loader;
using Xunit;

namespace NetLogEyes.Core.Tests;

/// <summary>
/// PDFsharp's font resolver is global and set once per process, so a PDF
/// test can pass only because another test installed it first. This loads
/// Core and PDFsharp again in a load context of their own, where nothing
/// has been installed, and lays out a report the way PdfPageBreakTests do
/// (Build, then Layout, no Write): it must not need anyone's help.
/// </summary>
public class PdfFreshStateTests
{
    private sealed class Isolated(string dir) : AssemblyLoadContext("nle-pdf-fresh", isCollectible: true)
    {
        // Our own assemblies and PDFsharp/MigraDoc come fresh from the test
        // folder; the framework is shared.
        protected override Assembly? Load(AssemblyName name)
        {
            var path = Path.Combine(dir, name.Name + ".dll");
            return File.Exists(path) && !name.Name!.StartsWith("System", StringComparison.Ordinal)
                && !name.Name.StartsWith("Microsoft.", StringComparison.Ordinal)
                ? LoadFromAssemblyPath(path) : null;
        }
    }

    [Fact]
    public void Build_and_layout_work_with_no_font_resolver_installed_yet()
    {
        var context = new Isolated(AppContext.BaseDirectory);
        try
        {
            var core = context.LoadFromAssemblyPath(typeof(Export.PdfExport).Assembly.Location);
            var pdfsharp = context.LoadFromAssemblyName(new AssemblyName("PdfSharp"));
            Assert.NotSame(typeof(PdfSharp.Fonts.GlobalFontSettings).Assembly, pdfsharp); // really fresh
            var settings = pdfsharp.GetType("PdfSharp.Fonts.GlobalFontSettings")!;
            Assert.Null(settings.GetProperty("FontResolver")!.GetValue(null));

            var export = core.GetType("NetLogEyes.Core.Export.PdfExport")!;
            var panel = core.GetType("NetLogEyes.Core.Export.PdfPanel")!;
            var paper = core.GetType("NetLogEyes.Core.Export.PaperSize")!;
            var report = Activator.CreateInstance(core.GetType("NetLogEyes.Core.Export.PdfReport")!,
                "Traffic report", "example.com", "1-30 November 2026", "UTC",
                new[] { "Page = /blog/*" }, Array.Empty<KeyValuePair<string, string>>(),
                Array.CreateInstance(panel, 0), Enum.ToObject(paper, 0),
                new DateTime(2026, 12, 10, 18, 0, 0, DateTimeKind.Utc));
            const BindingFlags any = BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public;
            var doc = export.GetMethod("Build", any)!.Invoke(null, new[] { report });
            var args = new object?[] { doc, null, null };
            var renderer = export.GetMethod("Layout", any)!.Invoke(null, args);
            Assert.NotNull(renderer);
            Assert.Equal(1, (int)args[2]!); // one pass, cover only
            Assert.NotNull(settings.GetProperty("FontResolver")!.GetValue(null));
        }
        finally { context.Unload(); }
    }
}
