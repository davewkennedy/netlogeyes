using System.Diagnostics;
using System.Text;
using MigraDoc.Rendering;
using NetLogEyes.Core.Export;
using PdfSharp.Pdf;
using Xunit;
using Xunit.Abstractions;

namespace NetLogEyes.Core.Tests;

/// <summary>REQUIREMENTS 12.7.1: a panel that fits on a page is not split.</summary>
public class PdfPageBreakTests(ITestOutputHelper output)
{
    private static PdfReport Report(PaperSize paper, params PdfPanel[] panels) => new(
        "Traffic report", "example.com", "1-30 November 2026", "UTC",
        new[] { "Page = /blog/*" }, new[] { new KeyValuePair<string, string>("Visits", "1,234") },
        panels, paper, new DateTime(2026, 12, 10, 18, 0, 0, DateTimeKind.Utc));

    private static PdfPanel Table(string title, int rows) => new(title, null,
        new[] { "Page", "Views", "Share" },
        Enumerable.Range(1, rows).Select(i => (IReadOnlyList<string>)new[] { $"/blog/post-{i}/", (1000 - i).ToString("N0"), "1.0%" }).ToList());

    private static readonly byte[] Chart = PdfExportTests.MakePng(600, 200, (x, y) => y > 150 && x % 20 < 14 ? (0x25, 0x63, 0xEB) : (0xFF, 0xFF, 0xFF));

    /// <summary>Where each panel falls with no breaks added: the old layout.</summary>
    private static IReadOnlyList<PdfExport.PanelSpan> Naive(PdfReport r)
    {
        var dr = new DocumentRenderer(PdfExport.Build(r));
        dr.PrepareDocument();
        return PdfExport.Spans(dr);
    }

    private static (IReadOnlyList<PdfExport.PanelSpan> Spans, int Passes, int Pages) Laid(PdfReport r)
    {
        var dr = PdfExport.Layout(PdfExport.Build(r), out var spans, out var passes);
        return (spans, passes, dr.FormattedDocument!.PageCount);
    }

    // A filler of n rows, then a short panel: finds the n that leaves the
    // short panel split across a page in the old layout (or not, as asked).
    private static int Filler(PaperSize paper, bool split)
    {
        for (int n = 20; n < 80; n++)
        {
            var naive = Naive(Report(paper, Table("Filler", n), Table("Short", 8)));
            if (naive[0].Split) continue;
            if (naive[1].Split == split && (split || naive[1].FirstPage == naive[0].LastPage)) return n;
        }
        throw new InvalidOperationException("no filler length found");
    }

    [Theory]
    [InlineData(PaperSize.Letter)]
    [InlineData(PaperSize.A4)]
    public void A_short_panel_near_the_bottom_moves_to_the_next_page(PaperSize paper)
    {
        var r = Report(paper, Table("Filler", Filler(paper, split: true)), Table("Short", 8));
        Assert.True(Naive(r)[1].Split);
        var (spans, passes, pages) = Laid(r);
        Assert.False(spans[1].Split);
        Assert.Equal(spans[0].LastPage + 1, spans[1].FirstPage);
        Assert.Equal(2, passes);
        Assert.Equal(3, pages);
    }

    [Theory]
    [InlineData(PaperSize.Letter)]
    [InlineData(PaperSize.A4)]
    public void A_short_panel_that_fits_stays_where_it_is(PaperSize paper)
    {
        var r = Report(paper, Table("Filler", Filler(paper, split: false)), Table("Short", 8));
        var (spans, passes, pages) = Laid(r);
        Assert.Equal(1, passes);
        Assert.Equal(2, pages);
        Assert.Equal(spans[0].LastPage, spans[1].FirstPage);
        Assert.False(spans[1].Split);
    }

    [Theory]
    [InlineData(PaperSize.Letter)]
    [InlineData(PaperSize.A4)]
    public void A_panel_taller_than_a_page_starts_where_it_falls(PaperSize paper)
    {
        var r = Report(paper, Table("First", 10), new PdfPanel("Tall", Chart, Table("", 0).TableHeaders, Table("", 90).TableRows));
        var naive = Naive(r);
        var (spans, _, pages) = Laid(r);
        Assert.True(spans[1].Split);
        Assert.Equal(naive.Select(s => (s.FirstPage, s.LastPage)), spans.Select(s => (s.FirstPage, s.LastPage)));
        Assert.Equal(2, spans[1].FirstPage); // right after the short one, on its page
        Assert.Equal(spans[1].LastPage, pages); // and no blank page after it
    }

    [Theory]
    [InlineData(PaperSize.Letter)]
    [InlineData(PaperSize.A4)]
    public void The_cover_keeps_its_own_page_and_no_page_is_blank(PaperSize paper)
    {
        var panels = new List<PdfPanel>();
        for (int i = 0; i < 12; i++)
            panels.Add(i % 3 == 0 ? new PdfPanel($"Chart {i}", Chart, Table("", 0).TableHeaders, Table("", 12).TableRows)
                : Table($"Table {i}", 5 + i * 7));
        var (spans, _, pages) = Laid(Report(paper, panels.ToArray()));
        Assert.Equal(2, spans[0].FirstPage);
        var used = new HashSet<int> { 1 };
        foreach (var s in spans)
        {
            for (int p = s.FirstPage; p <= s.LastPage; p++) used.Add(p);
            // Fits on a page (Letter body is 679 pt, A4 729 pt): one page.
            if (s.Height < 600) Assert.False(s.Split, s.Tag.Title);
        }
        Assert.Equal(Enumerable.Range(1, pages), used.Order());
    }

    // Text drawn on each page, read back from PDFsharp's render events.
    private static List<string> PageTexts(PdfReport r, out IReadOnlyList<PdfExport.PanelSpan> spans)
    {
        var pdf = new PdfDocument();
        var pages = new List<StringBuilder>();
        pdf.RenderEvents.RenderTextEvent += (_, e) =>
        {
            while (pages.Count < pdf.PageCount) pages.Add(new StringBuilder());
            if (pages.Count == 0) return;
            foreach (var cp in e.CodePointGlyphIndexPairs) pages[^1].Append(char.ConvertFromUtf32(cp.CodePoint));
            pages[^1].Append('|');
        };
        PdfExport.Render(r, out spans, pdf);
        return pages.Select(p => p.ToString()).ToList();
    }

    [Fact]
    public void Table_headings_repeat_and_later_pages_say_continued()
    {
        var texts = PageTexts(Report(PaperSize.Letter, Table("Top pages", 150), Table("Errors", 3)), out var spans);
        var s = spans[0];
        Assert.True(s.LastPage >= 4);
        Assert.Equal(texts.Count, spans[1].LastPage);
        // The heading row is drawn again on every page of the table, above
        // that page's own rows.
        for (int p = s.FirstPage; p <= s.LastPage; p++)
        {
            var t = texts[p - 1];
            int views = t.IndexOf("|Views|", StringComparison.Ordinal);
            Assert.True(views >= 0, $"no heading row on page {p}");
            Assert.Contains("|Share|", t);
            Assert.True(views < t.IndexOf("/blog/post-", StringComparison.Ordinal), $"heading below rows on page {p}");
        }
        // "(continued)" goes on each later page of the panel, nowhere else.
        // It is drawn once the pages exist, so it is counted over the whole
        // document; ContinuedLabels says which pages.
        Assert.Equal(Enumerable.Range(s.FirstPage + 1, s.LastPage - s.FirstPage).Select(p => (p, "Top pages (continued)")),
            PdfExport.ContinuedLabels(spans));
        var all = string.Concat(texts);
        Assert.Equal(s.LastPage - s.FirstPage, all.Split("Top pages (continued)").Length - 1);
        Assert.DoesNotContain("Errors (continued)", all);
    }

    [Fact]
    public void Biggest_export_timing()
    {
        // Every panel the app offers (28), at the most rows (50), most with a
        // chart: the worst case for the extra layout passes.
        var panels = Enumerable.Range(0, 28).Select(i => i % 4 == 3 ? Table($"Panel {i}", 50)
            : new PdfPanel($"Panel {i}", Chart, Table("", 0).TableHeaders, Table("", i % 2 == 0 ? 50 : 10).TableRows)).ToArray();
        var r = Report(PaperSize.Letter, panels);
        PdfExport.Write(r, new MemoryStream()); // warm up
        const int runs = 2;
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < runs; i++)
        {
            // The old way: one layout, straight to the PDF.
            var renderer = new PdfDocumentRenderer { Document = PdfExport.Build(r) };
            renderer.RenderDocument();
            renderer.PdfDocument.Save(new MemoryStream(), false);
        }
        var before = sw.Elapsed / runs;
        sw.Restart();
        for (int i = 0; i < runs; i++) PdfExport.Write(r, new MemoryStream());
        var after = sw.Elapsed / runs;
        var (spans, passes, pages) = Laid(r);
        output.WriteLine($"{panels.Length} panels, {pages} pages, {passes} layout passes, {spans.Count(s => s.Split)} split; " +
            $"Write before {before.TotalMilliseconds:F0} ms, after {after.TotalMilliseconds:F0} ms");
        Assert.True(passes <= 2 * panels.Length + 1);
    }
}
