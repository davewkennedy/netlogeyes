using System.Globalization;
using System.Text;
using MigraDoc.DocumentObjectModel;
using MigraDoc.DocumentObjectModel.Tables;
using MigraDoc.Rendering;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Storage;
using PdfSharp.Drawing;
using PdfSharp.Fonts;
using PdfSharp.Pdf;

namespace NetLogEyes.Core.Export;

// CONTRACT for milestone 3 (REQUIREMENTS 12). Written by Hank; implemented
// by Dale; used by Bobby. Tell Hank before changing a signature.

/// <summary>Timestamps in exports: ISO 8601 with the zone's offset (12.10).</summary>
public static class Iso8601
{
    /// <summary>2026-12-09T17:58:41-06:00, or ...Z for UTC.</summary>
    /// <remarks>
    /// The offset is the one in force at that moment, so a summer time
    /// and a winter time in the same zone differ (11.7). "Z" is used for
    /// UTC itself and zones with UTC's rules; a zone that is merely at +0
    /// for part of the year (London in winter) writes "+00:00". Seconds
    /// only: log times have no fractions.
    /// </remarks>
    public static string Format(DateTime utc, TimeZoneInfo zone)
    {
        var u = utc.Kind switch
        {
            DateTimeKind.Local => utc.ToUniversalTime(),
            DateTimeKind.Unspecified => DateTime.SpecifyKind(utc, DateTimeKind.Utc),
            _ => utc,
        };
        var inv = CultureInfo.InvariantCulture;
        if (zone.HasSameRules(TimeZoneInfo.Utc)) return u.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", inv);
        var offset = zone.GetUtcOffset(u);
        var local = u + offset;
        var sign = offset < TimeSpan.Zero ? '-' : '+';
        var abs = offset.Duration();
        return local.ToString("yyyy-MM-dd'T'HH:mm:ss", inv) + sign + abs.ToString("hh\\:mm", inv);
    }
}

public static class CsvExport
{
    /// <summary>
    /// Writes every raw-log line in the query's scope and sort (not just
    /// one page) as RFC 4180 CSV with a header row of column names.
    /// Time column = ISO 8601 in <paramref name="zone"/>. IPs masked with
    /// IpRange.Mask in IP-valued columns, and with IpRange.MaskText inside
    /// page, query, referrer, agent and host, when <paramref name="maskIps"/>.
    /// <paramref name="extraFields"/> (names from RawLog.ExtraFields) add
    /// columns after the others, headed by the name as logged.
    /// Returns the number of lines written.
    /// </summary>
    /// <remarks>
    /// Lines end with CRLF (RFC 4180). The Agent column is the full agent
    /// text. A missing value is an empty field. Runs on the store's thread
    /// and holds it until done; memory stays flat in time order (see
    /// RawLog.AllRows for other orders).
    /// <para>
    /// The output starts with a byte-order mark (U+FEFF), which Excel needs
    /// to read the file as UTF-8 rather than the local code page. Give it
    /// a writer that adds no preamble of its own, e.g. a StreamWriter with
    /// new UTF8Encoding(false), or the file gets two.
    /// </para>
    /// <para>
    /// Every text cell that starts with = + - @, a tab or a carriage return
    /// gets a leading apostrophe. Almost all of it came from visitors
    /// (anyone can send such an agent or URL to a web server, and parsed
    /// columns like Browser are cut from the agent), and a spreadsheet
    /// opening the CSV would otherwise run it as a formula. Numbers and
    /// times are left alone.
    /// </para>
    /// </remarks>
    public static long WriteRawLog(RawLog log, RawLogQuery query, IReadOnlyList<RawColumn> columns,
        TimeZoneInfo zone, bool maskIps, TextWriter output, CancellationToken ct = default,
        IReadOnlyList<string>? extraFields = null)
    {
        extraFields ??= Array.Empty<string>();
        output.Write('\uFEFF');
        var line = new StringBuilder(512);
        for (int i = 0; i < columns.Count; i++)
        {
            if (i > 0) line.Append(',');
            AppendField(line, ColumnName(columns[i]));
        }
        foreach (var name in extraFields)
        {
            if (line.Length > 0) line.Append(',');
            AppendField(line, Safe(name));
        }
        output.Write(line.Append("\r\n"));

        var inv = CultureInfo.InvariantCulture;
        string? N(long? v) => v?.ToString(inv);
        string? Ip(string? ip) => ip is null ? null : Safe(maskIps ? IpRange.Mask(ip) : ip);
        // Addresses written inside text (an agent naming its host, a
        // referrer or page with an address in it) are masked by the same rule.
        string? T(string? s) => s is null || !maskIps ? s : IpRange.MaskText(s);
        long count = 0;
        foreach (var row in log.AllRows(query, ct))
        {
            line.Clear();
            for (int i = 0; i < columns.Count; i++)
            {
                if (i > 0) line.Append(',');
                var c = columns[i];
                string? value = c switch
                {
                    RawColumn.Time => Iso8601.Format(row.TimestampUtc, zone),
                    RawColumn.Ip => Ip(row.Ip),
                    RawColumn.Method => Safe(row.Method),
                    RawColumn.Page => Safe(T(row.Page)),
                    RawColumn.Query => Safe(T(row.Query)),
                    RawColumn.Status => N(row.Status),
                    RawColumn.SubStatus => N(row.SubStatus),
                    RawColumn.Win32Status => N(row.Win32Status),
                    RawColumn.TimeTaken => N(row.TimeTakenMs),
                    RawColumn.Referrer => Safe(T(row.Referrer)),
                    RawColumn.Agent => Safe(T(row.Agent)),
                    // Parsed from the agent, so just as untrusted.
                    RawColumn.Browser => Safe(row.Browser),
                    RawColumn.BrowserVersion => Safe(row.BrowserVersion),
                    RawColumn.Os => Safe(row.Os),
                    RawColumn.Device => Safe(row.Device),
                    RawColumn.Label => Safe(VisitorLabels.Display(row.Label)),
                    RawColumn.ServerIp => Ip(row.ServerIp),
                    RawColumn.Port => N(row.Port),
                    RawColumn.UserName => Safe(row.UserName),
                    RawColumn.Host => Safe(T(row.Host)),
                    RawColumn.BytesSent => N(row.BytesSent),
                    RawColumn.BytesReceived => N(row.BytesReceived),
                    RawColumn.Type => row.Type,
                    RawColumn.Threat => row.Threat,
                    RawColumn.Cve => row.Cve,
                    RawColumn.CveSeverity => row.CveSeverity,
                    // Named by the user: text like any other.
                    RawColumn.Site => Safe(row.Site),
                    RawColumn.Country => row.Country,
                    _ => null,
                };
                AppendField(line, value);
            }
            // Unknown fields are free text from the log: guarded and masked like the rest.
            for (int i = 0; i < extraFields.Count; i++)
            {
                if (columns.Count + i > 0) line.Append(',');
                AppendField(line, Safe(T(row.Extra?.GetValueOrDefault(extraFields[i]))));
            }
            output.Write(line.Append("\r\n"));
            count++;
        }
        return count;
    }

    /// <summary>A ranked table (any panel) as CSV: Name,Count.</summary>
    public static void WriteRanked(IReadOnlyList<Ranked> rows, string nameHeader, string countHeader, TextWriter output)
    {
        var line = new StringBuilder(256);
        AppendField(line, nameHeader);
        line.Append(',');
        AppendField(line, countHeader);
        output.Write(line.Append("\r\n"));
        foreach (var r in rows)
        {
            line.Clear();
            AppendField(line, Safe(r.Name));
            line.Append(',').Append(r.Count.ToString(CultureInfo.InvariantCulture));
            output.Write(line.Append("\r\n"));
        }
    }

    /// <summary>The CSV heading for a column.</summary>
    internal static string ColumnName(RawColumn c) => c switch
    {
        RawColumn.Time => "Date and time",
        RawColumn.Ip => "IP address",
        RawColumn.Query => "Query string",
        RawColumn.SubStatus => "Sub-status",
        RawColumn.Win32Status => "Win32 status",
        RawColumn.TimeTaken => "Time taken (ms)",
        RawColumn.Agent => "User agent",
        RawColumn.BrowserVersion => "Browser version",
        RawColumn.Os => "Operating system",
        RawColumn.ServerIp => "Server IP",
        RawColumn.UserName => "User name",
        RawColumn.BytesSent => "Bytes sent",
        RawColumn.BytesReceived => "Bytes received",
        // Said in the heading too: a guess, not the server's Content-Type.
        RawColumn.Type => "Type (by extension)",
        RawColumn.Cve => "CVE",
        RawColumn.CveSeverity => "CVE severity",
        _ => c.ToString(),
    };

    // RFC 4180: quote a field holding a comma, quote or line break, and
    // double the quotes inside.
    internal static void AppendField(StringBuilder sb, string? value)
    {
        if (string.IsNullOrEmpty(value)) return;
        if (value.AsSpan().IndexOfAny(",\"\r\n") < 0)
        {
            sb.Append(value);
            return;
        }
        sb.Append('"');
        foreach (var ch in value)
        {
            if (ch == '"') sb.Append('"');
            sb.Append(ch);
        }
        sb.Append('"');
    }

    // Formula injection guard (see WriteRawLog).
    internal static string? Safe(string? value) =>
        value is { Length: > 0 } && value[0] is '=' or '+' or '-' or '@' or '\t' or '\r' ? "'" + value : value;
}

public enum PaperSize { Letter, A4 }

/// <summary>One panel in a PDF: a picture of the panel and/or its data table.</summary>
public sealed record PdfPanel(
    string Title,
    /// <summary>PNG of the chart or panel, rendered light (12.7); null = table only.</summary>
    byte[]? Png,
    IReadOnlyList<string>? TableHeaders,
    IReadOnlyList<IReadOnlyList<string>>? TableRows);

public sealed record PdfReport(
    string Title,
    string Site,
    string RangeText,
    string ZoneText,
    /// <summary>Every active filter, as shown on its chip (12.6).</summary>
    IReadOnlyList<string> Filters,
    /// <summary>Headline numbers for the cover: (label, value).</summary>
    IReadOnlyList<KeyValuePair<string, string>> Headlines,
    IReadOnlyList<PdfPanel> Panels,
    PaperSize Paper,
    DateTime GeneratedUtc)
{
    /// <summary>The zone "Generated" is printed in (as Iso8601 with its offset); UTC when null.</summary>
    public TimeZoneInfo? Zone { get; init; }
}

public static class PdfExport
{
    /// <summary>
    /// Builds the PDF: a cover page (title, site, range, zone, filters,
    /// headlines, generated time), then each panel with its picture and
    /// table. Light background, fonts embedded, works on Windows and Linux,
    /// no network. Masking is the caller's job (it supplies the strings).
    /// </summary>
    /// <remarks>
    /// Built with MigraDoc (PDFsharp 6.2, MIT) in the Inter font, which is
    /// embedded in this library and in each PDF, so no system font is
    /// needed. A panel that fits on a page is never split: it starts a new
    /// page when the space left is too short (12.7.1, see Layout). Table
    /// headings repeat on every page a table spans, and such a page says
    /// "Title (continued)" at its top; each page has the site and page
    /// numbers at the foot. Very long cell text (a
    /// user agent, say) is shortened with "…" to fit its column: the PDF is
    /// a report, and the CSV export has every character.
    /// </remarks>
    public static void Write(PdfReport report, Stream output)
    {
        var pdf = Render(report, out _);
        pdf.Info.Title = report.Title;
        pdf.Info.Creator = "NetLogEyes";
        pdf.Save(output, false);
    }

    /// <summary>Builds, lays out (12.7.1) and renders; <paramref name="pdf"/>
    /// may be supplied so a test can listen to its render events.</summary>
    internal static PdfDocument Render(PdfReport report, out IReadOnlyList<PanelSpan> spans, PdfDocument? pdf = null)
    {
        InterFontResolver.Install();
        var doc = Build(report);
        var layout = Layout(doc, out spans, out _);
        var renderer = new PdfDocumentRenderer { Document = doc, DocumentRenderer = layout };
        if (pdf is not null) renderer.PdfDocument = pdf;
        renderer.RenderDocument();
        Continued(renderer.PdfDocument, doc.LastSection!.PageSetup, spans);
        return renderer.PdfDocument;
    }

    // A panel that runs onto later pages says so in the top margin of each:
    // "Top pages (continued)". It is drawn after layout, so it moves nothing.
    private static void Continued(PdfDocument pdf, PageSetup setup, IReadOnlyList<PanelSpan> spans)
    {
        var font = new XFont(InterFontResolver.Family, 7.5);
        var brush = new XSolidBrush(XColor.FromArgb((int)Muted.R, (int)Muted.G, (int)Muted.B));
        foreach (var (page, text) in ContinuedLabels(spans))
        {
            if (page > pdf.PageCount) continue;
            using var g = XGraphics.FromPdfPage(pdf.Pages[page - 1], XGraphicsPdfPageOptions.Append);
            g.DrawString(text, font, brush, setup.LeftMargin.Point, setup.TopMargin.Point - Unit.FromCentimeter(0.6).Point);
        }
    }

    /// <summary>(page, "Title (continued)") for each page a panel runs onto.</summary>
    internal static IEnumerable<(int Page, string Text)> ContinuedLabels(IReadOnlyList<PanelSpan> spans) =>
        spans.SelectMany(s => Enumerable.Range(s.FirstPage + 1, s.LastPage - s.FirstPage)
            .Select(p => (p, s.Tag.Title + " (continued)")));

    // Light, quiet colours: dark grey text, one blue accent, pale rules.
    private static readonly Color Ink = new(0x22, 0x26, 0x2E);
    private static readonly Color Muted = new(0x6B, 0x72, 0x80);
    private static readonly Color Accent = new(0x25, 0x63, 0xEB);
    private static readonly Color Rule = new(0xD9, 0xDD, 0xE3);
    private static readonly Color HeadFill = new(0xF1, 0xF3, 0xF6);

    private const double BodyPt = 9;

    internal static Document Build(PdfReport report)
    {
        // Any layout of the document needs the font, not only Write: a test
        // (or caller) that lays out first must not depend on another having
        // installed it already.
        InterFontResolver.Install();
        var doc = new Document();
        doc.Info.Title = report.Title;

        var normal = doc.Styles[StyleNames.Normal]!;
        normal.Font.Name = InterFontResolver.Family;
        normal.Font.Size = BodyPt;
        normal.Font.Color = Ink;
        var h1 = doc.Styles[StyleNames.Heading1]!;
        h1.Font.Size = 22;
        h1.Font.Bold = true;
        h1.ParagraphFormat.SpaceAfter = Unit.FromPoint(6);
        var h2 = doc.Styles[StyleNames.Heading2]!;
        h2.Font.Size = 13;
        h2.Font.Bold = true;
        h2.ParagraphFormat.SpaceBefore = Unit.FromPoint(14);
        h2.ParagraphFormat.SpaceAfter = Unit.FromPoint(6);
        h2.ParagraphFormat.KeepWithNext = true;

        var section = doc.AddSection();
        var setup = section.PageSetup;
        setup.PageFormat = report.Paper == PaperSize.A4 ? PageFormat.A4 : PageFormat.Letter;
        PageSetup.GetPageSize(setup.PageFormat, out var pageWidth, out var pageHeight);
        setup.PageWidth = pageWidth;
        setup.PageHeight = pageHeight;
        setup.TopMargin = setup.BottomMargin = Unit.FromCentimeter(2);
        setup.LeftMargin = setup.RightMargin = Unit.FromCentimeter(1.8);
        setup.FooterDistance = Unit.FromCentimeter(0.9);
        double contentWidth = pageWidth.Point - setup.LeftMargin.Point - setup.RightMargin.Point;

        var footer = section.Footers.Primary.AddParagraph();
        footer.Format.Font.Size = 7.5;
        footer.Format.Font.Color = Muted;
        footer.Format.AddTabStop(Unit.FromPoint(contentWidth), TabAlignment.Right);
        footer.AddText($"{report.Title} · {report.Site}");
        footer.AddTab();
        footer.AddText("Page ");
        footer.AddPageField();
        footer.AddText(" of ");
        footer.AddNumPagesField();

        Cover(section, report, contentWidth);
        // The cover is a page of its own; the panels then flow on from
        // page 2, each heading kept with what follows it.
        if (report.Panels.Count > 0) section.AddPageBreak();
        for (int i = 0; i < report.Panels.Count; i++)
        {
            // Every element of a panel carries the same tag, so Layout can
            // find where each panel landed (12.7.1).
            int first = section.Elements.Count;
            Panel(section, report.Panels[i], contentWidth);
            var tag = new PanelTag(i, report.Panels[i].Title, (Paragraph)section.Elements[first]!);
            for (int k = first; k < section.Elements.Count; k++) section.Elements[k]!.Tag = tag;
        }
        return doc;
    }

    /// <summary>Marks the elements of one panel; Heading is its title paragraph.</summary>
    internal sealed record PanelTag(int Index, string Title, Paragraph Heading);

    /// <summary>Where a panel landed: its first and last page, the height it
    /// took (summed over its pages), and whether it starts a page.</summary>
    internal sealed record PanelSpan(PanelTag Tag, int FirstPage, int LastPage, double Height, bool StartsPage)
    {
        public bool Split => LastPage > FirstPage;
    }

    // Room the height estimate may run over and still be tried: it counts
    // the repeated table heading row on each later page and the heading's
    // space above, which a fresh page may not need. A wrong guess costs
    // one extra pass, never a wrong page (the move is checked).
    private const double Slack = 36;

    /// <summary>
    /// Lays the document out so that a panel that fits on one page is not
    /// split (12.7.1): any panel that spans pages, but would fit on one, gets
    /// a page break before its heading. One panel is moved per pass, in
    /// order, since a move shifts everything after it; the move is then
    /// checked, and taken back if the panel still splits (it was taller
    /// than a page after all, so it starts where it falls). Each panel is
    /// moved at most once, so the passes are bounded by the panels.
    /// </summary>
    internal static DocumentRenderer Layout(Document doc, out IReadOnlyList<PanelSpan> spans, out int passes)
    {
        InterFontResolver.Install(); // idempotent; every entry point does it
        var setup = doc.LastSection!.PageSetup;
        double room = setup.PageHeight.Point - setup.TopMargin.Point - setup.BottomMargin.Point;
        int from = 0;
        passes = 0;
        while (true)
        {
            var dr = new DocumentRenderer(doc);
            dr.PrepareDocument();
            passes++;
            spans = Spans(dr);
            bool changed = false;
            foreach (var s in spans)
            {
                if (s.Tag.Index < from) continue;
                var format = s.Tag.Heading.Format;
                if (format.PageBreakBefore)
                {
                    // Moved last pass: keep the move only if it worked.
                    if (!s.Split) continue;
                    format.PageBreakBefore = false;
                    from = s.Tag.Index + 1;
                    changed = true;
                    break;
                }
                if (!s.Split || s.StartsPage || s.Height > room + Slack) continue;
                format.PageBreakBefore = true;
                from = s.Tag.Index;
                changed = true;
                break;
            }
            if (!changed) return dr;
        }
    }

    internal static IReadOnlyList<PanelSpan> Spans(DocumentRenderer dr)
    {
        var first = new Dictionary<PanelTag, int>();
        var last = new Dictionary<PanelTag, int>();
        var height = new Dictionary<PanelTag, double>();
        var startsPage = new HashSet<PanelTag>();
        int pages = dr.FormattedDocument!.PageCount;
        for (int p = 1; p <= pages; p++)
        {
            bool any = false;
            var top = new Dictionary<PanelTag, double>();
            var bottom = new Dictionary<PanelTag, double>();
            foreach (var info in dr.GetRenderInfoFromPage(p) ?? [])
            {
                if (info.DocumentObject is PageBreak) continue;
                var tag = info.DocumentObject?.Tag as PanelTag;
                if (tag is not null && !any && ReferenceEquals(info.DocumentObject, tag.Heading)) startsPage.Add(tag);
                any = true;
                if (tag is null) continue;
                var li = info.LayoutInfo;
                double y0 = li.ContentArea.Y.Point;
                double y1 = li.ContentArea.Y.Point + li.ContentArea.Height.Point;
                top[tag] = top.TryGetValue(tag, out var t) ? Math.Min(t, y0) : y0;
                bottom[tag] = bottom.TryGetValue(tag, out var b) ? Math.Max(b, y1) : y1;
                first.TryAdd(tag, p);
                last[tag] = p;
            }
            foreach (var (tag, y0) in top)
                height[tag] = height.GetValueOrDefault(tag) + bottom[tag] - y0;
        }
        return first.Keys.OrderBy(t => t.Index)
            .Select(t => new PanelSpan(t, first[t], last[t], height[t], startsPage.Contains(t))).ToList();
    }

    private static void Cover(Section section, PdfReport report, double width)
    {
        var brand = section.AddParagraph("NetLogEyes");
        brand.Format.Font.Color = Accent;
        brand.Format.Font.Bold = true;
        brand.Format.SpaceAfter = Unit.FromPoint(18);
        section.AddParagraph(report.Title, StyleNames.Heading1);
        var site = section.AddParagraph(report.Site);
        site.Format.Font.Size = 13;
        site.Format.SpaceAfter = Unit.FromPoint(18);

        var facts = new List<(string, string)>
        {
            ("Date range", report.RangeText),
            ("Time zone", report.ZoneText),
            ("Generated", Iso8601.Format(report.GeneratedUtc, report.Zone ?? TimeZoneInfo.Utc)),
        };
        var t = section.AddTable();
        t.Borders.Visible = false;
        t.AddColumn(Unit.FromPoint(width * 0.25));
        t.AddColumn(Unit.FromPoint(width * 0.75));
        foreach (var (label, value) in facts) KeyValueRow(t, label, value);

        section.AddParagraph("Filters", StyleNames.Heading2);
        if (report.Filters.Count == 0)
            Quiet(section.AddParagraph("None: every request in the range is included."));
        foreach (var f in report.Filters)
        {
            var p = section.AddParagraph("•  " + f);
            p.Format.LeftIndent = Unit.FromPoint(8);
        }

        if (report.Headlines.Count > 0)
        {
            section.AddParagraph("At a glance", StyleNames.Heading2);
            var h = section.AddTable();
            h.Borders.Visible = false;
            h.AddColumn(Unit.FromPoint(width * 0.45));
            h.AddColumn(Unit.FromPoint(width * 0.25));
            foreach (var kv in report.Headlines) KeyValueRow(h, kv.Key, kv.Value);
        }
    }

    private static void KeyValueRow(Table t, string label, string value)
    {
        var row = t.AddRow();
        row.TopPadding = row.BottomPadding = Unit.FromPoint(2);
        Quiet(row.Cells[0].AddParagraph(label));
        var v = row.Cells[1].AddParagraph(value);
        v.Format.Font.Bold = true;
    }

    private static void Quiet(Paragraph p) => p.Format.Font.Color = Muted;

    private static void Panel(Section section, PdfPanel panel, double width)
    {
        section.AddParagraph(panel.Title, StyleNames.Heading2);
        if (panel.Png is { Length: > 0 } png)
        {
            var img = section.AddParagraph().AddImage("base64:" + Convert.ToBase64String(png));
            img.LockAspectRatio = true;
            // Full width, unless that would make a tall picture taller than
            // most of a page; the size is in the PNG's header.
            double maxHeight = section.PageSetup.PageHeight.Point * 0.6;
            bool tall = false;
            if (png.Length > 24 && png[12] == 'I' && png[13] == 'H' && png[14] == 'D' && png[15] == 'R')
            {
                double pw = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(png.AsSpan(16));
                double ph = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(png.AsSpan(20));
                tall = pw > 0 && ph > 0 && width * ph / pw > maxHeight;
            }
            if (tall) img.Height = Unit.FromPoint(maxHeight);
            else img.Width = Unit.FromPoint(width);
        }
        if (panel.TableHeaders is not { Count: > 0 } headers || panel.TableRows is not { } rows) return;
        if (panel.Png is not null) section.AddParagraph().Format.SpaceAfter = Unit.FromPoint(6);

        var widths = ColumnWidths(headers, rows, width);
        var numeric = Enumerable.Range(0, headers.Count)
            .Select(i => rows.Count > 0 && rows.All(r => i >= r.Count || LooksNumeric(r[i]))).ToArray();
        var t = section.AddTable();
        t.Borders.Color = Rule;
        t.Borders.Width = 0.5;
        t.Borders.Left.Visible = t.Borders.Right.Visible = false;
        t.LeftPadding = t.RightPadding = Unit.FromPoint(4);
        foreach (var w in widths) t.AddColumn(Unit.FromPoint(w));

        var head = t.AddRow();
        head.HeadingFormat = true; // repeated at the top of every page
        head.Shading.Color = HeadFill;
        head.Format.Font.Bold = true;
        for (int i = 0; i < headers.Count; i++)
            Cell(head.Cells[i], headers[i], widths[i], numeric[i]);
        foreach (var r in rows)
        {
            var row = t.AddRow();
            row.TopPadding = row.BottomPadding = Unit.FromPoint(1.5);
            for (int i = 0; i < headers.Count; i++)
                Cell(row.Cells[i], i < r.Count ? r[i] : "", widths[i], numeric[i]);
        }
        if (rows.Count == 0)
        {
            // A bare header row reads like a rendering fault; say so.
            var none = t.AddRow();
            none.Cells[0].MergeRight = headers.Count - 1;
            Quiet(none.Cells[0].AddParagraph("None"));
        }
    }

    private static void Cell(Cell cell, string text, double width, bool right)
    {
        var p = cell.AddParagraph(Fit(text, width));
        if (right) p.Format.Alignment = ParagraphAlignment.Right;
    }

    // Shortens text that can't wrap (no spaces) and wouldn't fit. Inter at
    // 9 pt averages about 5 pt a character; erring short is fine.
    private static string Fit(string text, double width)
    {
        int max = Math.Max(4, (int)((width - 8) / (BodyPt * 0.58)));
        var longest = text.Split(' ').Max(w => w.Length);
        if (longest <= max) return text;
        return string.Join(' ', text.Split(' ').Select(w => w.Length <= max ? w : w[..(max - 1)] + "…"));
    }

    // A count, size or percentage ("1,234", "-5", "12.5 %"): a sign only at
    // the front, so dates ("2026-12-10") and times ("14:05") stay text.
    internal static bool LooksNumeric(string s) =>
        System.Text.RegularExpressions.Regex.IsMatch(s, @"^[+-]?\d[\d,. ]*%?$");

    // Numbers get what they need; text columns share the rest, the first
    // (usually the name) getting the most.
    private static double[] ColumnWidths(IReadOnlyList<string> headers, IReadOnlyList<IReadOnlyList<string>> rows, double width)
    {
        int n = headers.Count;
        var need = new double[n];
        for (int i = 0; i < n; i++)
        {
            int chars = Math.Max(headers[i].Length, rows.Count == 0 ? 0 : rows.Max(r => i < r.Count ? r[i].Length : 0));
            need[i] = Math.Clamp(chars, 4, 80) * BodyPt * 0.6 + 10;
        }
        double total = need.Sum();
        if (total <= width)
        {
            // Spare room goes to the first column.
            need[0] += width - total;
            return need;
        }
        // Too wide: numbers keep their width, text shrinks in proportion.
        var isText = Enumerable.Range(0, n).Select(i => need[i] > 12 * BodyPt * 0.6 + 10).ToArray();
        double fixedW = Enumerable.Range(0, n).Where(i => !isText[i]).Sum(i => need[i]);
        double textW = total - fixedW;
        double scale = textW > 0 ? Math.Max(0.1, (width - fixedW) / textW) : 1;
        for (int i = 0; i < n; i++) if (isText[i]) need[i] *= scale;
        double sum = need.Sum();
        if (sum > width) for (int i = 0; i < n; i++) need[i] *= width / sum;
        return need;
    }
}

/// <summary>
/// Gives PDFsharp the Inter font from this assembly for every font it asks
/// for, so a PDF looks the same on a Linux box with no fonts at all.
/// </summary>
internal sealed class InterFontResolver : IFontResolver
{
    public const string Family = "Inter";
    private static readonly object Gate = new();
    private static bool _installed;

    // PDFsharp allows one resolver per process, set before first use.
    public static void Install()
    {
        lock (Gate)
        {
            if (_installed) return;
            if (GlobalFontSettings.FontResolver is null) GlobalFontSettings.FontResolver = new InterFontResolver();
            _installed = true;
        }
    }

    public FontResolverInfo ResolveTypeface(string familyName, bool bold, bool italic) =>
        // No italic face is shipped; PDFsharp slants the upright one.
        new(bold ? "Inter-Bold" : "Inter-Regular", false, italic);

    public byte[] GetFont(string faceName)
    {
        using var s = typeof(InterFontResolver).Assembly.GetManifestResourceStream($"NetLogEyes.Fonts.{faceName}.ttf")
            ?? throw new InvalidOperationException($"Font {faceName} is missing from the build");
        var bytes = new byte[s.Length];
        s.ReadExactly(bytes);
        return bytes;
    }
}
