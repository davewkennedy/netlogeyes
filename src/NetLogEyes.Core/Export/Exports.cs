using NetLogEyes.Core.Analysis;

namespace NetLogEyes.Core.Export;

// CONTRACT for milestone 3 (REQUIREMENTS 12). Written by Hank; implemented
// by Dale; used by Bobby. Tell Hank before changing a signature.

/// <summary>Timestamps in exports: ISO 8601 with the zone's offset (12.10).</summary>
public static class Iso8601
{
    /// <summary>2026-12-09T17:58:41-06:00, or ...Z for UTC.</summary>
    public static string Format(DateTime utc, TimeZoneInfo zone) => throw new NotImplementedException();
}

public static class CsvExport
{
    /// <summary>
    /// Writes every raw-log line in the query's scope and sort (not just
    /// one page) as RFC 4180 CSV with a header row of column names.
    /// Time column = ISO 8601 in <paramref name="zone"/>. IPs masked with
    /// IpRange.Mask in IP-valued columns when <paramref name="maskIps"/>.
    /// Returns the number of lines written.
    /// </summary>
    public static long WriteRawLog(RawLog log, RawLogQuery query, IReadOnlyList<RawColumn> columns,
        TimeZoneInfo zone, bool maskIps, TextWriter output, CancellationToken ct = default) =>
        throw new NotImplementedException();

    /// <summary>A ranked table (any panel) as CSV: Name,Count.</summary>
    public static void WriteRanked(IReadOnlyList<Ranked> rows, string nameHeader, string countHeader, TextWriter output) =>
        throw new NotImplementedException();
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
    DateTime GeneratedUtc);

public static class PdfExport
{
    /// <summary>
    /// Builds the PDF: a cover page (title, site, range, zone, filters,
    /// headlines, generated time), then each panel with its picture and
    /// table. Light background, fonts embedded, works on Windows and Linux,
    /// no network. Masking is the caller's job (it supplies the strings).
    /// </summary>
    public static void Write(PdfReport report, Stream output) => throw new NotImplementedException();
}
