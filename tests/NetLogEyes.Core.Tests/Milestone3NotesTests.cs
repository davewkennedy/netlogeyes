#pragma warning disable CS0618 // FilterImport is obsolete but still tested until it is removed.
using System.Text;
using MigraDoc.DocumentObjectModel;
using MigraDoc.DocumentObjectModel.Tables;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Export;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.Core.Tests;

// Fixes from Peggy's milestone 3 review.

public class HostileCsvTests
{
    // Every hostile line is on the first generated day.
    private static Fixture Make()
    {
        return new Fixture(days: 1, seed: 4).Then(fx => fx.Store.Import(fx.Source.Id));
    }

    private static string Export(Fixture fx)
    {
        var sw = new StringWriter();
        CsvExport.WriteRawLog(new RawLog(fx.Store), new RawLogQuery { Scope = fx.Scope() },
            Enum.GetValues<RawColumn>(), TimeZoneInfo.Utc, false, sw);
        return sw.ToString();
    }

    [Fact]
    public void No_cell_can_start_a_formula()
    {
        using var fx = Make();
        var csv = Export(fx);
        var rows = CsvExportTests.Parse(csv).Skip(1).ToList();
        var cols = Enum.GetValues<RawColumn>();

        // The data really has the hostile text, so the check below means something.
        string Col(List<string> r, RawColumn c) => r[Array.IndexOf(cols, c)];
        var cmd = rows.Single(r => Col(r, RawColumn.Agent) == "'=cmd|'/c calc'!A1");
        Assert.Contains(rows, r => Col(r, RawColumn.Query) == "'=1+1");
        Assert.Contains(rows, r => Col(r, RawColumn.Referrer).StartsWith("'=HYPERLINK("));
        Assert.Contains(rows, r => Col(r, RawColumn.Referrer) == "'-https://news.example.org/");
        Assert.Contains(rows, r => Col(r, RawColumn.Agent).StartsWith("'@SUM(A1)"));
        Assert.Contains(rows, r => Col(r, RawColumn.Referrer) == "'+SUM(1,2)");
        Assert.Contains(rows, r => Col(r, RawColumn.Agent).StartsWith("'-2 3 (compatible"));
        Assert.Contains(rows, r => Col(r, RawColumn.Agent) == "Mozilla/5.0 (compatible; \"Quoted, Bot\"/1.0)");
        Assert.Contains(rows, r => Col(r, RawColumn.Query) == "q=café+日本語+über");

        // The bug Peggy found: Browser is cut from the agent and was not guarded.
        Assert.StartsWith("'", Col(cmd, RawColumn.Browser));

        foreach (var r in rows)
            foreach (var cell in r)
                Assert.False(cell.Length > 0 && cell[0] is '=' or '+' or '-' or '@' or '\t' or '\r', cell);
    }

    [Fact]
    public void Starts_with_one_bom_and_keeps_non_ascii()
    {
        using var fx = Make();
        var path = Path.Combine(fx.Folder, "export.csv");
        using (var w = new StreamWriter(path, false, new UTF8Encoding(false)))
            CsvExport.WriteRawLog(new RawLog(fx.Store), new RawLogQuery { Scope = fx.Scope() },
                new[] { RawColumn.Time, RawColumn.Query }, TimeZoneInfo.Utc, false, w);
        var bytes = File.ReadAllBytes(path);
        Assert.Equal(new byte[] { 0xEF, 0xBB, 0xBF, (byte)'D' }, bytes[..4]);
        var text = Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
        Assert.Contains("café+日本語", text);
        Assert.DoesNotContain('﻿', text);
    }

    [Fact]
    public void Ranked_csv_for_the_clipboard_has_no_bom()
    {
        var sw = new StringWriter();
        CsvExport.WriteRanked(new[] { new Ranked("=x", 1) }, "Name", "Count", sw);
        Assert.Equal("Name,Count\r\n'=x,1\r\n", sw.ToString());
    }
}

public class IpFilterValueTests
{
    private static string Json(string value) =>
        $$"""{ "filters": [ { "field": "Ip", "value": "{{value}}", "lifetime": "AlwaysOn" } ] }""";

    [Theory]
    [InlineData("198.51.100", "\"198.51.100.\"", "198.51.100.0/24")]
    [InlineData("198.51", "\"198.51.\"", null)]
    [InlineData("not-an-address", "198.51.100.0/24", null)]
    [InlineData("198.51.100.999", "198.51.100.0/24", null)]
    public void A_file_with_an_unusable_address_is_refused_with_a_hint(string value, string hint, string? range)
    {
        var load = FilterFile.Parse(Json(value));
        Assert.Empty(load.Filters);
        Assert.Contains("filter 1 has an IP value that can't be used", load.Error);
        Assert.Contains(hint, load.Error);
        if (range is not null) Assert.Contains(range, load.Error);
        Assert.Contains("file was not changed", load.Error);
    }

    [Theory]
    [InlineData("198.51.100.7")]
    [InlineData("198.51.100.")]
    [InlineData("198.51.100.*")]
    [InlineData("198.51.100.0/24")]
    [InlineData("2001:db8::/32")]
    [InlineData("*113*")] // the raw log's text match
    public void Usable_addresses_still_load(string value) =>
        Assert.Null(FilterFile.Parse(Json(value)).Error);

    [Fact]
    public void Import_leaves_out_unusable_items_and_counts_the_rest()
    {
        FilterDefinition F(FilterField field, string value, FilterLifetime life = FilterLifetime.AlwaysOn) =>
            new() { Field = field, Value = value, Lifetime = life };
        var imported = new[]
        {
            F(FilterField.Ip, "198.51.100"),                         // unusable
            F(FilterField.Ip, "198.51.100."),                        // new
            F(FilterField.Ip, " 198.51.100. "),                      // repeat: ignored
            F(FilterField.Page, "/x/", FilterLifetime.Session),      // session: ignored
            F(FilterField.Page, " "),                                // unusable
        };
        var plan = FilterImport.Plan(Array.Empty<FilterDefinition>(), imported);
        Assert.Equal(new[] { "198.51.100." }, plan.New.Select(f => f.Value));
        Assert.Equal(2, plan.Ignored);
        Assert.Equal(2, plan.Invalid.Count);
        Assert.StartsWith("Filter 1 has an IP value", plan.Invalid[0]);
        Assert.Contains("\"198.51.100.\"", plan.Invalid[0]);
        Assert.StartsWith("Filter 5 has an empty value", plan.Invalid[1]);
    }

    [Fact]
    public void Hint_text_matches_the_exclude_box()
    {
        Assert.Null(IpRange.Problem("198.51.100.7"));
        Assert.Equal("\"198.51.100\" isn't a whole address. For every address that starts with it, use \"198.51.100.\" (or the range \"198.51.100.0/24\").",
            IpRange.Problem(" 198.51.100 "));
        Assert.Equal("\"198.51\" isn't a whole address. For every address that starts with it, use \"198.51.\".",
            IpRange.Problem("198.51"));
    }
}

public class PdfTableTests
{
    [Theory]
    [InlineData("1,234", true)]
    [InlineData("-5", true)]
    [InlineData("12.5 %", true)]
    [InlineData("1.2%", true)]
    [InlineData("2026-12-10", false)]
    [InlineData("14:05", false)]
    [InlineData("2026-12-10T14:05:00Z", false)]
    [InlineData("1-2", false)]
    [InlineData("", false)]
    [InlineData("-", false)]
    public void Only_numbers_are_numbers(string s, bool numeric) =>
        Assert.Equal(numeric, PdfExport.LooksNumeric(s));

    private static PdfReport Report(params PdfPanel[] panels) => new(
        "Traffic report", "example.com", "1-30 November 2026", "UTC", Array.Empty<string>(),
        Array.Empty<KeyValuePair<string, string>>(), panels, PaperSize.Letter, new DateTime(2026, 12, 10, 0, 0, 0, DateTimeKind.Utc));

    private static Table LastTable(PdfReport r) =>
        PdfExport.Build(r).Sections.Cast<Section>().SelectMany(s => s.Elements.OfType<Table>()).Last();

    private static string Text(Cell c) => string.Concat(c.Elements.OfType<Paragraph>()
        .SelectMany(p => p.Elements.OfType<Text>()).Select(t => t.Content));

    [Fact]
    public void An_empty_table_says_none()
    {
        var t = LastTable(Report(new PdfPanel("Errors", null, new[] { "Page", "Status", "Count" }, Array.Empty<IReadOnlyList<string>>())));
        Assert.Equal(2, t.Rows.Count);
        Assert.Equal(2, t.Rows[1].Cells[0].MergeRight);
        Assert.Equal("None", Text(t.Rows[1].Cells[0]));
        using var ms = new MemoryStream();
        PdfExport.Write(Report(new PdfPanel("Errors", null, new[] { "Page" }, Array.Empty<IReadOnlyList<string>>())), ms);
        Assert.True(ms.Length > 0);
    }

    [Fact]
    public void Dates_are_text_and_left_aligned()
    {
        var t = LastTable(Report(new PdfPanel("Recent", null, new[] { "Day", "Visits" },
            new IReadOnlyList<string>[] { new[] { "2026-12-10", "12" }, new[] { "2026-12-09", "1,204" } })));
        var day = t.Rows[1].Cells[0].Elements.OfType<Paragraph>().Single();
        var visits = t.Rows[1].Cells[1].Elements.OfType<Paragraph>().Single();
        Assert.NotEqual(ParagraphAlignment.Right, day.Format.Alignment);
        Assert.Equal(ParagraphAlignment.Right, visits.Format.Alignment);
    }
}
