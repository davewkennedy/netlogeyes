#pragma warning disable CS0618 // FilterImport is obsolete but still tested until it is removed.
using System.Text;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Export;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;
using PdfSharp.Pdf.IO;

namespace NetLogEyes.Core.Tests;

public class FilterImportTests
{
    private static FilterDefinition F(FilterField field, string value, FilterAction action = FilterAction.Hide,
        FilterLifetime life = FilterLifetime.AlwaysOn, string? label = null, FilterScope scope = FilterScope.Everywhere) =>
        new() { Field = field, Value = value, Action = action, Lifetime = life, Label = label, Scope = scope };

    // The current file, plus one session filter the import must ignore.
    private readonly FilterDefinition _me = F(FilterField.Ip, "192.0.2.1", label: "Me");
    private readonly FilterDefinition _about = F(FilterField.Page, "/about/", life: FilterLifetime.OnDemand);
    private readonly FilterDefinition _notFound = F(FilterField.Status, "404");
    private readonly FilterDefinition _session = F(FilterField.Ip, "192.0.2.9", life: FilterLifetime.Session);

    private IReadOnlyList<FilterDefinition> Current => new[] { _me, _about, _notFound, _session };

    private (FilterImportPlan Plan, FilterDefinition[] Imported) MakePlan()
    {
        var imported = new[]
        {
            F(FilterField.Ip, " 192.0.2.1 ", label: "Me"),                                   // identical (9.9)
            F(FilterField.Page, "/About/", life: FilterLifetime.AlwaysOn, label: "x"),        // conflict (9.7)
            F(FilterField.Agent, "*curl*"),                                                // new (9.8)
            F(FilterField.Agent, "*CURL*", FilterAction.ShowOnly),                          // same filter again: ignored
            F(FilterField.Ip, "192.0.2.9"),                                                // only a session filter here: new
            F(FilterField.Referrer, "https://spam.example/", life: FilterLifetime.Session), // session: ignored
            F(FilterField.Status, "404", FilterAction.ShowOnly, scope: FilterScope.RawLogOnly), // conflict
        };
        return (FilterImport.Plan(Current, imported), imported);
    }

    [Fact]
    public void Plan_sorts_imports_into_identical_conflicts_and_new()
    {
        var (plan, imported) = MakePlan();
        Assert.Equal(new[] { _me, _about, _notFound }, plan.Current);
        Assert.Equal(1, plan.IdenticalSkipped);
        Assert.Equal(new[] { imported[2], imported[4] }, plan.New);

        Assert.Equal(2, plan.Conflicts.Count);
        var about = plan.Conflicts[0];
        Assert.Same(_about, about.Current);
        Assert.Same(imported[1], about.Imported);
        Assert.Equal(new[] { "lifetime", "label" }, about.Differences);
        Assert.Equal(new[] { "action", "scope" }, plan.Conflicts[1].Differences);
    }

    [Fact]
    public void No_label_and_an_empty_label_are_the_same()
    {
        var plan = FilterImport.Plan(new[] { F(FilterField.Os, "Linux", label: null) }, new[] { F(FilterField.Os, "Linux", label: "") });
        Assert.Equal(1, plan.IdenticalSkipped);
        Assert.Empty(plan.Conflicts);
    }

    [Fact]
    public void Accept_all_replaces_conflicts_adds_new_and_keeps_the_rest()
    {
        var (plan, imported) = MakePlan();
        var result = FilterImport.Apply(plan, plan.Conflicts.ToHashSet(), plan.New.ToHashSet());
        Assert.Equal(5, result.Count);
        Assert.DoesNotContain(result, f => f.Lifetime == FilterLifetime.Session);

        var me = result[0];
        Assert.Equal(_me.Id, me.Id);
        Assert.NotSame(_me, me); // copies, so the caller's list isn't changed under it

        var about = result[1];
        Assert.Equal(_about.Id, about.Id); // same chip
        Assert.Equal("/About/", about.Value);
        Assert.Equal(FilterLifetime.AlwaysOn, about.Lifetime);
        Assert.Equal("x", about.Label);
        Assert.True(about.Enabled);
        Assert.Equal(FilterLifetime.OnDemand, _about.Lifetime); // the original is untouched

        var status = result[2];
        Assert.Equal(FilterAction.ShowOnly, status.Action);
        Assert.Equal(FilterScope.RawLogOnly, status.Scope);

        Assert.Equal(new[] { "*curl*", "192.0.2.9" }, result.Skip(3).Select(f => f.Value));
        Assert.Equal(result.Count, result.Select(f => f.Id).Distinct().Count());
        _ = imported;
    }

    [Fact]
    public void Reject_all_keeps_the_current_file_as_it_was()
    {
        var (plan, _) = MakePlan();
        var result = FilterImport.Apply(plan, new HashSet<FilterConflict>(), new HashSet<FilterDefinition>());
        Assert.Equal(new[] { _me.Id, _about.Id, _notFound.Id }, result.Select(f => f.Id));
        Assert.Equal(new[] { "/about/" }, result.Where(f => f.Field == FilterField.Page).Select(f => f.Value));
    }

    [Fact]
    public void Deciding_per_item_takes_only_what_was_ticked()
    {
        var (plan, _) = MakePlan();
        var result = FilterImport.Apply(plan, new HashSet<FilterConflict> { plan.Conflicts[1] },
            new HashSet<FilterDefinition> { plan.New[1] });
        Assert.Equal(4, result.Count);
        Assert.Equal("/about/", result[1].Value);                        // conflict 1 rejected
        Assert.Equal(FilterAction.ShowOnly, result[2].Action);           // conflict 2 accepted
        Assert.Equal("192.0.2.9", result[3].Value);                      // only the second new one
        // Something not from the plan is ignored.
        var stray = FilterImport.Apply(plan, new HashSet<FilterConflict>(), new HashSet<FilterDefinition> { F(FilterField.Os, "x") });
        Assert.Equal(3, stray.Count);
    }

    [Fact]
    public void A_new_filter_reusing_an_id_gets_its_own()
    {
        var clash = F(FilterField.Os, "Linux");
        clash.Id = _me.Id;
        var plan = FilterImport.Plan(new[] { _me }, new[] { clash });
        var result = FilterImport.Apply(plan, new HashSet<FilterConflict>(), plan.New.ToHashSet());
        Assert.Equal(2, result.Select(f => f.Id).Distinct().Count());
    }

    [Fact]
    public void The_result_becomes_the_file_after_a_backup()
    {
        var dir = Path.Combine(Path.GetTempPath(), "nle-imp-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "filters.json");
            Assert.Null(FilterImport.Backup(path)); // no file yet

            FilterFile.Save(path, Current);
            var before = File.ReadAllText(path);
            var imported = Path.Combine(dir, "from-a-friend.json");
            FilterFile.Save(imported, MakePlan().Imported);

            var plan = FilterImport.Plan(FilterFile.Load(path).Filters, FilterFile.Load(imported).Filters);
            var result = FilterImport.Apply(plan, plan.Conflicts.ToHashSet(), plan.New.ToHashSet());
            var backup = FilterImport.Backup(path);
            Assert.Equal(path + ".bak", backup);
            Assert.Equal(before, File.ReadAllText(backup!));
            FilterFile.Save(path, result);

            var reloaded = FilterFile.Load(path).Filters;
            Assert.Equal(result.Select(f => (f.Id, f.Field, f.Value, f.Action, f.Lifetime, f.Label, f.Scope)),
                reloaded.Select(f => (f.Id, f.Field, f.Value, f.Action, f.Lifetime, f.Label, f.Scope)));

            // The next import's backup replaces this one.
            var second = FilterImport.Backup(path);
            Assert.Equal(backup, second);
            Assert.Equal(File.ReadAllText(path), File.ReadAllText(second!));
            Assert.Single(Directory.GetFiles(dir, "*.bak"));
        }
        finally { Directory.Delete(dir, true); }
    }
}

public class Iso8601Tests
{
    private static readonly TimeZoneInfo La =
        TimeZoneInfo.FindSystemTimeZoneById(OperatingSystem.IsWindows() ? "Pacific Standard Time" : "America/Los_Angeles");

    private static DateTime U(int y, int mo, int d, int h, int mi, int s) => new(y, mo, d, h, mi, s, DateTimeKind.Utc);

    [Fact]
    public void Utc_is_written_with_Z() =>
        Assert.Equal("2026-12-09T23:58:41Z", Iso8601.Format(U(2026, 12, 9, 23, 58, 41), TimeZoneInfo.Utc));

    [Fact]
    public void The_offset_follows_daylight_saving_per_timestamp()
    {
        // Clocks go back at 09:00 UTC on 1 Nov 2026: 01:30 happens twice.
        Assert.Equal("2026-11-01T01:30:00-07:00", Iso8601.Format(U(2026, 11, 1, 8, 30, 0), La));
        Assert.Equal("2026-11-01T01:30:00-08:00", Iso8601.Format(U(2026, 11, 1, 9, 30, 0), La));
        // And forward at 10:00 UTC on 8 Mar 2026: 02:xx never happens.
        Assert.Equal("2026-03-08T01:59:59-08:00", Iso8601.Format(U(2026, 3, 8, 9, 59, 59), La));
        Assert.Equal("2026-03-08T03:00:00-07:00", Iso8601.Format(U(2026, 3, 8, 10, 0, 0), La));
    }

    [Fact]
    public void Other_zones_and_kinds()
    {
        var chicago = TimeZoneInfo.FindSystemTimeZoneById(OperatingSystem.IsWindows() ? "Central Standard Time" : "America/Chicago");
        Assert.Equal("2026-12-09T17:58:41-06:00", Iso8601.Format(U(2026, 12, 9, 23, 58, 41), chicago));
        var london = TimeZoneInfo.FindSystemTimeZoneById(OperatingSystem.IsWindows() ? "GMT Standard Time" : "Europe/London");
        Assert.Equal("2026-12-09T23:58:41+00:00", Iso8601.Format(U(2026, 12, 9, 23, 58, 41), london));
        var india = TimeZoneInfo.FindSystemTimeZoneById(OperatingSystem.IsWindows() ? "India Standard Time" : "Asia/Kolkata");
        Assert.Equal("2026-12-10T05:28:41+05:30", Iso8601.Format(U(2026, 12, 9, 23, 58, 41), india));
        // A time with no kind is taken as UTC, as the contract says.
        Assert.Equal("2026-12-09T23:58:41Z", Iso8601.Format(new DateTime(2026, 12, 9, 23, 58, 41), TimeZoneInfo.Utc));
    }
}

public class CsvExportTests
{
    private const string OddAgent = "Mozilla/5.0+(X11,+\"Odd\"+agent)+Gecko/20100101+Firefox/133.0";

    /// <summary>RFC 4180 reader, for checking what was written.</summary>
    internal static List<List<string>> Parse(string csv)
    {
        if (csv.StartsWith('﻿')) csv = csv[1..]; // the BOM is not part of the first field
        var rows = new List<List<string>>();
        var row = new List<string>();
        var field = new StringBuilder();
        bool quoted = false;
        for (int i = 0; i < csv.Length; i++)
        {
            char c = csv[i];
            if (quoted)
            {
                if (c == '"' && i + 1 < csv.Length && csv[i + 1] == '"') { field.Append('"'); i++; }
                else if (c == '"') quoted = false;
                else field.Append(c);
            }
            else if (c == '"') quoted = true;
            else if (c == ',') { row.Add(field.ToString()); field.Clear(); }
            else if (c == '\r' && i + 1 < csv.Length && csv[i + 1] == '\n')
            {
                row.Add(field.ToString()); field.Clear();
                rows.Add(row); row = new List<string>();
                i++;
            }
            else field.Append(c);
        }
        Assert.Equal(0, field.Length + row.Count); // ends with CRLF
        return rows;
    }

    private static Fixture Make()
    {
        return new Fixture(days: 2, seed: 4).Then(fx =>
        {
            var file = Directory.GetFiles(fx.Logs).OrderBy(f => f).Last();
            File.AppendAllText(file,
                $"2026-11-02 23:59:58 192.0.2.10 GET /about/ a=1,b=2 443 - 198.51.100.254 {OddAgent} =HYPERLINK(\"x\") 200 0 0 9\r\n");
            fx.Store.Import(fx.Source.Id);
        });
    }

    [Fact]
    public void Writes_every_line_in_scope_with_rfc4180_quoting()
    {
        using var fx = Make();
        var raw = new RawLog(fx.Store);
        var cols = Enum.GetValues<RawColumn>();
        var q = new RawLogQuery { Scope = fx.Scope(), Limit = 10, Offset = 5 }; // paging is ignored
        var sw = new StringWriter();
        long n = CsvExport.WriteRawLog(raw, q, cols, TimeZoneInfo.Utc, false, sw);
        Assert.Equal(raw.Count(fx.Scope()), n);

        var rows = Parse(sw.ToString());
        Assert.Equal(n + 1, rows.Count);
        Assert.All(rows, r => Assert.Equal(cols.Length, r.Count));
        Assert.Equal("Date and time", rows[0][0]);
        Assert.Equal("IP address", rows[0][1]);
        Assert.Equal("User agent", rows[0][Array.IndexOf(cols, RawColumn.Agent)]);

        // Newest first: the appended line leads.
        var odd = rows[1];
        Assert.Equal("2026-11-02T23:59:58Z", odd[0]);
        Assert.Equal("198.51.100.254", odd[1]);
        Assert.Equal("a=1,b=2", odd[Array.IndexOf(cols, RawColumn.Query)]);
        Assert.Equal("Mozilla/5.0 (X11, \"Odd\" agent) Gecko/20100101 Firefox/133.0", odd[Array.IndexOf(cols, RawColumn.Agent)]);
        // A formula from a visitor is made harmless.
        Assert.Equal("'=HYPERLINK(\"x\")", odd[Array.IndexOf(cols, RawColumn.Referrer)]);
        Assert.Equal("", odd[Array.IndexOf(cols, RawColumn.UserName)]);
        Assert.Contains("\"Mozilla/5.0 (X11, \"\"Odd\"\" agent)", sw.ToString());
    }

    [Fact]
    public void Line_breaks_and_quotes_inside_a_field_are_quoted()
    {
        var sb = new StringBuilder();
        CsvExport.AppendField(sb, "two\r\nlines, and \"quotes\"");
        Assert.Equal("\"two\r\nlines, and \"\"quotes\"\"\"", sb.ToString());
        var rows = Parse("a," + sb + "\r\n");
        Assert.Equal(new[] { "a", "two\r\nlines, and \"quotes\"" }, rows.Single());
    }

    [Fact]
    public void Masks_only_address_columns()
    {
        using var fx = Make();
        var raw = new RawLog(fx.Store);
        var sw = new StringWriter();
        var only = fx.Scope(false, new FilterDefinition { Field = FilterField.Ip, Value = "198.51.100.254" });
        CsvExport.WriteRawLog(raw, new RawLogQuery { Scope = only },
            new[] { RawColumn.Ip, RawColumn.ServerIp, RawColumn.Page }, TimeZoneInfo.Utc, true, sw);
        var rows = Parse(sw.ToString());
        Assert.Equal(new[] { "198.51.100.x", "192.0.2.x", "/about/" }, rows[1]);
        Assert.DoesNotContain("198.51.100.254", sw.ToString());
    }

    [Theory]
    [InlineData(RawColumn.Time, true)]
    [InlineData(RawColumn.Time, false)]
    [InlineData(RawColumn.Page, false)]
    [InlineData(RawColumn.Agent, true)]
    [InlineData(RawColumn.Query, false)]
    [InlineData(RawColumn.Status, true)]
    [InlineData(RawColumn.Label, false)]
    public void Follows_the_raw_log_sort_and_filters(RawColumn sort, bool desc)
    {
        using var fx = Make();
        var raw = new RawLog(fx.Store);
        var scope = fx.Scope(true, new FilterDefinition { Field = FilterField.Page, Value = "/assets/*", Action = FilterAction.Hide });
        var q = new RawLogQuery { Scope = scope, SortBy = sort, Descending = desc, Limit = 1_000_000 };
        var cols = new[] { RawColumn.Time, RawColumn.Ip, RawColumn.Page, RawColumn.Status };
        var sw = new StringWriter();
        long n = CsvExport.WriteRawLog(raw, q, cols, TimeZoneInfo.Utc, false, sw);
        var expected = raw.Rows(q).Select(r => $"{Iso8601.Format(r.TimestampUtc, TimeZoneInfo.Utc)}|{r.Ip}|{r.Page}|{r.Status}").ToList();
        Assert.Equal(expected.Count, n);
        Assert.Equal(expected, Parse(sw.ToString()).Skip(1).Select(r => string.Join('|', r)));
    }

    [Fact]
    public void Times_use_the_chosen_zone()
    {
        using var fx = Make();
        var la = TimeZoneInfo.FindSystemTimeZoneById(OperatingSystem.IsWindows() ? "Pacific Standard Time" : "America/Los_Angeles");
        var sw = new StringWriter();
        var only = fx.Scope(false, new FilterDefinition { Field = FilterField.Ip, Value = "198.51.100.254" });
        CsvExport.WriteRawLog(new RawLog(fx.Store), new RawLogQuery { Scope = only }, new[] { RawColumn.Time }, la, false, sw);
        Assert.Equal("2026-11-02T15:59:58-08:00", Parse(sw.ToString())[1][0]);
    }

    [Fact]
    public void Ranked_tables_are_name_and_count()
    {
        var sw = new StringWriter();
        CsvExport.WriteRanked(new[] { new Ranked("Direct / none", 12), new Ranked("a,b", 3), new Ranked("-1 trick", 1) },
            "Source", "Visits", sw);
        Assert.Equal("Source,Visits\r\nDirect / none,12\r\n\"a,b\",3\r\n'-1 trick,1\r\n", sw.ToString());
    }

    [Fact]
    public void Cancelling_stops_the_export()
    {
        using var fx = Make();
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.ThrowsAny<OperationCanceledException>(() => CsvExport.WriteRawLog(new RawLog(fx.Store),
            new RawLogQuery { Scope = fx.Scope() }, new[] { RawColumn.Time }, TimeZoneInfo.Utc, false, new StringWriter(), cts.Token));
    }
}

public class PdfExportTests
{
    // A light "chart": 600 x 200 bars, as the app's renderer would hand over.
    private static readonly byte[] Png = MakePng(600, 200, (x, y) =>
    {
        int bar = x / 20, top = 190 - (bar * 37 % 150);
        return x % 20 < 14 && y > top && y < 190 ? (0x25, 0x63, 0xEB) : (0xFF, 0xFF, 0xFF);
    });

    /// <summary>A real PNG (RGB, 8-bit), encoded here so the test needs no imaging library.</summary>
    internal static byte[] MakePng(int w, int h, Func<int, int, (int R, int G, int B)> pixel)
    {
        var raw = new MemoryStream();
        for (int y = 0; y < h; y++)
        {
            raw.WriteByte(0); // filter: none
            for (int x = 0; x < w; x++)
            {
                var (r, g, b) = pixel(x, y);
                raw.WriteByte((byte)r); raw.WriteByte((byte)g); raw.WriteByte((byte)b);
            }
        }
        var z = new MemoryStream();
        using (var zs = new System.IO.Compression.ZLibStream(z, System.IO.Compression.CompressionLevel.Optimal, true))
            raw.WriteTo(zs);

        var png = new MemoryStream();
        png.Write(new byte[] { 0x89, (byte)'P', (byte)'N', (byte)'G', 0x0D, 0x0A, 0x1A, 0x0A });
        var ihdr = new byte[13];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(ihdr, w);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(ihdr.AsSpan(4), h);
        ihdr[8] = 8; ihdr[9] = 2; // 8 bits, RGB
        Chunk(png, "IHDR", ihdr);
        Chunk(png, "IDAT", z.ToArray());
        Chunk(png, "IEND", Array.Empty<byte>());
        return png.ToArray();
    }

    private static void Chunk(Stream s, string type, byte[] data)
    {
        var head = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(head, data.Length);
        Encoding.ASCII.GetBytes(type, 0, 4, head, 4);
        s.Write(head);
        s.Write(data);
        uint crc = 0xFFFFFFFF;
        foreach (var b in head.AsSpan(4).ToArray().Concat(data))
        {
            crc ^= b;
            for (int k = 0; k < 8; k++) crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320 : crc >> 1;
        }
        var tail = new byte[4];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(tail, ~crc);
        s.Write(tail);
    }

    private static PdfReport Report(PaperSize paper, params PdfPanel[] panels) => new(
        "Traffic report", "example.com", "1-30 November 2026", "Pacific Time (UTC-08:00)",
        new[] { "IP ≠ 192.0.2.1 (Me)", "Page = /blog/*" },
        new[] { new KeyValuePair<string, string>("Visits", "1,234"), new("Page views", "5,678"), new("Error rate", "1.2%") },
        panels, paper, new DateTime(2026, 12, 10, 18, 0, 0, DateTimeKind.Utc));

    private static (byte[] Bytes, PdfSharp.Pdf.PdfDocument Doc) Render(PdfReport r)
    {
        var ms = new MemoryStream();
        PdfExport.Write(r, ms);
        var bytes = ms.ToArray();
        return (bytes, PdfReader.Open(new MemoryStream(bytes), PdfDocumentOpenMode.Import));
    }

    private static PdfPanel Table(string title, int rows) => new(title, null,
        new[] { "Page", "Views", "Share" },
        Enumerable.Range(1, rows).Select(i => (IReadOnlyList<string>)new[] { $"/blog/post-{i}/", (1000 - i).ToString("N0"), "1.0%" }).ToList());

    [Fact]
    public void A_cover_alone_is_one_page_with_the_font_inside()
    {
        var (bytes, doc) = Render(Report(PaperSize.Letter));
        Assert.Equal("%PDF", Encoding.ASCII.GetString(bytes, 0, 4));
        Assert.Equal(1, doc.PageCount);
        Assert.Equal(612, doc.Pages[0].Width.Point, 0);   // 8.5 in
        Assert.Equal(792, doc.Pages[0].Height.Point, 0);  // 11 in
        var text = Encoding.ASCII.GetString(bytes);
        Assert.Contains("/FontFile2", text);              // TrueType embedded
        var fonts = System.Text.RegularExpressions.Regex.Matches(text, @"/BaseFont\s*/([^\s/>]+)")
            .Select(m => m.Groups[1].Value).Distinct().ToList();
        Assert.True(fonts.Count >= 2 && fonts.All(f => f.Contains("Inter")), string.Join(", ", fonts));
        Assert.Contains(fonts, f => f.Contains("Bold"));
    }

    [Fact]
    public void Panels_follow_the_cover_and_long_tables_span_pages()
    {
        var (smallBytes, small) = Render(Report(PaperSize.A4, new PdfPanel("Visits per day", Png, null, null), Table("Top pages", 5)));
        Assert.Equal(2, small.PageCount);
        // The picture went in as a picture, not as MigraDoc's "invalid image" box.
        var smallText = Encoding.Latin1.GetString(smallBytes);
        Assert.Matches(@"/Subtype\s*/Image", smallText);
        Assert.Matches(@"/Width\s+600\b", smallText);
        Assert.Equal(595, small.Pages[0].Width.Point, 0); // A4 210 mm
        Assert.Equal(842, small.Pages[0].Height.Point, 0);

        // A tall picture is shrunk to fit a page rather than run off it.
        var tall = MakePng(100, 1000, (x, y) => (0xEE, 0xEE, y % 255));
        Assert.Equal(2, Render(Report(PaperSize.Letter, new PdfPanel("Tall", tall, null, null))).Doc.PageCount);

        var (bigBytes, big) = Render(Report(PaperSize.A4, Table("Top pages", 300)));
        Assert.InRange(big.PageCount, 5, 12);
        // For a person to look at: set NLE_PDF_SAMPLE to a file path.
        if (Environment.GetEnvironmentVariable("NLE_PDF_SAMPLE") is { Length: > 0 } sample)
        {
            using var f = File.Create(sample);
            PdfExport.Write(Report(PaperSize.Letter, new PdfPanel("Visits per day", Png, null, null),
                Table("Top pages", 80), new PdfPanel("Visitors", null, new[] { "Address", "Agent", "Requests" },
                    new IReadOnlyList<string>[] { new[] { "198.51.100.x", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36", "1,204" } })), f);
        }
        _ = bigBytes;
    }

    [Fact]
    public void Odd_text_does_not_break_the_pdf()
    {
        var agent = "Mozilla/5.0" + new string('x', 400);
        var panel = new PdfPanel("Visitors ‘quoted’ & <odd> — ünïcödé", null, new[] { "Agent", "Requests" },
            new IReadOnlyList<string>[] { new[] { agent, "1" }, new[] { "", "" }, new[] { "short" } });
        var (bytes, doc) = Render(Report(PaperSize.Letter, panel) with { Filters = Array.Empty<string>(), Headlines = [] });
        Assert.Equal(2, doc.PageCount);
        Assert.Equal("%PDF", Encoding.ASCII.GetString(bytes, 0, 4));
    }
}

public class RecentAddressesTests
{
    private const string Chrome = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/142.0.0.0+Safari/537.36";
    private const string Firefox = "Mozilla/5.0+(X11;+Linux+x86_64;+rv:145.0)+Gecko/20100101+Firefox/145.0";

    private static string Visit(string time, string ip, string agent) =>
        $"2026-11-02 {time} 192.0.2.10 GET /about/ - 443 - {ip} {agent} - 200 0 0 9\r\n" +
        $"2026-11-02 {time} 192.0.2.10 GET /assets/css/site.css - 443 - {ip} {agent} https://example.com/about/ 200 0 0 2\r\n";

    [Fact]
    public void Newest_people_first_one_row_per_address()
    {
        using var fx = new Fixture(days: 2, seed: 4);
        var file = Directory.GetFiles(fx.Logs).OrderBy(f => f).Last();
        File.AppendAllText(file,
            Visit("23:59:50", "198.51.100.251", Chrome) +
            Visit("23:59:55", "198.51.100.251", Firefox) +           // same address, newer browser
            Visit("23:59:52", "198.51.100.252", Chrome) +
            "2026-11-02 23:59:59 192.0.2.10 GET / - 443 - 198.51.100.253 curl/8.5.0 - 200 0 0 1\r\n"); // a script
        fx.Store.Import(fx.Source.Id);
        var a = new Analytics(fx.Store);

        var recent = a.RecentAddresses(fx.Site.Id, 50);
        Assert.Equal(recent.Count, recent.Select(r => r.Ip).Distinct().Count());
        Assert.True(recent.Zip(recent.Skip(1)).All(p => p.First.LastSeenUtc >= p.Second.LastSeenUtc));
        Assert.DoesNotContain(recent, r => r.Ip == "198.51.100.253");
        Assert.Equal("198.51.100.251", recent[0].Ip);
        Assert.Equal("Firefox", recent[0].Browser);
        Assert.Equal("Linux", recent[0].Os);
        Assert.Equal(4, recent[0].Requests);
        Assert.Equal(new DateTime(2026, 11, 2, 23, 59, 55, DateTimeKind.Utc), recent[0].LastSeenUtc);
        Assert.Equal("198.51.100.252", recent[1].Ip);
        Assert.Equal(3, a.RecentAddresses(fx.Site.Id, 3).Count);

        // Only Person and Unsure count, overrides included.
        var visitors = a.Visitors(fx.Scope(false, new FilterDefinition { Field = FilterField.Ip, Value = "198.51.100.253" }), null, 0, 5);
        fx.Store.SetLabelOverride(visitors.Single().VisitorId, VisitorLabel.Person);
        Assert.Equal("198.51.100.253", a.RecentAddresses(fx.Site.Id, 1).Single().Ip);
        foreach (var v in a.Visitors(fx.Scope(false, new FilterDefinition { Field = FilterField.Ip, Value = "198.51.100.251" }), null, 0, 5))
            fx.Store.SetLabelOverride(v.VisitorId, VisitorLabel.KnownBot);
        Assert.DoesNotContain(a.RecentAddresses(fx.Site.Id, 50), r => r.Ip == "198.51.100.251");
        Assert.Empty(a.RecentAddresses(fx.Store.GetOrCreateSite("example.org").Id, 10));
    }
}
