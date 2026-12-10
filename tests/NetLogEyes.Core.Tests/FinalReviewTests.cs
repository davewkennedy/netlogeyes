using MigraDoc.DocumentObjectModel;
using MigraDoc.DocumentObjectModel.Tables;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Export;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.Core.Tests;

// Fixes from Peggy's final review.

public class LenientFilterLoadTests
{
    private const string Json = """
        { "filters": [
            { "field": "Ip", "value": "192.0.2.1", "lifetime": "AlwaysOn", "label": "Me" },
            { "field": "Ip", "value": "198.51.100", "lifetime": "AlwaysOn" },
            { "field": "Page", "value": "/about/", "lifetime": "OnDemand" },
            null,
            { "field": "Ip", "value": "203.0.113.", "lifetime": "AlwaysOn" }
        ] }
        """;

    [Fact]
    public void The_apps_own_file_keeps_the_good_filters()
    {
        var load = FilterFile.Parse(Json, skipBadItems: true);
        Assert.Null(load.Error);
        Assert.Equal(new[] { "192.0.2.1", "/about/", "203.0.113." }, load.Filters.Select(f => f.Value));
        Assert.True(load.Filters[0].Enabled);
        Assert.Equal(new[] { 2, 4 }, load.Skipped.Select(s => s.Index));
        Assert.Contains("\"198.51.100.\"", load.Skipped[0].Reason);
        Assert.StartsWith("Filter 2 has an IP value", load.Skipped[0].ToString());
        Assert.True(load.ReadOnlyBecauseOfProblems);
    }

    [Fact]
    public void Import_stays_strict()
    {
        var load = FilterFile.Parse(Json);
        Assert.Empty(load.Filters);
        Assert.Contains("filter 2", load.Error);
        Assert.Empty(load.Skipped);
        Assert.True(load.ReadOnlyBecauseOfProblems);
    }

    [Fact]
    public void Broken_json_is_refused_either_way_and_a_clean_file_can_be_saved()
    {
        var broken = FilterFile.Parse("{ \"filters\": [ { ", skipBadItems: true);
        Assert.NotNull(broken.Error);
        Assert.True(broken.ReadOnlyBecauseOfProblems);

        var clean = FilterFile.Parse("""{ "filters": [ { "field": "Ip", "value": "192.0.2.1", "lifetime": "AlwaysOn" } ] }""", skipBadItems: true);
        Assert.Single(clean.Filters);
        Assert.False(clean.ReadOnlyBecauseOfProblems);
    }

    [Fact]
    public void Load_from_disk_skips_too_and_leaves_the_file_alone()
    {
        var path = Path.Combine(Path.GetTempPath(), "nle-lenient-" + Guid.NewGuid().ToString("N")[..8] + ".json");
        try
        {
            File.WriteAllText(path, Json);
            var load = FilterFile.Load(path, skipBadItems: true);
            Assert.Equal(3, load.Filters.Count);
            Assert.Equal(2, load.Skipped.Count);
            Assert.Equal(Json, File.ReadAllText(path));
            Assert.Empty(FilterFile.Load(path).Filters); // strict by default
        }
        finally { File.Delete(path); }
    }
}

public class Ipv6MaskTests
{
    [Theory]
    [InlineData("::2", "0:0:0:x")]
    [InlineData("2001:db8::", "2001:db8:0:x")]
    [InlineData("2001:db8::5", "2001:db8:0:x")]
    [InlineData("2001:DB8:1:2::5", "2001:db8:1:x")]
    [InlineData("2001:0db8:0001:0002:0003:0004:0005:0006", "2001:db8:1:x")]
    [InlineData("2001:db8::1%eth0", "2001:db8:0:x")]
    [InlineData("::1", "0:0:0:x")]
    [InlineData("::ffff:192.0.2.1", "0:0:0:x")]
    [InlineData("not:an:address", "not:x")]
    [InlineData("198.51.100.7", "198.51.100.x")]
    public void Every_address_hides_its_machine_part(string ip, string masked) =>
        Assert.Equal(masked, IpRange.Mask(ip));

    [Fact]
    public void Text_masks_short_ipv6_too() =>
        Assert.Equal("from 2001:db8:0:x via 2001:db8:0:x", IpRange.MaskText("from 2001:db8:: via 2001:db8::5"));
}

public class VersionRuleTests
{
    [Theory]
    // Known browser and engine names: a version, kept.
    [InlineData("Chrome/120.0.0.0")]
    [InlineData("Mozilla/5.0 (X11) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0")]
    [InlineData("OPR/105.0.0.0 YaBrowser/24.1.0.0")]
    [InlineData("SamsungBrowser/192.0.2.4")]
    public void Kept(string text) => Assert.Equal(text, IpRange.MaskText(text));

    [Theory]
    // Anything else before the '/': an address, masked.
    [InlineData("via/198.51.100.98", "via/198.51.100.x")]
    [InlineData("client/203.0.113.4 proxy/192.0.2.8", "client/203.0.113.x proxy/192.0.2.x")]
    [InlineData("Thing/192.0.2.4", "Thing/192.0.2.x")]
    [InlineData("https://example.org/forwarded/198.51.100.5", "https://example.org/forwarded/198.51.100.x")]
    [InlineData("x-chrome/198.51.100.5", "x-chrome/198.51.100.x")]
    public void Masked(string text, string expected) => Assert.Equal(expected, IpRange.MaskText(text));
}

public class PdfZoneTests
{
    private static PdfReport Report() => new(
        "Traffic report", "example.com", "1-30 November 2026", "Pacific Time", Array.Empty<string>(),
        Array.Empty<KeyValuePair<string, string>>(), Array.Empty<PdfPanel>(), PaperSize.Letter,
        new DateTime(2026, 12, 10, 18, 0, 0, DateTimeKind.Utc));

    private static List<string> Texts(Document d)
    {
        var all = new List<string>();
        void Para(Paragraph p) => all.AddRange(p.Elements.OfType<Text>().Select(t => t.Content));
        foreach (var s in d.Sections.OfType<Section>())
            foreach (var e in s.Elements.OfType<DocumentObject>())
            {
                if (e is Paragraph p) Para(p);
                if (e is Table t)
                    foreach (var r in t.Rows.OfType<Row>())
                        foreach (var c in r.Cells.OfType<Cell>())
                            foreach (var p2 in c.Elements.OfType<Paragraph>()) Para(p2);
            }
        return all;
    }

    [Fact]
    public void Generated_is_utc_by_default_and_follows_the_zone()
    {
        Assert.Contains("2026-12-10T18:00:00Z", Texts(PdfExport.Build(Report())));
        var la = TimeZoneInfo.FindSystemTimeZoneById(OperatingSystem.IsWindows() ? "Pacific Standard Time" : "America/Los_Angeles");
        var texts = Texts(PdfExport.Build(Report() with { Zone = la }));
        Assert.Contains("2026-12-10T10:00:00-08:00", texts);
        Assert.DoesNotContain("2026-12-10T18:00:00Z", texts);
    }
}
