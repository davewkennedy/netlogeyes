using Microsoft.Data.Sqlite;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Export;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Tests;

// The raw log's Type column: a guess from the path's extension (UriTypes),
// stored once per distinct path (uris.type) and usable like any column.

public class UriTypeClassifierTests
{
    [Theory]
    [InlineData("/", "Page")]
    [InlineData("", "Page")]
    [InlineData(null, "Page")]
    [InlineData("/about", "Page")]
    [InlineData("/blog/my-post/", "Page")]            // trailing slash
    [InlineData("/index.html", "Page")]
    [InlineData("/Default.ASPX", "Page")]
    [InlineData("/contact.php", "Page")]
    [InlineData("/v1.2/docs/intro", "Page")]          // dots in a folder
    [InlineData("/assets.v2/app.js", "Script")]
    [InlineData("/release-1.5", "Page")]              // a number, not an extension
    [InlineData("/blog/v2.0-notes", "Page")]          // "0-notes" is no extension
    [InlineData("/page.", "Page")]                    // IIS drops a trailing dot
    [InlineData("/img/LOGO.PNG", "Image")]            // any case
    [InlineData("/photo.JpEg", "Image")]
    [InlineData("/favicon.ico", "Image")]
    [InlineData("/icon.svg", "Image")]
    [InlineData("/site.css", "Style")]
    [InlineData("/app.mjs", "Script")]
    [InlineData("/game/rts.wasm", "Script")]
    [InlineData("/fonts/inter.woff2", "Font")]
    [InlineData("/clips/demo.mp4", "Media")]
    [InlineData("/podcast/ep1.mp3", "Media")]
    [InlineData("/resume.pdf", "Document")]
    [InlineData("/report.docx", "Document")]
    [InlineData("/robots.txt", "Data")]
    [InlineData("/sitemap.xml", "Data")]
    [InlineData("/sitemap.xml.gz", "Data")]           // named, not by its last extension
    [InlineData("/api/data.json", "Data")]
    [InlineData("/site.webmanifest", "Data")]
    [InlineData("/app.js.map", "Data")]
    [InlineData("/files/tool.zip", "Download")]
    [InlineData("/files/src.tar.gz", "Download")]     // double extension: the last one counts
    [InlineData("/setup.msi", "Download")]
    [InlineData("/feed.xml", "Feed")]
    [InlineData("/blog/index.rss", "Feed")]
    [InlineData("/atom.atom", "Feed")]
    [InlineData("/thing.xyz", "Other")]               // an extension not listed
    [InlineData("/.env", "Other")]                    // a dot file: its name is all extension
    [InlineData("/backup.sql", "Other")]
    [InlineData("/.well-known/", "Page")]
    [InlineData("/.well-known/security.txt", "Data")]
    [InlineData("/logo.png?v=3", "Image")]            // a query is ignored
    [InlineData("/search?q=a.pdf", "Page")]           // ...even one that looks like a file
    [InlineData("/page.jsp;jsessionid=AB12", "Page")] // path parameters are ignored
    [InlineData("/x.averyveryverylongext", "Page")]   // too long to be an extension
    [InlineData("/x.png.", "Image")]                  // IIS drops trailing dots: x.png
    [InlineData("/x.png..", "Image")]
    [InlineData("/WebResource.axd", "Page")]          // IIS dynamic handlers
    [InlineData("/ScriptResource.AXD", "Page")]
    [InlineData("/upload.ashx", "Page")]
    [InlineData("/service.asmx", "Page")]
    [InlineData("/api/Data.svc", "Page")]
    [InlineData("/video/seg12.ts", "Media")]          // stream segments
    [InlineData("/video/seg12.m4s", "Media")]
    [InlineData("/a%2Ejs", "Page")]                   // encoded dots are not decoded
    [InlineData("/logo%2epng", "Page")]
    public void Classifies_by_the_last_segments_extension(string? path, string type) =>
        Assert.Equal(type, UriTypes.Of(path));

    [Fact]
    public void Every_type_is_listed_once_and_Other_is_last()
    {
        Assert.Equal(UriTypes.All.Count, UriTypes.All.Distinct().Count());
        Assert.Equal(UriTypes.Other, UriTypes.All[^1]);
        Assert.Contains("by extension", UriTypes.Explanation, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Content-Type", UriTypes.Explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void The_query_language_knows_type_and_its_aliases()
    {
        foreach (var name in new[] { "type", "TYPE", "kind", "file type", "file_type", "filetype" })
            Assert.Equal(RawColumn.Type, RawQuery.FindColumn(name)?.Column);
        var col = RawQuery.FindColumn("type")!;
        Assert.Contains("by extension", col.Note, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Content-Type", col.Note, StringComparison.Ordinal);
        // "content type" would promise the header: it isn't an alias, but
        // typing it points at type and says what type is.
        Assert.Null(RawQuery.FindColumn("content type"));
        foreach (var text in new[] { "content type = Image", "content-type = Image", "ContentType = Image", "mime = Image" })
        {
            var e = RawQuery.Parse(text).Error!;
            Assert.Equal("type", e.Suggestion);
            Assert.Contains("guess by extension", e.Message);
            Assert.Equal(0, e.Position);
        }
        Assert.Equal("content type".Length, RawQuery.Parse("content type = Image").Error!.Length);
        Assert.True(RawQuery.Parse("file type = Image and status = 200").Ok);
        Assert.Equal(FilterField.Type, RawLog.FilterFieldFor(RawColumn.Type));
    }
}

public class TypeColumnTests : IClassFixture<ImportedFixture>
{
    private readonly Fixture _fx;
    private readonly RawLog _raw;
    private readonly List<RawRow> _rows;

    public TypeColumnTests(ImportedFixture f)
    {
        _fx = f.Fx;
        _raw = new RawLog(_fx.Store);
        _rows = _raw.Rows(new RawLogQuery { Scope = _fx.Scope(), Limit = 10_000_000 }).ToList();
    }

    private static FilterDefinition F(FilterField field, string value, FilterAction action = FilterAction.ShowOnly) =>
        new() { Field = field, Value = value, Action = action };

    private static FilterDefinition Q(string text, FilterAction action = FilterAction.ShowOnly) =>
        new() { Field = FilterField.RawQuery, Value = text, Action = action };

    private List<long> Ids(params FilterDefinition[] filters) =>
        _raw.Rows(new RawLogQuery { Scope = _fx.Scope(false, filters), Limit = 10_000_000 })
            .Select(r => r.Id).OrderBy(x => x).ToList();

    private List<long> Ids(Func<RawRow, bool> where) => _rows.Where(where).Select(r => r.Id).OrderBy(x => x).ToList();

    [Fact]
    public void Every_line_has_its_paths_type()
    {
        Assert.All(_rows, r => Assert.Equal(UriTypes.Of(r.Page), r.Type));
        // The generated site has pages, styles, scripts, images, fonts and robots.txt.
        var types = _rows.Select(r => r.Type).ToHashSet();
        foreach (var t in new[] { "Page", "Style", "Script", "Image", "Font", "Data" }) Assert.Contains(t, types);
        using var cmd = _fx.Store.Cmd("SELECT COUNT(*) FROM uris WHERE type IS NULL");
        Assert.Equal(0L, (long)cmd.ExecuteScalar()!);
    }

    [Fact]
    public void Show_only_and_hide_by_type()
    {
        var images = Ids(r => r.Type == "Image");
        Assert.NotEmpty(images);
        Assert.Equal(images, Ids(F(FilterField.Type, "Image")));
        Assert.Equal(images, Ids(F(FilterField.Type, "image")));     // any case
        Assert.Equal(Ids(r => r.Type != "Image"), Ids(F(FilterField.Type, "Image", FilterAction.Hide)));
        // Two show-only values on one field widen each other.
        Assert.Equal(Ids(r => r.Type is "Script" or "Style"),
            Ids(F(FilterField.Type, "Script"), F(FilterField.Type, "Style")));
        // A pattern, as the "all N matches" box makes.
        Assert.Equal(Ids(r => r.Type.StartsWith('S')), Ids(F(FilterField.Type, "S*")));
        Assert.Empty(Ids(F(FilterField.Type, "Nonsense")));
    }

    [Fact]
    public void Queries_on_type_match_the_rows_and_the_filters()
    {
        Assert.Equal(Ids(r => r.Type == "Image"), Ids(Q("type = Image")));
        Assert.Equal(Ids(r => r.Type == "Page"), Ids(Q("kind = 'PAGE'")));
        Assert.Equal(Ids(r => r.Type is "Script" or "Style"), Ids(Q("type in (Script, Style)")));
        Assert.Equal(Ids(r => r.Type is not ("Image" or "Script" or "Style" or "Font")),
            Ids(Q("not type in (Image, Script, Style, Font)")));
        Assert.Equal(Ids(r => r.Type != "Page"), Ids(Q("file type != page")));
        Assert.Equal(Ids(r => r.Type.Contains("ag")), Ids(Q("type contains 'ag'")));   // Page, Image
        Assert.Equal(Ids(r => r.Type == "Page" && r.Status >= 400), Ids(Q("type = Page and status >= 400")));
        Assert.Equal(Ids(F(FilterField.Type, "Font")), Ids(Q("type = font")));
        Assert.Equal(Ids(F(FilterField.Type, "Page", FilterAction.Hide)), Ids(Q("type = page", FilterAction.Hide)));
    }

    [Fact]
    public void Lists_each_type_with_its_count()
    {
        var scope = _fx.Scope().With(forRawLog: true);
        var values = _raw.DistinctValues(scope, RawColumn.Type);
        var expected = _rows.GroupBy(r => r.Type).ToDictionary(g => g.Key, g => (long)g.Count());
        Assert.Equal(expected.Count, values.Count);
        foreach (var v in values) Assert.Equal(expected[v.Value], v.Count);
        Assert.Equal(values.OrderByDescending(v => v.Count).Select(v => v.Value), values.Select(v => v.Value));
        // The column's own filter is ignored, so an unticked type is still listed.
        var hidden = _fx.Scope(false, F(FilterField.Type, "Image", FilterAction.Hide)).With(forRawLog: true);
        Assert.Contains(_raw.DistinctValues(hidden, RawColumn.Type), v => v.Value == "Image");
        Assert.Single(_raw.Search(scope, RawColumn.Type, "SCRI"));
    }

    [Fact]
    public void Sorts_by_type_both_ways_on_screen_and_in_export()
    {
        foreach (var desc in new[] { false, true })
        {
            var q = new RawLogQuery { Scope = _fx.Scope(), SortBy = RawColumn.Type, Descending = desc, Limit = 10_000_000 };
            var shown = _raw.Rows(q).Select(r => r.Type).ToList();
            var exported = _raw.AllRows(q).Select(r => r.Type).ToList();
            var sorted = desc ? shown.OrderByDescending(t => t, StringComparer.Ordinal).ToList()
                : shown.OrderBy(t => t, StringComparer.Ordinal).ToList();
            Assert.Equal(sorted, shown);
            Assert.Equal(sorted, exported);
        }
    }

    [Fact]
    public void Csv_has_the_type_column_marked_by_extension()
    {
        var q = new RawLogQuery { Scope = _fx.Scope() };
        var sw = new StringWriter();
        CsvExport.WriteRawLog(_raw, q, new[] { RawColumn.Page, RawColumn.Type }, TimeZoneInfo.Utc, false, sw);
        var lines = sw.ToString().Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal("Page,Type (by extension)", lines[0].TrimStart('﻿')); // after the BOM
        Assert.Equal(_rows.Count + 1, lines.Length);
        Assert.All(lines.Skip(1), l =>
        {
            int comma = l.LastIndexOf(',');
            Assert.Equal(UriTypes.Of(l[..comma].Trim('"')), l[(comma + 1)..]);
        });
    }

    [Fact]
    public void The_expanded_line_has_the_type()
    {
        var css = _rows.First(r => r.Type == "Style");
        Assert.Equal("Style", _raw.Detail(css.Id)!.Row.Type);
    }
}

public sealed class TypeFilterFileTests : IDisposable
{
    [Fact]
    public void An_unknown_field_skips_that_filter_only()
    {
        // A file written by a newer version (Peggy's review, MED 1): the
        // filter this version can't read is skipped, the rest still load.
        var load = FilterFile.Parse("""
            { "netlogeyesFilters": 1, "filters": [
              { "field": "Ip", "value": "203.0.113.5", "action": "Hide", "lifetime": "AlwaysOn" },
              { "field": "Bogus", "value": "Image", "action": "Hide", "lifetime": "AlwaysOn" },
              { "field": "Page", "value": "/x", "action": "Sideways", "lifetime": "AlwaysOn" },
              { "field": "Type", "value": "Image", "action": "Hide", "lifetime": "OnDemand" } ] }
            """, skipBadItems: true);
        Assert.Null(load.Error);
        Assert.Equal(new[] { FilterField.Ip, FilterField.Type }, load.Filters.Select(f => f.Field));
        Assert.Equal(new[] { 2, 3 }, load.Skipped.Select(s => s.Index));
        Assert.Contains("Bogus", load.Skipped[0].Reason);
        Assert.Contains("Sideways", load.Skipped[1].Reason);
        // An import (no skipping) still refuses the file, naming the item.
        var strict = FilterFile.Parse("""{ "filters": [ { "field": "Bogus", "value": "x", "action": "Hide", "lifetime": "AlwaysOn" } ] }""");
        Assert.Empty(strict.Filters);
        Assert.Contains("filter 1", strict.Error);
    }

    private readonly string _config = Path.Combine(Path.GetTempPath(), "nle-test-" + Guid.NewGuid().ToString("N")[..8]);

    public void Dispose()
    {
        try { Directory.Delete(_config, true); } catch (DirectoryNotFoundException) { }
    }

    [Fact]
    public void A_type_filter_and_a_type_query_save_and_load()
    {
        var file = Path.Combine(_config, "profile.json");
        FilterFile.Save(file, new[]
        {
            new FilterDefinition { Field = FilterField.Type, Value = "Image", Action = FilterAction.Hide, Lifetime = FilterLifetime.AlwaysOn },
            new FilterDefinition { Field = FilterField.RawQuery, Value = "type in (Script, Style)", Lifetime = FilterLifetime.OnDemand },
        });
        Assert.Contains("\"field\": \"Type\"", File.ReadAllText(file));
        var load = FilterFile.Load(file);
        Assert.Null(load.Error);
        Assert.Equal(new[] { FilterField.Type, FilterField.RawQuery }, load.Filters.Select(f => f.Field));
        Assert.Equal("Type ≠ Image", load.Filters[0].ToString());

        var saved = new SavedQueries(_config);
        saved.Save("Assets", "kind in (Image, Script, Style, Font)");
        Assert.Equal("kind in (Image, Script, Style, Font)", saved.Load().Queries.Single().Query);
    }
}

public class TypeColumnMigrationTests
{
    [Fact]
    public void Paths_another_build_added_while_open_are_typed_before_use()
    {
        // An older build importing into the same database adds paths with
        // no type (Peggy's review, MED 2): filters, queries, sorts and the
        // value list must still agree with the cells.
        using var fx = new Fixture(days: 1, seed: 6).Then(f => f.Store.Import(f.Source.Id));
        var raw = new RawLog(fx.Store);
        var all = raw.Rows(new RawLogQuery { Scope = fx.Scope(), Limit = 1_000_000 });
        var styles = all.Where(r => r.Type == "Style").Select(r => r.Id).OrderBy(x => x).ToList();
        Assert.NotEmpty(styles);
        FilterDefinition F(string v, FilterAction a = FilterAction.ShowOnly) => new() { Field = FilterField.Type, Value = v, Action = a };
        List<long> Ids(params FilterDefinition[] f) =>
            raw.Rows(new RawLogQuery { Scope = fx.Scope(false, f), Limit = 1_000_000 }).Select(r => r.Id).OrderBy(x => x).ToList();
        void Untype() => fx.Store.Exec("UPDATE uris SET type = NULL WHERE text LIKE '%.css'");

        Untype();
        Assert.Equal(styles, Ids(F("Style")));
        Untype();
        Assert.Equal(styles, Ids(new FilterDefinition { Field = FilterField.RawQuery, Value = "type = Style" }));
        Untype();
        Assert.Equal(all.Count - styles.Count, Ids(F("Style", FilterAction.Hide)).Count);
        Untype();
        Assert.DoesNotContain(raw.DistinctValues(fx.Scope(), RawColumn.Type), v => v.Value == "");
        Untype();
        var sorted = raw.Rows(new RawLogQuery { Scope = fx.Scope(), SortBy = RawColumn.Type, Descending = true, Limit = 1_000_000 });
        Assert.Equal("Style", sorted[0].Type);
        Untype();
        var exported = raw.AllRows(new RawLogQuery { Scope = fx.Scope(), SortBy = RawColumn.Type, Descending = true }).ToList();
        Assert.Equal("Style", exported[0].Type);
    }

    [Fact]
    public void A_schema_3_database_gets_types_when_opened()
    {
        using var fx = new Fixture(days: 2, seed: 3).Then(f => f.Store.Import(f.Source.Id));
        var path = fx.Store.Path;
        var before = new RawLog(fx.Store).Rows(new RawLogQuery { Scope = fx.Scope(), Limit = 1_000_000 });
        fx.Store.Dispose();
        using (var db = new SqliteConnection($"Data Source={path};Pooling=False"))
        {
            db.Open();
            using var cmd = db.CreateCommand();
            // What a version 3 database looks like.
            cmd.CommandText = """
                DROP INDEX IF EXISTS ix_uris_untyped; ALTER TABLE uris DROP COLUMN type; DELETE FROM meta WHERE key = 'uri_types';
                UPDATE meta SET value = '3' WHERE key = 'schema';
                """;
            cmd.ExecuteNonQuery();
        }

        using var store = new LogStore(path);
        Assert.Equal(Schema.Version, store.SchemaVersion);
        using (var cmd = store.Cmd("SELECT COUNT(*) FROM uris WHERE type IS NULL"))
            Assert.Equal(0L, (long)cmd.ExecuteScalar()!);
        using (var cmd = store.Cmd("SELECT value FROM meta WHERE key = 'uri_types'"))
            Assert.Equal(UriTypes.Version.ToString(), cmd.ExecuteScalar());
        var raw = new RawLog(store);
        var after = raw.Rows(new RawLogQuery { Scope = fx.Scope(), Limit = 1_000_000 });
        Assert.Equal(before.Select(r => (r.Id, r.Type)), after.Select(r => (r.Id, r.Type)));
        Assert.Equal(after.Count(r => r.Type == "Image"),
            raw.Count(fx.Scope(false, new FilterDefinition { Field = FilterField.Type, Value = "Image" })));

        // New lines imported after the upgrade get theirs as they come in.
        var file = Directory.GetFiles(fx.Logs).OrderBy(f => f).Last();
        File.AppendAllText(file,
            "2026-11-02 23:59:59 192.0.2.1 GET /downloads/new-tool.zip - 443 - 203.0.113.9 Mozilla/5.0 - 200 0 0 12\r\n");
        store.Import(fx.Source.Id);
        var zip = raw.Rows(new RawLogQuery { Scope = fx.Scope(), Limit = 1 }).Single();
        Assert.Equal("/downloads/new-tool.zip", zip.Page);
        Assert.Equal("Download", zip.Type);
    }

    [Fact]
    public void Changed_rules_work_every_type_out_again()
    {
        using var fx = new Fixture(days: 1, seed: 4).Then(f => f.Store.Import(f.Source.Id));
        var path = fx.Store.Path;
        // As if an older version of the rules had called everything Other.
        fx.Store.Exec("UPDATE uris SET type = 'Other'");
        fx.Store.Exec("UPDATE meta SET value = '0' WHERE key = 'uri_types'");
        fx.Store.Dispose();

        using var store = new LogStore(path);
        using (var cmd = store.Cmd("SELECT text, type FROM uris"))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) Assert.Equal(UriTypes.Of(r.GetString(0)), r.GetString(1));
        using (var cmd = store.Cmd("SELECT value FROM meta WHERE key = 'uri_types'"))
            Assert.Equal(UriTypes.Version.ToString(), cmd.ExecuteScalar());
    }
}
