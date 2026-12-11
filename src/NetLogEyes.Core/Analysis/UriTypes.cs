namespace NetLogEyes.Core.Analysis;

/// <summary>
/// The raw log's Type column: what a request was for, guessed from the
/// file extension of its path (cs-uri-stem). IIS logs no Content-Type by
/// default, so this is a guess from the URL, not what the server sent: a
/// path with no extension is called a Page even when it returns JSON.
/// A logged Content-Type (an extra field) would be the real thing.
/// </summary>
public static class UriTypes
{
    public const string Page = "Page";
    public const string Image = "Image";
    public const string Script = "Script";
    public const string Style = "Style";
    public const string Font = "Font";
    public const string Media = "Media";
    public const string Document = "Document";
    public const string Data = "Data";
    public const string Download = "Download";
    public const string Feed = "Feed";
    public const string Other = "Other";

    /// <summary>Every type, in the order help text lists them.</summary>
    public static readonly IReadOnlyList<string> All = new[]
    {
        Page, Image, Script, Style, Font, Media, Document, Data, Download, Feed, Other,
    };

    /// <summary>
    /// Bump when the rules below change: LogStore then works the type out
    /// again for every stored path (one pass over the distinct paths).
    /// </summary>
    // 2: "/x.png." is an Image; .axd/.ashx/.asmx/.svc are Page; .ts and
    //    .m4s (stream segments) are Media (Peggy's review).
    public const int Version = 2;

    /// <summary>What the column's heading and the query help say about it.</summary>
    public const string Explanation =
        "Type by extension: a guess from the URL's file extension, not the Content-Type the server sent.";

    private static readonly Dictionary<string, string> ByExtension = Build();

    private static Dictionary<string, string> Build()
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        void Add(string type, params string[] extensions)
        {
            foreach (var e in extensions) d.Add(e, type);
        }
        Add(Page, "html", "htm", "xhtml", "shtml", "aspx", "asp", "php", "jsp", "cfm", "cshtml", "vbhtml");
        // IIS's dynamic handlers: what they return depends on the request
        // (WebResource.axd can be a script or an image), so like other
        // server-side pages they are Page.
        Add(Page, "axd", "ashx", "asmx", "svc");
        Add(Image, "png", "jpg", "jpeg", "jfif", "gif", "svg", "webp", "avif", "ico", "bmp", "tif", "tiff",
            "heic", "heif", "jxl", "apng", "cur");
        // WebAssembly is code the page runs, like a script.
        Add(Script, "js", "mjs", "cjs", "wasm");
        Add(Style, "css");
        Add(Font, "woff", "woff2", "ttf", "otf", "eot");
        Add(Media, "mp4", "m4v", "webm", "mov", "avi", "mkv", "ogv", "mpg", "mpeg", "wmv",
            "mp3", "m4a", "aac", "wav", "ogg", "oga", "opus", "flac", "weba", "mid", "midi", "m3u8", "vtt",
            // Segments of a stream (HLS, DASH). On a web server .ts is far
            // more often a video segment than TypeScript source.
            "ts", "m4s");
        Add(Document, "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf", "epub");
        // Source maps are JSON for the browser's developer tools.
        Add(Data, "json", "xml", "txt", "csv", "tsv", "yaml", "yml", "webmanifest", "ics", "map", "geojson", "md");
        Add(Download, "zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "xz", "zst", "exe", "msi", "msix", "dmg",
            "pkg", "deb", "rpm", "apk", "iso", "img", "jar", "appimage");
        Add(Feed, "rss", "atom");
        return d;
    }

    // Whole file names that say more than their extension.
    private static readonly Dictionary<string, string> ByName = new(StringComparer.OrdinalIgnoreCase)
    {
        ["feed.xml"] = Feed, ["rss.xml"] = Feed, ["atom.xml"] = Feed, ["index.xml"] = Feed,
        // A compressed sitemap is still the sitemap.
        ["sitemap.xml.gz"] = Data,
    };

    /// <summary>
    /// The type of a request path (cs-uri-stem). Only the last segment's
    /// extension counts, any case; a query or fragment is ignored. No
    /// extension (or a trailing slash) is a Page; an extension not listed
    /// is Other. An "extension" that is only digits or holds characters a
    /// file extension never has (/release-1.5, /v2.0-notes) is part of a
    /// page's name, so a Page too. Percent-encoded dots (/a%2Ejs) are not
    /// decoded: such a path is a Page, as written.
    /// </summary>
    public static string Of(string? uriStem)
    {
        if (string.IsNullOrEmpty(uriStem)) return Page;
        var path = uriStem.AsSpan();
        int cut = path.IndexOfAny('?', '#');
        if (cut >= 0) path = path[..cut];
        int slash = path.LastIndexOfAny('/', '\\');
        var name = path[(slash + 1)..];
        // Path parameters: /page.jsp;jsessionid=...
        int semi = name.IndexOf(';');
        if (semi >= 0) name = name[..semi];
        // "page." and "x.png.": IIS (Windows) drops trailing dots, so it
        // serves "page" and "x.png".
        name = name.TrimEnd('.');
        if (name.IsEmpty) return Page;

        if (ByName.TryGetValue(name.ToString(), out var named)) return named;
        int dot = name.LastIndexOf('.');
        if (dot < 0) return Page;
        var ext = name[(dot + 1)..];
        if (!LooksLikeExtension(ext)) return Page;
        return ByExtension.TryGetValue(ext.ToString(), out var type) ? type : Other;
    }

    // Letters and digits only, at least one letter, at most 12 long.
    private static bool LooksLikeExtension(ReadOnlySpan<char> ext)
    {
        if (ext.Length > 12) return false;
        bool letter = false;
        foreach (var c in ext)
        {
            if (char.IsAsciiLetter(c)) letter = true;
            else if (!char.IsAsciiDigit(c)) return false;
        }
        return letter;
    }
}
