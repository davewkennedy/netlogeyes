using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;

namespace NetLogEyes.Core.Signatures;

/// <summary>One request a CVE's published probe makes.</summary>
/// <param name="Method">Empty = any.</param>
/// <param name="Path">The whole path, lower case; '*' is any text.</param>
/// <param name="Query">Parts a query string must have, in any order; null = any query, or none.</param>
public sealed record CveSignature(string TemplateId, string Name, string Severity, IReadOnlyList<string> Cves,
    string Method, string Path, string? Query);

/// <summary>A set of signatures and the day its templates were fetched.</summary>
public sealed record SignatureSet(DateOnly Taken, IReadOnlyList<CveSignature> Signatures);

/// <summary>
/// The installed signatures: those that came with the application, or a
/// newer set the user downloaded from Settings (REQUIREMENTS 10.13.6, 7).
/// Kept compressed: a plain file full of attack strings upsets virus
/// scanners.
/// </summary>
public static class CveSignatures
{
    public const string SourceUrl = "https://github.com/projectdiscovery/nuclei-templates";
    private const string ZipUrl = SourceUrl + "/archive/refs/heads/main.zip";
    private const string Resource = "cve-signatures.json.gz";
    private const int MaxZipBytes = 200_000_000, MaxJsonBytes = 50_000_000;
    // Bump when CveMatcher matches differently: stored lines are matched again.
    private const int MatcherVersion = 1;

    /// <summary>
    /// Well-known attacks that the distiller's rule leaves out, as their
    /// address holds no attack syntax, though nothing but the attack asks
    /// for it. Added by hand to whatever set is installed; keep it short,
    /// and give each a test.
    /// </summary>
    internal static readonly IReadOnlyList<CveSignature> ByHand = new[]
    {
        // ProxyShell: another host and path where a query string should be.
        Known("CVE-2021-34473", "Exchange Server - Remote Code Execution", "", "/autodiscover/autodiscover.json", "@*"),
        Known("CVE-2021-34473", "Exchange Server - Remote Code Execution", "", "/autodiscover/autodiscover.json", "@*=*"),
        // ToolShell: a second /ToolPane.aspx, as a parameter of any name
        // (isc.sans.edu, 2025-12-02). DisplayMode=Edit alone is SharePoint's own.
        Known("CVE-2025-53770", "Microsoft SharePoint Server - Remote Code Execution (ToolShell)", "POST", "/_layouts/*/toolpane.aspx*", "displaymode=edit&*=/toolpane.aspx"),
        // Sets the server's own "set-up finished" switch from outside.
        Known("CVE-2023-22515", "Atlassian Confluence - Privilege Escalation", "", "/server-info.action", "bootstrapstatusprovider.applicationconfig.setupcomplete=*"),
        Known("CVE-2024-27198", "TeamCity < 2023.11.4 - Authentication Bypass", "", "/hax", "jsp=/app/rest/*;.jsp"),
    };

    private static CveSignature Known(string cve, string name, string method, string path, string query) =>
        new(cve, name, "Critical", new[] { cve }, method, path, query);

    private static readonly object Gate = new();
    private static CveMatcher? _current;
    private static DateOnly _taken;

    public static CveMatcher Current
    {
        get { lock (Gate) { if (_current is null) Load(); return _current!; } }
    }

    /// <summary>The day the installed signatures' templates were fetched.</summary>
    public static DateOnly Taken { get { _ = Current; return _taken; } }

    private static void Load()
    {
        using var bundled = typeof(CveSignatures).Assembly.GetManifestResourceStream(Resource)
            ?? throw new InvalidOperationException("The CVE signatures are missing from the application.");
        var set = Read(bundled);
        try
        {
            if (File.Exists(AppPaths.CveSignatureFile))
            {
                using var f = File.OpenRead(AppPaths.CveSignatureFile);
                // A later version of the application may come with newer ones.
                // The same day counts: the user asked for these. An older
                // version may have made them, by looser rules.
                if (NucleiDistiller.Sift(Read(f)) is var own && own.Taken >= set.Taken && own.Signatures.Count > 0) set = own;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException)
        {
            // A damaged download: the ones that came with the application do.
        }
        Use(set);
    }

    private static void Use(SignatureSet set)
    {
        set = set with { Signatures = set.Signatures.Concat(ByHand).ToList() };
        _taken = set.Taken;
        _current = new CveMatcher(set.Signatures, Stamp(set));
    }

    private static string Stamp(SignatureSet set) =>
        $"{MatcherVersion}-{Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(set.Signatures)))[..16]}";

    /// <summary>
    /// Downloads the templates, keeps the signatures found in them and uses
    /// them from now on. Sends nothing but the request for the file. On any
    /// failure the installed signatures stay as they are. Gives up
    /// (OperationCanceledException) after <paramref name="limit"/>, 5 minutes
    /// if left out: HttpClient's own timeout ends once the answer starts, so
    /// a download that stalls halfway would wait for ever.
    /// </summary>
    public static async Task<(SignatureSet Set, DistillCounts Counts)> Refresh(HttpClient http, TimeSpan? limit = null, CancellationToken stop = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(stop);
        cts.CancelAfter(limit ?? TimeSpan.FromMinutes(5));
        var ct = cts.Token;
        using var zip = new MemoryStream();
        using (var answer = await http.GetAsync(ZipUrl, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false))
        {
            answer.EnsureSuccessStatusCode();
            await using var body = await answer.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            var buffer = new byte[64 * 1024];
            int n;
            while ((n = await body.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
            {
                if (zip.Length + n > MaxZipBytes) throw new InvalidDataException("The download is larger than expected.");
                zip.Write(buffer, 0, n);
            }
        }
        zip.Position = 0;
        var (signatures, counts) = NucleiDistiller.Distill(zip, ct);
        // A changed layout would leave next to nothing: better the old ones.
        if (signatures.Count < Current.Signatures.Count / 2)
            throw new InvalidDataException($"The download held only {signatures.Count:N0} usable signatures; the ones you have are kept.");
        var set = new SignatureSet(DateOnly.FromDateTime(DateTime.Now), signatures);
        Directory.CreateDirectory(Path.GetDirectoryName(AppPaths.CveSignatureFile)!);
        var temp = AppPaths.CveSignatureFile + ".tmp";
        using (var f = File.Create(temp)) Write(set, f);
        File.Move(temp, AppPaths.CveSignatureFile, overwrite: true);
        lock (Gate) Use(set);
        return (set, counts);
    }

    public static SignatureSet Read(Stream s)
    {
        using var gz = new GZipStream(s, CompressionMode.Decompress, leaveOpen: true);
        using var m = new MemoryStream();
        var buffer = new byte[64 * 1024];
        int n;
        while ((n = gz.Read(buffer)) > 0)
        {
            if (m.Length + n > MaxJsonBytes) throw new InvalidDataException("The signature file is larger than expected.");
            m.Write(buffer, 0, n);
        }
        var set = JsonSerializer.Deserialize<SignatureSet>(m.GetBuffer().AsSpan(0, (int)m.Length));
        if (set?.Signatures is null || set.Signatures.Any(x => x is null || x.TemplateId is null || x.Name is null
                || x.Severity is null || x.Method is null || string.IsNullOrEmpty(x.Path) || x.Cves is not { Count: > 0 }))
            throw new InvalidDataException("The signature file is damaged.");
        return set;
    }

    public static void Write(SignatureSet set, Stream s)
    {
        using var gz = new GZipStream(s, CompressionLevel.SmallestSize, leaveOpen: true);
        JsonSerializer.Serialize(gz, set);
    }
}
