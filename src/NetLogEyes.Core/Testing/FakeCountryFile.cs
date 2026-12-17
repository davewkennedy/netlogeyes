using System.IO.Compression;
using System.Text;

namespace NetLogEyes.Core.Testing;

/// <summary>
/// A made-up country file in DB-IP's "IP to Country Lite" format, for tests
/// and screenshots: it gives the documentation ranges the generated logs
/// use (FakeLogGenerator) real-looking countries. Not DB-IP's data: every
/// country in it is invented. Everything outside these ranges is a gap (no
/// country), which keeps real addresses out of the repository.
/// </summary>
public static class FakeCountryFile
{
    public const string Csv = """
        192.0.2.0,192.0.2.99,AU
        192.0.2.100,192.0.2.199,NZ
        192.0.2.200,192.0.2.255,JP
        198.51.100.0,198.51.100.127,DE
        198.51.100.128,198.51.100.255,FR
        203.0.113.0,203.0.113.49,US
        203.0.113.50,203.0.113.99,ZZ
        203.0.113.150,203.0.113.255,XK
        2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,CA
        """;

    /// <summary>A name the app takes for a DB-IP file of that month.</summary>
    public static string Name(string month = "2026-12") => $"dbip-country-lite-{month}.csv.gz";

    /// <summary>Writes the CSV (or other text), gzipped as DB-IP ships it, and returns the path.</summary>
    public static string Write(string folder, string? name = null, string? csv = null, bool gzip = true)
    {
        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, name ?? Name());
        var bytes = Encoding.ASCII.GetBytes((csv ?? Csv).Replace("\r\n", "\n") + "\n");
        if (!gzip) { File.WriteAllBytes(path, bytes); return path; }
        using var file = File.Create(path);
        using var zip = new GZipStream(file, CompressionLevel.Optimal);
        zip.Write(bytes);
        return path;
    }
}
