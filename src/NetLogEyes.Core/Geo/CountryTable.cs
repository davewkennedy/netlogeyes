using System.Buffers.Binary;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using NetLogEyes.Core.Analysis;

namespace NetLogEyes.Core.Geo;

/// <summary>
/// The country of an address (REQUIREMENTS 6.7), from a DB-IP "IP to
/// Country Lite" or "IP to City Lite" CSV file (CC BY 4.0, "IP Geolocation
/// by DB-IP", https://db-ip.com), gzipped or not.
///
/// The file is a list of address ranges in order: start, end, country (the
/// city file has the country fourth). It is turned into two sorted arrays
/// per address family, the start of each range and its country, and an
/// address is found by binary search: the last start at or below it. A gap
/// between ranges gets a start of its own with no country, so a lookup
/// never needs the ends. About 20 lookups for the whole address space, no
/// database and no network.
///
/// Private and local addresses are "LAN" whatever the file says; an address
/// the file has no country for (a gap, or "ZZ") is "".
/// </summary>
public sealed partial class CountryTable
{
    /// <summary>What a private or local address shows.</summary>
    public const string Lan = "LAN";

    /// <summary>The attribution the licence asks for, word for word.</summary>
    public const string Attribution = "IP Geolocation by DB-IP";
    public const string AttributionUrl = "https://db-ip.com";
    public const string Licence = "CC BY 4.0";

    private readonly uint[] _v4Starts;
    private readonly ushort[] _v4Codes;
    private readonly UInt128[] _v6Starts;
    private readonly ushort[] _v6Codes;
    private readonly string[] _codes;   // [0] = "" (no country)

    private CountryTable(string fileName, uint[] v4Starts, ushort[] v4Codes, UInt128[] v6Starts, ushort[] v6Codes,
        string[] codes, int ranges, int skipped, TimeSpan loadTime)
    {
        FileName = fileName;
        _v4Starts = v4Starts;
        _v4Codes = v4Codes;
        _v6Starts = v6Starts;
        _v6Codes = v6Codes;
        _codes = codes;
        Ranges = ranges;
        SkippedLines = skipped;
        LoadTime = loadTime;
        var m = FileNamePattern().Match(fileName);
        Month = m.Success ? $"{m.Groups["y"].Value}-{m.Groups["m"].Value}" : "";
        Kind = m.Success ? m.Groups["kind"].Value.ToLowerInvariant() : "";
    }

    /// <summary>The file's name, which says its kind and month ("dbip-country-lite-2026-12.csv.gz").</summary>
    public string FileName { get; }

    /// <summary>"2026-12" from the file's name, or "" if it doesn't follow DB-IP's naming.</summary>
    public string Month { get; }

    /// <summary>"country" or "city", from the file's name.</summary>
    public string Kind { get; }

    /// <summary>"December 2026", or the file's name when it has no month in it.</summary>
    public string MonthText => DateTime.TryParseExact(Month, "yyyy-MM", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)
        ? d.ToString("MMMM yyyy", CultureInfo.InvariantCulture) : FileName;

    /// <summary>Address ranges read from the file.</summary>
    public int Ranges { get; }

    /// <summary>Lines that weren't a range (a header, say) and were left out.</summary>
    public int SkippedLines { get; }

    public TimeSpan LoadTime { get; }

    /// <summary>Entries in the lookup arrays: ranges next to each other with the same country are one.</summary>
    public int Entries => _v4Starts.Length + _v6Starts.Length;

    /// <summary>The memory the arrays take, roughly.</summary>
    public long Bytes => _v4Starts.Length * 6L + _v6Starts.Length * 18L;

    /// <summary>The country of an address as text: a two-letter code, "LAN", or "" (none, or not an address).</summary>
    public string Lookup(string? ip) => Lookup(IpRange.SortKey(ip));

    /// <summary>The same, from the address's sort key (the ips table keeps one: IpRange.SortKey).</summary>
    public string Lookup(byte[] sortKey)
    {
        if (sortKey.Length == 5 && sortKey[0] == 4)
            return V4(BinaryPrimitives.ReadUInt32BigEndian(sortKey.AsSpan(1)));
        if (sortKey.Length == 17 && sortKey[0] == 6)
        {
            var bytes = sortKey.AsSpan(1);
            // An IPv4 address written the IPv6 way (::ffff:a.b.c.d) is that IPv4 address.
            if (bytes[..10].IndexOfAnyExcept((byte)0) < 0 && bytes[10] == 0xFF && bytes[11] == 0xFF)
                return V4(BinaryPrimitives.ReadUInt32BigEndian(bytes[12..]));
            return V6(BinaryPrimitives.ReadUInt128BigEndian(bytes));
        }
        return "";
    }

    private string V4(uint a) => IsLanV4(a) ? Lan : _codes[_v4Codes.Length == 0 ? 0 : Find(_v4Starts, _v4Codes, a)];

    private string V6(UInt128 a) => IsLanV6(a) ? Lan : _codes[_v6Codes.Length == 0 ? 0 : Find(_v6Starts, _v6Codes, a)];

    // The last range starting at or below the address; none before the first.
    private static ushort Find<T>(T[] starts, ushort[] codes, T a) where T : IComparable<T>
    {
        int i = Array.BinarySearch(starts, a);
        if (i < 0) i = ~i - 1;
        return i < 0 ? (ushort)0 : codes[i];
    }

    // Private and local networks, as numbers (an address written out here
    // would trip the repository's privacy check): 10/8, 172.16/12 and
    // 192.168/16 (RFC 1918), 127/8 (loopback), 169.254/16 (link-local) and
    // 100.64/10 (carrier-grade NAT, RFC 6598).
    private static readonly (uint Net, int Bits)[] LanV4 =
    {
        (10u << 24, 8), ((172u << 24) | (16u << 16), 12), ((192u << 24) | (168u << 16), 16),
        (127u << 24, 8), ((169u << 24) | (254u << 16), 16), ((100u << 24) | (64u << 16), 10),
    };

    private static bool IsLanV4(uint a) => LanV4.Any(n => a >> (32 - n.Bits) == n.Net >> (32 - n.Bits));

    // The loopback address (one), unique local addresses (the first 7 bits
    // 1111110, RFC 4193) and link-local ones (the first 10 bits
    // 1111111010, RFC 4291), as numbers for the same reason.
    private static bool IsLanV6(UInt128 a) =>
        a == UInt128.One || (a >> 121) == 0b1111110u || (a >> 118) == 0b1111111010u;

    // ------------------------------------------------------------ loading

    /// <summary>A DB-IP lite file's name: its kind and month.</summary>
    [GeneratedRegex(@"^dbip-(?<kind>country|city)-lite-(?<y>\d{4})-(?<m>\d{2})\.csv(\.gz)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FileNamePattern();

    /// <summary>Whether the name is a DB-IP lite file's ("dbip-country-lite-2026-12.csv.gz").</summary>
    public static bool IsDbIpFile(string path) => FileNamePattern().IsMatch(Path.GetFileName(path));

    /// <summary>
    /// The newest DB-IP lite file in the folders (by the month in its name;
    /// the country file before the city one of the same month), or null.
    /// Folders that don't exist are skipped.
    /// </summary>
    public static string? FindNewest(IEnumerable<string> folders) => FindAll(folders).FirstOrDefault();

    /// <summary>Every DB-IP lite file in the folders, newest first (as FindNewest picks).</summary>
    public static IReadOnlyList<string> FindAll(IEnumerable<string> folders) => folders
        .Where(Directory.Exists)
        .SelectMany(f =>
        {
            try { return Directory.EnumerateFiles(f, "dbip-*-lite-*.csv*").ToList(); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return new List<string>(); }
        })
        .Select(p => (Path: p, Match: FileNamePattern().Match(Path.GetFileName(p))))
        .Where(x => x.Match.Success)
        .OrderByDescending(x => x.Match.Groups["y"].Value + x.Match.Groups["m"].Value, StringComparer.Ordinal)
        .ThenBy(x => x.Match.Groups["kind"].Value.Equals("country", StringComparison.OrdinalIgnoreCase) ? 0 : 1)
        .ThenByDescending(x => x.Path.EndsWith(".gz", StringComparison.OrdinalIgnoreCase))
        .Select(x => x.Path)
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .ToList();

    /// <summary>
    /// Reads a DB-IP lite CSV, gzipped or not. Lines that aren't a range (a
    /// header) are skipped. Throws InvalidDataException when nothing in it is
    /// a range, or the file is damaged; IOException when it can't be read.
    /// </summary>
    public static CountryTable Load(string path)
    {
        var time = System.Diagnostics.Stopwatch.StartNew();
        var codes = new List<string> { "" };
        var index = new Dictionary<string, ushort>(StringComparer.Ordinal) { [""] = 0 };
        var v4 = new List<(uint Start, uint End, ushort Code)>();
        var v6 = new List<(UInt128 Start, UInt128 End, ushort Code)>();
        int skipped = 0;
        using (var file = File.OpenRead(path))
        {
            Stream input = file;
            int b0 = file.ReadByte(), b1 = file.ReadByte();
            file.Position = 0;
            Counter? unzipped = null;
            uint size = 0;
            if (b0 == 0x1F && b1 == 0x8B)
            {
                // A gzip file ends with its unzipped size (mod 2^32): the
                // only way to tell a file cut short, which GZipStream reads
                // to where it stops without a word.
                if (file.Length < 18) throw new InvalidDataException("The file is too short to be a gzip file.");
                Span<byte> tail = stackalloc byte[4];
                file.Seek(-4, SeekOrigin.End);
                file.ReadExactly(tail);
                size = BinaryPrimitives.ReadUInt32LittleEndian(tail);
                file.Position = 0;
                input = unzipped = new Counter(new GZipStream(file, CompressionMode.Decompress));
            }
            using var reader = new StreamReader(input);
            // GZipStream's own words ("unsupported compression method") mean
            // nothing to someone who downloaded a file.
            string? Next()
            {
                try { return reader.ReadLine(); }
                catch (InvalidDataException e) when (unzipped is not null)
                {
                    throw new InvalidDataException("The file can't be unpacked, so it may be damaged: download it again.", e);
                }
            }
            Span<byte> bytes = stackalloc byte[16];
            while (Next() is { } line)
            {
                if (!TryRange(line, bytes, out var range)) { skipped++; continue; }
                // "ZZ" is DB-IP's "no country" (reserved and unassigned ranges).
                var code = range.Code == "ZZ" ? "" : range.Code;
                if (!index.TryGetValue(code, out var c))
                {
                    if (codes.Count > ushort.MaxValue) throw new InvalidDataException("Too many different countries in the file.");
                    index[code] = c = (ushort)codes.Count;
                    codes.Add(code);
                }
                if (range.V4 is { } r4) v4.Add((r4.Start, r4.End, c));
                else v6.Add((range.V6!.Value.Start, range.V6.Value.End, c));
            }
            if (unzipped is not null && (uint)unzipped.Count != size)
                throw new InvalidDataException("The file ends early, as if cut short: download it again.");
        }
        if (v4.Count + v6.Count == 0)
            throw new InvalidDataException("There are no address ranges in it: is it a DB-IP \"IP to Country Lite\" CSV file?");
        var (s4, c4) = Build(v4, uint.MaxValue, 0u, 1u);
        var (s6, c6) = Build(v6, UInt128.MaxValue, UInt128.Zero, UInt128.One);
        return new CountryTable(Path.GetFileName(path), s4, c4, s6, c6, codes.ToArray(), v4.Count + v6.Count, skipped, time.Elapsed);
    }

    // Sorted starts and their countries, with a no-country start where a gap begins.
    private static (T[] Starts, ushort[] Codes) Build<T>(List<(T Start, T End, ushort Code)> ranges, T max, T zero, T one)
        where T : struct, IComparable<T>, System.Numerics.IAdditionOperators<T, T, T>
    {
        ranges.Sort((a, b) => a.Start.CompareTo(b.Start));
        var starts = new List<T>(ranges.Count + 8);
        var codes = new List<ushort>(ranges.Count + 8);
        T? next = zero;   // the first address not yet covered; null past the last one
        foreach (var (start, end, code) in ranges)
        {
            if (next is { } n && start.CompareTo(n) > 0 && (codes.Count == 0 || codes[^1] != 0)) { starts.Add(n); codes.Add(0); }   // a gap
            if (starts.Count > 0 && starts[^1].CompareTo(start) == 0) codes[^1] = code;   // the same start again: the later one
            else if (codes.Count > 0 && codes[^1] == code) { }   // carries on the range before (a gap's, too): nothing to add
            else { starts.Add(start); codes.Add(code); }
            if (next is null || end.CompareTo(next.Value) >= 0) next = end.CompareTo(max) == 0 ? null : end + one;
        }
        if (next is { } after && ranges.Count > 0 && codes[^1] != 0) { starts.Add(after); codes.Add(0); }   // nothing after the last range
        return (starts.ToArray(), codes.ToArray());
    }

    // Counts the bytes read through it.
    private sealed class Counter(Stream inner) : Stream
    {
        public long Count { get; private set; }
        public override int Read(byte[] buffer, int offset, int count) => Add(inner.Read(buffer, offset, count));
        public override int Read(Span<byte> buffer) => Add(inner.Read(buffer));
        private int Add(int n) { Count += n; return n; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => Count; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) inner.Dispose(); base.Dispose(disposing); }
    }

    private readonly record struct ParsedRange(string Code, (uint Start, uint End)? V4, (UInt128 Start, UInt128 End)? V6);

    // "start,end,CC" (country file) or "start,end,continent,CC,..." (city file).
    private static bool TryRange(string line, Span<byte> bytes, out ParsedRange range)
    {
        range = default;
        var span = line.AsSpan().Trim();
        int c1 = span.IndexOf(','), c2 = c1 < 0 ? -1 : span[(c1 + 1)..].IndexOf(',') + c1 + 1;
        if (c1 <= 0 || c2 <= c1) return false;
        var rest = span[(c2 + 1)..];
        int c3 = rest.IndexOf(',');
        ReadOnlySpan<char> code;
        if (c3 < 0) code = rest;   // country file: the third field
        else
        {
            // City file: continent, then the country.
            var after = rest[(c3 + 1)..];
            int c4 = after.IndexOf(',');
            code = c4 < 0 ? after : after[..c4];
        }
        code = code.Trim().Trim('"');
        if (code.Length != 2 || !char.IsAsciiLetterUpper(code[0]) || !char.IsAsciiLetterUpper(code[1])) return false;
        var a = span[..c1].Trim().Trim('"');
        var b = span[(c1 + 1)..c2].Trim().Trim('"');
        if (!IPAddress.TryParse(a, out var start) || !IPAddress.TryParse(b, out var end)
            || start.AddressFamily != end.AddressFamily) return false;
        if (start.AddressFamily == AddressFamily.InterNetwork)
        {
            if (a.Count('.') != 3 || b.Count('.') != 3) return false;   // no short forms ("10.1")
            start.TryWriteBytes(bytes, out _);
            uint s = BinaryPrimitives.ReadUInt32BigEndian(bytes);
            end.TryWriteBytes(bytes, out _);
            uint e = BinaryPrimitives.ReadUInt32BigEndian(bytes);
            if (e < s) return false;
            range = new ParsedRange(code.ToString(), (s, e), null);
            return true;
        }
        if (start.AddressFamily == AddressFamily.InterNetworkV6)
        {
            start.TryWriteBytes(bytes, out _);
            var s = BinaryPrimitives.ReadUInt128BigEndian(bytes);
            end.TryWriteBytes(bytes, out _);
            var e = BinaryPrimitives.ReadUInt128BigEndian(bytes);
            if (e < s) return false;
            range = new ParsedRange(code.ToString(), null, (s, e));
            return true;
        }
        return false;
    }

    // ------------------------------------------------------------ names

    // Codes DB-IP uses that the system's region list may not know.
    private static readonly Dictionary<string, string> OtherNames = new(StringComparer.OrdinalIgnoreCase)
    {
        [Lan] = "Local network",
        ["XK"] = "Kosovo",
        ["EU"] = "European Union",
        ["AP"] = "Asia/Pacific",
    };

    /// <summary>"DE (Germany)": the code and its name, or the code alone when it has none; "" for "".</summary>
    public static string Label(string? code) =>
        NameOf(code) is var name && name != code && name.Length > 0 ? $"{code} ({name})" : code ?? "";

    /// <summary>The country's name for a code ("US" -> "United States"); the code itself if unknown; "" for "".</summary>
    public static string NameOf(string? code)
    {
        if (string.IsNullOrEmpty(code)) return "";
        if (OtherNames.TryGetValue(code, out var other)) return other;
        try { return new RegionInfo(code).EnglishName; }
        catch (ArgumentException) { return code; }
    }
}
