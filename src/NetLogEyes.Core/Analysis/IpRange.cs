using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace NetLogEyes.Core.Analysis;

/// <summary>
/// An IP match pattern: a single address, a CIDR range (198.51.100.0/24,
/// 2001:db8::/32) or a prefix ending in '.' or ':' or '*' (198.51.100.).
/// </summary>
public sealed class IpRange
{
    private readonly byte[]? _network;
    private readonly int _bits;
    private readonly string? _prefix;
    private readonly string? _exact;

    private IpRange(byte[]? network, int bits, string? prefix, string? exact)
    {
        _network = network; _bits = bits; _prefix = prefix; _exact = exact;
    }

    public static bool TryParse(string text, out IpRange range)
    {
        text = text.Trim();
        range = null!;
        if (text.Length == 0) return false;
        // IPAddress.TryParse reads short IPv4 forms the old inet_aton way:
        // "a.b.c" is a.b.0.c and "a.b" is a.0.0.b. Nobody typing
        // an exclusion means that, so IPv4 is only ever read as four dotted
        // numbers, and anything shorter must say it is a prefix.
        bool v6 = text.Contains(':');
        var slash = text.IndexOf('/');
        if (slash > 0)
        {
            var addr = text[..slash];
            if (!(v6 ? IPAddress.TryParse(addr, out var net) : TryParseV4(addr, out net))) return false;
            if (!int.TryParse(text[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var bits)) return false;
            var bytes = net!.GetAddressBytes();
            if (bits > bytes.Length * 8) return false;
            range = new IpRange(bytes, bits, null, null);
            return true;
        }
        if (text.EndsWith('*') || text.EndsWith('.') || (v6 && text.EndsWith(':')))
        {
            var prefix = text.TrimEnd('*');
            if (prefix.Length == 0 || !(v6 ? IsV6Prefix(prefix) : IsV4Prefix(prefix))) return false;
            range = new IpRange(null, 0, prefix, null);
            return true;
        }
        if (v6 ? IPAddress.TryParse(text, out var single) : TryParseV4(text, out single))
        {
            range = new IpRange(null, 0, null, single!.ToString());
            return true;
        }
        return false;
    }

    /// <summary>
    /// Null if <paramref name="text"/> is a pattern TryParse accepts;
    /// otherwise what to type instead, worded like the Exclude box's hint.
    /// </summary>
    public static string? Problem(string text)
    {
        text = text.Trim();
        if (TryParse(text, out _)) return null;
        // "198.51.100" is ambiguous: offer both readings.
        if (System.Text.RegularExpressions.Regex.IsMatch(text, @"^\d{1,3}(\.\d{1,3}){1,2}$"))
            return $"\"{text}\" isn't a whole address. For every address that starts with it, use \"{text}.\""
                + (text.Count(ch => ch == '.') == 2 ? $" (or the range \"{text}.0/24\")." : ".");
        return $"\"{text}\" isn't an address (198.51.100.7), a range (198.51.100.0/24) or a prefix (198.51.100.).";
    }

    // Exactly four numbers 0-255, each 1-3 digits.
    private static bool TryParseV4(string text, out IPAddress? address)
    {
        address = null;
        var parts = text.Split('.');
        if (parts.Length != 4 || !parts.All(IsOctet)) return false;
        address = new IPAddress(parts.Select(p => byte.Parse(p, CultureInfo.InvariantCulture)).ToArray());
        return true;
    }

    private static bool IsOctet(string p) =>
        p.Length is >= 1 and <= 3 && p.All(char.IsAsciiDigit) && int.Parse(p, CultureInfo.InvariantCulture) <= 255;

    // "198.51.100." (whole numbers, then a dot) or "198.51.10" before a '*'
    // (the last number may be partial). At most four numbers either way.
    private static bool IsV4Prefix(string p)
    {
        var parts = p.Split('.');
        if (parts.Length > 4) return false;
        for (int i = 0; i < parts.Length; i++)
        {
            bool last = i == parts.Length - 1;
            if (last && parts[i].Length == 0) continue; // the trailing dot
            if (!IsOctet(parts[i])) return false;
        }
        return true;
    }

    private static bool IsV6Prefix(string p) => p.All(c => char.IsAsciiHexDigit(c) || c == ':');

    /// <summary>A single address: its text (as IPAddress writes it).</summary>
    internal string? Exact => _exact;

    /// <summary>A prefix: its text, without the '*'.</summary>
    internal string? Prefix => _prefix;

    /// <summary>A CIDR range: the first and last SortKey in it.</summary>
    internal (byte[] Lo, byte[] Hi)? KeyRange
    {
        get
        {
            if (_network is null) return null;
            var lo = (byte[])_network.Clone();
            var hi = (byte[])_network.Clone();
            for (int bit = _bits; bit < lo.Length * 8; bit++)
            {
                lo[bit / 8] &= (byte)~(0x80 >> (bit % 8));
                hi[bit / 8] |= (byte)(0x80 >> (bit % 8));
            }
            byte family = (byte)(lo.Length == 4 ? 4 : 6);
            return ([family, .. lo], [family, .. hi]);
        }
    }

    public bool Contains(string ip)
    {
        if (_exact is not null) return string.Equals(_exact, ip, StringComparison.OrdinalIgnoreCase);
        if (_prefix is not null) return ip.StartsWith(_prefix, StringComparison.OrdinalIgnoreCase);
        if (!IPAddress.TryParse(ip, out var addr)) return false;
        var bytes = addr.GetAddressBytes();
        if (addr.AddressFamily == AddressFamily.InterNetworkV6 && addr.IsIPv4MappedToIPv6 && _network!.Length == 4)
            bytes = addr.MapToIPv4().GetAddressBytes();
        return InNetwork(bytes);
    }

    /// <summary>
    /// A test for "in any of these", as fast for a long list (a thousand
    /// pasted addresses) as for one: exact addresses are looked up, and an
    /// address is parsed once, not once per range. Same answers as Contains.
    /// </summary>
    internal static Func<string, bool> Matcher(IReadOnlyList<IpRange> ranges)
    {
        if (ranges.Count <= 8) return s => ranges.Any(r => r.Contains(s));
        var exact = ranges.Where(r => r._exact is not null).Select(r => r._exact!).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var prefixes = ranges.Where(r => r._prefix is not null).Select(r => r._prefix!).ToList();
        var nets = ranges.Where(r => r._network is not null).ToList();
        return s =>
        {
            if (exact.Contains(s)) return true;
            foreach (var p in prefixes)
                if (s.StartsWith(p, StringComparison.OrdinalIgnoreCase)) return true;
            if (nets.Count == 0 || !IPAddress.TryParse(s, out var addr)) return false;
            var bytes = addr.GetAddressBytes();
            var mapped = addr.AddressFamily == AddressFamily.InterNetworkV6 && addr.IsIPv4MappedToIPv6
                ? addr.MapToIPv4().GetAddressBytes() : null;
            foreach (var n in nets)
                if (n.InNetwork(mapped is not null && n._network!.Length == 4 ? mapped : bytes)) return true;
            return false;
        };
    }

    private bool InNetwork(byte[] bytes)
    {
        if (bytes.Length != _network!.Length) return false;
        int full = _bits / 8, rest = _bits % 8;
        for (int i = 0; i < full; i++) if (bytes[i] != _network[i]) return false;
        if (rest == 0) return true;
        int mask = 0xFF << (8 - rest) & 0xFF;
        return (bytes[full] & mask) == (_network[full] & mask);
    }

    /// <summary>"198.51.100.23" -> "198.51.100.x"; IPv6 keeps the first 3 groups.</summary>
    /// <summary>
    /// A key that sorts addresses by value: every IPv4 address (as 4 bytes)
    /// before every IPv6 one (16 bytes), and anything that isn't an address
    /// last, by its text. Compare keys byte by byte (SQLite does for BLOBs).
    /// </summary>
    public static byte[] SortKey(string? ip)
    {
        ip = ip?.Trim() ?? "";
        if (TryParseV4(ip, out var v4)) return [4, .. v4!.GetAddressBytes()];
        // Drop a zone ("%eth0"): it doesn't change the address's place.
        var bare = ip.IndexOf('%') is var pct and > 0 ? ip[..pct] : ip;
        if (bare.Contains(':') && IPAddress.TryParse(bare, out var v6) && v6.AddressFamily == AddressFamily.InterNetworkV6)
            return [6, .. v6.GetAddressBytes()];
        return [7, .. System.Text.Encoding.UTF8.GetBytes(ip)];
    }

    /// <summary>Compares two SortKey results.</summary>
    public static int CompareKeys(byte[] a, byte[] b) => a.AsSpan().SequenceCompareTo(b);

    // An IPv4 address standing alone in text: not after a letter, digit,
    // '.' or '_', and not followed by a letter, digit, '_' or ".digit"
    // (so "192.0.2.4.5", part of a longer version, is left alone).
    private static readonly System.Text.RegularExpressions.Regex V4InText = new(
        @"(?<![\w.])" +
        @"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)" +
        @"(?![\w]|\.\d)",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.Compiled);

    // Browser and engine names whose "Name/1.2.3.4" is a version. Only
    // these: any other "word/198.51.100.98" ("via/", "client/", a path
    // segment) is treated as an address, because a missed address leaks
    // and a masked version number costs nothing.
    private static readonly HashSet<string> VersionProducts = new(StringComparer.OrdinalIgnoreCase)
    {
        "Mozilla", "AppleWebKit", "Gecko", "KHTML", "Chrome", "Chromium", "HeadlessChrome", "CriOS", "Safari",
        "Version", "Mobile", "Edg", "Edge", "EdgA", "EdgiOS", "Firefox", "FxiOS", "OPR", "Opera", "OPT",
        "Trident", "MSIE", "YaBrowser", "SamsungBrowser", "UCBrowser", "Vivaldi", "Brave", "Electron",
        "DuckDuckGo", "Whale", "QQBrowser", "MQQBrowser", "Silk", "Puffin", "Presto",
    };

    private static bool IsVersion(string text, int at)
    {
        if (at == 0 || text[at - 1] != '/') return false;
        int start = at - 1;
        while (start > 0 && (char.IsAsciiLetterOrDigit(text[start - 1]) || text[start - 1] is '-' or '_')) start--;
        return start < at - 1 && VersionProducts.Contains(text[start..(at - 1)]);
    }
    // An IPv6 candidate: hex groups and colons, at least two colons, not
    // inside a longer word. Only those IPAddress accepts as IPv6 are
    // masked, which leaves times ("14:05:00") and the like alone.
    private static readonly System.Text.RegularExpressions.Regex V6InText = new(
        @"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.Compiled);

    /// <summary>
    /// Every address in free text (an agent, referrer, query or page)
    /// masked the way Mask masks one: "from 198.51.100.7" becomes
    /// "from 198.51.100.x". Version numbers that look like addresses are
    /// kept only in two cases: right after a known browser or engine name
    /// and '/' ("Chrome/120.0.0.0", "Edg/131.0.0.0"; see VersionProducts),
    /// or running on into more digits ("192.0.2.4.5"). Anything else is
    /// masked, "via/198.51.100.98" and "Thing/192.0.2.4" included.
    /// </summary>
    public static string MaskText(string? text)
    {
        if (string.IsNullOrEmpty(text)) return text ?? "";
        // Cheap test first: most agents and pages have neither form.
        bool dots = text.Contains('.');
        if (text.Count(c => c == ':') >= 2)
            text = V6InText.Replace(text, m =>
                m.Value.Count(ch => ch != ':') >= 2 && IPAddress.TryParse(m.Value, out var a)
                    && a.AddressFamily == AddressFamily.InterNetworkV6 ? Mask(m.Value) : m.Value);
        if (dots)
        {
            var t = text;
            text = V4InText.Replace(t, m => IsVersion(t, m.Index) ? m.Value : Mask(m.Value));
        }
        return text;
    }

    /// <summary>
    /// Hides the part of an address that picks out one machine. IPv4 keeps
    /// three numbers ("198.51.100.x"). IPv6 keeps the first three groups,
    /// the /48 a site is usually given, written out in full so every
    /// address masks the same way: "2001:db8::5" is "2001:db8:0:x",
    /// "::1" is "0:0:0:x". Text with ':' that isn't an address
    /// keeps only what comes before its first ':'.
    /// </summary>
    public static string Mask(string ip)
    {
        if (ip.Contains(':'))
        {
            var bare = ip.IndexOf('%') is var pct and > 0 ? ip[..pct] : ip;
            if (IPAddress.TryParse(bare, out var a) && a.AddressFamily == AddressFamily.InterNetworkV6)
            {
                var b = a.GetAddressBytes();
                string G(int i) => ((b[2 * i] << 8) | b[2 * i + 1]).ToString("x", CultureInfo.InvariantCulture);
                return $"{G(0)}:{G(1)}:{G(2)}:x";
            }
            return ip[..ip.IndexOf(':')] + ":x";
        }
        var dot = ip.LastIndexOf('.');
        return dot > 0 ? ip[..dot] + ".x" : ip;
    }
}
