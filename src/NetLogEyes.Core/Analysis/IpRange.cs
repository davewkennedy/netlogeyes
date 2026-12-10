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

    public bool Contains(string ip)
    {
        if (_exact is not null) return string.Equals(_exact, ip, StringComparison.OrdinalIgnoreCase);
        if (_prefix is not null) return ip.StartsWith(_prefix, StringComparison.OrdinalIgnoreCase);
        if (!IPAddress.TryParse(ip, out var addr)) return false;
        var bytes = addr.GetAddressBytes();
        if (addr.AddressFamily == AddressFamily.InterNetworkV6 && addr.IsIPv4MappedToIPv6 && _network!.Length == 4)
            bytes = addr.MapToIPv4().GetAddressBytes();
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

    // An IPv4 address standing alone in text. Not after a letter, digit,
    // '.' or '_', nor after a product token's '/' ("Chrome/120.0.0.0",
    // "Edg/131.0.0.0"): a word at the start of the text or after a space,
    // '(', ';', ',', '+' or '"', then '/'. After a URL's "//", a host's
    // "example.org/", a path's "/ip/", '=', ':' or '@', it is an address.
    // Not followed by a letter, digit, '_' or ".digit" (so "1.2.3.4.5",
    // the start of a longer version, is left alone too).
    private static readonly System.Text.RegularExpressions.Regex V4InText = new(
        @"(?<![\w.])(?<!(?:^|[\s(;,+""])[A-Za-z][\w-]*/)" +
        @"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)" +
        @"(?![\w]|\.\d)",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.Compiled);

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
    /// kept: a dotted quad right after a product name and '/'
    /// ("Chrome/120.0.0.0") is a version, and so is one that runs on into
    /// more digits ("1.2.3.4.5"). See V4InText for the exact rule.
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
        if (dots) text = V4InText.Replace(text, m => Mask(m.Value));
        return text;
    }

    public static string Mask(string ip)
    {
        if (ip.Contains(':'))
        {
            var g = ip.Split(':');
            return g.Length > 3 ? string.Join(':', g.Take(3)) + ":x" : ip;
        }
        var dot = ip.LastIndexOf('.');
        return dot > 0 ? ip[..dot] + ".x" : ip;
    }
}
