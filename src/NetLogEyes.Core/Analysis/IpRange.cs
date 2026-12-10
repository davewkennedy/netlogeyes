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
        var slash = text.IndexOf('/');
        if (slash > 0)
        {
            if (!IPAddress.TryParse(text[..slash], out var net)) return false;
            if (!int.TryParse(text[(slash + 1)..], out var bits)) return false;
            var bytes = net.GetAddressBytes();
            if (bits < 0 || bits > bytes.Length * 8) return false;
            range = new IpRange(bytes, bits, null, null);
            return true;
        }
        if (text.EndsWith('*')) text = text[..^1];
        if (text.EndsWith('.') || text.EndsWith(':'))
        {
            range = new IpRange(null, 0, text, null);
            return true;
        }
        if (IPAddress.TryParse(text, out var single))
        {
            range = new IpRange(null, 0, null, single.ToString());
            return true;
        }
        return false;
    }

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
