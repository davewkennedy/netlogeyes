using System.Globalization;
using System.Text;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.Core.Analysis;

// A parsed raw-log query as SQL over requests r. Every value the user typed
// goes in as a parameter or is matched in C#; the SQL text is made only of
// fixed fragments, column names from the tables below, parameter names and
// temp table names. Text conditions on the lookup tables (pages, agents,
// referrers...) are worked out in C# against the distinct values, which are
// few next to the requests, and matched as id sets, the way filters are.
// Every condition is true or false, never NULL, so "not" is always the
// opposite: a missing value (no referrer, no time taken) is empty text or
// no number, and "!=" includes it.
internal sealed partial class FilterSql
{
    // Text columns kept in a lookup table: (table, column, request column,
    // whether a request may have none).
    private static (string Table, string Column, string Ref, bool Nullable)? Lookup(RawColumn c) => c switch
    {
        RawColumn.Ip => ("ips", "text", "r.ip_id", false),
        RawColumn.Page => ("uris", "text", "r.uri_id", false),
        RawColumn.Query => ("queries", "text", "r.query_id", true),
        RawColumn.Referrer => ("referers", "text", "r.referer_id", true),
        RawColumn.Agent => ("agents", "text", "r.agent_id", false),
        RawColumn.Browser => ("agents", "browser", "r.agent_id", false),
        RawColumn.BrowserVersion => ("agents", "browser_version", "r.agent_id", false),
        RawColumn.Os => ("agents", "os", "r.agent_id", false),
        RawColumn.Device => ("agents", "device", "r.agent_id", false),
        _ => null,
    };

    // Columns stored on each request.
    private static string RowColumn(RawColumn c) => c switch
    {
        RawColumn.Time => "r.ts",
        RawColumn.Method => "r.method",
        RawColumn.Status => "r.status",
        RawColumn.SubStatus => "r.substatus",
        RawColumn.Win32Status => "r.win32",
        RawColumn.TimeTaken => "r.time_taken",
        RawColumn.Label => "r.label",
        RawColumn.ServerIp => "r.server_ip",
        RawColumn.Port => "r.port",
        RawColumn.UserName => "r.username",
        RawColumn.Host => "r.host",
        RawColumn.BytesSent => "r.bytes_sent",
        RawColumn.BytesReceived => "r.bytes_received",
        _ => throw new ArgumentOutOfRangeException(nameof(c), c, "not a request column"),
    };

    private string QuerySql(RawQueryNode node, List<(string, object?)> args) => node switch
    {
        RawQueryAnd a => $"({QuerySql(a.Left, args)} AND {QuerySql(a.Right, args)})",
        RawQueryOr o => $"({QuerySql(o.Left, args)} OR {QuerySql(o.Right, args)})",
        RawQueryNot n => $"(NOT {QuerySql(n.Inner, args)})",
        RawQueryCondition c => c.Op == RawQueryOp.NotEqual
            ? $"(NOT {Leaf(c with { Op = RawQueryOp.Equal }, args)})"
            : Leaf(c, args),
        _ => "0",
    };

    private string Param(List<(string, object?)> args, object? value)
    {
        var name = "@q" + args.Count;
        args.Add((name, value));
        return name;
    }

    // One condition, with != already turned into NOT =.
    private string Leaf(RawQueryCondition c, List<(string, object?)> args)
    {
        var column = c.Column;
        if (Lookup(column.Column) is { } lookup)
        {
            var match = TextTest(c);
            var ids = IdTable(lookup.Table, match, lookup.Column);
            return lookup.Nullable
                ? match("")
                    ? $"({lookup.Ref} IS NULL OR {lookup.Ref} IN (SELECT id FROM {ids}))"
                    : $"({lookup.Ref} IS NOT NULL AND {lookup.Ref} IN (SELECT id FROM {ids}))"
                : $"{lookup.Ref} IN (SELECT id FROM {ids})";
        }
        var col = RowColumn(column.Column);
        switch (column.Type)
        {
            case RawQueryType.Time:
            {
                var spans = c.Values.Select(v => RawQuery.Utc(v.LocalTime!.Value, _scope.TimeZone))
                    .Select(s => (Start: Seconds(s.Start), End: Seconds(s.End))).ToList();
                var s0 = spans[0];
                return c.Op switch
                {
                    RawQueryOp.Less => $"{col} < {Param(args, s0.Start)}",
                    RawQueryOp.LessOrEqual => $"{col} < {Param(args, s0.End)}",
                    RawQueryOp.Greater => $"{col} >= {Param(args, s0.End)}",
                    RawQueryOp.GreaterOrEqual => $"{col} >= {Param(args, s0.Start)}",
                    _ => "(" + string.Join(" OR ", spans.Select(s =>
                        $"({col} >= {Param(args, s.Start)} AND {col} < {Param(args, s.End)})")) + ")",
                };
            }
            case RawQueryType.Label:
            {
                // Few values: worked out in C#, written as numbers.
                var labels = Enum.GetValues<Storage.VisitorLabel>()
                    .Where(l => LabelTest(c)(l)).Select(l => ((int)l).ToString(CultureInfo.InvariantCulture)).ToList();
                return labels.Count == 0 ? "0" : $"{col} IN ({string.Join(", ", labels)})";
            }
            case RawQueryType.Number:
                return NumberSql(c, col, args);
            case RawQueryType.Ip when c.Op is RawQueryOp.Equal or RawQueryOp.In:
                // Server addresses are stored on each request: an address is
                // its text, a prefix a LIKE, and a CIDR range a span of sort
                // keys (one family byte, then the address bytes).
                return "(" + string.Join(" OR ", c.Values.Select(v => v.Ip!.KeyRange is { } keys
                    ? CidrSql(col, keys.Lo, keys.Hi, args)
                    : v.Ip.Prefix is { } prefix
                        ? $"COALESCE({col} LIKE {Param(args, Escape(prefix) + "%")} ESCAPE '\\', 0)"
                        : $"COALESCE({col} = {Param(args, v.Ip.Exact)} COLLATE NOCASE, 0)")) + ")";
            case RawQueryType.Ip:
                if (c.Op is RawQueryOp.Like or RawQueryOp.Contains) return RowTextSql(c, col, args);
                return $"COALESCE(ip_key({col}) {Compare(c.Op)} {Param(args, c.Values[0].IpKey)}, 0)";
            default:
                return RowTextSql(c, col, args);
        }
    }

    // An address column in a CIDR range. IPv4 is done in SQL alone: the
    // whole octets the range fixes are a text prefix, and a partly fixed
    // octet is a number range on the text after it ("192.0.2.8/30" is
    // "192.0.2." then 8 to 11). Calling ip_key on every line instead took
    // three times as long. IPv6 ranges (rare on a server) use ip_key.
    private string CidrSql(string col, byte[] lo, byte[] hi, List<(string, object?)> args)
    {
        if (lo[0] != 4)
            return $"COALESCE(ip_key({col}) BETWEEN {Param(args, lo)} AND {Param(args, hi)}, 0)";
        var sb = new StringBuilder();
        int i = 1;
        while (i <= 4 && lo[i] == hi[i]) sb.Append(lo[i++]).Append('.');
        var prefix = sb.ToString();
        if (i > 4) return $"COALESCE({col} = {Param(args, prefix.TrimEnd('.'))}, 0)"; // a /32
        // Text that starts with whole octets and a dot is an IPv4 address;
        // with no whole octet fixed (/0 to /7), check it looks like one.
        var sql = prefix.Length > 0
            ? $"({col} LIKE {Param(args, prefix + "%")}"
            : $"({col} GLOB '[0-9]*.[0-9]*.[0-9]*.[0-9]*' AND {col} NOT GLOB '*[^0-9.]*'";
        if (i <= 4 && !(lo[i] == 0 && hi[i] == 255))
            sql += $" AND CAST(substr({col}, {Param(args, prefix.Length + 1)}) AS INTEGER) " +
                   $"BETWEEN {Param(args, (long)lo[i])} AND {Param(args, (long)hi[i])}";
        return $"COALESCE({sql}), 0)";
    }

    private static long Seconds(DateTime utc) =>
        new DateTimeOffset(DateTime.SpecifyKind(utc, DateTimeKind.Utc)).ToUnixTimeSeconds();

    private static string Compare(RawQueryOp op) => op switch
    {
        RawQueryOp.Less => "<",
        RawQueryOp.LessOrEqual => "<=",
        RawQueryOp.Greater => ">",
        RawQueryOp.GreaterOrEqual => ">=",
        _ => "=",
    };

    // Numbers stored on the request. A missing number is no number: only
    // "!=" (as NOT =) includes it.
    private string NumberSql(RawQueryCondition c, string col, List<(string, object?)> args)
    {
        switch (c.Op)
        {
            case RawQueryOp.Like:
                return $"COALESCE(CAST({col} AS TEXT) LIKE {Param(args, SqlLike(c.Values[0].Text))} ESCAPE '\\', 0)";
            case RawQueryOp.Contains:
                return $"COALESCE(instr(CAST({col} AS TEXT), {Param(args, c.Values[0].Text)}) > 0, 0)";
            case RawQueryOp.Equal or RawQueryOp.In:
                return "(" + string.Join(" OR ", c.Values.Select(v => v.NumberRange is { } range
                    ? $"COALESCE({col} BETWEEN {Param(args, range.Lo)} AND {Param(args, range.Hi)}, 0)"
                    : $"COALESCE({col} = {Param(args, v.Number)}, 0)")) + ")";
            default:
                return $"COALESCE({col} {Compare(c.Op)} {Param(args, c.Values[0].Number)}, 0)";
        }
    }

    // Text stored on the request (method, user, host, server address as
    // text). Missing is empty text. LIKE and NOCASE ignore case for A-Z.
    private string RowTextSql(RawQueryCondition c, string col, List<(string, object?)> args)
    {
        var x = $"COALESCE({col}, '')";
        return c.Op switch
        {
            RawQueryOp.Like => $"{x} LIKE {Param(args, SqlLike(c.Values[0].Text))} ESCAPE '\\'",
            RawQueryOp.Contains => $"{x} LIKE {Param(args, "%" + Escape(c.Values[0].Text) + "%")} ESCAPE '\\'",
            RawQueryOp.Equal or RawQueryOp.In =>
                $"{x} COLLATE NOCASE IN ({string.Join(", ", c.Values.Select(v => Param(args, v.Text)))})",
            _ => $"{x} COLLATE NOCASE {Compare(c.Op)} {Param(args, c.Values[0].Text)}",
        };
    }

    private static string Escape(string s) => s.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");

    // The query's like (% and *, _) as SQL LIKE: only '*' needs changing,
    // and backslashes are kept literal.
    private static string SqlLike(string pattern) => pattern.Replace("\\", "\\\\").Replace('*', '%');

    // A test for one text value (from a lookup table) against a condition.
    private static Func<string, bool> TextTest(RawQueryCondition c)
    {
        var v = c.Values[0];
        if (c.Column.Type == RawQueryType.Ip)
        {
            switch (c.Op)
            {
                case RawQueryOp.Equal or RawQueryOp.In:
                    var ranges = c.Values.Select(x => x.Ip!).ToList();
                    return s => ranges.Any(r => r.Contains(s));
                case RawQueryOp.Less or RawQueryOp.LessOrEqual or RawQueryOp.Greater or RawQueryOp.GreaterOrEqual:
                    var key = v.IpKey!;
                    return s => Holds(c.Op, IpRange.CompareKeys(IpRange.SortKey(s), key));
            }
        }
        switch (c.Op)
        {
            case RawQueryOp.Like:
                return RawQuery.LikeMatcher(v.Text);
            case RawQueryOp.Contains:
                return s => s.Contains(v.Text, StringComparison.OrdinalIgnoreCase);
            case RawQueryOp.Equal or RawQueryOp.In:
                var set = c.Values.Select(x => x.Text).ToHashSet(StringComparer.OrdinalIgnoreCase);
                return set.Contains;
            default:
                return s => Holds(c.Op, CompareText(s, v.Text));
        }
    }

    // Text order ignoring case, but numbers compare as numbers, so
    // version < 120 is true for "99.0" and false for "131.0".
    private static int CompareText(string a, string b)
    {
        if (double.TryParse(Lead(a), NumberStyles.Float, CultureInfo.InvariantCulture, out var x)
            && double.TryParse(Lead(b), NumberStyles.Float, CultureInfo.InvariantCulture, out var y)
            && Lead(b).Length == b.Length)
            return x.CompareTo(y);
        return string.Compare(a, b, StringComparison.OrdinalIgnoreCase);

        // The leading number of a version: "131.0.6778" -> "131.0".
        static string Lead(string s)
        {
            int i = 0, dots = 0;
            while (i < s.Length && (char.IsAsciiDigit(s[i]) || (s[i] == '.' && ++dots == 1))) i++;
            return s[..i].TrimEnd('.');
        }
    }

    private static bool Holds(RawQueryOp op, int cmp) => op switch
    {
        RawQueryOp.Less => cmp < 0,
        RawQueryOp.LessOrEqual => cmp <= 0,
        RawQueryOp.Greater => cmp > 0,
        RawQueryOp.GreaterOrEqual => cmp >= 0,
        _ => cmp == 0,
    };

    private static Func<Storage.VisitorLabel, bool> LabelTest(RawQueryCondition c)
    {
        var v = c.Values[0];
        return c.Op switch
        {
            RawQueryOp.Like => l => RawQuery.LikeMatcher(v.Text)(Storage.VisitorLabels.Display(l)),
            RawQueryOp.Contains => l => Storage.VisitorLabels.Display(l).Contains(v.Text, StringComparison.OrdinalIgnoreCase),
            RawQueryOp.Equal or RawQueryOp.In => l => c.Values.Any(x => x.Label == l),
            _ => l => Holds(c.Op, ((int)l).CompareTo((int)v.Label!.Value)),
        };
    }
}
