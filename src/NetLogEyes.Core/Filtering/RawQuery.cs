using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Filtering;

// The raw log's query language (REQUIREMENTS 10.10): an SQL-like condition
// over the raw-log columns, such as
//     status >= 400 and page like '/blog/%' and not agent like '%bot%'
// It is parsed here into a tree; FilterSql turns the tree into SQL with
// every value as a parameter (RawQuerySql.cs). User text never becomes SQL.

/// <summary>What kind of values a query column holds.</summary>
public enum RawQueryType
{
    /// <summary>Text: =, != and comparisons ignore case; like, contains, in.</summary>
    Text,
    /// <summary>Whole numbers. Status also takes a class: 4xx.</summary>
    Number,
    /// <summary>A date or a date and time in the display time zone.</summary>
    Time,
    /// <summary>An address; = and in also take a prefix or a CIDR range.</summary>
    Ip,
    /// <summary>person, unsure, likely bot or known bot.</summary>
    Label,
}

/// <summary>A column the query language knows.</summary>
/// <param name="Name">The name to show and suggest (lower case).</param>
/// <param name="Aliases">Other names that mean the same column.</param>
/// <param name="Examples">Example conditions, for autocomplete and help.</param>
/// <param name="Note">A word on what the column means, for help, or null.</param>
public sealed record RawQueryColumn(string Name, RawColumn Column, RawQueryType Type,
    IReadOnlyList<string> Aliases, IReadOnlyList<string> Examples, string? Note = null);

public enum RawQueryOp { Equal, NotEqual, Less, LessOrEqual, Greater, GreaterOrEqual, Like, Contains, In }

/// <summary>A node of a parsed query. Position and Length locate it in the text.</summary>
public abstract record RawQueryNode(int Position, int Length);

public sealed record RawQueryAnd(RawQueryNode Left, RawQueryNode Right, int Position, int Length)
    : RawQueryNode(Position, Length);

public sealed record RawQueryOr(RawQueryNode Left, RawQueryNode Right, int Position, int Length)
    : RawQueryNode(Position, Length);

public sealed record RawQueryNot(RawQueryNode Inner, int Position, int Length) : RawQueryNode(Position, Length);

/// <summary>column op value, or column in (values).</summary>
public sealed record RawQueryCondition(RawQueryColumn Column, RawQueryOp Op, IReadOnlyList<RawQueryValue> Values,
    int Position, int Length) : RawQueryNode(Position, Length);

/// <summary>One value as typed (quotes removed), read for its column.</summary>
public sealed record RawQueryValue(string Text, int Position, int Length)
{
    internal long? Number { get; init; }
    /// <summary>Status classes: 4xx is 400 to 499.</summary>
    internal (long Lo, long Hi)? NumberRange { get; init; }
    internal IpRange? Ip { get; init; }
    /// <summary>A whole address, for &lt; and &gt;.</summary>
    internal byte[]? IpKey { get; init; }
    internal VisitorLabel? Label { get; init; }
    /// <summary>The time span the value names, in the display zone: a date is the whole day.</summary>
    internal (DateTime Start, DateTime End)? LocalTime { get; init; }
}

/// <summary>Why a query can't be used, and where (0-based, in characters).</summary>
/// <param name="Suggestion">For an unknown column, the nearest known name, or null.</param>
public sealed record RawQueryError(int Position, int Length, string Message, string? Suggestion = null);

/// <summary>The result of <see cref="RawQuery.Parse"/>: a query or an error.</summary>
public sealed class RawQueryParse
{
    public string Text { get; }
    public RawQueryNode? Query { get; }
    public RawQueryError? Error { get; }
    public bool Ok => Query is not null;

    internal RawQueryParse(string text, RawQueryNode? query, RawQueryError? error)
    {
        Text = text; Query = query; Error = error;
    }
}

public static class RawQuery
{
    public static readonly IReadOnlyList<RawQueryColumn> Columns = new RawQueryColumn[]
    {
        new("time", RawColumn.Time, RawQueryType.Time, new[] { "date", "datetime" },
            new[] { "time >= '2026-11-01'", "time = '2026-11-01 14:30'" }),
        new("ip", RawColumn.Ip, RawQueryType.Ip, new[] { "address", "c-ip", "client ip" },
            new[] { "ip = 198.51.100.7", "ip = 198.51.100.0/24", "ip in (198.51.100., 203.0.113.)" }),
        new("method", RawColumn.Method, RawQueryType.Text, new[] { "cs-method", "verb" },
            new[] { "method = POST", "method in (GET, HEAD)" }),
        new("page", RawColumn.Page, RawQueryType.Text, new[] { "uri", "url", "path", "cs-uri-stem" },
            new[] { "page like '/blog/%'", "page contains 'wp-'" }),
        new("query", RawColumn.Query, RawQueryType.Text, new[] { "querystring", "qs", "cs-uri-query" },
            new[] { "query contains 'utm_source'", "query = ''" }),
        new("status", RawColumn.Status, RawQueryType.Number, new[] { "sc-status", "code" },
            new[] { "status >= 400", "status = 4xx", "status in (301, 302)" }),
        new("substatus", RawColumn.SubStatus, RawQueryType.Number, new[] { "sc-substatus" },
            new[] { "substatus != 0" }),
        new("win32", RawColumn.Win32Status, RawQueryType.Number, new[] { "win32 status", "sc-win32-status" },
            new[] { "win32 != 0" }),
        new("ms", RawColumn.TimeTaken, RawQueryType.Number, new[] { "time taken", "time-taken", "duration" },
            new[] { "ms > 1000" }),
        new("referrer", RawColumn.Referrer, RawQueryType.Text, new[] { "ref", "referer", "cs(referer)" },
            new[] { "referrer contains 'google.'", "referrer = ''" }),
        new("agent", RawColumn.Agent, RawQueryType.Text, new[] { "ua", "user agent", "cs(user-agent)" },
            new[] { "agent like '%bot%'", "not agent contains 'Mozilla'" }),
        new("browser", RawColumn.Browser, RawQueryType.Text, Array.Empty<string>(),
            new[] { "browser = Firefox", "browser in (Chrome, Edge)" }),
        new("version", RawColumn.BrowserVersion, RawQueryType.Text, new[] { "browser version" },
            new[] { "browser = Chrome and version < 120" }),
        new("os", RawColumn.Os, RawQueryType.Text, Array.Empty<string>(), new[] { "os = Windows" }),
        new("device", RawColumn.Device, RawQueryType.Text, Array.Empty<string>(), new[] { "device = Phone" }),
        new("label", RawColumn.Label, RawQueryType.Label, Array.Empty<string>(),
            new[] { "label = person", "label in ('likely bot', 'known bot')" }),
        new("server ip", RawColumn.ServerIp, RawQueryType.Ip, new[] { "s-ip" }, new[] { "server ip = 192.0.2.10" }),
        new("port", RawColumn.Port, RawQueryType.Number, new[] { "s-port" }, new[] { "port != 443" }),
        new("user", RawColumn.UserName, RawQueryType.Text, new[] { "username", "cs-username" },
            new[] { "user != ''" }),
        new("host", RawColumn.Host, RawQueryType.Text, new[] { "cs-host" }, new[] { "host = 'www.example.com'" }),
        new("bytes sent", RawColumn.BytesSent, RawQueryType.Number, new[] { "sent", "sc-bytes" },
            new[] { "bytes sent > 1000000" }),
        new("bytes received", RawColumn.BytesReceived, RawQueryType.Number, new[] { "received", "cs-bytes" },
            new[] { "bytes received > 10000" }),
        // Not "content type": it isn't the server's Content-Type header.
        new("type", RawColumn.Type, RawQueryType.Text, new[] { "kind", "file type" },
            new[] { "type = Image", "type in (Page, Document)", "not type in (Image, Script, Style, Font)" },
            "By extension: a guess from the URL, not the server's Content-Type. "
            + string.Join(", ", UriTypes.All) + "."),
        // An exploit attempt in the URL or query string (not plain scanning).
        // "threat != ''" shows every attack; empty means clean.
        new("threat", RawColumn.Threat, RawQueryType.Text, new[] { "attack", "exploit" },
            new[] { "threat != ''", "threat = 'SQL injection'", "threat in ('XSS', 'Path traversal')" },
            "An exploit attempt in the URL or query string, empty if none. "
            + string.Join(", ", ThreatSignals.All) + "."),
        // A line can match more than one CVE: "cve = X" means X is one of them.
        new("cve", RawColumn.Cve, RawQueryType.Text, new[] { "vulnerability" },
            new[] { "cve != ''", "cve = 'CVE-2021-41773'", "cve like 'CVE-2021-%'" },
            Signatures.CveMatcher.Explanation + " Empty if none."),
        new("severity", RawColumn.CveSeverity, RawQueryType.Text, new[] { "cve severity" },
            new[] { "severity = Critical", "severity in (Critical, High)" },
            "The worst severity of the line's CVEs, empty if none: "
            + string.Join(", ", Signatures.CveMatcher.Severities) + "."),
        // Which site the line is from, when the screens show several together (16.7).
        new("site", RawColumn.Site, RawQueryType.Text, new[] { "site name" },
            new[] { "site = 'example.com'", "site != 'example.com'" },
            "The site the line was imported into, by its name on the Sites screen."),
        // The address's country, from the country file (6.7).
        new("country", RawColumn.Country, RawQueryType.Text, new[] { "country code" },
            new[] { "country = 'US'", "country in ('DE', 'FR')", "country != 'LAN'" },
            "The country of the address: a two-letter code, LAN for a private address, empty when unknown. From the DB-IP file (Settings)."),
    };

    /// <summary>The words of the language, for autocomplete.</summary>
    public static readonly IReadOnlyList<string> Keywords = new[] { "and", "or", "not", "like", "contains", "in" };

    // Names compare without case, spaces, '_' or '-': "server ip",
    // "server_ip", "ServerIp" and "serverip" are one column.
    private static string Key(string name) =>
        new(name.Where(c => c is not (' ' or '_' or '-')).Select(char.ToLowerInvariant).ToArray());

    private static readonly Dictionary<string, RawQueryColumn> ByKey = BuildKeys();

    private static Dictionary<string, RawQueryColumn> BuildKeys()
    {
        var d = new Dictionary<string, RawQueryColumn>();
        foreach (var c in Columns)
        {
            d[Key(c.Name)] = c;
            d[Key(c.Column.ToString())] = c;
            foreach (var a in c.Aliases) d[Key(a)] = c;
        }
        return d;
    }

    /// <summary>The column a name means (any case; aliases too), or null.</summary>
    public static RawQueryColumn? FindColumn(string name) => ByKey.GetValueOrDefault(Key(name));

    /// <summary>Parses a query. Never throws.</summary>
    /// <summary>Longest query text accepted: room for a thousand pasted addresses.</summary>
    public const int MaxLength = 100_000;

    /// <summary>Most brackets and nots inside each other.</summary>
    public const int MaxDepth = 100;

    /// <summary>Most conditions in one query.</summary>
    public const int MaxConditions = 1_000;

    /// <summary>Most values in one in (...) list.</summary>
    public const int MaxListValues = 10_000;

    public static RawQueryParse Parse(string? text)
    {
        text ??= "";
        // Limits keep a pasted or saved query from taking the app down: the
        // parser and the SQL it becomes are recursive, and SQLite refuses
        // expressions nested over 1,000 deep. Each says where, plainly.
        if (text.Length > MaxLength)
            return new RawQueryParse(text, null, new RawQueryError(MaxLength, text.Length - MaxLength,
                $"This query is too long: the most is {MaxLength:N0} characters, and it has {text.Length:N0}."));
        try
        {
            var p = new Parser(text);
            return new RawQueryParse(text, p.ParseAll(), null);
        }
        catch (QueryException e)
        {
            return new RawQueryParse(text, null, e.Error);
        }
    }

    private static bool IsContentType(string name) => Key(name) is "contenttype" or "mime" or "mimetype";

    /// <summary>The nearest column name to a mistyped one, or null if none is close.</summary>
    internal static string? Suggest(string name)
    {
        var key = Key(name);
        if (key.Length == 0) return null;
        string? best = null;
        int bestDistance = int.MaxValue;
        foreach (var c in Columns)
            foreach (var n in c.Aliases.Prepend(c.Name))
            {
                int d = Distance(key, Key(n));
                if (d < bestDistance) { bestDistance = d; best = c.Name; }
            }
        // Close enough to be a slip: up to a third of the letters wrong.
        return bestDistance <= Math.Max(1, key.Length / 3) ? best : null;
    }

    // Levenshtein distance, with a swap of two neighbours counted as one.
    private static int Distance(string a, string b)
    {
        var d = new int[a.Length + 1, b.Length + 1];
        for (int i = 0; i <= a.Length; i++) d[i, 0] = i;
        for (int j = 0; j <= b.Length; j++) d[0, j] = j;
        for (int i = 1; i <= a.Length; i++)
            for (int j = 1; j <= b.Length; j++)
            {
                int cost = a[i - 1] == b[j - 1] ? 0 : 1;
                d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + cost);
                if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1])
                    d[i, j] = Math.Min(d[i, j], d[i - 2, j - 2] + 1);
            }
        return d[a.Length, b.Length];
    }

    /// <summary>
    /// A like pattern as a test: % and * match any run of characters, _ any
    /// one; everything else is literal; case is ignored.
    /// </summary>
    internal static Func<string, bool> LikeMatcher(string pattern)
    {
        var sb = new StringBuilder("^");
        foreach (var c in pattern)
            sb.Append(c switch { '%' or '*' => ".*", '_' => ".", _ => Regex.Escape(c.ToString()) });
        var rx = new Regex(sb.Append('$').ToString(),
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline);
        return rx.IsMatch;
    }

    private sealed class QueryException(RawQueryError error) : Exception(error.Message)
    {
        public RawQueryError Error { get; } = error;
    }

    private enum T { Word, String, Symbol, End }

    private sealed record Token(T Kind, string Text, int Position, int Length)
    {
        public bool Is(string word) => Kind == T.Word && string.Equals(Text, word, StringComparison.OrdinalIgnoreCase);
        public bool IsSymbol(string s) => Kind == T.Symbol && Text == s;
    }

    // Recursive descent: or binds loosest, then and, then not, then a
    // condition or a bracketed query.
    private sealed class Parser
    {
        private readonly string _text;
        private int _at;
        private Token? _peeked;
        private int _lastEnd; // where the last token taken ends
        private int _depth, _conditions;

        // One level deeper (a bracket or a not), or a plain error if too deep.
        private void Deeper(Token t)
        {
            if (++_depth > MaxDepth)
                throw Fail(t.Position, t.Length,
                    $"Too many brackets or nots inside each other here: the most is {MaxDepth}.");
        }

        public Parser(string text) => _text = text;

        private static QueryException Fail(int position, int length, string message, string? suggestion = null) =>
            new(new RawQueryError(position, Math.Max(length, 1), message, suggestion));

        public RawQueryNode ParseAll()
        {
            if (_text.Trim().Length == 0)
                throw Fail(0, _text.Length, "Type a condition, for example: status >= 400 and page like '/blog/%'");
            var q = Or();
            var t = Peek();
            if (t.Kind != T.End)
                throw t.IsSymbol(")")
                    ? Fail(t.Position, 1, "This ) has no ( to close.")
                    : Fail(t.Position, t.Length, $"Expected and, or or the end here, not \"{t.Text}\".");
            return q;
        }

        private RawQueryNode Or()
        {
            var left = And();
            while (Peek().Is("or"))
            {
                Next();
                var right = And();
                left = new RawQueryOr(left, right, left.Position, End(right) - left.Position);
            }
            return left;
        }

        private RawQueryNode And()
        {
            var left = Not();
            while (Peek().Is("and"))
            {
                Next();
                var right = Not();
                left = new RawQueryAnd(left, right, left.Position, End(right) - left.Position);
            }
            return left;
        }

        private RawQueryNode Not()
        {
            var t = Peek();
            if (t.Is("not"))
            {
                Next();
                Deeper(t);
                var inner = Not();
                _depth--;
                return new RawQueryNot(inner, t.Position, End(inner) - t.Position);
            }
            return Primary();
        }

        private static int End(RawQueryNode n) => n.Position + n.Length;

        private RawQueryNode Primary()
        {
            var t = Peek();
            if (t.IsSymbol("("))
            {
                Next();
                if (Peek().IsSymbol(")")) throw Fail(t.Position, 2, "Empty brackets: put a condition inside.");
                Deeper(t);
                var inner = Or();
                _depth--;
                var close = Peek();
                if (!close.IsSymbol(")"))
                    throw close.Kind == T.End
                        ? Fail(t.Position, 1, "This ( is never closed: add a ).")
                        : Fail(close.Position, close.Length, $"Expected ) or and/or here, not \"{close.Text}\".");
                Next();
                return inner with { Position = t.Position, Length = close.Position + 1 - t.Position };
            }
            return Condition();
        }

        private RawQueryNode Condition()
        {
            var first = Peek();
            if (++_conditions > MaxConditions)
                throw Fail(first.Position, first.Length,
                    $"Too many conditions: the most in one query is {MaxConditions:N0}. For a long list of values, use in (...).");
            var (column, at) = ColumnName();
            var opToken = Peek();
            bool negate = false;
            if (opToken.Is("not"))
            {
                // column not like / not contains / not in
                Next();
                negate = true;
                var after = Peek();
                if (!(after.Is("like") || after.Is("contains") || after.Is("in")))
                    throw Fail(after.Position, after.Length, "After \"not\" here, expected like, contains or in.");
                opToken = after;
            }
            var op = Operator(opToken, column);
            Next();

            var values = new List<RawQueryValue>();
            if (op == RawQueryOp.In)
            {
                var open = Peek();
                if (!open.IsSymbol("("))
                    throw Fail(open.Position, open.Length, "Expected ( after in, as in: status in (301, 302)");
                Next();
                while (true)
                {
                    if (values.Count == MaxListValues)
                        throw Fail(Peek().Position, Peek().Length,
                            $"This list is too long: the most is {MaxListValues:N0} values.");
                    values.Add(Value(column, RawQueryOp.Equal, "in"));
                    var sep = Next();
                    if (sep.IsSymbol(")")) break;
                    if (!sep.IsSymbol(","))
                        throw sep.Kind == T.End
                            ? Fail(open.Position, 1, "This ( is never closed: add a ).")
                            : Fail(sep.Position, sep.Length, "Expected , or ) in the list.");
                }
            }
            else
            {
                values.Add(Value(column, op, opToken.Text.ToLowerInvariant()));
            }
            int end = _lastEnd;
            RawQueryNode node = new RawQueryCondition(column, op, values, at, end - at);
            return negate ? new RawQueryNot(node, at, end - at) : node;
        }

        // A column name: one word, or two ("server ip", "bytes sent").
        private (RawQueryColumn, int) ColumnName()
        {
            var t = Next();
            if (t.Kind == T.End) throw Fail(t.Position, 1, "Expected a column name, for example status.");
            if (t.Kind != T.Word || Keywords.Contains(t.Text.ToLowerInvariant()))
                throw t.IsSymbol(")")
                    ? Fail(t.Position, 1, "Expected a condition before this ).")
                    : Fail(t.Position, t.Length, $"Expected a column name here, not \"{t.Text}\".");
            var second = Peek();
            if (second.Kind == T.Word && !Keywords.Contains(second.Text.ToLowerInvariant())
                && FindColumn(t.Text + second.Text) is { } two)
            {
                Next();
                return (two, t.Position);
            }
            if (FindColumn(t.Text) is { } one) return (one, t.Position);
            // "content type" isn't an alias (IIS doesn't log one by default),
            // but it is what people ask for: point at type, saying what it is.
            bool twoWords = second.Kind == T.Word && IsContentType(t.Text + second.Text);
            if (twoWords || IsContentType(t.Text))
                throw Fail(t.Position, twoWords ? second.Position + second.Length - t.Position : t.Length,
                    "IIS doesn't log a content type by default, so there is no such column. " +
                    "Did you mean type? It is a guess by extension, not the server's Content-Type.", "type");
            var suggestion = Suggest(t.Text);
            throw Fail(t.Position, t.Length,
                $"There is no column \"{t.Text}\"." + (suggestion is null ? "" : $" Did you mean {suggestion}?"),
                suggestion);
        }

        private static RawQueryOp Operator(Token t, RawQueryColumn column)
        {
            RawQueryOp? op = t.Kind switch
            {
                T.Symbol => t.Text switch
                {
                    "=" or "==" => RawQueryOp.Equal,
                    "!=" or "<>" => RawQueryOp.NotEqual,
                    "<" => RawQueryOp.Less,
                    "<=" => RawQueryOp.LessOrEqual,
                    ">" => RawQueryOp.Greater,
                    ">=" => RawQueryOp.GreaterOrEqual,
                    _ => null,
                },
                T.Word => t.Text.ToLowerInvariant() switch
                {
                    "like" => RawQueryOp.Like,
                    "contains" => RawQueryOp.Contains,
                    "in" => RawQueryOp.In,
                    _ => null,
                },
                _ => null,
            };
            if (op is null)
                throw t.Kind == T.End
                    ? Fail(t.Position, 1, $"Expected a comparison after {column.Name}: = != < <= > >= like contains in")
                    : Fail(t.Position, t.Length, $"Expected a comparison (= != < <= > >= like contains in), not \"{t.Text}\".");
            if (column.Type == RawQueryType.Time && op is RawQueryOp.Like or RawQueryOp.Contains)
                throw Fail(t.Position, t.Length,
                    "Time can't use like or contains: use = with a date (time = '2026-11-01') or < and >.");
            return op.Value;
        }

        private RawQueryValue Value(RawQueryColumn column, RawQueryOp op, string opText)
        {
            var t = Next();
            if (t.Kind == T.End || (t.Kind == T.Symbol && t.Text is ")" or "," or "("))
                throw Fail(t.Position, t.Kind == T.End ? 1 : t.Length, $"Expected a value after {opText}.");
            var v = new RawQueryValue(t.Text, t.Kind == T.String ? t.Position + 1 : t.Position, t.Kind == T.String ? t.Text.Length : t.Length);
            QueryException Bad(string message) => Fail(t.Position, t.Length, message);
            if (op is RawQueryOp.Like or RawQueryOp.Contains) return v; // matched as text
            switch (column.Type)
            {
                case RawQueryType.Number:
                {
                    if (long.TryParse(t.Text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n))
                        return v with { Number = n };
                    var c = t.Text.ToLowerInvariant();
                    if (column.Column == RawColumn.Status && op is RawQueryOp.Equal or RawQueryOp.NotEqual
                        && c.Length == 3 && c[0] is >= '1' and <= '5' && c.EndsWith("xx", StringComparison.Ordinal))
                    {
                        long lo = (c[0] - '0') * 100;
                        return v with { NumberRange = (lo, lo + 99) };
                    }
                    throw Bad($"{column.Name} needs a whole number" +
                        (column.Column == RawColumn.Status ? " (or a class like 4xx with = or in)" : "") +
                        $", not \"{t.Text}\".");
                }
                case RawQueryType.Time:
                    return LocalSpan(t.Text) is { } span
                        ? v with { LocalTime = span }
                        : throw Bad($"\"{t.Text}\" isn't a date or time. Use 2026-11-01, 2026-11-01 14:30 or 2026-11-01 14:30:05 (in the display time zone).");
                case RawQueryType.Label:
                    // Unquoted two-word labels: label = likely bot
                    if (LabelOf(t.Text) is null && t.Kind == T.Word && Peek() is { Kind: T.Word } more
                        && LabelOf(t.Text + more.Text) is { } two)
                    {
                        Next();
                        return v with
                        {
                            Text = t.Text + " " + more.Text, Length = more.Position + more.Length - t.Position, Label = two,
                        };
                    }
                    return LabelOf(t.Text) is { } label
                        ? v with { Label = label }
                        : throw Bad($"\"{t.Text}\" isn't a label. Use person, unsure, likely bot or known bot.");
                case RawQueryType.Ip:
                    if (op is RawQueryOp.Equal or RawQueryOp.NotEqual or RawQueryOp.In)
                        return IpRange.TryParse(t.Text, out var range)
                            ? v with { Ip = range }
                            : throw Bad(IpRange.Problem(t.Text) ?? $"\"{t.Text}\" isn't an address.");
                    // < and >: a whole address, compared by value.
                    return System.Net.IPAddress.TryParse(t.Text, out _) && IpRange.TryParse(t.Text, out _)
                        ? v with { IpKey = IpRange.SortKey(t.Text) }
                        : throw Bad($"< and > need a whole address (198.51.100.7), not \"{t.Text}\".");
                default:
                    return v;
            }
        }

        private Token Peek() => _peeked ??= Lex();

        private Token Next()
        {
            var t = Peek();
            _peeked = null;
            if (t.Kind != T.End) _lastEnd = t.Position + t.Length;
            return t;
        }

        private Token Lex()
        {
            while (_at < _text.Length && char.IsWhiteSpace(_text[_at])) _at++;
            if (_at >= _text.Length) return new Token(T.End, "", _text.Length, 0);
            int start = _at;
            char c = _text[_at];
            if (c is '\'' or '"')
            {
                // A quote inside is written twice: 'it''s'.
                var sb = new StringBuilder();
                _at++;
                while (true)
                {
                    if (_at >= _text.Length) throw Fail(start, _text.Length - start, "This text is never closed: add a " + c + ".");
                    if (_text[_at] == c)
                    {
                        if (_at + 1 < _text.Length && _text[_at + 1] == c) { sb.Append(c); _at += 2; continue; }
                        _at++;
                        break;
                    }
                    sb.Append(_text[_at++]);
                }
                return new Token(T.String, sb.ToString(), start, _at - start);
            }
            if (c is '(' or ')' or ',')
            {
                _at++;
                return new Token(T.Symbol, c.ToString(), start, 1);
            }
            if (c is '=' or '!' or '<' or '>')
            {
                _at++;
                if (_at < _text.Length && (_text[_at] == '=' || (c == '<' && _text[_at] == '>'))) _at++;
                var s = _text[start.._at];
                if (s == "!") throw Fail(start, 1, "Use != for \"not equal\", or the word not.");
                return new Token(T.Symbol, s, start, _at - start);
            }
            // A bare word: a name, a keyword, a number, an address, a date...
            // anything up to a space, a bracket, a comma, a quote or a comparison.
            while (_at < _text.Length && !char.IsWhiteSpace(_text[_at])
                   && _text[_at] is not ('(' or ')' or ',' or '\'' or '"' or '=' or '!' or '<' or '>'))
                _at++;
            return new Token(T.Word, _text[start.._at], start, _at - start);
        }
    }

    private static readonly string[] DateFormats =
    {
        "yyyy-MM-dd", "yyyy-MM-dd HH:mm", "yyyy-MM-dd'T'HH:mm", "yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd'T'HH:mm:ss",
    };

    // A date covers its day, a time to the minute its minute, and so on.
    internal static (DateTime Start, DateTime End)? LocalSpan(string text)
    {
        text = text.Trim();
        for (int i = 0; i < DateFormats.Length; i++)
        {
            if (!DateTime.TryParseExact(text, DateFormats[i], CultureInfo.InvariantCulture, DateTimeStyles.None, out var t))
                continue;
            var length = i == 0 ? TimeSpan.FromDays(1) : i <= 2 ? TimeSpan.FromMinutes(1) : TimeSpan.FromSeconds(1);
            return (t, t + length);
        }
        return null;
    }

    // "person", "Likely bot", "likely_bot", "likelybot", "KnownBot"...
    internal static VisitorLabel? LabelOf(string text)
    {
        var key = Key(text);
        foreach (var l in Enum.GetValues<VisitorLabel>())
            if (Key(VisitorLabels.Display(l)) == key) return l;
        return null;
    }

    /// <summary>The time span a local value names, in UTC (daylight saving included).</summary>
    internal static (DateTime Start, DateTime End) Utc((DateTime Start, DateTime End) local, TimeZoneInfo zone) =>
        (ToUtc(local.Start, zone), ToUtc(local.End, zone));

    // A local time that doesn't exist (the hour skipped when clocks go
    // forward) is read as the first one after it that does.
    private static DateTime ToUtc(DateTime local, TimeZoneInfo zone)
    {
        var t = DateTime.SpecifyKind(local, DateTimeKind.Unspecified);
        for (int i = 0; i < 24 * 4 && zone.IsInvalidTime(t); i++) t = t.AddMinutes(15);
        return TimeZoneInfo.ConvertTimeToUtc(t, zone);
    }
}
