using System.Text;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Core.Filtering;

/// <summary>
/// A label the user gave a visitor by hand (REQUIREMENTS 7.3). It applies
/// to every site. <paramref name="Agent"/> null = the whole address,
/// whatever the user agent; otherwise that address with exactly that agent.
/// Where both kinds match a visitor, the exact one wins (7.8.3).
/// </summary>
public sealed record VisitorFlag(string Ip, string? Agent, VisitorLabel Label)
{
    public bool WholeIp => Agent is null;

    /// <summary>What the flag covers: two flags with one key can't both stand.</summary>
    /// <remarks>By address value, so two spellings of one IPv6 address are the same.</remarks>
    internal (string Ip, string? Agent) Key => (Convert.ToHexString(IpRange.SortKey(Ip)), Agent);

    public bool Covers(VisitorFlag other) => Key == other.Key;
}

/// <summary>The same visitor or address, labelled differently by the user and by an imported file.</summary>
public sealed record FlagConflict(VisitorFlag Mine, VisitorFlag Imported);

/// <summary>What importing a file would do (7.8.6). Nothing changes until it is merged.</summary>
public sealed record FlagImport(IReadOnlyList<VisitorFlag> New, IReadOnlyList<FlagConflict> Conflicts, int Same);

/// <summary>Working on lists of flags.</summary>
public static class VisitorFlags
{
    /// <summary>The list with one flag set, in its old place if it had one.</summary>
    public static IReadOnlyList<VisitorFlag> Set(IReadOnlyList<VisitorFlag> flags, VisitorFlag flag)
    {
        var list = flags.ToList();
        int at = list.FindIndex(f => f.Covers(flag));
        if (at >= 0) list[at] = flag; else list.Add(flag);
        return list;
    }

    /// <summary>The list without the flag covering exactly what <paramref name="flag"/> does.</summary>
    public static IReadOnlyList<VisitorFlag> Remove(IReadOnlyList<VisitorFlag> flags, VisitorFlag flag) =>
        flags.Where(f => !f.Covers(flag)).ToList();

    /// <summary>Compares an imported list with the user's own.</summary>
    public static FlagImport Compare(IReadOnlyList<VisitorFlag> mine, IReadOnlyList<VisitorFlag> imported)
    {
        var have = mine.ToDictionary(f => f.Key);
        var fresh = new List<VisitorFlag>();
        var conflicts = new List<FlagConflict>();
        int same = 0;
        foreach (var f in imported)
        {
            if (!have.TryGetValue(f.Key, out var old)) fresh.Add(f);
            else if (old.Label == f.Label) same++;
            else conflicts.Add(new FlagConflict(old, f));
        }
        return new FlagImport(fresh, conflicts, same);
    }

    /// <summary>
    /// The user's flags with an import merged in: new ones added, and the
    /// imported side taken only for the conflicts given (7.8.6).
    /// </summary>
    public static IReadOnlyList<VisitorFlag> Merge(IReadOnlyList<VisitorFlag> mine, FlagImport import,
        IEnumerable<FlagConflict> useImported)
    {
        var take = useImported.ToDictionary(c => c.Imported.Key, c => c.Imported);
        var have = mine.Select(f => f.Key).ToHashSet();
        return mine.Select(f => take.GetValueOrDefault(f.Key) ?? f)
            .Concat(import.New.Where(f => !have.Contains(f.Key))).ToList();
    }
}

/// <summary>
/// The flags as one flat CSV file (7.8.4), readable and editable by hand or
/// in a spreadsheet: ip, covers ("visitor" or "ip"), user_agent, label.
/// </summary>
/// <remarks>
/// User agents come from visitors, so one that starts with = + - @, a tab
/// or a carriage return gets a leading apostrophe, as in CsvExport: a
/// spreadsheet would otherwise run it as a formula. Reading takes exactly
/// that apostrophe off again, so every agent survives the round trip.
/// </remarks>
public sealed class FlagFile
{
    private static readonly string[] Header = { "ip", "covers", "user_agent", "label" };

    public FlagFile(string path) => Path = path;

    public string Path { get; }
    public bool Exists => File.Exists(Path);

    /// <summary>
    /// The flags in the file; none if there is no file. Throws
    /// InvalidDataException, naming the line, if any of it can't be read:
    /// a half-read file would lose flags at the next save.
    /// </summary>
    public IReadOnlyList<VisitorFlag> Load() => Exists ? Read(Path) : Array.Empty<VisitorFlag>();

    /// <summary>
    /// The user's flags, to show, change or export. A file that has gone
    /// missing (moved, deleted) isn't "no flags": the database's copy
    /// stands in, or the next change would wipe every other flag.
    /// </summary>
    public IReadOnlyList<VisitorFlag> LoadOr(Storage.LogStore store)
    {
        var flags = Load();
        return Exists ? flags : store.Flags();
    }

    /// <summary>Replaces the file in one step, so a crash can't leave half of it.</summary>
    public void Save(IReadOnlyList<VisitorFlag> flags) => Write(Path, flags);

    public static IReadOnlyList<VisitorFlag> Read(string path)
    {
        using var reader = new StreamReader(path, new UTF8Encoding(false, throwOnInvalidBytes: true), detectEncodingFromByteOrderMarks: true);
        try { return Parse(reader.ReadToEnd()); }
        catch (DecoderFallbackException) { throw new InvalidDataException("The file isn't UTF-8 text. In Excel, save it as \"CSV UTF-8\"."); }
    }

    public static void Write(string path, IReadOnlyList<VisitorFlag> flags)
    {
        var dir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var tmp = path + ".tmp";
        // With a byte-order mark, which Excel needs to read UTF-8.
        File.WriteAllText(tmp, Format(flags), new UTF8Encoding(true));
        File.Move(tmp, path, overwrite: true);
    }

    internal static string Format(IReadOnlyList<VisitorFlag> flags)
    {
        var sb = new StringBuilder(string.Join(',', Header)).Append("\r\n");
        foreach (var f in flags)
            sb.Append(Cell(f.Ip)).Append(f.WholeIp ? ",ip," : ",visitor,")
                .Append(Cell(Guard(f.Agent ?? ""))).Append(',').Append(VisitorLabels.Display(f.Label)).Append("\r\n");
        return sb.ToString();
    }

    private static string Cell(string s) =>
        s.IndexOfAny([',', '"', '\r', '\n']) >= 0 || s != s.Trim() ? '"' + s.Replace("\"", "\"\"") + '"' : s;

    private static bool Risky(string s) => s.TrimStart('\'') is { Length: > 0 } rest && "=+-@\t\r".Contains(rest[0]);
    private static string Guard(string s) => Risky(s) ? "'" + s : s;
    private static string Unguard(string s) => s.StartsWith('\'') && Risky(s) ? s[1..] : s;

    internal static IReadOnlyList<VisitorFlag> Parse(string text)
    {
        var records = Records(text);
        if (records.Count == 0) throw new InvalidDataException("The file is empty. Its first line should be: " + string.Join(',', Header));
        var names = records[0].Cells.Select(c => c.Trim().ToLowerInvariant()).ToList();
        var at = Header.Select(h => names.IndexOf(h)).ToArray();
        if (at.Any(i => i < 0))
            throw new InvalidDataException("This isn't a visitor flags file. Its first line should name the columns: " + string.Join(',', Header));

        var flags = new List<VisitorFlag>();
        var seen = new Dictionary<(string, string?), (VisitorLabel Label, int Line)>();
        foreach (var (cells, line) in records.Skip(1))
        {
            if (cells.All(string.IsNullOrWhiteSpace)) continue;
            InvalidDataException Bad(string why) => new($"Line {line}: {why}");
            if (at.Any(i => i >= cells.Count)) throw Bad("it has too few columns.");
            var ip = cells[at[0]].Trim();
            // "-" is how a log writes "no address"; SortKey 7 = not an address.
            if (ip != "-" && IpRange.SortKey(ip)[0] == 7) throw Bad($"\"{ip}\" isn't an IP address.");
            var covers = cells[at[1]].Trim().ToLowerInvariant();
            if (covers is not ("ip" or "visitor")) throw Bad($"covers should be visitor or ip, not \"{cells[at[1]]}\".");
            var agent = Unguard(cells[at[2]]);
            if (covers == "ip" && agent.Trim().Length > 0)
                throw Bad("it covers the whole ip, so user_agent should be empty (or covers should be visitor).");
            if (!VisitorLabels.TryParse(cells[at[3]].Trim(), out var label))
                throw Bad($"\"{cells[at[3]]}\" isn't a label. Use Person, Unsure, Likely bot or Known bot.");
            var flag = new VisitorFlag(ip, covers == "ip" ? null : agent, label);
            if (seen.TryGetValue(flag.Key, out var before))
            {
                if (before.Label != label) throw Bad($"it gives the same visitor as line {before.Line} a different label.");
                continue;
            }
            seen[flag.Key] = (label, line);
            flags.Add(flag);
        }
        return flags;
    }

    // RFC 4180: a quoted cell may hold commas, quotes ("") and line breaks.
    private static List<(List<string> Cells, int Line)> Records(string text)
    {
        var list = new List<(List<string>, int)>();
        var cells = new List<string>();
        var cell = new StringBuilder();
        int line = 1, start = 1;
        bool quoted = false, any = false;
        void EndRecord()
        {
            if (!any) return;
            cells.Add(cell.ToString());
            cell.Clear();
            list.Add((cells, start));
            cells = new List<string>();
            any = false;
        }
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c == '\n') line++;
            if (quoted)
            {
                if (c != '"') cell.Append(c);
                else if (i + 1 < text.Length && text[i + 1] == '"') { cell.Append('"'); i++; }
                else quoted = false;
                continue;
            }
            if (c is '\r' or '\n') { EndRecord(); continue; }
            if (!any) { any = true; start = line; }
            if (c == '"' && cell.Length == 0) quoted = true;
            else if (c == ',') { cells.Add(cell.ToString()); cell.Clear(); }
            else cell.Append(c);
        }
        if (quoted) throw new InvalidDataException($"Line {start}: a quoted cell is never closed.");
        EndRecord();
        return list;
    }
}
