using System.Text.Json;
using System.Text.Json.Nodes;

namespace NetLogEyes.Core.Filtering;

// CONTRACT for saved queries (raw log query language, REQUIREMENTS 10.10).
// Implemented by Dale; the UI (a list beside the query box: pick, save,
// rename, delete, import, export) is Bobby's.
//
// File: AppPaths.ConfigFolder/filters/saved-queries.json, beside the
// profiles. Plain JSON, meant to be readable and hand-editable:
//   { "netlogeyesSavedQueries": 1,
//     "queries": [ { "name": "Errors from people",
//                    "query": "status >= 400 and label = 'Person'" } ] }
//
//   var q = new SavedQueries(AppPaths.ConfigFolder);
//   SavedQueriesLoad load = q.Load();
//       load.Queries: the usable ones, in file order.
//       load.Skipped: (1-based position, reason) for each entry that can't
//           be used (no name, a repeated name, a query RawQuery.Parse
//           refuses). Skipped entries stay in the file untouched.
//       load.Error: the file isn't readable JSON of this shape (plain
//           words: "line 3: unexpected text"); Queries is then empty and
//           every change below refuses, so a hand edit is never lost.
//   q.Save(name, query)        adds, or replaces the query of that name
//                              (names match ignoring case)
//   q.Rename(oldName, newName)
//   q.Delete(name)
//   q.Export(path, names?)     the chosen ones (null = all) to a file of
//                              the same format
//   SavedQueryImport q.Import(path)
//       adds the file's usable queries; a name already taken gets " (2)"
//       etc.; returns Added (the names given) and Skipped (with reasons).
//   string? q.NameProblem(name, except?)   for the name box, before saving
//       or renaming. Every entry's name counts, skipped ones too: a name
//       held by an entry that can't be used gets its own message ("fix or
//       delete it first"). Rename refuses such names; Save still replaces
//       by name, so ask NameProblem first unless replacing is meant.
// Changes throw ArgumentException (bad name or query: the message says
// why, plainly), InvalidOperationException (the file is broken), or
// InvalidDataException (an import file isn't a saved-queries file).

/// <summary>One saved query: a name and the query text.</summary>
public sealed record SavedQuery(string Name, string Query);

/// <summary>An entry of the file that can't be used: its 1-based position and why.</summary>
public sealed record SavedQuerySkip(int Index, string Reason);

public sealed record SavedQueriesLoad(IReadOnlyList<SavedQuery> Queries, IReadOnlyList<SavedQuerySkip> Skipped, string? Error);

public sealed record SavedQueryImport(IReadOnlyList<string> Added, IReadOnlyList<SavedQuerySkip> Skipped);

public sealed class SavedQueries
{
    public const int MaxNameLength = 100;
    private const string Marker = "netlogeyesSavedQueries";
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    /// <summary>Uses <paramref name="configFolder"/>/filters/saved-queries.json. Nothing is touched until a method is called.</summary>
    public SavedQueries(string configFolder) =>
        Path = System.IO.Path.Combine(configFolder, "filters", "saved-queries.json");

    public string Path { get; }

    public SavedQueriesLoad Load()
    {
        if (!File.Exists(Path)) return new SavedQueriesLoad(Array.Empty<SavedQuery>(), Array.Empty<SavedQuerySkip>(), null);
        try
        {
            var (_, queries, skipped) = Read(File.ReadAllText(Path));
            return new SavedQueriesLoad(queries, skipped, null);
        }
        catch (InvalidDataException e)
        {
            return new SavedQueriesLoad(Array.Empty<SavedQuery>(), Array.Empty<SavedQuerySkip>(),
                $"The saved queries can't be used: {e.Message}. The file was not changed.");
        }
        catch (IOException e)
        {
            return new SavedQueriesLoad(Array.Empty<SavedQuery>(), Array.Empty<SavedQuerySkip>(), $"Could not read {Path}: {e.Message}");
        }
    }

    /// <summary>Why a name can't be used, or null. <paramref name="except"/>: the query being renamed.</summary>
    public string? NameProblem(string name, string? except = null)
    {
        if (BareNameProblem(name) is { } bare) return bare;
        JsonArray items;
        try { items = File.Exists(Path) ? Read(File.ReadAllText(Path)).Items : new JsonArray(); }
        catch (Exception e) when (e is InvalidDataException or IOException) { return null; } // changes refuse anyway
        return Taken(items, name, except);
    }

    // Every entry of the file counts, the unusable ones too: a usable query
    // given the name of a broken entry would be skipped as a repeat, and
    // the broken one's hand-written text could later be overwritten.
    private static string? Taken(JsonArray items, string name, string? except)
    {
        name = name.Trim();
        var bad = Read(items).Skipped.Select(s => s.Index - 1).ToHashSet();
        for (int i = 0; i < items.Count; i++)
        {
            if (items[i] is not JsonObject o || Text(o["name"]) is not { } n) continue;
            n = n.Trim();
            if (!string.Equals(n, name, StringComparison.OrdinalIgnoreCase)) continue;
            if (except is not null && string.Equals(n, except.Trim(), StringComparison.OrdinalIgnoreCase)) continue;
            return bad.Contains(i)
                ? $"The file already has an entry named \"{n}\" that can't be used (entry {i + 1}); fix or delete it first."
                : $"There is already a saved query named \"{n}\".";
        }
        return null;
    }

    private static string? BareNameProblem(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "Give the query a name.";
        if (name.Trim().Length > MaxNameLength) return $"That name is too long: the most is {MaxNameLength} characters.";
        if (name.Any(char.IsControl)) return "A name can't hold tabs, line breaks or other control characters.";
        return null;
    }

    private static string? QueryProblem(string? query)
    {
        if (string.IsNullOrWhiteSpace(query)) return "The query is empty.";
        var p = RawQuery.Parse(query);
        return p.Ok ? null : $"{p.Error!.Message.TrimEnd('.')} (at character {p.Error.Position + 1}).";
    }

    /// <summary>Adds a query, or replaces the query of a saved one with that name.</summary>
    public void Save(string name, string query)
    {
        if (BareNameProblem(name) is { } np) throw new ArgumentException(np, nameof(name));
        if (QueryProblem(query) is { } qp) throw new ArgumentException("That query can't be saved: " + qp, nameof(query));
        name = name.Trim();
        Change(items =>
        {
            var existing = Find(items, name);
            if (existing is not null) existing["query"] = query;
            else items.Add(new JsonObject { ["name"] = name, ["query"] = query });
        });
    }

    public void Rename(string oldName, string newName)
    {
        if (NameProblem(newName, except: oldName) is { } np) throw new ArgumentException(np, nameof(newName));
        Change(items =>
        {
            var item = Find(items, oldName) ?? throw new ArgumentException($"There is no saved query named \"{oldName}\".", nameof(oldName));
            if (Taken(items, newName, oldName) is { } taken) throw new ArgumentException(taken, nameof(newName));
            item["name"] = newName.Trim();
        });
    }

    public void Delete(string name) => Change(items =>
    {
        var item = Find(items, name) ?? throw new ArgumentException($"There is no saved query named \"{name}\".", nameof(name));
        items.Remove(item);
    });

    /// <summary>Writes the chosen saved queries (null = all usable ones) to a file of the same format.</summary>
    public void Export(string path, IEnumerable<string>? names = null)
    {
        var all = Load();
        if (all.Error is not null) throw new InvalidOperationException(all.Error);
        var chosen = names is null ? all.Queries
            : names.Select(n => all.Queries.FirstOrDefault(q => string.Equals(q.Name, n, StringComparison.OrdinalIgnoreCase))
                ?? throw new ArgumentException($"There is no saved query named \"{n}\".", nameof(names))).ToList();
        Write(path, new JsonArray(chosen.Select(q => (JsonNode)new JsonObject { ["name"] = q.Name, ["query"] = q.Query }).ToArray()));
    }

    /// <summary>Adds the usable queries in a saved-queries file; a taken name gets " (2)" and so on.</summary>
    public SavedQueryImport Import(string path)
    {
        if (!File.Exists(path)) throw new FileNotFoundException("The file to import isn't there.", path);
        List<SavedQuery> incoming;
        List<SavedQuerySkip> skipped;
        try
        {
            (_, incoming, skipped) = Read(File.ReadAllText(path));
        }
        catch (InvalidDataException e)
        {
            throw new InvalidDataException(
                $"{System.IO.Path.GetFileName(path)} isn't a saved-queries file that can be used ({e.Message.TrimEnd('.')}).", e);
        }
        var added = new List<string>();
        Change(items =>
        {
            var taken = items.OfType<JsonObject>().Select(o => (string?)Text(o["name"])).Where(n => n is not null)
                .Select(n => n!.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var q in incoming)
            {
                var name = q.Name;
                for (int n = 2; taken.Contains(name); n++)
                {
                    var suffix = $" ({n})";
                    name = q.Name[..Math.Min(q.Name.Length, MaxNameLength - suffix.Length)] + suffix;
                }
                taken.Add(name);
                items.Add(new JsonObject { ["name"] = name, ["query"] = q.Query });
                added.Add(name);
            }
        });
        return new SavedQueryImport(added, skipped);
    }

    // ---------- the file ----------

    // Reads a file: the raw entries (kept as written, bad ones included),
    // the usable queries and why the others can't be used. Throws
    // InvalidDataException (plain words) if it isn't a file of this kind.
    private static (JsonArray Items, List<SavedQuery> Queries, List<SavedQuerySkip> Skipped) Read(string json)
    {
        JsonNode? root;
        try
        {
            root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        }
        catch (JsonException e)
        {
            throw new InvalidDataException(JsonProblem.Describe(e), e);
        }
        if (root is not JsonObject obj) throw new InvalidDataException("it should be an object with a \"queries\" list");
        if (obj[Marker] is JsonValue v && v.TryGetValue<int>(out var version) && version > 1)
            throw new InvalidDataException($"it was written by a newer version (format {version})");
        if (obj["queries"] is not JsonArray items) throw new InvalidDataException("it has no \"queries\" list");
        var (queries, skipped) = Read(items);
        return (items, queries, skipped);
    }

    // The usable queries among the entries, and why the others can't be used.
    private static (List<SavedQuery> Queries, List<SavedQuerySkip> Skipped) Read(JsonArray items)
    {
        var queries = new List<SavedQuery>();
        var skipped = new List<SavedQuerySkip>();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < items.Count; i++)
        {
            string? reason;
            var item = items[i] as JsonObject;
            var name = item is null ? null : Text(item["name"]);
            var query = item is null ? null : Text(item["query"]);
            if (item is null) reason = "it isn't an object with a name and a query";
            else if (BareNameProblem(name) is { } np) reason = np.TrimEnd('.');
            else if (!names.Add(name!.Trim())) reason = $"the name \"{name!.Trim()}\" is used earlier in the file";
            else if (QueryProblem(query) is { } qp) reason = "its query can't be used: " + qp.TrimEnd('.');
            else
            {
                queries.Add(new SavedQuery(name.Trim(), query!));
                continue;
            }
            skipped.Add(new SavedQuerySkip(i + 1, reason));
        }
        return (queries, skipped);
    }

    private static string? Text(JsonNode? node) =>
        node is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static JsonObject? Find(JsonArray items, string name) =>
        items.OfType<JsonObject>().FirstOrDefault(o => Text(o["name"]) is { } n && n.Trim() == name.Trim())
        ?? items.OfType<JsonObject>().FirstOrDefault(o => Text(o["name"]) is { } n
            && string.Equals(n.Trim(), name.Trim(), StringComparison.OrdinalIgnoreCase));

    // Reads the file as it is (entries it can't use included, so they are
    // kept), applies a change, and writes it back via a temporary file.
    private void Change(Action<JsonArray> change)
    {
        JsonArray items;
        if (File.Exists(Path))
        {
            try { items = Read(File.ReadAllText(Path)).Items; }
            catch (InvalidDataException e)
            {
                throw new InvalidOperationException(
                    $"The saved queries file has a problem ({e.Message.TrimEnd('.')}); fix it first, so that nothing in it is lost.", e);
            }
            items = (JsonArray)items.DeepClone();
        }
        else items = new JsonArray();
        change(items);
        Write(Path, items);
    }

    private static void Write(string path, JsonArray items)
    {
        var root = new JsonObject { [Marker] = 1, ["queries"] = items };
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))!);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, root.ToJsonString(Indented) + Environment.NewLine);
        File.Move(tmp, path, overwrite: true);
    }
}
