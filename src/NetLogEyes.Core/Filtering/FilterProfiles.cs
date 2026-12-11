using System.Globalization;
using System.Text.RegularExpressions;

namespace NetLogEyes.Core.Filtering;

// CONTRACT for filter profiles (REQUIREMENTS 9, changed by David 2026-12-10).
// Written by Hank; implemented by Dale; used by Bobby. Tell Hank before
// changing a signature.
//
// Layout on disk, under AppPaths.ConfigFolder:
//   filters/all-profiles.json        the shared "All profiles" set (9.2)
//   filters/profiles/<name>.json     one file per profile, FilterFile format
//   filters/deleted/<name>-<stamp>.json   deleted profiles, kept just in case
// A profile's name is its file name without ".json". Names are unique
// ignoring case; characters a file name can't hold are refused, not
// silently replaced.
//
// The rules for names are Windows' (the strictest), on every system, so a
// profile exported on Linux can be imported on Windows. Linux file names
// are case-sensitive, so two hand-made files "bots.json" and "Bots.json"
// can both exist there; both are listed, and Load/Rename/Delete prefer the
// exact spelling, but no new name may differ from a taken one only in case.

/// <summary>One profile as listed: its name and where its file is.</summary>
public sealed record FilterProfileInfo(string Name, string Path);

public sealed class FilterProfiles
{
    /// <summary>The name given to the profile made from an old filters.json (9.18), or when none exist.</summary>
    public const string DefaultName = "Default";

    /// <summary>The longest name allowed, in characters.</summary>
    public const int MaxNameLength = 100;

    private readonly string _config;
    private readonly string _root;
    private readonly string _profiles;
    private readonly string _deleted;

    /// <summary>Uses <paramref name="configFolder"/>/filters. Nothing is touched until a method is called.</summary>
    public FilterProfiles(string configFolder)
    {
        _config = configFolder;
        _root = System.IO.Path.Combine(configFolder, "filters");
        _profiles = System.IO.Path.Combine(_root, "profiles");
        _deleted = System.IO.Path.Combine(_root, "deleted");
    }

    /// <summary>The All profiles file (may not exist yet).</summary>
    public string AllProfilesPath => System.IO.Path.Combine(_root, "all-profiles.json");

    /// <summary>
    /// Run once at start. Creates the folders; moves an old single
    /// filters.json into a "Default" profile and keeps the original as
    /// filters.json.bak (9.18); makes an empty "Default" if there are no
    /// profiles (9.10). Returns what it did, in words, or null if nothing.
    /// </summary>
    /// <remarks>
    /// The old file is copied byte for byte, not parsed and saved again, so
    /// an entry the app can't use survives for the user to fix (9.17). If a
    /// profile "Default" already exists (a start that stopped half-way), it
    /// is kept and the old file only moves to the backup.
    /// </remarks>
    public string? EnsureReady()
    {
        Directory.CreateDirectory(_profiles);
        var said = new List<string>();
        var old = System.IO.Path.Combine(_config, "filters.json");
        if (File.Exists(old))
        {
            if (Find(DefaultName) is null)
            {
                CopyInto(old, PathOf(DefaultName), overwrite: false);
                said.Add($"Your saved filters are now the profile \"{DefaultName}\"; the old filters.json is kept as filters.json.bak.");
            }
            else
                said.Add("The old filters.json was left over from an earlier start and is kept as filters.json.bak.");
            File.Move(old, old + ".bak", overwrite: true);
        }
        if (List().Count == 0)
        {
            Create(DefaultName);
            said.Add($"Made an empty profile \"{DefaultName}\".");
        }
        return said.Count == 0 ? null : string.Join(" ", said);
    }

    /// <summary>All profiles, sorted by name (case-insensitive).</summary>
    public IReadOnlyList<FilterProfileInfo> List()
    {
        if (!Directory.Exists(_profiles)) return Array.Empty<FilterProfileInfo>();
        return Directory.EnumerateFiles(_profiles)
            .Where(p => p.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            .Select(p => new FilterProfileInfo(System.IO.Path.GetFileNameWithoutExtension(p), p))
            .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Name, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>Loads a profile, skipping bad items (see FilterFile.Load).</summary>
    /// <remarks>A profile that doesn't exist loads as an Error and no filters.</remarks>
    public FilterFileLoad Load(string name) => Find(name) is { } p
        ? FilterFile.Load(p.Path, skipBadItems: true)
        : new FilterFileLoad(Array.Empty<FilterDefinition>(), $"There is no profile named \"{name}\".");

    /// <summary>Loads All profiles, skipping bad items; empty if no file.</summary>
    public FilterFileLoad LoadAllProfiles() => FilterFile.Load(AllProfilesPath, skipBadItems: true);

    /// <summary>Saves a profile's saved filters (session filters are left out).</summary>
    /// <remarks>Saving to a name with no profile creates it, if the name can be used.</remarks>
    public void Save(string name, IEnumerable<FilterDefinition> filters)
    {
        var path = Find(name)?.Path;
        if (path is null)
        {
            if (NameProblem(name) is { } problem) throw new ArgumentException(problem, nameof(name));
            path = PathOf(name);
        }
        FilterFile.Save(path, filters); // writes a temp file, then moves it into place
    }

    /// <summary>Saves the All profiles set.</summary>
    public void SaveAllProfiles(IEnumerable<FilterDefinition> filters) => FilterFile.Save(AllProfilesPath, filters);

    private static readonly char[] BadChars = "<>:\"/\\|?*".ToCharArray();
    private static readonly Regex Reserved = new(@"^(CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>Why a name can't be used (empty, bad characters, reserved, taken), or null if fine.</summary>
    /// <param name="except">A profile the name may match (the one being renamed), ignoring case.</param>
    public string? NameProblem(string name, string? except = null)
    {
        if (string.IsNullOrWhiteSpace(name)) return "A profile needs a name.";
        if (name.Length > MaxNameLength) return $"A profile name can be at most {MaxNameLength} characters long.";
        var bad = name.Where(c => BadChars.Contains(c) || char.IsControl(c)).Distinct().ToList();
        if (bad.Count > 0)
            return "A profile name can't contain " + string.Join(" ", bad.Select(c => char.IsControl(c) ? "control characters" : c.ToString())) + ".";
        if (name != name.Trim()) return "A profile name can't start or end with a space.";
        if (name.EndsWith('.')) return "A profile name can't end with a full stop.";
        // Windows reserves these device names, with or without an extension.
        var stem = name.Split('.')[0].TrimEnd();
        if (Reserved.IsMatch(stem)) return $"\"{name}\" is a name Windows keeps for itself; choose another.";
        var taken = List().FirstOrDefault(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(p.Name, except, StringComparison.OrdinalIgnoreCase));
        if (taken is not null) return $"There is already a profile named \"{taken.Name}\".";
        return null;
    }

    /// <summary>A free name based on <paramref name="wanted"/>: "Bots", then "Bots (2)", "Bots (3)"...</summary>
    /// <remarks>
    /// Characters a name can't hold become '-', and a reserved name gets
    /// " profile" added, so the result can always be used. "Bots (2)"
    /// that is taken continues as "Bots (3)", not "Bots (2) (2)".
    /// </remarks>
    public string FreeName(string wanted)
    {
        var name = new string(wanted.Select(c => BadChars.Contains(c) || char.IsControl(c) ? '-' : c).ToArray()).Trim().TrimEnd('.').Trim();
        if (name.Length > MaxNameLength - 6) name = name[..(MaxNameLength - 6)].TrimEnd('.', ' ');
        if (name.Length == 0) name = DefaultName;
        if (Reserved.IsMatch(name.Split('.')[0].TrimEnd())) name += " profile";
        if (NameProblem(name) is null) return name;

        int n = 2;
        var m = Regex.Match(name, @"^(.*\S) \((\d{1,6})\)$");
        if (m.Success)
        {
            name = m.Groups[1].Value;
            n = int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture) + 1;
        }
        while (NameProblem($"{name} ({n})") is not null) n++;
        return $"{name} ({n})";
    }

    /// <summary>Creates an empty profile. Throws ArgumentException with NameProblem's text if the name can't be used.</summary>
    public FilterProfileInfo Create(string name)
    {
        if (NameProblem(name) is { } problem) throw new ArgumentException(problem, nameof(name));
        var path = PathOf(name);
        FilterFile.Save(path, Array.Empty<FilterDefinition>());
        return new FilterProfileInfo(name, path);
    }

    /// <summary>Renames a profile (9.8). Same errors as Create.</summary>
    /// <remarks>A change of case only ("bots" to "Bots") is allowed.</remarks>
    public FilterProfileInfo Rename(string name, string newName)
    {
        var from = Existing(name);
        if (NameProblem(newName, except: from.Name) is { } problem) throw new ArgumentException(problem, nameof(newName));
        var to = PathOf(newName);
        // Through a temporary name, so a change of case also works where
        // file names ignore case (Windows, macOS).
        var tmp = System.IO.Path.Combine(_profiles, $".rename-{Guid.NewGuid():N}.tmp");
        File.Move(from.Path, tmp);
        File.Move(tmp, to);
        return new FilterProfileInfo(newName, to);
    }

    /// <summary>Copies a profile under a new name (9.8).</summary>
    public FilterProfileInfo Duplicate(string name, string newName)
    {
        var from = Existing(name);
        if (NameProblem(newName) is { } problem) throw new ArgumentException(problem, nameof(newName));
        var to = PathOf(newName);
        CopyInto(from.Path, to, overwrite: false);
        return new FilterProfileInfo(newName, to);
    }

    /// <summary>
    /// Deletes a profile (9.8). Refuses the last one (9.10) with
    /// InvalidOperationException. The file is moved to
    /// filters/deleted/&lt;name&gt;-&lt;utc stamp&gt;.json rather than erased.
    /// </summary>
    public void Delete(string name)
    {
        var p = Existing(name);
        if (List().Count <= 1)
            throw new InvalidOperationException($"\"{p.Name}\" is the only profile, and there must always be one. Make another first.");
        Directory.CreateDirectory(_deleted);
        var stamp = DateTime.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
        var target = System.IO.Path.Combine(_deleted, $"{p.Name}-{stamp}.json");
        for (int i = 2; File.Exists(target); i++)
            target = System.IO.Path.Combine(_deleted, $"{p.Name}-{stamp}-{i}.json");
        File.Move(p.Path, target);
    }

    /// <summary>Copies a profile's file to <paramref name="targetPath"/> (9.14).</summary>
    /// <remarks>Replaces a file already there (the save dialog has asked).</remarks>
    public void Export(string name, string targetPath) => CopyInto(Existing(name).Path, targetPath, overwrite: true);

    /// <summary>
    /// Imports a filter file as a NEW profile named after the file
    /// (FreeName of its name without extension) (9.15). The file is read
    /// strictly: a broken file throws InvalidDataException with
    /// FilterFile's message and creates nothing. Session filters in the
    /// file are dropped.
    /// </summary>
    /// <remarks>A missing file throws FileNotFoundException.</remarks>
    public FilterProfileInfo Import(string sourcePath)
    {
        if (!File.Exists(sourcePath)) throw new FileNotFoundException($"{sourcePath} was not found.", sourcePath);
        var load = FilterFile.Load(sourcePath);
        if (load.Error is not null)
            throw new InvalidDataException(
                $"{System.IO.Path.GetFileName(sourcePath)} isn't a filter profile that can be used ({load.Reason ?? load.Error}).");
        Directory.CreateDirectory(_profiles);
        var name = FreeName(System.IO.Path.GetFileNameWithoutExtension(sourcePath));
        var path = PathOf(name);
        FilterFile.Save(path, load.Filters);
        return new FilterProfileInfo(name, path);
    }

    // ---------- helpers ----------

    private string PathOf(string name) => System.IO.Path.Combine(_profiles, name + ".json");

    // The exact spelling if there is one, else the same name in another case.
    private FilterProfileInfo? Find(string name)
    {
        var all = List();
        return all.FirstOrDefault(p => p.Name == name)
            ?? all.FirstOrDefault(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase));
    }

    private FilterProfileInfo Existing(string name) =>
        Find(name) ?? throw new ArgumentException($"There is no profile named \"{name}\".", nameof(name));

    // Copy to a temporary file beside the target, then move it into place,
    // so the target is never half written.
    private static void CopyInto(string source, string target, bool overwrite)
    {
        var dir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(target))!;
        Directory.CreateDirectory(dir);
        var tmp = System.IO.Path.Combine(dir, $".copy-{Guid.NewGuid():N}.tmp");
        File.Copy(source, tmp);
        try { File.Move(tmp, target, overwrite); }
        catch { File.Delete(tmp); throw; }
    }
}
