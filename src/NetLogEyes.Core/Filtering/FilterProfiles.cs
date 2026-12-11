namespace NetLogEyes.Core.Filtering;

// CONTRACT for filter profiles (REQUIREMENTS 9, changed by David 2026-12-10).
// Written by Hank; implemented by Dale; used by Bobby. Tell Hank before
// changing a signature.
//
// Layout on disk, under AppPaths.ConfigFolder:
//   filters/all-profiles.json        the shared "All profiles" set (9.2)
//   filters/profiles/<name>.json     one file per profile, FilterFile format
// A profile's name is its file name without ".json". Names are unique
// ignoring case; characters a file name can't hold are refused, not
// silently replaced.

/// <summary>One profile as listed: its name and where its file is.</summary>
public sealed record FilterProfileInfo(string Name, string Path);

public sealed class FilterProfiles
{
    /// <summary>The name given to the profile made from an old filters.json (9.18), or when none exist.</summary>
    public const string DefaultName = "Default";

    /// <summary>Uses <paramref name="configFolder"/>/filters. Nothing is touched until a method is called.</summary>
    public FilterProfiles(string configFolder) => throw new NotImplementedException();

    /// <summary>The All profiles file (may not exist yet).</summary>
    public string AllProfilesPath => throw new NotImplementedException();

    /// <summary>
    /// Run once at start. Creates the folders; moves an old single
    /// filters.json into a "Default" profile and keeps the original as
    /// filters.json.bak (9.18); makes an empty "Default" if there are no
    /// profiles (9.10). Returns what it did, in words, or null if nothing.
    /// </summary>
    public string? EnsureReady() => throw new NotImplementedException();

    /// <summary>All profiles, sorted by name (case-insensitive).</summary>
    public IReadOnlyList<FilterProfileInfo> List() => throw new NotImplementedException();

    /// <summary>Loads a profile, skipping bad items (see FilterFile.Load).</summary>
    public FilterFileLoad Load(string name) => throw new NotImplementedException();

    /// <summary>Loads All profiles, skipping bad items; empty if no file.</summary>
    public FilterFileLoad LoadAllProfiles() => throw new NotImplementedException();

    /// <summary>Saves a profile's saved filters (session filters are left out).</summary>
    public void Save(string name, IEnumerable<FilterDefinition> filters) => throw new NotImplementedException();

    /// <summary>Saves the All profiles set.</summary>
    public void SaveAllProfiles(IEnumerable<FilterDefinition> filters) => throw new NotImplementedException();

    /// <summary>Why a name can't be used (empty, bad characters, reserved, taken), or null if fine.</summary>
    public string? NameProblem(string name, string? except = null) => throw new NotImplementedException();

    /// <summary>A free name based on <paramref name="wanted"/>: "Bots", then "Bots (2)", "Bots (3)"...</summary>
    public string FreeName(string wanted) => throw new NotImplementedException();

    /// <summary>Creates an empty profile. Throws ArgumentException with NameProblem's text if the name can't be used.</summary>
    public FilterProfileInfo Create(string name) => throw new NotImplementedException();

    /// <summary>Renames a profile (9.8). Same errors as Create.</summary>
    public FilterProfileInfo Rename(string name, string newName) => throw new NotImplementedException();

    /// <summary>Copies a profile under a new name (9.8).</summary>
    public FilterProfileInfo Duplicate(string name, string newName) => throw new NotImplementedException();

    /// <summary>
    /// Deletes a profile (9.8). Refuses the last one (9.10) with
    /// InvalidOperationException. The file is moved to
    /// filters/deleted/&lt;name&gt;-&lt;utc stamp&gt;.json rather than erased.
    /// </summary>
    public void Delete(string name) => throw new NotImplementedException();

    /// <summary>Copies a profile's file to <paramref name="targetPath"/> (9.14).</summary>
    public void Export(string name, string targetPath) => throw new NotImplementedException();

    /// <summary>
    /// Imports a filter file as a NEW profile named after the file
    /// (FreeName of its name without extension) (9.15). The file is read
    /// strictly: a broken file throws InvalidDataException with
    /// FilterFile's message and creates nothing. Session filters in the
    /// file are dropped.
    /// </summary>
    public FilterProfileInfo Import(string sourcePath) => throw new NotImplementedException();
}
