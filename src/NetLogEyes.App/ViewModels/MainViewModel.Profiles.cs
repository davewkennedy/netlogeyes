using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.Core;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.App.ViewModels;

/// <summary>An entry of the profile picker: a profile, or "Manage profiles..." at the bottom.</summary>
public sealed record ProfileChoice(string Name, bool IsManage = false)
{
    public string Text => IsManage ? "Manage profiles..." : Name;
}

// Filter profiles (REQUIREMENTS 9): saved filters live in named profiles,
// one active at a time, plus the shared All profiles set. The chips hold
// the session filters, the active profile's and All profiles' together;
// FilterChip.AllProfiles says which file a saved one belongs to.
public sealed partial class MainViewModel
{
    private FilterProfiles? _profiles;
    /// <summary>The profile files (Core), under the config folder.</summary>
    public FilterProfiles ProfileStore => _profiles ??= new FilterProfiles(AppPaths.ConfigFolder);

    private SavedQueries? _savedQueries;
    /// <summary>The saved raw-log queries (Core), beside the profiles; shared by every query box.</summary>
    public SavedQueries SavedQueryStore => _savedQueries ??= new SavedQueries(AppPaths.ConfigFolder);

    /// <summary>The active profile (9.3).</summary>
    [ObservableProperty] private string _activeProfile = FilterProfiles.DefaultName;
    partial void OnActiveProfileChanged(string value)
    {
        foreach (var c in Filters) c.ProfileRenamed();
        OnPropertyChanged(nameof(SelectedProfileChoice));
    }

    /// <summary>Every profile's name, sorted (Core's order).</summary>
    public ObservableCollection<string> ProfileNames { get; } = new();

    private bool _pickerReset;

    /// <summary>The top bar's picker: the profiles, then "Manage profiles...".</summary>
    [ObservableProperty] private IReadOnlyList<ProfileChoice> _profileChoices = Array.Empty<ProfileChoice>();

    /// <summary>
    /// The picker's selection: the active profile. Choosing another switches
    /// in one step (9.4); "Manage profiles..." opens the Filters screen.
    /// </summary>
    public ProfileChoice? SelectedProfileChoice
    {
        get => _pickerReset ? null : ProfileChoices.FirstOrDefault(c => !c.IsManage && c.Name == ActiveProfile);
        set
        {
            if (value is null) return;
            if (value.IsManage)
            {
                Page = FiltersPage;
                // The picker goes back to showing the active profile. The
                // binding skips a notice whose value it already has, so it
                // hears "none" first, then the active profile.
                Dispatcher.UIThread.Post(() =>
                {
                    _pickerReset = true;
                    OnPropertyChanged(nameof(SelectedProfileChoice));
                    _pickerReset = false;
                    OnPropertyChanged(nameof(SelectedProfileChoice));
                });
            }
            else SwitchProfile(value.Name);
        }
    }

    private void ListProfiles()
    {
        var names = ProfileStore.List().Select(p => p.Name).ToList();
        ProfileNames.Clear();
        foreach (var n in names) ProfileNames.Add(n);
        ProfileChoices = names.Select(n => new ProfileChoice(n)).Append(new ProfileChoice("", IsManage: true)).ToList();
        OnPropertyChanged(nameof(SelectedProfileChoice));
        FiltersScreen?.ProfilesListed();
    }

    /// <summary>
    /// What went wrong reading a file, in words for the banner; null when it
    /// loaded whole. While set, that file isn't saved over (9.17).
    /// </summary>
    private static string? Problem(FilterFileLoad load, string what)
    {
        if (load.Error is not null)
            return $"{what}: {load.Error.TrimEnd('.')}. Fix the file, then restart. Saving {what} is paused until then.";
        if (load.Skipped.Count == 0) return null;
        return $"{what}: " + (load.Skipped.Count == 1 ? "1 saved filter was skipped: " : $"{load.Skipped.Count} saved filters were skipped: ")
            + string.Join("; ", load.Skipped.Select(s => s.ToString().TrimEnd('.'))) + ". "
            + $"Fix the file, then restart. Saving {what} is paused until then.";
    }

    private static string ProfileWhat(string name) => $"Profile \"{name}\"";
    private const string AllWhat = "All profiles";

    /// <summary>At start: profiles made ready (an old filters.json becomes "Default", 9.18), then loaded.</summary>
    private void LoadFilterFile()
    {
        string? note = null;
        try { note = ProfileStore.EnsureReady(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            note = "Couldn't get the filter profiles ready: " + e.Message;
        }
        ListProfiles();
        ActiveProfile = RememberedProfile(_settings.Site) ?? ProfileNames.FirstOrDefault() ?? FilterProfiles.DefaultName;

        var all = ProfileStore.LoadAllProfiles();
        AllProfilesError = Problem(all, AllWhat);
        foreach (var f in all.Filters) Filters.Add(new FilterChip(f, this, allProfiles: true));
        var mine = ProfileStore.Load(ActiveProfile);
        ProfileError = Problem(mine, ProfileWhat(ActiveProfile));
        foreach (var f in mine.Filters) Filters.Add(new FilterChip(f, this));
        OnPropertyChanged(nameof(HasFilters));
        OnPropertyChanged(nameof(HasClearable));
        OnPropertyChanged(nameof(ExcludedAddresses));
        OnPropertyChanged(nameof(SavedFilters));
        OnPropertyChanged(nameof(HasSavedFilters));
        if (note is not null) JobDone(note);
    }

    /// <summary>The site's remembered profile, if it still exists (9.7).</summary>
    private string? RememberedProfile(string? site) =>
        site is not null && _settings.Profiles?.GetValueOrDefault(site) is { } p
            && ProfileNames.FirstOrDefault(n => string.Equals(n, p, StringComparison.OrdinalIgnoreCase)) is { } name
            ? name : null;

    private void RememberProfile()
    {
        if (SelectedSite?.Name is not { } site) return;
        var map = new Dictionary<string, string>(_settings.Profiles ?? new()) { [site] = ActiveProfile };
        _settings.Profiles = map;
    }

    /// <summary>Another site was chosen: its own profile comes back (9.7).</summary>
    private void SiteProfile(string? site)
    {
        if (RememberedProfile(site) is { } p && !string.Equals(p, ActiveProfile, StringComparison.OrdinalIgnoreCase))
            SwitchProfile(p, remember: false);
    }

    /// <summary>
    /// Makes another profile active (9.4). The active profile's chips go and
    /// the new one's come; All profiles' and this session's stay (9.5). A
    /// session filter on the same value with the opposite action wins: the
    /// profile's filter starts off for this session (9.6).
    /// </summary>
    /// <summary>Session filters set aside while the active profile has the same one saved (9.5).</summary>
    private readonly List<FilterDefinition> _coveredSessions = new();

    public void SwitchProfile(string name, bool remember = true)
    {
        if (string.Equals(name, ActiveProfile, StringComparison.Ordinal)) return;
        var load = ProfileStore.Load(name);
        BeginBatch();
        try
        {
            foreach (var c in Filters.Where(c => c.InProfile).ToList()) Filters.Remove(c);
            // Session filters the old profile covered come back (9.5; Peggy,
            // CHECK 4): they were set aside, not deleted.
            foreach (var f in _coveredSessions) Filters.Add(new FilterChip(f, this));
            _coveredSessions.Clear();
            ActiveProfile = name;
            ProfileError = Problem(load, ProfileWhat(name));
            foreach (var f in load.Filters)
            {
                var sessions = Filters.Where(c => c.IsSession && c.Filter.SameTarget(f)).ToList();
                if (sessions.Any(s => s.Filter.Action != f.Action)) f.Enabled = false;
                else if (f.Enabled)
                    foreach (var s in sessions.Where(s => s.Filter.Scope == f.Scope))
                    {
                        // The saved one covers it while this profile is active.
                        _coveredSessions.Add(s.Filter);
                        Filters.Remove(s);
                    }
                Filters.Add(new FilterChip(f, this));
            }
            if (remember) RememberProfile();
            FiltersChanged(saveFile: false);
        }
        finally
        {
            EndBatch();
        }
        JobDone($"Profile \"{name}\" is active.");
    }

    // ------------------------------------------------- create, rename, ...
    // Each throws what Core throws (ArgumentException with a ready sentence
    // for a bad name, InvalidOperationException for the last profile,
    // IOException...); the Filters screen shows the message.

    public string CreateProfile(string name)
    {
        var p = ProfileStore.Create(name.Trim());
        ListProfiles();
        return p.Name;
    }

    public string DuplicateProfile(string name, string newName)
    {
        if (name == ActiveProfile) SaveFilterFile();
        var p = ProfileStore.Duplicate(name, newName.Trim());
        ListProfiles();
        return p.Name;
    }

    public string RenameProfile(string name, string newName)
    {
        var p = ProfileStore.Rename(name, newName.Trim());
        if (name == ActiveProfile) ActiveProfile = p.Name;
        if (_settings.Profiles is { } map)
            _settings.Profiles = map.ToDictionary(kv => kv.Key, kv => string.Equals(kv.Value, name, StringComparison.OrdinalIgnoreCase) ? p.Name : kv.Value);
        ListProfiles();
        return p.Name;
    }

    /// <summary>Deletes a profile; the active one hands over to another (9.11).</summary>
    public void DeleteProfile(string name)
    {
        ProfileStore.Delete(name);
        if (_settings.Profiles is { } map)
            _settings.Profiles = map.Where(kv => !string.Equals(kv.Value, name, StringComparison.OrdinalIgnoreCase))
                .ToDictionary(kv => kv.Key, kv => kv.Value);
        bool wasActive = name == ActiveProfile;
        ListProfiles();
        if (wasActive)
        {
            // Nothing of the deleted profile may be saved again under its name.
            foreach (var c in Filters.Where(c => c.InProfile).ToList()) Filters.Remove(c);
            ProfileError = null;
            ActiveProfile = "";
            SwitchProfile(ProfileNames.First());
        }
    }

    /// <summary>A filter file becomes a new profile (9.15); its name.</summary>
    public string ImportProfile(string path)
    {
        var p = ProfileStore.Import(path);
        ListProfiles();
        return p.Name;
    }

    public void ExportProfile(string name, string path)
    {
        if (name == ActiveProfile) SaveFilterFile();
        ProfileStore.Export(name, path);
    }

    [RelayCommand]
    private async Task OpenFilterFolder()
    {
        if (OpenFolder is { } open && Path.GetDirectoryName(ProfileStore.AllProfilesPath) is { } dir) await open(dir);
    }

    /// <summary>Saved filters (Always On and On Demand), the active profile's and All profiles'.</summary>
    public IReadOnlyList<FilterChip> SavedFilters => Filters.Where(c => c.IsSaved).ToList();
    public bool HasSavedFilters => Filters.Any(c => c.IsSaved);

    /// <summary>Writes the active profile and All profiles; a file that couldn't be read is left alone (9.17).</summary>
    private void SaveFilterFile()
    {
        try
        {
            if (ProfileError is null && !string.IsNullOrEmpty(ActiveProfile))
                ProfileStore.Save(ActiveProfile, Filters.Where(c => c.InProfile).Select(c => c.Filter));
            if (AllProfilesError is null)
                ProfileStore.SaveAllProfiles(Filters.Where(c => c.InAllProfiles).Select(c => c.Filter));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            JobDone("Couldn't save the filters: " + e.Message);
        }
    }

    /// <summary>A saved filter's label, from the Filters screen (empty = none).</summary>
    public void SetLabel(FilterChip chip, string label)
    {
        var f = chip.Filter.Clone();
        f.Label = string.IsNullOrWhiteSpace(label) ? null : label.Trim();
        f.Enabled = chip.Enabled;
        int i = Filters.IndexOf(chip);
        if (i < 0) return;
        Filters[i] = new FilterChip(f, this, chip.AllProfiles);
        FiltersChanged(saveFile: chip.IsSaved);
    }
}
