using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.App.ViewModels;

/// <summary>What the name box on the Filters screen is for.</summary>
public enum ProfileNameMode { None, New, Rename, Duplicate }

/// <summary>
/// The Filters screen (REQUIREMENTS 9, concept mockup 05): the profiles on
/// the left; on the right the selected profile's saved filters, the All
/// profiles set and this session's filters.
/// </summary>
/// <remarks>
/// Only the active profile's filters are live (its chips are on screen),
/// so only they can be changed here; another profile's are listed as they
/// are in its file, with Make active to work on them.
/// </remarks>
public sealed partial class FiltersViewModel : ObservableObject
{
    private readonly MainViewModel _main;

    public FiltersViewModel(MainViewModel main) => _main = main;

    public ObservableCollection<string> Profiles => _main.ProfileNames;
    public string ActiveProfile => _main.ActiveProfile;

    [ObservableProperty] private string? _selectedProfile;
    partial void OnSelectedProfileChanged(string? value)
    {
        NameMode = ProfileNameMode.None;
        Refresh();
    }

    public bool SelectedIsActive => SelectedProfile is not null && SelectedProfile == _main.ActiveProfile;
    public bool SelectedIsOther => SelectedProfile is not null && !SelectedIsActive;
    public bool CanDelete => SelectedProfile is not null && Profiles.Count > 1;
    public string SelectedTitle => SelectedProfile is null ? "" : SelectedIsActive ? $"{SelectedProfile} (active)" : SelectedProfile;

    // The right side.
    [ObservableProperty] private IReadOnlyList<FilterChip> _profileFilters = Array.Empty<FilterChip>();
    [ObservableProperty] private IReadOnlyList<FilterChip> _otherFilters = Array.Empty<FilterChip>();
    [ObservableProperty] private IReadOnlyList<FilterChip> _allFilters = Array.Empty<FilterChip>();
    [ObservableProperty] private IReadOnlyList<FilterChip> _sessionFilters = Array.Empty<FilterChip>();
    /// <summary>Another profile's file couldn't be read whole.</summary>
    [ObservableProperty] private string? _otherError;
    public bool ProfileEmpty => SelectedIsActive ? ProfileFilters.Count == 0 : OtherFilters.Count == 0;
    public bool AllEmpty => AllFilters.Count == 0;
    public bool SessionEmpty => SessionFilters.Count == 0;
    public string? ProfileErrorShown => SelectedIsActive ? _main.ProfileError is { } e ? _main.Display(e) : null
        : OtherError is { } o ? _main.Display(o) : null;
    public string? AllErrorShown => _main.AllProfilesError is { } e ? _main.Display(e) : null;

    /// <summary>The result of the last action, or why it failed.</summary>
    [ObservableProperty] private string? _message;

    // ------------------------------------------------------- the name box

    [ObservableProperty, NotifyPropertyChangedFor(nameof(Naming), nameof(NamePrompt), nameof(NameOkText))]
    private ProfileNameMode _nameMode;
    [ObservableProperty] private string _nameDraft = "";
    [ObservableProperty] private string? _nameError;
    public bool Naming => NameMode != ProfileNameMode.None;
    public string NamePrompt => NameMode switch
    {
        ProfileNameMode.New => "Name of the new profile",
        ProfileNameMode.Rename => $"New name for \"{SelectedProfile}\"",
        ProfileNameMode.Duplicate => $"Name of the copy of \"{SelectedProfile}\"",
        _ => "",
    };
    public string NameOkText => NameMode switch
    {
        ProfileNameMode.New => "Create",
        ProfileNameMode.Rename => "Rename",
        _ => "Duplicate",
    };
    partial void OnNameDraftChanged(string value) =>
        NameError = Naming ? _main.ProfileStore.NameProblem(value.Trim(), NameMode == ProfileNameMode.Rename ? SelectedProfile : null) : null;

    // ------------------------------------------------------------ updates

    /// <summary>The screen was opened: the active profile is selected.</summary>
    public void Shown()
    {
        Message = null;
        if (SelectedProfile is null || !Profiles.Contains(SelectedProfile)) SelectedProfile = _main.ActiveProfile;
        else Refresh();
    }

    /// <summary>The chips changed (added, saved, switched...).</summary>
    public void FiltersChanged() => Refresh();

    /// <summary>The profile list changed.</summary>
    public void ProfilesListed()
    {
        if (SelectedProfile is not null && !Profiles.Contains(SelectedProfile)) SelectedProfile = _main.ActiveProfile;
        OnPropertyChanged(nameof(CanDelete));
    }

    private void Refresh()
    {
        var chips = _main.Filters;
        ProfileFilters = chips.Where(c => c.InProfile).ToList();
        AllFilters = chips.Where(c => c.InAllProfiles).ToList();
        SessionFilters = chips.Where(c => c.IsSession).ToList();
        if (SelectedIsOther && SelectedProfile is { } other)
        {
            var load = _main.ProfileStore.Load(other);
            OtherFilters = load.Filters.Select(f => new FilterChip(f, _main)).ToList();   // shown only, never added
            OtherError = load.Error is not null ? load.Error
                : load.Skipped.Count > 0 ? $"{load.Skipped.Count} saved filter(s) in this profile can't be used and will be skipped." : null;
        }
        else
        {
            OtherFilters = Array.Empty<FilterChip>();
            OtherError = null;
        }
        foreach (var n in new[] { nameof(SelectedIsActive), nameof(SelectedIsOther), nameof(CanDelete), nameof(SelectedTitle),
                     nameof(ActiveProfile), nameof(ProfileEmpty), nameof(AllEmpty), nameof(SessionEmpty),
                     nameof(ProfileErrorShown), nameof(AllErrorShown) })
            OnPropertyChanged(n);
    }

    // ------------------------------------------------------------ actions

    [RelayCommand]
    private void MakeActive()
    {
        if (SelectedProfile is { } p) _main.SwitchProfile(p);
        Refresh();
    }

    [RelayCommand]
    private void New() => StartNaming(ProfileNameMode.New, _main.ProfileStore.FreeName("New profile"));

    [RelayCommand]
    private void Rename()
    {
        if (SelectedProfile is { } p) StartNaming(ProfileNameMode.Rename, p);
    }

    [RelayCommand]
    private void Duplicate()
    {
        if (SelectedProfile is { } p) StartNaming(ProfileNameMode.Duplicate, _main.ProfileStore.FreeName(p));
    }

    private void StartNaming(ProfileNameMode mode, string draft)
    {
        Message = null;
        NameMode = mode;
        NameDraft = draft;
        OnNameDraftChanged(draft);
    }

    [RelayCommand]
    private void NameCancel() => NameMode = ProfileNameMode.None;

    [RelayCommand]
    private void NameOk()
    {
        var name = NameDraft.Trim();
        try
        {
            string made;
            switch (NameMode)
            {
                case ProfileNameMode.New:
                    made = _main.CreateProfile(name);
                    Message = $"Made the empty profile \"{made}\". Make it active to add filters to it.";
                    break;
                case ProfileNameMode.Rename when SelectedProfile is { } old:
                    made = _main.RenameProfile(old, name);
                    Message = $"Renamed \"{old}\" to \"{made}\".";
                    break;
                case ProfileNameMode.Duplicate when SelectedProfile is { } src:
                    made = _main.DuplicateProfile(src, name);
                    Message = $"Copied \"{src}\" to \"{made}\".";
                    break;
                default:
                    return;
            }
            NameMode = ProfileNameMode.None;
            SelectedProfile = made;
            Refresh();
        }
        catch (Exception e) when (e is ArgumentException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            NameError = e.Message;
        }
    }

    [RelayCommand]
    private void Delete()
    {
        if (SelectedProfile is not { } name) return;
        Message = null;
        if (Profiles.Count <= 1)
        {
            Message = "The last profile can't be deleted: there is always one.";
            return;
        }
        int count = name == _main.ActiveProfile ? ProfileFilters.Count : OtherFilters.Count;
        string what = count == 0 ? "It has no saved filters." : count == 1 ? "Its 1 saved filter goes with it." : $"Its {count} saved filters go with it.";
        _main.Ask($"Delete the profile \"{name}\"? {what}"
            + (name == _main.ActiveProfile ? " Another profile becomes active." : ""), "Delete", () =>
        {
            try
            {
                _main.DeleteProfile(name);
                SelectedProfile = _main.ActiveProfile;
                Message = $"Deleted \"{name}\". Its file was moved to the filters\\deleted folder.";
            }
            catch (Exception e) when (e is InvalidOperationException or IOException or UnauthorizedAccessException)
            {
                Message = "Couldn't delete it: " + e.Message;
            }
        });
    }

    [RelayCommand]
    private async Task Import()
    {
        Message = null;
        if (_main.PickOpenPath is not { } pick) return;
        var path = await pick("Import a filter file as a new profile", "json");
        if (path is null) return;
        try
        {
            var name = _main.ImportProfile(path);
            SelectedProfile = name;
            Message = $"Imported as the new profile \"{name}\". Make it active to use it.";
        }
        catch (Exception e) when (e is InvalidDataException or FileNotFoundException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            Message = "Couldn't import it: " + e.Message + " Nothing was changed.";
        }
    }

    [RelayCommand]
    private async Task Export()
    {
        Message = null;
        if (SelectedProfile is not { } name || _main.PickSavePath is not { } pick) return;
        var path = await pick($"Export the profile \"{name}\"", name + ".json", "json");
        if (path is null) return;
        try
        {
            _main.ExportProfile(name, path);
            Message = $"Exported \"{name}\" to {Path.GetFileName(path)}.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException)
        {
            Message = "Couldn't export it: " + e.Message;
        }
    }
}
