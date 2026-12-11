using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.App.ViewModels;

/// <summary>One saved query in the drop-down: pick it, rename it, delete it.</summary>
public sealed partial class SavedQueryItem : ObservableObject
{
    private readonly QueryBoxViewModel _box;

    public SavedQueryItem(QueryBoxViewModel box, SavedQuery query)
    {
        _box = box;
        _query = query;
        _newName = query.Name;
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Name), nameof(Text))]
    private SavedQuery _query;
    public string Name => Query.Name;
    public string Text => Query.Query;

    /// <summary>Renaming: the row shows a name box instead of the name.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NotRenaming))]
    private bool _renaming;
    public bool NotRenaming => !Renaming;
    [ObservableProperty] private string _newName;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasProblem))]
    private string? _problem;
    public bool HasProblem => Problem is not null;

    [RelayCommand] private void Pick() => _box.PickSaved(this);
    [RelayCommand] private void StartRename() { NewName = Name; Problem = null; Renaming = true; }
    [RelayCommand] private void CancelRename() { Renaming = false; Problem = null; }
    [RelayCommand] private void Rename() => _box.RenameSaved(this);
    [RelayCommand] private void Delete() => _box.DeleteSaved(this);
}

/// <summary>Saved queries (10.10): a name for a query, kept in the config folder beside the profiles.</summary>
public sealed partial class QueryBoxViewModel
{
    private SavedQueries Store => Main.SavedQueryStore;

    public ObservableCollection<SavedQueryItem> Saved { get; } = new();
    /// <summary>The file can't be used, or some entries can't: said in the drop-down.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSavedMessage))]
    private string? _savedMessage;
    public bool HasSavedMessage => SavedMessage is not null;
    public bool HasSaved => Saved.Count > 0;
    public bool NoSaved => Saved.Count == 0 && SavedMessage is null;

    /// <summary>Reads the file again (the drop-down opens; it may have been edited by hand).</summary>
    public void LoadSaved()
    {
        var load = Store.Load();
        Saved.Clear();
        foreach (var q in load.Queries) Saved.Add(new SavedQueryItem(this, q));
        SavedMessage = load.Error
            ?? (load.Skipped.Count == 0 ? null
                : load.Skipped.Count == 1 ? $"1 entry in {Store.Path} can't be used: {load.Skipped[0].Reason}"
                : $"{load.Skipped.Count} entries in {Store.Path} can't be used, e.g. {load.Skipped[0].Reason}");
        OnPropertyChanged(nameof(HasSaved));
        OnPropertyChanged(nameof(NoSaved));
    }

    /// <summary>Picked: the query goes in the box, ready to change or apply.</summary>
    public void PickSaved(SavedQueryItem item)
    {
        SavedPicked?.Invoke();
        Text = item.Text;   // checked as if typed
        Caret = Text.Length;
        CloseSuggestions();
        _suggestPending = false;
    }

    /// <summary>The view closes the drop-down and puts the caret in the box.</summary>
    public event Action? SavedPicked;

    public void RenameSaved(SavedQueryItem item)
    {
        if (Store.NameProblem(item.NewName, except: item.Name) is { } problem) { item.Problem = problem; return; }
        try
        {
            Store.Rename(item.Name, item.NewName);
            Main.JobDone($"Renamed the saved query \"{item.Name}\" to \"{item.NewName.Trim()}\".");
            // In place: the list stays as it is (and the button just pressed stays put).
            item.Query = item.Query with { Name = item.NewName.Trim() };
            item.Renaming = false;
            item.Problem = null;
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or IOException)
        {
            item.Problem = Plain(e);
        }
    }

    public void DeleteSaved(SavedQueryItem item)
    {
        try
        {
            Store.Delete(item.Name);
            Main.JobDone($"Deleted the saved query \"{item.Name}\".");
            Saved.Remove(item);
            OnPropertyChanged(nameof(HasSaved));
            OnPropertyChanged(nameof(NoSaved));
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or IOException)
        {
            Main.JobDone("Could not delete it: " + Plain(e));
            LoadSaved();
        }
    }

    // ---- Import... and Export... (to share them, or move them to another computer)

    /// <summary>What the last import or export did, shown in the list.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSavedNote))]
    private string? _savedNote;
    public bool HasSavedNote => SavedNote is not null;

    [RelayCommand]
    private async Task ImportSaved()
    {
        SavedNote = null;
        if (Main.PickOpenPath is not { } pick) return;
        var path = await pick("Import saved queries", "json");
        if (path is null) return;
        try
        {
            var r = Store.Import(path);
            SavedNote = (r.Added.Count == 1 ? "Imported 1 query" : $"Imported {r.Added.Count:N0} queries")
                + (r.Skipped.Count == 0 ? "." : $"; {r.Skipped.Count:N0} couldn't be used, e.g. {r.Skipped[0].Reason}");
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or InvalidDataException
                                      or FileNotFoundException or IOException or UnauthorizedAccessException)
        {
            SavedNote = "Couldn't import it: " + Plain(e) + " Nothing was changed.";
        }
        LoadSaved();
    }

    [RelayCommand]
    private async Task ExportSaved()
    {
        SavedNote = null;
        if (Saved.Count == 0 || Main.PickSavePath is not { } pick) return;
        var path = await pick("Export saved queries", "saved-queries.json", "json");
        if (path is null) return;
        try
        {
            Store.Export(path);
            SavedNote = (Saved.Count == 1 ? "Exported 1 query" : $"Exported {Saved.Count:N0} queries") + $" to {Path.GetFileName(path)}.";
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            SavedNote = "Couldn't export them: " + Plain(e);
        }
    }

    // ---- Save...

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SaveHint), nameof(HasSaveHint))]
    private string _saveName = "";
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SaveHint), nameof(HasSaveHint))]
    private string? _saveProblem;

    /// <summary>Under the name box: why it can't be saved, or that it replaces one.</summary>
    public string? SaveHint => SaveProblem
        ?? (Saved.Any(s => string.Equals(s.Name, SaveName.Trim(), StringComparison.OrdinalIgnoreCase))
            ? $"There is already a saved query named \"{SaveName.Trim()}\": Save asks before replacing it." : null);
    public bool HasSaveHint => SaveHint is not null;

    /// <summary>The Save... pop-up opens: what is in the box is what will be saved.</summary>
    public void StartSave()
    {
        LoadSaved();
        _replaceConfirmed = null;
        SaveName = "";
        SaveProblem = Text.Trim().Length == 0 ? "Type a query in the box first (Up recalls the last one)." : null;
    }

    /// <summary>Saves the box's query under the name; false (with the reason shown) when it can't.</summary>
    public bool SaveQuery()
    {
        var text = Text.Trim();
        // Core's check first: a bad name, or one already used (replacing it takes a second Save).
        if (Store.NameProblem(SaveName) is { } problem)
        {
            bool taken = Saved.Any(s => string.Equals(s.Name, SaveName.Trim(), StringComparison.OrdinalIgnoreCase));
            if (!taken) { SaveProblem = problem; return false; }
            if (!string.Equals(_replaceConfirmed, SaveName.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                _replaceConfirmed = SaveName.Trim();
                SaveProblem = problem + " Save again to replace it.";
                return false;
            }
        }
        _replaceConfirmed = null;
        try
        {
            Store.Save(SaveName, text);
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or IOException)
        {
            SaveProblem = Plain(e);
            return false;
        }
        Main.JobDone($"Saved the query as \"{SaveName.Trim()}\".");
        LoadSaved();
        return true;
    }

    /// <summary>The name whose replacing has been asked about: the next Save with it replaces.</summary>
    private string? _replaceConfirmed;

    partial void OnSaveNameChanged(string value) => SaveProblem = null;

    /// <summary>The message alone: ArgumentException adds " (Parameter 'name')" to it.</summary>
    private static string Plain(Exception e) =>
        e is ArgumentException { ParamName: { } p } ? e.Message.Replace($" (Parameter '{p}')", "") : e.Message;
}
