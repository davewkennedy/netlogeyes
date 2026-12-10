using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.Core;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.App.ViewModels;

/// <summary>One part of a filter's description; <see cref="IsDiff"/> = differs from the other side.</summary>
public sealed record DescPart(string Text, bool IsDiff);

/// <summary>A conflict: yours and the imported version side by side (9.11).</summary>
public sealed partial class ImportConflictItem : ObservableObject
{
    public ImportConflictItem(FilterConflict conflict, MainViewModel main)
    {
        Conflict = conflict;
        Name = FilterImportViewModel.Name(conflict.Current, main);
        var diff = conflict.Differences.Select(d => d.ToLowerInvariant()).ToHashSet();
        Yours = FilterImportViewModel.Describe(conflict.Current, diff, main);
        Imported = FilterImportViewModel.Describe(conflict.Imported, diff, main);
        DifferencesText = conflict.Differences.Count == 0 ? "" : "Differs in " + string.Join(", ", conflict.Differences);
    }

    public FilterConflict Conflict { get; }
    public string Name { get; }
    public IReadOnlyList<DescPart> Yours { get; }
    public IReadOnlyList<DescPart> Imported { get; }
    public string DifferencesText { get; }
    /// <summary>Use the imported version (else keep yours).</summary>
    [ObservableProperty] private bool _useImported = true;
}

/// <summary>A filter only in the imported file.</summary>
public sealed partial class ImportNewItem : ObservableObject
{
    public ImportNewItem(FilterDefinition filter, MainViewModel main)
    {
        Filter = filter;
        Name = FilterImportViewModel.Name(filter, main);
        Text = string.Join(", ", FilterImportViewModel.Describe(filter, new HashSet<string>(), main).Select(p => p.Text));
    }

    public FilterDefinition Filter { get; }
    public string Name { get; }
    public string Text { get; }
    [ObservableProperty] private bool _add = true;
}

/// <summary>
/// Saved filters: export, and import with a plan, a summary and Accept all
/// / Reject all / Let me decide (REQUIREMENTS 9.5-9.14). The current file
/// is backed up before an import is written; nothing changes until then.
/// </summary>
public sealed partial class FilterImportViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    private FilterImportPlan? _plan;

    public FilterImportViewModel(MainViewModel main) => _main = main;

    [ObservableProperty] private bool _isOpen;
    [ObservableProperty] private bool _isDeciding;
    [ObservableProperty] private string _title = "";
    [ObservableProperty] private string _summary = "";
    [ObservableProperty] private IReadOnlyList<ImportConflictItem> _conflicts = Array.Empty<ImportConflictItem>();
    [ObservableProperty] private IReadOnlyList<ImportNewItem> _newItems = Array.Empty<ImportNewItem>();
    /// <summary>The last export or import result, or an error, shown under the buttons.</summary>
    [ObservableProperty] private string? _message;

    public bool HasChanges => Conflicts.Count + NewItems.Count > 0;
    partial void OnConflictsChanged(IReadOnlyList<ImportConflictItem> value) => OnPropertyChanged(nameof(HasChanges));
    partial void OnNewItemsChanged(IReadOnlyList<ImportNewItem> value) => OnPropertyChanged(nameof(HasChanges));

    public string BackupText => $"Your current file is backed up to {Path.GetFileName(AppPaths.FilterFile)}.bak before anything is written.";

    private IReadOnlyList<FilterDefinition> Saved => _main.Filters.Where(c => c.IsSaved).Select(c => c.Filter).ToList();

    // ---------------------------------------------------------------- export

    [RelayCommand]
    private async Task ExportAsync()
    {
        if (_main.PickSavePath is not { } pick) return;
        var path = await pick("Export saved filters", "netlogeyes-filters.json", "json");
        if (path is not null) Export(path);
    }

    /// <summary>Copies the saved filters to <paramref name="path"/> (9.5).</summary>
    public bool Export(string path)
    {
        try
        {
            var saved = Saved;
            FilterFile.Save(path, saved);
            Message = $"Exported {saved.Count} saved filter{(saved.Count == 1 ? "" : "s")} to {Path.GetFileName(path)}.";
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Message = "Couldn't export: " + e.Message;
            return false;
        }
    }

    // ---------------------------------------------------------------- import

    [RelayCommand]
    private async Task ImportAsync()
    {
        if (_main.PickOpenPath is not { } pick) return;
        var path = await pick("Import saved filters", "json");
        if (path is not null) Start(path);
    }

    /// <summary>Reads a filter file and shows what importing it would do. Changes nothing (9.6-9.9).</summary>
    public void Start(string path)
    {
        if (_main.FilterFileError is not null)
        {
            Message = "Your own filter file couldn't be read, so an import could lose filters. Fix it first.";
            return;
        }
        var load = FilterFile.Load(path);
        if (load.Error is not null)
        {
            // Core's message is written for start-up ("Starting with no saved
            // filters..."): keep only the part that says what is wrong.
            var why = load.Error;
            int cut = why.IndexOf(" Starting with", StringComparison.Ordinal);
            if (cut > 0) why = why[..cut].TrimEnd('.', ' ') + ".";
            Message = $"Couldn't import {Path.GetFileName(path)}: {why} Nothing was changed.";
            return;
        }
        try
        {
            _plan = FilterImport.Plan(Saved, load.Filters);
        }
        catch (NotImplementedException)
        {
            Message = "Importing filters is " + Panel.NotAvailable.ToLowerInvariant();
            return;
        }
        Title = "Import " + Path.GetFileName(path);
        Conflicts = _plan.Conflicts.Select(c => new ImportConflictItem(c, _main)).ToList();
        NewItems = _plan.New.Select(f => new ImportNewItem(f, _main)).ToList();
        int n = NewItems.Count, c = Conflicts.Count, same = _plan.IdenticalSkipped;
        Summary = $"{n} new filter{(n == 1 ? "" : "s")}, {c} conflict{(c == 1 ? "" : "s")} with yours, "
                  + $"{same} identical (skipped)"
                  + (_plan.Ignored > 0 ? $", {_plan.Ignored} left out (This session filters and repeats)" : "")
                  + (_plan.Invalid.Count > 0 ? $", {_plan.Invalid.Count} that can't be used ({string.Join("; ", _plan.Invalid)})" : "")
                  + ". Filters only in your file stay as they are.";
        IsDeciding = false;
        Message = null;
        IsOpen = true;
    }

    [RelayCommand]
    private void Cancel()
    {
        IsOpen = false;
        _plan = null;
    }

    /// <summary>Nothing from the file is used; nothing is written.</summary>
    [RelayCommand]
    private void RejectAll()
    {
        Cancel();
        Message = "Import rejected. Nothing was changed.";
    }

    [RelayCommand]
    private void AcceptAll()
    {
        foreach (var c in Conflicts) c.UseImported = true;
        foreach (var n in NewItems) n.Add = true;
        Apply();
    }

    [RelayCommand]
    private void Decide() => IsDeciding = true;

    [RelayCommand]
    private void SaveChoices() => Apply();

    /// <summary>Backs up, writes the accepted result as the new file and reloads the chips (9.12-9.14).</summary>
    private void Apply()
    {
        if (_plan is not { } plan) return;
        var conflicts = Conflicts.Where(c => c.UseImported).Select(c => c.Conflict).ToHashSet();
        var added = NewItems.Where(n => n.Add).Select(n => n.Filter).ToHashSet();
        try
        {
            if (conflicts.Count + added.Count == 0) { RejectAll(); return; }
            var result = FilterImport.Apply(plan, conflicts, added);
            var backup = FilterImport.Backup(AppPaths.FilterFile);
            FilterFile.Save(AppPaths.FilterFile, result);
            _main.ReloadSavedFilters();
            Cancel();
            Message = $"Imported: {added.Count} added, {conflicts.Count} replaced."
                      + (backup is null ? "" : $" Your previous file is in {Path.GetFileName(backup)}.");
        }
        catch (NotImplementedException)
        {
            Cancel();
            Message = "Importing filters is " + Panel.NotAvailable.ToLowerInvariant() + " Nothing was changed.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Cancel();
            Message = "Couldn't write the filter file: " + e.Message;
        }
    }

    // ------------------------------------------------------------ wording

    // Values and labels go through MainViewModel.Display: masked when Mask IP addresses is on.
    internal static string Name(FilterDefinition f, MainViewModel main) =>
        $"{FilterDefinition.FieldName(f.Field)} {main.Display(f.Field, f.Value)}"
        + (f.Label is { Length: > 0 } l && l != f.Value ? $" · {main.Display(l)}" : "");

    /// <summary>"Hide, Always On, everywhere, label Office", each part marked if it differs.</summary>
    internal static IReadOnlyList<DescPart> Describe(FilterDefinition f, ISet<string> diff, MainViewModel main) => new List<DescPart>
    {
        new(f.Action == FilterAction.Hide ? "Hide" : "Show only", diff.Contains("action")),
        new(f.Lifetime switch { FilterLifetime.AlwaysOn => "Always On", FilterLifetime.OnDemand => "On Demand", _ => "This session" },
            diff.Contains("lifetime")),
        new(f.Scope == FilterScope.RawLogOnly ? "raw log only" : "everywhere", diff.Contains("scope")),
        new(f.Label is { Length: > 0 } l ? $"label \"{main.Display(l)}\"" : "no label", diff.Contains("label")),
    };
}
