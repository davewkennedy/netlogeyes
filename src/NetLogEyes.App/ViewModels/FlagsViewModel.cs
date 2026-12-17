using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Services;
using NetLogEyes.Core;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Geo;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>One of the user's flags, in the list on the Bots screen.</summary>
public sealed class FlagItem : LabelStyled
{
    public FlagItem(VisitorFlag flag, MainViewModel main, IRelayCommand remove)
    {
        Flag = flag;
        Ip = main.ShowIp(flag.Ip);
        Country = main.CountryOf(flag.Ip);
        AgentText = AgentOf(flag, main);
        RemoveCommand = remove;
    }

    public VisitorFlag Flag { get; }
    protected override VisitorLabel StyleLabel => Flag.Label;
    public string Ip { get; }
    /// <summary>The address's country (6.7), and its name for the tooltip.</summary>
    public string Country { get; }
    public string CountryTip => CountryTable.NameOf(Country);
    public string AgentText { get; }
    public IRelayCommand RemoveCommand { get; }

    internal static string AgentOf(VisitorFlag f, MainViewModel main) =>
        f.Agent is null ? "Whole IP: every user agent" : f.Agent.Length == 0 ? "(no user agent)" : main.Display(f.Agent);
}

/// <summary>A flag that an imported file labels differently. The user's own stays unless they choose the other.</summary>
public sealed partial class FlagConflictItem : ObservableObject
{
    public FlagConflictItem(FlagConflict conflict, MainViewModel main)
    {
        Conflict = conflict;
        Ip = main.ShowIp(conflict.Mine.Ip);
        AgentText = FlagItem.AgentOf(conflict.Mine, main);
    }

    public FlagConflict Conflict { get; }
    public string Ip { get; }
    public string AgentText { get; }
    public string MineText => "Keep mine: " + VisitorLabels.Display(Conflict.Mine.Label);
    public string ImportedText => "Use the file's: " + VisitorLabels.Display(Conflict.Imported.Label);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(UseMine))]
    private bool _useImported;

    public bool UseMine { get => !UseImported; set => UseImported = !value; }
}

/// <summary>
/// The labels the user gave visitors (REQUIREMENTS 7.8): one list for every
/// site, kept in one CSV file, with import and export. The file is read
/// again before each change, so an edit made by hand isn't lost.
/// </summary>
public sealed partial class FlagsViewModel : ObservableObject
{
    /// <summary>Rows shown; a longer list is still all in the file.</summary>
    public const int MaxShown = 200;

    private readonly MainViewModel _main;
    private readonly DataService _data;
    private readonly FlagFile _file = new(AppPaths.FlagFile);
    private IReadOnlyList<VisitorFlag> _flags = Array.Empty<VisitorFlag>();
    private FlagImport? _pending;
    private string _pendingName = "";

    public FlagsViewModel(MainViewModel main, DataService data)
    {
        _main = main;
        _data = data;
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEmpty))]
    private IReadOnlyList<FlagItem> _items = Array.Empty<FlagItem>();

    public bool IsEmpty => Items.Count == 0;

    /// <summary>"3 flags, used on every site."</summary>
    [ObservableProperty] private string _countText = "";

    /// <summary>The outcome of the last change, import or export.</summary>
    [ObservableProperty] private string? _message;

    /// <summary>
    /// What went wrong with the file or the database, or null. Shown at the
    /// top of every screen: the Override box is far from the flags list.
    /// </summary>
    [ObservableProperty] private string? _problem;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasConflicts))]
    private IReadOnlyList<FlagConflictItem> _conflicts = Array.Empty<FlagConflictItem>();

    public bool HasConflicts => Conflicts.Count > 0;
    [ObservableProperty] private string _conflictsText = "";

    /// <summary>
    /// At start: the file's flags go into the database. Labels set before
    /// there was a file are added to it first. With no file, it is written
    /// from what the database has, so deleting it by accident loses nothing.
    /// </summary>
    public async Task StartAsync()
    {
        int dropped = 0;
        await RunAsync(d =>
        {
            var flags = _file.Load();
            var old = _file.Exists ? d.Store.OverridesBeforeFlags()
                : d.Store.OverridesBeforeFlags() is { Count: > 0 } before ? before : d.Store.Flags();
            var compared = VisitorFlags.Compare(flags, old);
            dropped = compared.Conflicts.Count;
            var merged = VisitorFlags.Merge(flags, compared, Array.Empty<FlagConflict>());
            if (merged.Count != flags.Count) _file.Save(merged);
            d.Store.SetFlags(merged);
            return merged;
        });
        if (dropped > 0)
            Message = (dropped == 1 ? "1 label" : $"{dropped:N0} labels") + " from an older version disagreed with your flags file; the file's were kept.";
    }

    /// <summary>Saves a change to the list, applies it to every site and recalculates every screen.</summary>
    public async Task<bool> ChangeAsync(Func<IReadOnlyList<VisitorFlag>, IReadOnlyList<VisitorFlag>> change)
    {
        bool ok = await RunAsync(d =>
        {
            // The file first: if it can't be written, nothing changes.
            var flags = change(_file.LoadOr(d.Store));
            _file.Save(flags);
            d.Store.SetFlags(flags);
            return flags;
        });
        // Also when it failed: the override box goes back to what is true.
        await Dispatcher.UIThread.InvokeAsync(_main.Refresh);
        return ok;
    }

    private async Task<bool> RunAsync(Func<DataService, IReadOnlyList<VisitorFlag>> work)
    {
        IReadOnlyList<VisitorFlag>? flags = null;
        string? problem = null;
        try { flags = await _data.RunAsync(work); }
        catch (InvalidDataException e)
        {
            problem = $"Your flags file can't be read, so flags can't be changed until it is fixed. {e.Message} The file: {_file.Path}";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            problem = "Your flags file couldn't be read or saved, so nothing was changed: " + e.Message;
        }
        catch (Microsoft.Data.Sqlite.SqliteException e)
        {
            // The file is written first, so it may hold a change the database doesn't have yet.
            problem = "The database was busy, so your flags aren't applied to the screens yet. They will be at your next flag, or when NetLogEyes next starts. " + e.Message;
        }
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            Problem = problem;
            if (flags is not null) _flags = flags;
            Show();
        });
        return flags is not null;
    }

    private void Show()
    {
        Items = _flags.Take(MaxShown).Select(f => new FlagItem(f, _main, new AsyncRelayCommand(() => RemoveAsync(f)))).ToList();
        CountText = _flags.Count == 0 && Problem is not null ? "Your flags can't be listed right now."
            : _flags.Count == 0 ? "You haven't flagged anyone yet. Use the Override box on a visitor above."
            : (_flags.Count == 1 ? "1 flag" : $"{_flags.Count:N0} flags") + ", used on every site."
              + (_flags.Count > MaxShown ? $" The first {MaxShown} are listed; Export has them all." : "");
    }

    /// <summary>The country file was read (or changed): the list shows the countries.</summary>
    public void CountriesChanged() => Show();

    /// <summary>The mask setting changed: re-show the addresses.</summary>
    public void MaskChanged()
    {
        Show();
        Message = null;   // it can name an address
        if (_pending is null) return;
        // The choices made so far stay made.
        var chosen = Conflicts.Where(c => c.UseImported).Select(c => c.Conflict).ToHashSet();
        Conflicts = _pending.Conflicts.Select(c => new FlagConflictItem(c, _main) { UseImported = chosen.Contains(c) }).ToList();
    }

    private async Task RemoveAsync(VisitorFlag flag)
    {
        Message = null;
        if (await ChangeAsync(l => VisitorFlags.Remove(l, flag)))
            Message = $"Removed the flag on {_main.ShowIp(flag.Ip)}.";
    }

    [RelayCommand]
    private async Task Import()
    {
        Message = null;
        CancelImport();
        if (_main.PickOpenPath is not { } pick) return;
        var path = await pick("Import visitor flags", "csv");
        if (path is null) return;
        FlagImport import;
        try
        {
            import = await _data.RunAsync(d =>
            {
                var theirs = FlagFile.Read(path);
                IReadOnlyList<VisitorFlag> mine;
                try { mine = _file.LoadOr(d.Store); }
                catch (InvalidDataException e) { throw new IOException("your own flags file can't be read. " + e.Message); }
                return VisitorFlags.Compare(mine, theirs);
            });
        }
        catch (Exception e) when (e is InvalidDataException or IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        {
            Message = "Couldn't import it: " + e.Message + " Nothing was changed.";
            return;
        }
        _pendingName = Path.GetFileName(path);
        _pending = import;
        if (import.Conflicts.Count == 0) { await ApplyImport(); return; }
        Conflicts = import.Conflicts.Select(c => new FlagConflictItem(c, _main)).ToList();
        ConflictsText = $"{_pendingName} disagrees with you on {(import.Conflicts.Count == 1 ? "1 flag" : $"{import.Conflicts.Count:N0} flags")}. Yours are kept unless you choose the file's. "
            + $"{import.New.Count:N0} new will be added.";
    }

    [RelayCommand]
    private void UseAllImported() { foreach (var c in Conflicts) c.UseImported = true; }

    [RelayCommand]
    private void CancelImport()
    {
        _pending = null;
        Conflicts = Array.Empty<FlagConflictItem>();
    }

    [RelayCommand]
    private async Task ApplyImport()
    {
        if (_pending is not { } import) return;
        var take = Conflicts.Where(c => c.UseImported).Select(c => c.Conflict).ToList();
        var name = _pendingName;
        CancelImport();
        if (import.New.Count == 0 && take.Count == 0)
        {
            Message = $"Nothing to add: you already have every flag in {name}"
                + (import.Conflicts.Count > 0 ? ", apart from the ones where you kept yours." : ".");
            return;
        }
        if (!await ChangeAsync(mine => VisitorFlags.Merge(mine, import, take))) return;
        Message = $"Imported {name}: {import.New.Count:N0} added, {take.Count:N0} changed to the file's label, "
            + $"{import.Same + import.Conflicts.Count - take.Count:N0} left as they were.";
    }

    [RelayCommand]
    private async Task Export()
    {
        Message = null;
        if (_main.PickSavePath is not { } pick) return;
        var path = await pick("Export visitor flags", "visitor-flags.csv", "csv");
        if (path is null) return;
        try
        {
            int n = await _data.RunAsync(d =>
            {
                var flags = _file.LoadOr(d.Store);
                FlagFile.Write(path, flags);
                return flags.Count;
            });
            Message = $"Exported {(n == 1 ? "1 flag" : $"{n:N0} flags")} to {Path.GetFileName(path)}.";
        }
        catch (Exception e) when (e is InvalidDataException or IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        {
            Message = "Couldn't export it: " + e.Message;
        }
    }
}
