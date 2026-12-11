using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Services;
using NetLogEyes.Core;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>How the IP Addresses list is sorted (14.9).</summary>
public enum IpSort { Name, Address, LastSeen, Requests, Label }

/// <summary>One row of the IP Addresses list. Shown text goes through Display (14.16).</summary>
public sealed partial class IpEntryRow : ObservableObject
{
    private readonly IpAddressesViewModel _owner;

    public IpEntryRow(IpAddressesViewModel owner, IpEntry entry)
    {
        _owner = owner;
        Entry = entry;
    }

    public IpEntry Entry { get; }
    [ObservableProperty] private IpSummary? _summary;
    /// <summary>Activity since the user last opened it (14.11).</summary>
    [ObservableProperty] private bool _isNew;
    /// <summary>Ticked for Compare (14.15).</summary>
    [ObservableProperty] private bool _isChecked;
    partial void OnIsCheckedChanged(bool value) => _owner.ChecksChanged();
    partial void OnSummaryChanged(IpSummary? value)
    {
        OnPropertyChanged(nameof(LastSeenText));
        OnPropertyChanged(nameof(RequestsText));
        OnPropertyChanged(nameof(LabelText));
    }

    public string AddressShown => _owner.Main.Display(FilterField.Ip, Entry.Address);
    public string NameShown => Entry.Name is { Length: > 0 } n ? _owner.Main.Display(n) : AddressShown;
    public bool HasName => Entry.Name is { Length: > 0 };
    public string? Group => Entry.Group is { Length: > 0 } g ? g : null;
    public string LastSeenText => Summary?.LastSeenUtc is { } t ? MainViewModel.Ago(t, DateTime.UtcNow) : Summary is null ? "" : "never";
    public string RequestsText => Summary is { } s ? s.Requests.ToString("N0") : "";
    public string LabelText => Summary?.Label is { } l ? VisitorLabels.Display(l) : "";

    /// <summary>Mask IP addresses changed.</summary>
    public void MaskChanged()
    {
        OnPropertyChanged(nameof(AddressShown));
        OnPropertyChanged(nameof(NameShown));
    }
}

/// <summary>
/// The IP Addresses screen (REQUIREMENTS 14): the list of addresses of
/// interest on the left, the selected entry on the right.
/// </summary>
public sealed partial class IpAddressesViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    private readonly DataService _data;
    private readonly AppSettings _settings;
    private int _version;

    public IpAddressesViewModel(MainViewModel main, DataService data, AppSettings settings)
    {
        _main = main;
        _data = data;
        _settings = settings;
    }

    public MainViewModel Main => _main;
    public string ListPath => Path.Combine(AppPaths.ConfigFolder, IpList.FileName);

    private List<IpEntry> _entries = new();
    private bool _loaded;
    /// <summary>True while the list file mustn't be saved over (it couldn't be read whole, or Core can't).</summary>
    private bool _readOnly;

    public ObservableCollection<IpEntryRow> Rows { get; } = new();
    public bool IsEmpty => Rows.Count == 0;
    [ObservableProperty] private string _emptyText = "No addresses yet. Add one, or right-click any address in the app and choose Add to IP Addresses.";
    /// <summary>The list file's problem (it couldn't be read whole, or isn't available yet).</summary>
    [ObservableProperty] private string? _listError;
    public string? ListErrorShown => ListError is null ? null : _main.Display(ListError);
    partial void OnListErrorChanged(string? value) => OnPropertyChanged(nameof(ListErrorShown));
    [ObservableProperty] private string? _message;

    // ------------------------------------------------- groups and sorting

    public const string AllGroups = "All groups";
    [ObservableProperty] private IReadOnlyList<string> _groups = new[] { AllGroups };
    [ObservableProperty] private string _selectedGroup = AllGroups;
    partial void OnSelectedGroupChanged(string value) => Show();

    [ObservableProperty] private IpSort _sortBy = IpSort.Name;
    [ObservableProperty] private bool _sortDescending;
    public string NameGlyph => Glyph(IpSort.Name);
    public string LastSeenGlyph => Glyph(IpSort.LastSeen);
    public string RequestsGlyph => Glyph(IpSort.Requests);
    public string LabelGlyph => Glyph(IpSort.Label);
    private string Glyph(IpSort s) => SortBy == s ? (SortDescending ? " ▼" : " ▲") : "";

    [RelayCommand]
    private void SortOn(IpSort by)
    {
        // A new column starts in its natural order: newest, busiest first.
        if (SortBy == by) SortDescending = !SortDescending;
        else { SortBy = by; SortDescending = by is IpSort.LastSeen or IpSort.Requests; }
        foreach (var n in new[] { nameof(NameGlyph), nameof(LastSeenGlyph), nameof(RequestsGlyph), nameof(LabelGlyph) })
            OnPropertyChanged(n);
        Show();
    }

    private Dictionary<string, IpEntryRow> _rowByAddress = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The rows for the chosen group, in the chosen order.</summary>
    private void Show()
    {
        var keep = Selected?.Entry.Address;
        IEnumerable<IpEntryRow> rows = _rowByAddress.Values;
        if (SelectedGroup != AllGroups) rows = rows.Where(r => string.Equals(r.Group, SelectedGroup, StringComparison.OrdinalIgnoreCase));
        rows = SortBy switch
        {
            IpSort.LastSeen => Order(rows, r => r.Summary?.LastSeenUtc ?? DateTime.MinValue),
            IpSort.Requests => Order(rows, r => r.Summary?.Requests ?? -1),
            IpSort.Label => Order(rows, r => r.LabelText),
            IpSort.Address => Order(rows, r => r.Entry.Address),
            _ => Order(rows, r => r.NameShown.ToLowerInvariant()),
        };
        Rows.Clear();
        foreach (var r in rows) Rows.Add(r);
        OnPropertyChanged(nameof(IsEmpty));
        if (keep is not null && Selected is null) Selected = Rows.FirstOrDefault(r => r.Entry.Address == keep);
    }

    private IEnumerable<IpEntryRow> Order<T>(IEnumerable<IpEntryRow> rows, Func<IpEntryRow, T> key) =>
        SortDescending ? rows.OrderByDescending(key).ThenBy(r => r.NameShown) : rows.OrderBy(key).ThenBy(r => r.NameShown);

    // ------------------------------------------------------- the list file

    /// <summary>Reads the list file once (the screen is opened, or an address is added from a menu).</summary>
    private void EnsureLoaded()
    {
        if (_loaded) return;
        _loaded = true;
        var load = IpList.Load(ListPath);
        _entries = load.Entries.ToList();
        _readOnly = load.ReadOnlyBecauseOfProblems || load.Error is not null;
        ListError = load.Error is not null
            ? $"{load.Error.TrimEnd('.')}. Fix {IpList.FileName}, then restart. Saving the list is paused until then."
            : load.Skipped.Count > 0
                ? (load.Skipped.Count == 1 ? "1 entry was skipped: " : $"{load.Skipped.Count} entries were skipped: ")
                  + string.Join("; ", load.Skipped.Select(s => s.TrimEnd('.'))) + ". "
                  + (_readOnly ? $"Fix {IpList.FileName}, then restart. Saving the list is paused until then." : "")
                : null;
        Rebuild();
    }

    /// <summary>Reads the list file again (the Shots tool, after changing it on disk).</summary>
    public void Reload()
    {
        _loaded = false;
        ListError = null;
        Message = null;
        EnsureLoaded();
    }

    /// <summary>The rows follow the entries (summaries are kept by address).</summary>
    private void Rebuild()
    {
        var old = _rowByAddress;
        _rowByAddress = new(StringComparer.OrdinalIgnoreCase);
        foreach (var e in _entries)
        {
            var row = new IpEntryRow(this, e);
            if (old.TryGetValue(e.Address, out var was)) { row.Summary = was.Summary; row.IsNew = was.IsNew; }
            _rowByAddress[e.Address] = row;
        }
        Groups = new[] { AllGroups }.Concat(_entries.Select(e => e.Group).Where(g => !string.IsNullOrWhiteSpace(g))
            .Select(g => g!).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(g => g, StringComparer.OrdinalIgnoreCase)).ToList();
        if (!Groups.Contains(SelectedGroup)) SelectedGroup = AllGroups;
        Selected = null;   // re-picked below from its address
        var keepAddress = _selectedAddress;
        Show();
        if (keepAddress is not null && _rowByAddress.TryGetValue(keepAddress, out var again)) Selected = again;
        ChecksChanged();
    }

    private bool Save()
    {
        if (_readOnly)
        {
            Message = ListError ?? "Saving the list is paused.";
            return false;
        }
        try
        {
            IpList.Save(ListPath, _entries);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Message = "Couldn't save the list: " + e.Message;
            return false;
        }
    }

    // ---------------------------------------------------- refresh (14.9)

    /// <summary>The screen is shown or the range changed: the list's columns and New markers.</summary>
    public async Task RefreshAsync(ScopeInfo info)
    {
        await Dispatcher.UIThread.InvokeAsync(EnsureLoaded);
        int version = ++_version;
        var entries = _entries.ToList();
        var opened = new Dictionary<string, DateTime>(_settings.IpLastOpened ?? new(), StringComparer.OrdinalIgnoreCase);
        var summaries = await _data.RunAsync(d => entries.Count == 0 ? Array.Empty<IpSummary>()
            : Panel.Try(() => d.Analytics.IpSummaries(info.Scope, entries)));
        // New (14.11): seen (over all time) after it was last opened. Never opened = not new.
        var fresh = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in summaries ?? Array.Empty<IpSummary>())
            if (s.LastSeenUtc is { } seen && opened.TryGetValue(s.Address, out var since) && seen > since)
                fresh.Add(s.Address);
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (version != _version) return;
            SummariesUnavailable = summaries is null && entries.Count > 0;
            foreach (var r in _rowByAddress.Values)
            {
                int i = entries.FindIndex(e => string.Equals(e.Address, r.Entry.Address, StringComparison.OrdinalIgnoreCase));
                r.Summary = summaries is not null && i >= 0 && i < summaries.Count ? summaries[i] : null;
                r.IsNew = fresh.Contains(r.Entry.Address);
            }
            if (SortBy is not IpSort.Name and not IpSort.Address) Show();
        });
        if (Detail is { } detail) await detail.RefreshAsync(info);
    }

    /// <summary>The columns couldn't be worked out (Core's IpSummaries isn't there yet).</summary>
    [ObservableProperty] private bool _summariesUnavailable;

    public void MaskChanged()
    {
        foreach (var r in _rowByAddress.Values) r.MaskChanged();
        OnPropertyChanged(nameof(ListErrorShown));
        Detail?.MaskChanged();
        CompareLeft?.MaskChanged();
        CompareRight?.MaskChanged();
    }

    // --------------------------------------------------------- selection

    private string? _selectedAddress;
    [ObservableProperty] private IpEntryRow? _selected;
    [ObservableProperty] private IpEntryDetailViewModel? _detail;
    public bool HasDetail => Detail is not null;
    public bool ShowDetailPane => Detail is not null && !Comparing;
    partial void OnComparingChanged(bool value) => OnPropertyChanged(nameof(ShowDetailPane));
    partial void OnDetailChanged(IpEntryDetailViewModel? value)
    {
        OnPropertyChanged(nameof(HasDetail));
        OnPropertyChanged(nameof(ShowDetailPane));
    }

    partial void OnSelectedChanged(IpEntryRow? value)
    {
        if (value is null) return;   // a list rebuild; the address is kept in _selectedAddress
        if (string.Equals(_selectedAddress, value.Entry.Address, StringComparison.OrdinalIgnoreCase) && Detail is not null)
        {
            Detail.Entry = value.Entry;
            return;
        }
        Comparing = false;
        _selectedAddress = value.Entry.Address;
        Open(value);
    }

    /// <summary>Opening an entry: its overview and lines, and "last opened" moves on (14.11).</summary>
    private void Open(IpEntryRow row)
    {
        Message = null;
        Detail = new IpEntryDetailViewModel(this, _main, _data, row.Entry, withRawLog: true);
        var map = new Dictionary<string, DateTime>(_settings.IpLastOpened ?? new(), StringComparer.OrdinalIgnoreCase)
        {
            // Everything seen so far counts as seen, even lines stamped ahead of this clock.
            [row.Entry.Address] = row.Summary?.LastSeenUtc is { } last && last > DateTime.UtcNow ? last : DateTime.UtcNow,
        };
        _settings.IpLastOpened = map;
        row.IsNew = false;
        if (_main.CaptureInfoAsync() is { } info) _ = LoadDetailAsync(Detail, info);
    }

    private static async Task LoadDetailAsync(IpEntryDetailViewModel detail, Task<ScopeInfo?> info)
    {
        if (await info is { } i) await detail.RefreshAsync(i);
    }

    /// <summary>The address is an entry of its own.</summary>
    public bool IsListed(string address) => _rowByAddress.ContainsKey(address.Trim());

    /// <summary>The same, reading the list first if need be (for right-click menus elsewhere).</summary>
    public bool IsListedNow(string address)
    {
        EnsureLoaded();
        return IsListed(address);
    }

    /// <summary>Opens the entry for an address, from a members list or a menu.</summary>
    public void Select(string address)
    {
        SelectedGroup = AllGroups;
        if (_rowByAddress.TryGetValue(address, out var row)) Selected = row;
    }

    // ------------------------------------------------------------ editing

    [ObservableProperty] private bool _editing;
    /// <summary>The address being edited; null when adding.</summary>
    private string? _editingAddress;
    [ObservableProperty] private string _editTitle = "";
    [ObservableProperty] private string _draftAddress = "";
    [ObservableProperty] private string _draftName = "";
    [ObservableProperty] private string _draftGroup = "";
    [ObservableProperty] private string _draftNotes = "";
    [ObservableProperty] private string? _draftError;
    partial void OnDraftAddressChanged(string value) => DraftError = Editing ? AddressProblem(value) : null;

    private string? AddressProblem(string address)
    {
        return IpList.Problem(address.Trim(), _entries, _editingAddress);
    }

    [RelayCommand]
    private void Add() => StartEdit(null, "");

    /// <summary>"Add to IP Addresses" from any address's right-click menu (14.5).</summary>
    public void AddFromMenu(string ip)
    {
        EnsureLoaded();
        _main.ShowIpAddressesCommand.Execute(null);
        if (_rowByAddress.TryGetValue(ip.Trim(), out var listed))
        {
            Select(listed.Entry.Address);
            Message = $"{_main.Display(FilterField.Ip, ip)} is already in the list.";
            return;
        }
        StartEdit(null, ip);
    }

    [RelayCommand]
    private void Edit()
    {
        if (Selected is { } row) StartEdit(row.Entry, row.Entry.Address);
    }

    private void StartEdit(IpEntry? entry, string address)
    {
        EnsureLoaded();
        Message = null;
        _editingAddress = entry?.Address;
        EditTitle = entry is null ? "Add an address" : "Edit " + _main.Display(FilterField.Ip, entry.Address);
        Editing = true;
        DraftAddress = address;
        DraftName = entry?.Name ?? "";
        DraftGroup = entry?.Group ?? (SelectedGroup != AllGroups ? SelectedGroup : "");
        DraftNotes = entry?.Notes ?? "";
        DraftError = address.Length == 0 ? null : AddressProblem(address);
    }

    [RelayCommand] private void CancelEdit() => Editing = false;

    [RelayCommand]
    private void SaveEdit()
    {
        var address = DraftAddress.Trim();
        if (address.Length == 0) { DraftError = "Type an address, a prefix like 198.51.100. or a range like 198.51.100.0/24."; return; }
        if (AddressProblem(address) is { } problem) { DraftError = problem; return; }
        static string? Clean(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
        var before = _entries.ToList();
        int i = _editingAddress is null ? -1 : _entries.FindIndex(e => e.Address == _editingAddress);
        var entry = new IpEntry(address)
        {
            Name = Clean(DraftName), Group = Clean(DraftGroup), Notes = Clean(DraftNotes),
            AddedUtc = i >= 0 ? _entries[i].AddedUtc : DateTime.UtcNow,
        };
        if (i >= 0) _entries[i] = entry; else _entries.Add(entry);
        if (!Save())
        {
            _entries = before;
            DraftError = Message;
            return;
        }
        Editing = false;
        _selectedAddress = address;
        if (_editingAddress is { } old && old != address && _settings.IpLastOpened is { } map && map.Remove(old, out var when))
            _settings.IpLastOpened = new Dictionary<string, DateTime>(map) { [address] = when };
        Rebuild();
        Select(address);
        Message = i >= 0 ? "Saved." : $"Added {_main.Display(FilterField.Ip, address)}.";
        _main.Refresh();
    }

    [RelayCommand]
    private void Delete()
    {
        if (Selected is not { } row) return;
        var shown = row.HasName ? $"\"{row.NameShown}\" ({row.AddressShown})" : row.AddressShown;
        _main.Ask($"Delete {shown} from IP Addresses? Its log lines aren't touched.", "Delete", () =>
        {
            var before = _entries.ToList();
            _entries.RemoveAll(e => e.Address == row.Entry.Address);
            if (!Save()) { _entries = before; return; }
            _selectedAddress = null;
            Selected = null;
            Detail = null;
            Rebuild();
            Message = $"Deleted {shown}.";
        });
    }

    // --------------------------------------------------- import and export

    [RelayCommand]
    private async Task Import()
    {
        Message = null;
        EnsureLoaded();
        if (_main.PickOpenPath is not { } pick) return;
        var path = await pick("Import an IP Addresses list", "json");
        if (path is null) return;
        try
        {
            var r = IpList.Import(ListPath, path);
            _entries = r.Entries.ToList();
            Rebuild();
            Message = $"Imported {r.Added:N0} new " + (r.Added == 1 ? "address" : "addresses")
                + (r.AlreadyListed > 0 ? $"; {r.AlreadyListed:N0} already listed were left as they are." : ".")
                + (r.BackupPath is { } b ? $" The list was backed up to {Path.GetFileName(b)} first." : "");
            _main.Refresh();
        }
        catch (InvalidOperationException e)
        {
            Message = e.Message;   // the current list has problems: Core explains
        }
        catch (Exception e) when (e is InvalidDataException or FileNotFoundException or IOException or UnauthorizedAccessException)
        {
            Message = "Couldn't import it: " + e.Message + " Nothing was changed.";
        }
    }

    [RelayCommand]
    private async Task Export()
    {
        Message = null;
        if (_main.PickSavePath is not { } pick) return;
        var path = await pick("Export the IP Addresses list", IpList.FileName, "json");
        if (path is null) return;
        try
        {
            IpList.Export(ListPath, path);
            Message = $"Exported the list to {Path.GetFileName(path)}.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Message = "Couldn't export it: " + e.Message;
        }
    }

    // ------------------------------------------------------ compare (14.15)

    public IReadOnlyList<IpEntryRow> Checked => _rowByAddress.Values.Where(r => r.IsChecked).ToList();
    public bool CanCompare => Checked.Count == 2;
    public string CompareText => Checked.Count switch
    {
        0 => "Tick two entries to compare them",
        1 => "Tick one more to compare",
        2 => "Compare",
        _ => "Tick only two to compare",
    };
    public void ChecksChanged()
    {
        OnPropertyChanged(nameof(CanCompare));
        OnPropertyChanged(nameof(CompareText));
    }

    [ObservableProperty] private bool _comparing;
    [ObservableProperty] private IpEntryDetailViewModel? _compareLeft;
    [ObservableProperty] private IpEntryDetailViewModel? _compareRight;

    [RelayCommand]
    private async Task Compare()
    {
        if (Checked is not [var a, var b]) return;
        CompareLeft = new IpEntryDetailViewModel(this, _main, _data, a.Entry, withRawLog: false);
        CompareRight = new IpEntryDetailViewModel(this, _main, _data, b.Entry, withRawLog: false);
        Comparing = true;
        Message = null;
        if (_main.CaptureInfoAsync() is { } capture && await capture is { } info)
            await Task.WhenAll(CompareLeft.RefreshAsync(info), CompareRight.RefreshAsync(info));
    }

    [RelayCommand] private void CloseCompare() => Comparing = false;
}
