using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Services;
using NetLogEyes.Core;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Geo;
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
    /// <summary>A single address's country (6.7); empty for a prefix or range.</summary>
    public string Country => _owner.Main.CountryOf(Entry.Address);
    public string CountryTip => CountryTable.NameOf(Country);
    public string? Group => Entry.Group is { Length: > 0 } g ? g : null;
    /// <summary>The group as shown: addresses in it masked when masking (Peggy, post-push e401254).</summary>
    public string? GroupShown => Group is { } g ? _owner.Main.Display(g) : null;
    public string LastSeenText => Summary?.LastSeenUtc is { } t ? MainViewModel.Ago(t, DateTime.UtcNow) : Summary is null ? "" : "never";
    public string RequestsText => Summary is { } s ? s.Requests.ToString("N0") : "";
    public string LabelText => Summary?.Label is { } l ? VisitorLabels.Display(l) : "";

    /// <summary>"Alert me" (14.17.3): on unless turned off; kept in the settings, by address.</summary>
    public bool AlertOn
    {
        get => _owner.AlertsOn(Entry.Address);
        set
        {
            if (value == AlertOn) return;
            _owner.SetAlertsOn(Entry.Address, value);
            OnPropertyChanged();
        }
    }

    /// <summary>Mask IP addresses changed.</summary>
    public void MaskChanged()
    {
        OnPropertyChanged(nameof(AddressShown));
        OnPropertyChanged(nameof(NameShown));
        OnPropertyChanged(nameof(GroupShown));
    }
}

/// <summary>
/// One choice in the group picker: the group itself (what is selected)
/// and how it is shown, masked when masking (a group name can hold an
/// address, "203.0.113.0/24 scanners").
/// </summary>
public sealed class GroupChoice : ObservableObject
{
    private readonly MainViewModel _main;

    public GroupChoice(MainViewModel main, string value)
    {
        _main = main;
        Value = value;
    }

    public string Value { get; }
    public string Shown => _main.Display(Value);
    public void MaskChanged() => OnPropertyChanged(nameof(Shown));
    public override string ToString() => Shown;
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
        _groupChoices = new[] { new GroupChoice(main, AllGroups) };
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
    /// <summary>The message as shown: addresses in it masked when masking (Peggy, CHECK 5).</summary>
    public string? MessageShown => Message is null ? null : _main.Display(Message);
    partial void OnMessageChanged(string? value) => OnPropertyChanged(nameof(MessageShown));

    // ------------------------------------------------- groups and sorting

    public const string AllGroups = "All groups";
    [ObservableProperty] private IReadOnlyList<string> _groups = new[] { AllGroups };
    [ObservableProperty] private string _selectedGroup = AllGroups;
    partial void OnSelectedGroupChanged(string value)
    {
        Show();
        OnPropertyChanged(nameof(SelectedGroupChoice));
    }

    /// <summary>The picker's choices: Groups, each shown masked when masking.</summary>
    [ObservableProperty] private IReadOnlyList<GroupChoice> _groupChoices = Array.Empty<GroupChoice>();
    partial void OnGroupsChanged(IReadOnlyList<string> value)
    {
        GroupChoices = value.Select(g => new GroupChoice(_main, g)).ToList();
        OnPropertyChanged(nameof(SelectedGroupChoice));   // the picker lost its selection with the old list
    }

    /// <summary>The picker's selection. A null from the picker (its list was replaced) changes nothing.</summary>
    public GroupChoice? SelectedGroupChoice
    {
        get => GroupChoices.FirstOrDefault(c => c.Value == SelectedGroup);
        set
        {
            if (value is not null && value.Value != SelectedGroup) SelectedGroup = value.Value;
        }
    }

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
        _alertFirst.Clear();   // the user's own order from now on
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
        if (_alertFirst.Count > 0)   // the banner was clicked: its entries first (14.17.2)
        {
            var sorted = rows.ToList();
            rows = sorted.Where(r => _alertFirst.Contains(r.Entry.Address))
                .Concat(sorted.Where(r => !_alertFirst.Contains(r.Entry.Address)));
        }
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
        // A list with problems may be missing entries, and a missing file
        // (moved away, a share not there yet) isn't an emptied list: both
        // keep the settings. A clean save prunes them later.
        if (!_readOnly && load.FileFound) PruneAlertSettings();
        Rebuild();
    }

    /// <summary>
    /// Dismissal marks and Alert me opt-outs follow the list: an address no
    /// longer in it loses them, so the settings don't grow for ever and an
    /// address added again starts fresh (Peggy's round 4 follow-up).
    /// </summary>
    private void PruneAlertSettings()
    {
        var listed = _entries.Select(e => e.Address).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (_settings.IpAlertsDismissed is { } dismissed && dismissed.Keys.Any(a => !listed.Contains(a)))
        {
            var kept = Fold(dismissed.Where(kv => listed.Contains(kv.Key)));
            _settings.IpAlertsDismissed = kept.Count == 0 ? null : kept;
        }
        if (_settings.IpAlerts is { } alerts && alerts.Keys.Any(a => !listed.Contains(a)))
        {
            var kept = Fold(alerts.Where(kv => listed.Contains(kv.Key)));
            _settings.IpAlerts = kept.Count == 0 ? null : kept;
        }
    }

    /// <summary>
    /// A settings map keyed by address, ignoring case. Built with the
    /// indexer, so a hand-edited settings.json with two keys differing only
    /// in case doesn't throw: the last one wins (Peggy, post-push e401254).
    /// </summary>
    private static Dictionary<string, T> Fold<T>(IEnumerable<KeyValuePair<string, T>>? from)
    {
        var map = new Dictionary<string, T>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in from ?? Enumerable.Empty<KeyValuePair<string, T>>()) map[k] = v;
        return map;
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
            PruneAlertSettings();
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
    public async Task RefreshAsync(ScopeInfo info, bool keepPlace = false)
    {
        await Dispatcher.UIThread.InvokeAsync(EnsureLoaded);
        int version = ++_version;
        var entries = _entries.ToList();
        var opened = Fold(_settings.IpLastOpened);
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
                r.IsNew = fresh.Contains(r.Entry.Address) || _alertNew.Contains(r.Entry.Address);
            }
            if (SortBy is not IpSort.Name and not IpSort.Address) Show();
        });
        if (Detail is { } detail) await detail.RefreshAsync(info, keepPlace);
    }

    /// <summary>The columns couldn't be worked out (Core's IpSummaries isn't there yet).</summary>
    [ObservableProperty] private bool _summariesUnavailable;

    public void MaskChanged()
    {
        foreach (var r in _rowByAddress.Values) r.MaskChanged();
        foreach (var g in GroupChoices) g.MaskChanged();
        SetEditTitle();
        OnPropertyChanged(nameof(DraftAddressMasked));
        OnPropertyChanged(nameof(DraftAddressText));
        OnPropertyChanged(nameof(ListErrorShown));
        OnPropertyChanged(nameof(AlertText));
        OnPropertyChanged(nameof(MessageShown));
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
        // Its range's last line for now; the all-time one follows.
        SetSeen(row.Entry.Address, row.Summary?.LastSeenUtc ?? NeverSeen);
        _ = WatermarkAsync(row.Entry);
        row.IsNew = false;
        AlertSeen(row.Entry.Address);
        if (_main.CaptureInfoAsync() is { } info) _ = LoadDetailAsync(Detail, info);
    }

    // "Last opened" (14.11, 14.17.4) is a watermark in log time, not the
    // wall clock: the time of the entry's latest line when it was opened.
    // Lines imported later but stamped earlier than the clock (a day's
    // logs copied over in the evening, say) are still after it.
    // (Peggy's review, CHECK 3.)

    /// <summary>The watermark of an entry that had no lines when it was opened: anything later is new.</summary>
    public static readonly DateTime NeverSeen = DateTime.UnixEpoch;

    private void SetSeen(string address, DateTime lastLine)
    {
        var map = Fold(_settings.IpLastOpened);
        map[address] = lastLine;
        _settings.IpLastOpened = map;
    }

    /// <summary>The entry's latest line over all time, on the sites shown (16.11), becomes its watermark.</summary>
    private async Task WatermarkAsync(IpEntry entry)
    {
        if (_main.SelectedSite is not { } site) return;
        var scope = new QueryScope { SiteId = site.Id, SiteIds = _main.ShownSiteIds, FromUtc = DateTime.MinValue, ToUtc = DateTime.MaxValue };
        try
        {
            var s = await _data.RunAsync(d => Panel.Try(() => d.Analytics.IpSummaries(scope, new[] { entry })));
            var last = s is [var one] ? one.LastSeenUtc ?? NeverSeen : (DateTime?)null;
            if (last is { } t)
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    // Opened again meanwhile with a later line known: keep that.
                    if (_settings.IpLastOpened?.TryGetValue(entry.Address, out var now) != true || now <= t) SetSeen(entry.Address, t);
                });
        }
        catch (Exception e) when (e is InvalidOperationException or Microsoft.Data.Sqlite.SqliteException)
        {
            // The range's last line stays: at worst an older line shows as new.
        }
    }

    /// <summary>The watermark has been worked out (the Shots tool waits for it).</summary>
    public DateTime? SeenUpTo(string address) =>
        _settings.IpLastOpened is { } map && map.TryGetValue(address, out var t) ? t : null;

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
    partial void OnDraftAddressChanged(string value)
    {
        DraftError = Editing ? AddressProblem(value) : null;
        OnPropertyChanged(nameof(DraftAddressText));
    }

    // The address box (David, 2026-12-11): with Mask IP addresses on it
    // shows the masked form until the user clicks into it; while it has the
    // focus it shows, and edits, the real address. DraftAddress always holds
    // the real address, and it is what Save stores.
    private bool _draftAddressFocused;

    /// <summary>The address box's text: masked while Mask is on and the box hasn't the focus.</summary>
    public string DraftAddressText
    {
        get => DraftAddressMasked ? _main.Display(FilterField.Ip, DraftAddress) : DraftAddress;
        set
        {
            // The masked text is for show: written back (as a binding may
            // do), it must never replace the real address.
            if (DraftAddressMasked || value == DraftAddress) return;
            DraftAddress = value;
        }
    }

    /// <summary>The box shows the masked form now.</summary>
    public bool DraftAddressMasked => _main.MaskIps && !_draftAddressFocused;

    /// <summary>The address box got or lost the keyboard focus (from the view).</summary>
    public void DraftAddressFocus(bool focused)
    {
        if (_draftAddressFocused == focused) return;
        _draftAddressFocused = focused;
        OnPropertyChanged(nameof(DraftAddressMasked));
        OnPropertyChanged(nameof(DraftAddressText));
    }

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

    // "Edit 198.51.100.x": masked or not as the setting is now (the form
    // stays in the tree when closed, so it follows Mask too).
    private void SetEditTitle() =>
        EditTitle = _editingAddress is null ? "Add an address" : "Edit " + _main.Display(FilterField.Ip, _editingAddress);

    private void StartEdit(IpEntry? entry, string address)
    {
        EnsureLoaded();
        Message = null;
        _editingAddress = entry?.Address;
        SetEditTitle();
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
        // Read before saving: the save drops settings of addresses no longer listed.
        bool renamedQuiet = _editingAddress is { } renamed && renamed != address && !AlertsOn(renamed);
        DateTime? renamedDismissed = _editingAddress is { } r2 && r2 != address ? DismissedUpTo(r2) : null;
        if (!Save())
        {
            _entries = before;
            DraftError = Message;
            return;
        }
        Editing = false;
        _selectedAddress = address;
        if (i < 0) _ = WatermarkAsync(entry);   // added: what it did so far is known, so not "back" (14.17)
        if (_editingAddress is { } old && old != address && Fold(_settings.IpLastOpened) is var map && map.Remove(old, out var when))
        {
            map[address] = when;
            _settings.IpLastOpened = map;
        }
        // Renamed: its Alert me choice and dismissal mark go with it.
        if (renamedQuiet) SetAlertsOn(address, false);
        if (renamedDismissed is { } mark)
        {
            var marks = Fold(_settings.IpAlertsDismissed);
            marks[address] = mark;
            _settings.IpAlertsDismissed = marks;
        }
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
            SetAlertsOn(row.Entry.Address, true);   // forgets the setting; also leaves the banner
            if (_alerts.RemoveAll(a => string.Equals(a, row.Entry.Address, StringComparison.OrdinalIgnoreCase)) > 0) AlertsChanged();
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

    // ------------------------------------------------ watch alerts (14.17)

    /// <summary>Most names the banner lists before "+N more".</summary>
    public const int AlertNames = 3;

    /// <summary>Entries back since they were last opened, in list order (the banner).</summary>
    private List<string> _alerts = new();
    /// <summary>Shown first in the list after the banner was clicked, until the user sorts.</summary>
    private readonly HashSet<string> _alertFirst = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Marked new after the banner was clicked, until opened.</summary>
    private readonly HashSet<string> _alertNew = new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<string> AlertAddresses => _alerts;
    public bool HasAlerts => _alerts.Count > 0;

    /// <summary>"3 watched addresses are back: A, B, C" (masked like everything else).</summary>
    public string AlertText
    {
        get
        {
            var names = _alerts.Select(a => _rowByAddress.TryGetValue(a, out var r) ? r.NameShown : _main.Display(FilterField.Ip, a)).ToList();
            if (names.Count == 0) return "";
            var head = names.Count == 1 ? "1 watched address is back: " : $"{names.Count} watched addresses are back: ";
            return head + string.Join(", ", names.Take(AlertNames))
                   + (names.Count > AlertNames ? $" +{names.Count - AlertNames} more" : "");
        }
    }

    private void AlertsChanged()
    {
        OnPropertyChanged(nameof(AlertAddresses));
        OnPropertyChanged(nameof(HasAlerts));
        OnPropertyChanged(nameof(AlertText));
    }

    /// <summary>Alerts are on for an entry unless turned off (14.17.3).</summary>
    public bool AlertsOn(string address) =>
        _settings.IpAlerts is not { } map || !map.TryGetValue(address, out var on) || on;

    public void SetAlertsOn(string address, bool on)
    {
        var map = Fold(_settings.IpAlerts);
        if (on) map.Remove(address); else map[address] = false;
        _settings.IpAlerts = map.Count == 0 ? null : map;
        if (!on && _alerts.RemoveAll(a => string.Equals(a, address, StringComparison.OrdinalIgnoreCase)) > 0) AlertsChanged();
    }

    /// <summary>
    /// After an import (and at start-up): the listed entries with alerts on
    /// that have lines after their watermark (the latest line when they
    /// were last opened or added) on the site. They make the banner (14.17.1).
    /// </summary>
    /// <param name="automatic">An automatic import: entries dismissed this
    /// session stay quiet however busy they are, until opened. A click on
    /// Import still names them when they have lines past the dismissal.</param>
    public async Task CheckAlertsAsync(SiteInfo? site, IReadOnlyList<long> shown, bool automatic = false)
    {
        if (site is null) return;
        // The sites shown, the current one among them (16.11).
        var sites = shown.Count > 0 ? shown : new[] { site.Id };
        await Dispatcher.UIThread.InvokeAsync(EnsureLoaded);
        int round = await Dispatcher.UIThread.InvokeAsync(() => _alertRound);
        var opened = Fold(_settings.IpLastOpened);
        // Only entries with a watermark (opened, or added here): one never
        // opened has nothing it could be "back" from.
        // A dismissed alert stays quiet until there are lines after the dismissal's.
        var dismissed = _settings.IpAlertsDismissed ?? new();
        var watch = _entries.Where(e => AlertsOn(e.Address) && opened.ContainsKey(e.Address))
            .Select(e => (Entry: e, Since: dismissed.TryGetValue(e.Address, out var d) && d > opened[e.Address] ? d : opened[e.Address]))
            .ToList();
        if (watch.Count == 0) { await Dispatcher.UIThread.InvokeAsync(() => { _alerts = new(); AlertsChanged(); }); return; }
        // Who is back, and the latest line this check saw for each: that is
        // what a Dismiss marks as seen, not whatever came in after the
        // banner showed (Peggy's round 4 follow-up).
        var (back, seenUpTo) = await _data.RunAsync(d =>
        {
            var b = watch.Where(x => Panel.TryValue(() => d.Analytics.IpActiveSince(sites, x.Entry, x.Since)) == true)
                .Select(x => x.Entry).ToList();
            var scope = new QueryScope { SiteId = site.Id, SiteIds = sites, FromUtc = DateTime.MinValue, ToUtc = DateTime.MaxValue };
            var seen = b.Count == 0 ? null : Panel.Try(() => d.Analytics.IpSummaries(scope, b));
            return (b.Select(e => e.Address).ToList(),
                    (seen ?? new List<IpSummary>()).Where(s => s.LastSeenUtc is not null)
                        .ToDictionary(s => s.Address, s => s.LastSeenUtc!.Value, StringComparer.OrdinalIgnoreCase));
        });
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            // Opened, or turned off, while this ran: stays quiet.
            bool OpenedMeanwhile(string a) => _settings.IpLastOpened is { } now && now.TryGetValue(a, out var t)
                                              && (!opened.TryGetValue(a, out var was) || t != was);
            // Dismissed while this ran: stays quiet.
            bool DismissedMeanwhile(string a) => automatic && _quietThisSession.Contains(a)
                                                 || _dismissedRound.TryGetValue(a, out var r) && r > round;
            _alerts = back.Where(a => AlertsOn(a) && _rowByAddress.ContainsKey(a) && !OpenedMeanwhile(a) && !DismissedMeanwhile(a)).ToList();
            _alertSeenUpTo = seenUpTo;
            AlertsChanged();
        });
    }

    /// <summary>The banner was clicked: IP Addresses, those entries first and marked new (14.17.2).</summary>
    [RelayCommand]
    private void OpenAlerts()
    {
        var list = _alerts.ToList();
        _alertFirst.Clear();
        foreach (var a in list) { _alertFirst.Add(a); _alertNew.Add(a); }
        foreach (var a in list) if (_rowByAddress.TryGetValue(a, out var r)) r.IsNew = true;
        _alerts = new();
        AlertsChanged();
        // No dismissal mark here: those not opened yet are still "back"
        // and show again with the next import (14.17.2).
        SelectedGroup = AllGroups;
        _main.ShowIpAddressesCommand.Execute(null);
        Show();
    }

    [RelayCommand]
    private void DismissAlerts()
    {
        var list = _alerts.ToList();
        _alerts = new();
        AlertsChanged();
        foreach (var a in list) _quietThisSession.Add(a);   // automatic imports leave them be
        MarkDismissed(list);
    }

    /// <summary>
    /// Dismissed: the latest line the alert itself saw becomes each entry's
    /// "dismissed up to" mark, so a busy address doesn't bring the banner
    /// back with every automatic import, and lines that came in after the
    /// banner showed are not swallowed (Peggy's round 4, CHECK 2).
    /// </summary>
    private void MarkDismissed(IReadOnlyList<string> addresses)
    {
        if (addresses.Count == 0) return;
        _alertRound++;   // a check already running stays quiet for these
        var map = Fold(_settings.IpAlertsDismissed);
        foreach (var a in addresses)
        {
            _dismissedRound[a] = _alertRound;
            if (_alertSeenUpTo.TryGetValue(a, out var last) && (!map.TryGetValue(a, out var was) || was < last)) map[a] = last;
        }
        _settings.IpAlertsDismissed = map;
    }

    private int _alertRound;
    private Dictionary<string, DateTime> _alertSeenUpTo = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _quietThisSession = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _dismissedRound = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The "dismissed up to" mark has been worked out (the Shots tool waits for it).</summary>
    public DateTime? DismissedUpTo(string address) =>
        _settings.IpAlertsDismissed is { } map && map.TryGetValue(address, out var t) ? t : null;

    /// <summary>Opening an entry quiets its alert (14.17.4).</summary>
    private void AlertSeen(string address)
    {
        _alertNew.Remove(address);
        _quietThisSession.Remove(address);   // opened: "back since you last opened it" again
        if (_alerts.RemoveAll(a => string.Equals(a, address, StringComparison.OrdinalIgnoreCase)) > 0) AlertsChanged();
    }
}
