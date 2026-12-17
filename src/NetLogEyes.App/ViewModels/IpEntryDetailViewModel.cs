using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Services;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Geo;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>One address inside a prefix or range entry (14.12), with Open and Add.</summary>
public sealed class IpMemberItem
{
    public IpMemberItem(IpMember m, string shown, string country, string first, string last, bool listed, IRelayCommand open, IRelayCommand add)
    {
        Member = m;
        Shown = shown;
        Country = country;
        FirstSeen = first;
        LastSeen = last;
        IsListed = listed;
        OpenCommand = open;
        AddCommand = add;
    }

    public IpMember Member { get; }
    public string Shown { get; }
    /// <summary>The address's country (6.7), and its name for the tooltip.</summary>
    public string Country { get; }
    public string CountryTip => CountryTable.NameOf(Country);
    public string FirstSeen { get; }
    public string LastSeen { get; }
    public string Requests => Member.Requests.ToString("N0");
    public string Label => VisitorLabels.Display(Member.Label);
    /// <summary>Already an entry of its own: Open goes to it; else Add makes one.</summary>
    public bool IsListed { get; }
    public bool CanAdd => !IsListed;
    public IRelayCommand OpenCommand { get; }
    public IRelayCommand AddCommand { get; }
}

/// <summary>
/// One entry close up (14.12-14.14): its header, an overview made of the
/// existing panels on <see cref="IpList.ScopeFor"/>, the addresses inside
/// a prefix or range, and its raw lines. Compare (14.15) shows two of
/// these side by side, without the lines.
/// </summary>
public sealed partial class IpEntryDetailViewModel : ObservableObject
{
    private readonly IpAddressesViewModel _owner;
    private readonly MainViewModel _main;
    private readonly DataService _data;
    private ScopeInfo? _info;
    private int _version;

    public IpEntryDetailViewModel(IpAddressesViewModel owner, MainViewModel main, DataService data, IpEntry entry, bool withRawLog)
    {
        _owner = owner;
        _main = main;
        _data = data;
        _entry = entry;
        if (withRawLog)
        {
            RawLog = new RawLogViewModel(main, data, main.SettingsStore);
            // A column filter or cell menu makes a session filter: it only
            // shows here with "Apply my filters" on, so that goes on with it.
            RawLog.FilterUsed = () => ApplyFilters = true;
        }
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NameShown), nameof(AddressShown), nameof(HasName), nameof(Group), nameof(GroupShown), nameof(HasGroup),
        nameof(NotesShown), nameof(HasNotes), nameof(IsRange), nameof(CountryText), nameof(HasCountry))]
    private IpEntry _entry;

    /// <summary>"DE (Germany)" for a single address (6.7); empty for a prefix or range.</summary>
    public string CountryText => CountryTable.Label(_main.CountryOf(Entry.Address));
    public bool HasCountry => CountryText.Length > 0;
    public string CountryTip => RawColumns.CountryExplanation;

    public string AddressShown => _main.Display(FilterField.Ip, Entry.Address);
    public string NameShown => Entry.Name is { Length: > 0 } n ? _main.Display(n) : AddressShown;
    public bool HasName => Entry.Name is { Length: > 0 };
    public string? Group => Entry.Group;
    /// <summary>The group as shown: addresses in it masked when masking (Peggy, post-push e401254).</summary>
    public string GroupShown => Entry.Group is { } g ? _main.Display(g) : "";
    public bool HasGroup => Entry.Group is { Length: > 0 };
    public string NotesShown => Entry.Notes is { } n ? _main.Display(n) : "";
    public bool HasNotes => Entry.Notes is { Length: > 0 };
    /// <summary>A prefix or a CIDR range rather than one address.</summary>
    public bool IsRange => Entry.Address.EndsWith('.') || Entry.Address.EndsWith(':') || Entry.Address.Contains('/');

    /// <summary>14.14: off = the date range only; on = the session's filters and visitor group too.</summary>
    [ObservableProperty] private bool _applyFilters;
    partial void OnApplyFiltersChanged(bool value)
    {
        OnPropertyChanged(nameof(ScopeText));
        if (_info is { } i) _ = RefreshAsync(i);
    }
    public string ScopeText => ApplyFilters
        ? "Your filters and the All / People only / Bots only choice apply here too."
        : "Everything this address did in the date range; your filters and the All / People only / Bots only choice are ignored here.";

    /// <summary>Overview or raw lines, on the right.</summary>
    [ObservableProperty] private bool _showLines;
    [RelayCommand] private void ShowOverview() => ShowLines = false;
    [RelayCommand] private void ShowRawLines() => ShowLines = true;

    [ObservableProperty] private string _firstSeen = "";
    [ObservableProperty] private string _lastSeen = "";

    [ObservableProperty] private IReadOnlyList<Kpi> _kpis = Array.Empty<Kpi>();
    [ObservableProperty] private IReadOnlyList<DayCount>? _days;
    [ObservableProperty] private long[]? _hours;
    [ObservableProperty] private bool _hoursUnavailable;

    public RankedPanel TopPages { get; } = new("Pages", "views");
    public RankedPanel Referrers { get; } = new("Referring sites", "visits");
    public RankedPanel Browsers { get; } = new("Browsers", "visits");
    public RankedPanel Systems { get; } = new("Operating systems", "visits");
    public RankedPanel Agents { get; } = new("User agents", "requests");
    public RankedPanel Statuses { get; } = new("Status codes", "requests");
    public RankedPanel Errors { get; } = new("Errors", "requests", emptyText: "No errors in this range.");
    public RankedPanel Labels { get; } = new("Labels", "visitors");
    public RankedPanel Reasons { get; } = new("Why it is labelled a bot", "visitors", emptyText: "No bot reasons: it looks like a person.");

    public IReadOnlyList<RankedPanel> Panels => new[] { TopPages, Referrers, Browsers, Systems, Agents, Statuses, Errors, Labels, Reasons };

    [ObservableProperty] private IReadOnlyList<IpMemberItem> _members = Array.Empty<IpMemberItem>();
    [ObservableProperty] private string _membersText = "";

    public RawLogViewModel? RawLog { get; }
    public bool HasRawLog => RawLog is not null;

    // ---- Narrowing the Raw lines from the overview ----
    // A click on a row of Pages, Referring sites or Status codes narrows this
    // entry's Raw lines to it. Local to the entry: not a session filter, it
    // shows as a chip in the entry and goes with the ✕ (or a second click).

    /// <summary>What the Raw lines are narrowed to; null = everything the entry did.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasNarrow), nameof(NarrowText))]
    private (FilterField Field, string Value)? _narrow;

    public bool HasNarrow => Narrow is not null;
    public string NarrowText => Narrow is { } n
        ? (n.Field switch { FilterField.Page => "Page", FilterField.ReferrerHost => "Referring site", _ => "Status" })
          + ": " + _main.Display(n.Field, n.Value)
        : "";

    [RelayCommand] private void ClearNarrow() => SetNarrow(null);

    private bool IsNarrowedTo(FilterField field, string value) =>
        Narrow is { } n && n.Field == field && string.Equals(n.Value, value, StringComparison.OrdinalIgnoreCase);

    /// <summary>A row's click, for <see cref="RankedPanel.Set"/>: narrows (or, again, stops narrowing).</summary>
    private Func<string, RowFilter>? Narrowing(FilterField field) => RawLog is null ? null : value =>
    {
        bool on = IsNarrowedTo(field, value);
        var choice = new MenuChoice(on ? "Show all of this entry's raw lines" : "Show only these in this entry's raw lines",
            new RelayCommand(() => SetNarrow(on ? null : (field, value))));
        return new RowFilter(new[] { choice }, on, _ => SetNarrow(on ? null : (field, value)));
    };

    private void SetNarrow((FilterField Field, string Value)? to)
    {
        Narrow = to;
        if (to is not null) ShowLines = true;
        ShowPanels();
        if (_info is { } i && RawLog is { } raw)
            _ = raw.RefreshAsync(LinesInfo(i with { Scope = IpList.ScopeFor(Entry, i.Scope, ApplyFilters) }), resetPage: true);
    }

    /// <summary>The Raw lines' scope: the entry's, narrowed.</summary>
    private ScopeInfo LinesInfo(ScopeInfo info)
    {
        if (Narrow is not { } n) return info;
        var s = info.Scope;
        return info with
        {
            Scope = new QueryScope
            {
                SiteId = s.SiteId, SiteIds = s.SiteIds, FromUtc = s.FromUtc, ToUtc = s.ToUtc, Group = s.Group,
                ForRawLog = s.ForRawLog, TimeZone = s.TimeZone,
                Filters = s.Filters.Append(new FilterDefinition { Field = n.Field, Value = n.Value, Action = FilterAction.ShowOnly }).ToList(),
            },
        };
    }

    private IReadOnlyList<Ranked>? _pages, _referrers, _statuses;

    /// <summary>The three clickable panels, with the narrowed row marked.</summary>
    private void ShowPanels()
    {
        TopPages.Set(_pages, null, _main, local: Narrowing(FilterField.Page));
        Referrers.Set(_referrers, null, _main, local: Narrowing(FilterField.ReferrerHost));
        Statuses.Set(_statuses, null, _main, local: Narrowing(FilterField.Status));
    }

    public void MaskChanged()
    {
        OnPropertyChanged(nameof(AddressShown));
        OnPropertyChanged(nameof(NameShown));
        OnPropertyChanged(nameof(NotesShown));
        OnPropertyChanged(nameof(GroupShown));
        RawLog?.MaskChanged();
        if (_info is { } i) _ = RefreshAsync(i);   // panels and members were made with the old setting
    }

    public async Task RefreshAsync(ScopeInfo baseInfo, bool keepPlace = false)
    {
        _info = baseInfo;
        int version = ++_version;
        var entry = Entry;
        bool apply = ApplyFilters;
        var scope = IpList.ScopeFor(entry, baseInfo.Scope, apply);
        _scope = scope;
        var info = baseInfo with { Scope = scope };
        var zone = info.Zone;

        var group = scope.Group;

        Task Load<T>(Func<DataService, T> query, Action<T> show) => LoadAsync(version, query, show);
        var lines = RawLog is { } raw ? raw.RefreshAsync(LinesInfo(info), resetPage: !keepPlace, keepPlace) : Task.CompletedTask;
        await Task.WhenAll(lines,
            Load(d => Panel.Try(() => d.Analytics.IpSummaries(baseInfo.Scope, new[] { entry })), s =>
            {
                var one = s is [var x] ? x : null;
                FirstSeen = one is null ? (s is null ? Panel.NotAvailable : "") : When(one.FirstSeenUtc, zone);
                LastSeen = one is null ? (s is null ? Panel.NotAvailable : "") : When(one.LastSeenUtc, zone);
                if (IsRange && !MembersWanted)
                    MembersText = one is null ? "" : one.Addresses == 1 ? "1 address seen in the date range." : $"{one.Addresses:N0} addresses seen in the date range.";
            }),
            Load(d => Panel.Try(() => d.Analytics.Totals(scope)), t => Kpis = t is null ? Array.Empty<Kpi>() : MainViewModel.MakeKpis(t, group)),
            Load(d => Panel.Try(() => d.Analytics.VisitsPerDay(scope, zone, info.FirstDay, info.LastDay)), r => Days = r),
            Load(d => Panel.Try(() => d.Analytics.VisitsByHour(scope, zone)), r => { Hours = r; HoursUnavailable = r is null; }),
            Load(d => Panel.Try(() => d.Analytics.TopPages(scope, 12)), r => TopPages.Set(_pages = r, null, _main, local: Narrowing(FilterField.Page))),
            Load(d => Panel.Try(() => d.Analytics.ReferrerHosts(scope, 10)), r => Referrers.Set(_referrers = r, null, _main, local: Narrowing(FilterField.ReferrerHost))),
            Load(d => Panel.Try(() => d.Analytics.AgentBreakdown(scope, "browser", 6)), r => Browsers.Set(r, null, _main)),
            Load(d => Panel.Try(() => d.Analytics.AgentBreakdown(scope, "os", 6)), r => Systems.Set(r, null, _main)),
            Load(d => Panel.Try(() => d.RawLog.DistinctValues(scope, RawColumn.Agent)), r => Agents.Set(r?.OrderByDescending(v => v.Count)
                .Take(8).Select(v => new Ranked(v.Value, v.Count)).ToList(), null, _main)),
            Load(d => Panel.Try(() => d.Analytics.StatusBreakdown(scope)), r => Statuses.Set(_statuses = r?.Select(s =>
                new Ranked(s.Status.ToString(), s.Requests)).ToList(), null, _main, local: Narrowing(FilterField.Status))),
            Load(d => Panel.Try(() => d.Analytics.Errors(scope, 10)), r => Errors.Set(r?.Select(e =>
                new Ranked($"{e.Status} {e.Page}", e.Count)).ToList(), null, _main)),
            Load(d => Panel.Try(() => d.Analytics.LabelBreakdown(scope)), r => Labels.Set(r?.Where(l => l.Visitors > 0).Select(l =>
                new Ranked(VisitorLabels.Display(l.Label), l.Visitors)).ToList(), null, _main)),
            Load(d => Panel.Try(() => BotsViewModel.BotReasons(d.Analytics, scope, 8)), r => Reasons.Set(r, null, _main)),
            IsRange && MembersWanted ? LoadMembersAsync(version) : Task.CompletedTask);
    }

    private QueryScope? _scope;

    /// <summary>The addresses in a range are listed on request: up to a second over the whole database.</summary>
    [ObservableProperty] private bool _membersWanted;
    [ObservableProperty] private bool _membersLoading;

    [RelayCommand]
    private Task ListMembers()
    {
        MembersWanted = true;
        return LoadMembersAsync(_version);
    }

    private Task LoadMembersAsync(int version)
    {
        if (_scope is not { } scope || _info is not { } info) return Task.CompletedTask;
        var entry = Entry;
        MembersLoading = true;
        MembersText = "Loading...";
        return LoadAsync(version, d => d.Analytics.IpMembers(scope, entry, 50), r =>
        {
            MembersLoading = false;
            ShowMembers(r, info.Zone);
        });
    }

    private void ShowMembers(IReadOnlyList<IpMember>? members, TimeZoneInfo zone)
    {
        MembersText = members is null ? Panel.NotAvailable
            : members.Count == 0 ? "No addresses in this range were seen."
            : members.Count >= 50 ? "The 50 busiest addresses in this range."
            : members.Count == 1 ? "1 address seen in this range." : $"{members.Count:N0} addresses seen in this range.";
        Members = (members ?? Array.Empty<IpMember>()).Select(m =>
        {
            bool listed = _owner.IsListed(m.Ip);
            return new IpMemberItem(m, _main.Display(FilterField.Ip, m.Ip), _main.CountryOf(m.Ip), When(m.FirstSeenUtc, zone), When(m.LastSeenUtc, zone), listed,
                new RelayCommand(() => _owner.Select(m.Ip), () => listed),
                new RelayCommand(() => _owner.AddFromMenu(m.Ip), () => !listed));
        }).ToList();
    }

    private static string When(DateTime? utc, TimeZoneInfo zone) => utc is { } t
        ? TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(t, DateTimeKind.Utc), zone).ToString("yyyy-MM-dd HH:mm")
        : "never";

    private async Task LoadAsync<T>(int version, Func<DataService, T> query, Action<T> show)
    {
        var (ran, result) = await _data.RunAsync(d => version != _version ? (false, default(T)!) : (true, query(d)));
        if (ran) await Dispatcher.UIThread.InvokeAsync(() => { if (version == _version) show(result); });
    }
}
