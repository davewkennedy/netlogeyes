using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Services;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Geo;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>Label styling shared by pills and text (Person / Unsure / Likely bot / Known bot).</summary>
public abstract class LabelStyled
{
    protected abstract VisitorLabel StyleLabel { get; }
    public string LabelText => VisitorLabels.Display(StyleLabel);
    public bool IsPerson => StyleLabel == VisitorLabel.Person;
    public bool IsUnsure => StyleLabel == VisitorLabel.Unsure;
    public bool IsLikely => StyleLabel == VisitorLabel.LikelyBot;
    public bool IsKnown => StyleLabel == VisitorLabel.KnownBot;
}

/// <summary>One of the four label tiles at the top of the Bots screen.</summary>
public sealed class LabelTile : LabelStyled
{
    public LabelTile(VisitorLabel label, string share, string counts, string blurb,
        RowFilter menu, IRelayCommand list)
    {
        Label = label;
        Share = share;
        Counts = counts;
        Blurb = blurb;
        Filter = menu;
        ListCommand = list;
    }

    public VisitorLabel Label { get; }
    protected override VisitorLabel StyleLabel => Label;
    public string Share { get; }
    public string Counts { get; }
    public string Blurb { get; }
    public RowFilter Filter { get; }
    /// <summary>Click: list the visitors with this label.</summary>
    public IRelayCommand ListCommand { get; }
}

/// <summary>A row of the top bots table.</summary>
public sealed class BotItem : LabelStyled, IFilterableRow
{
    public BotItem(BotRow row, string lastSeen, RowFilter menu, string shown)
    {
        Row = row;
        LastSeen = lastSeen;
        Filter = menu;
        Name = shown;
    }

    public BotRow Row { get; }
    protected override VisitorLabel StyleLabel => Row.Label;
    /// <summary>The name as shown (MainViewModel.Display: a name made from an odd agent can hold an address).</summary>
    public string Name { get; }
    public string VisitorsText => Row.Visitors.ToString("N0");
    public string RequestsText => Row.Requests.ToString("N0");
    public string LastSeen { get; }
    public RowFilter Filter { get; }
}

/// <summary>A choice in a visitor's override box. Label null = Auto (the classifier's call).</summary>
public sealed record OverrideOption(string Text, VisitorLabel? Label)
{
    public static IReadOnlyList<OverrideOption> All { get; } = new[]
    {
        new OverrideOption("Auto", null),
        new OverrideOption("Person", VisitorLabel.Person),
        new OverrideOption("Unsure", VisitorLabel.Unsure),
        new OverrideOption("Likely bot", VisitorLabel.LikelyBot),
        new OverrideOption("Known bot", VisitorLabel.KnownBot),
    };

    public override string ToString() => Text;
}

/// <summary>A visitor with its label, reason and an override box (REQUIREMENTS 7.2, 7.3).</summary>
public sealed partial class VisitorItem : ObservableObject, IFilterableRow
{
    private readonly BotsViewModel _owner;
    private bool _loading = true;

    public VisitorItem(BotsViewModel owner, VisitorRow row, string ip, string lastSeen, RowFilter menu)
    {
        _owner = owner;
        Row = row;
        Ip = ip;
        LastSeen = lastSeen;
        Filter = menu;
        _override = OverrideOption.All.First(o => o.Label == (row.Overridden ? row.Label : null));
        _wholeIp = row.FlaggedByIp;
        Flag = row.Overridden ? new VisitorFlag(row.Ip, row.FlaggedByIp ? null : row.Agent, row.Label) : null;
        _loading = false;
    }

    public VisitorRow Row { get; }
    /// <summary>The user's flag behind the label, or null. Kept up to date here: a second
    /// change can come before the list is read again.</summary>
    internal VisitorFlag? Flag { get; set; }
    public string Name => Row.Browser is { Length: > 0 } b && b != "Other"
        ? (Row.Os is { Length: > 0 } os && os != "Unknown" ? $"{b} · {os}" : b)
        : Short(_owner.Main.Display(Row.Agent));
    public string Ip { get; }
    /// <summary>The address's country (6.7), and its name for the tooltip.</summary>
    public string Country => _owner.Main.CountryOf(Row.Ip);
    public string CountryTip => CountryTable.NameOf(Country);
    // Agents and reasons are free text: an address in them is masked too (11.8).
    public string AgentToolTip => _owner.Main.Display(Row.Agent);
    public string LabelText => VisitorLabels.Display(Row.Label) + (Row.FlaggedByIp ? " (yours, IP)" : Row.Overridden ? " (yours)" : "");
    public bool IsPerson => Row.Label == VisitorLabel.Person;
    public bool IsUnsure => Row.Label == VisitorLabel.Unsure;
    public bool IsLikely => Row.Label == VisitorLabel.LikelyBot;
    public bool IsKnown => Row.Label == VisitorLabel.KnownBot;
    public string Reason => _owner.Main.Display(Row.Overridden ? (Row.FlaggedByIp ? "You set this label for the whole IP. " : "You set this label. ") + Row.Reason : Row.Reason);
    public string RequestsText => Row.Requests.ToString("N0");
    public string PagesText => Row.Pages.ToString("N0");
    public string LastSeen { get; }
    public RowFilter Filter { get; }
    public IReadOnlyList<OverrideOption> Options => OverrideOption.All;

    [ObservableProperty] private OverrideOption _override;

    partial void OnOverrideChanged(OverrideOption value)
    {
        if (!_loading) _ = _owner.SetOverrideAsync(this, value.Label);
    }

    /// <summary>The label covers the address, whatever its user agent (7.8.2).</summary>
    [ObservableProperty] private bool _wholeIp;

    // With a label set, the tick changes what it covers; with Auto it only
    // says what the next choice will cover.
    partial void OnWholeIpChanged(bool value)
    {
        if (!_loading && Override.Label is { } label) _ = _owner.SetOverrideAsync(this, label);
    }

    private static string Short(string s) => s.Length <= 60 ? s : s[..57] + "...";
}

/// <summary>A choice of which visitors to list.</summary>
public sealed record VisitorListOption(string Text, VisitorLabel? Label)
{
    public override string ToString() => Text;
}

/// <summary>The Bots screen (REQUIREMENTS 7). It always covers everyone, whichever visitors the other screens show.</summary>
public sealed partial class BotsViewModel : ObservableObject
{
    public const int PageSize = 50;

    private readonly MainViewModel _main;
    private readonly DataService _data;
    private int _version;
    private ScopeInfo? _info;
    private int _loaded;

    public BotsViewModel(MainViewModel main, DataService data)
    {
        _main = main;
        _data = data;
        _listFilter = ListOptions[0];
    }

    [ObservableProperty] private IReadOnlyList<LabelTile> _tiles = Array.Empty<LabelTile>();
    [ObservableProperty] private bool _tilesUnavailable;

    [ObservableProperty] private IReadOnlyList<BotItem> _topBots = Array.Empty<BotItem>();
    [ObservableProperty] private bool _topBotsUnavailable;
    public bool TopBotsEmpty => TopBots.Count == 0;
    public string TopBotsEmptyText => TopBotsUnavailable ? Panel.NotAvailable : "No bots in this range.";
    partial void OnTopBotsChanged(IReadOnlyList<BotItem> value) => OnPropertyChanged(nameof(TopBotsEmpty));
    partial void OnTopBotsUnavailableChanged(bool value) => OnPropertyChanged(nameof(TopBotsEmptyText));

    public RankedPanel Reasons { get; } = new("Why visitors were labelled bots", "visitors");

    public IReadOnlyList<VisitorListOption> ListOptions { get; } = new[]
    {
        new VisitorListOption("Bots and unsure", null),
        new VisitorListOption("Everyone", null),
        new VisitorListOption("Known bots", VisitorLabel.KnownBot),
        new VisitorListOption("Likely bots", VisitorLabel.LikelyBot),
        new VisitorListOption("Unsure", VisitorLabel.Unsure),
        new VisitorListOption("People", VisitorLabel.Person),
    };

    [ObservableProperty] private VisitorListOption _listFilter;
    [ObservableProperty] private IReadOnlyList<VisitorItem> _visitors = Array.Empty<VisitorItem>();
    [ObservableProperty] private bool _visitorsUnavailable;
    [ObservableProperty] private bool _canLoadMore;
    [ObservableProperty] private string _visitorsNote = "";
    public bool VisitorsEmpty => Visitors.Count == 0;
    public string VisitorsEmptyText => VisitorsUnavailable ? Panel.NotAvailable : "No visitors like that in this range.";
    partial void OnVisitorsChanged(IReadOnlyList<VisitorItem> value) => OnPropertyChanged(nameof(VisitorsEmpty));
    partial void OnVisitorsUnavailableChanged(bool value) => OnPropertyChanged(nameof(VisitorsEmptyText));
    partial void OnListFilterChanged(VisitorListOption value) { if (_info is { } i) _ = LoadVisitorsAsync(i, append: false); }

    /// <summary>People only or Bots only is on, but this screen still covers everyone; null = All.</summary>
    public string? GroupNote => _main.Group switch
    {
        VisitorGroup.People => "People only is on, but this screen still shows bots: that's what it's for. Other filters apply.",
        VisitorGroup.Bots => "Bots only is on, but this screen still counts people, so you can correct a label. Other filters apply.",
        _ => null,
    };

    // The panel is "why visitors were labelled bots": known and likely bots
    // only, merged, busiest reason first.
    internal static IReadOnlyList<Ranked> BotReasons(Analytics a, QueryScope q, int limit) =>
        a.Reasons(q, VisitorLabel.KnownBot, limit).Concat(a.Reasons(q, VisitorLabel.LikelyBot, limit))
            .GroupBy(r => r.Name).Select(g => new Ranked(g.Key, g.Sum(r => r.Count)))
            .OrderByDescending(r => r.Count).ThenBy(r => r.Name, StringComparer.Ordinal).Take(limit).ToList();

    public async Task RefreshAsync(ScopeInfo info)
    {
        _info = info;
        OnPropertyChanged(nameof(GroupNote));
        int version = ++_version;
        var q = info.Everyone;
        var (labels, bots, reasons) = await _data.RunAsync(d => (
            Panel.Try(() => d.Analytics.LabelBreakdown(q)),
            Panel.Try(() => d.Analytics.TopBots(info.Facet(VisitorGroup.All, FilterField.Browser, FilterField.Label), 12)),
            Panel.Try(() => BotReasons(d.Analytics, q, 12))));

        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (version != _version) return;
            var main = _main;
            TilesUnavailable = labels is null;
            Tiles = MakeTiles(labels ?? Array.Empty<LabelCount>());
            TopBotsUnavailable = bots is null;
            TopBots = (bots ?? Array.Empty<BotRow>()).Select(b => new BotItem(b, When(b.LastSeenUtc, info.Zone),
                TopBotFilter(b), main.Display(b.Name))).ToList();
            Reasons.Set(reasons, null, main);
        });
        await LoadVisitorsAsync(info, append: false, version);
    }

    /// <summary>
    /// What a top-bots row filters on: its label AND its name as a browser
    /// (two chips). A row is a (name, label) group: a named bot's name is its
    /// own "browser" (Googlebot), others are the browser family the agents
    /// claim ("Chrome" likely bots), where Browser alone would show every
    /// Chrome visitor. Known bots get the label too, because a label set by
    /// hand can make any agent a known bot. "No user agent" is browser "None".
    /// </summary>
    private RowFilter TopBotFilter(BotRow b)
    {
        string browser = b.Name == "No user agent" ? "None" : b.Name;
        string label = VisitorLabels.Display(b.Label);
        return _main.RowGroup($"{label.ToLowerInvariant()}s: {_main.Display(b.Name)}",
            (FilterField.Label, label), (FilterField.Browser, browser)).WithSeeLines(_main, b.Label);
    }

    public MainViewModel Main => _main;

    /// <summary>The mask setting changed: re-show the addresses in the list.</summary>
    public void MaskChanged()
    {
        if (_info is { } i) _ = LoadVisitorsAsync(i, append: false);
    }

    private IReadOnlyList<LabelTile> MakeTiles(IReadOnlyList<LabelCount> counts)
    {
        long all = counts.Sum(c => c.Visitors);
        var order = new (VisitorLabel Label, string Blurb)[]
        {
            (VisitorLabel.Person, "browser agent, loads CSS and images"),
            (VisitorLabel.KnownBot, "search engines, link previews, monitors"),
            (VisitorLabel.LikelyBot, "behaviour: probes, no assets, too fast"),
            (VisitorLabel.Unsure, "too little to go on; counted as bots"),
        };
        return order.Select(o =>
        {
            var c = counts.FirstOrDefault(x => x.Label == o.Label);
            long v = c?.Visitors ?? 0, r = c?.Requests ?? 0;
            var option = ListOptions.First(l => l.Label == o.Label);
            return new LabelTile(o.Label,
                all > 0 ? ((double)v / all).ToString("P0") : "-",
                $"{v:N0} visitors · {r:N0} requests",
                o.Blurb,
                _main.Row((FilterField.Label, VisitorLabels.Display(o.Label))),
                new RelayCommand(() => ListFilter = option));
        }).ToList();
    }

    [RelayCommand]
    private Task LoadMore() => _info is { } i ? LoadVisitorsAsync(i, append: true) : Task.CompletedTask;

    // "Bots and unsure" is three labels; the query takes one. Each label is
    // read in its own pages and merged in the query's own order (busiest
    // first, then visitor id), so every page is full and none is skipped.
    private static readonly VisitorLabel[] NotPeople = { VisitorLabel.KnownBot, VisitorLabel.LikelyBot, VisitorLabel.Unsure };
    private readonly Dictionary<VisitorLabel, int> _labelOffsets = new();

    private async Task LoadVisitorsAsync(ScopeInfo info, bool append, int? version = null)
    {
        int v = version ?? _version;
        var q = info.Facet(FilterField.Ip, VisitorGroup.All); // the list stays clickable after a click
        var option = ListFilter;
        bool botsOnly = option == ListOptions[0];
        int offset = append ? _loaded : 0;
        var offsets = append ? new Dictionary<VisitorLabel, int>(_labelOffsets) : NotPeople.ToDictionary(l => l, _ => 0);
        var (rows, more) = await _data.RunAsync(d =>
        {
            if (!botsOnly)
            {
                var one = Panel.Try(() => d.Analytics.Visitors(q, option.Label, offset, PageSize));
                return (one, one is { Count: PageSize });
            }
            var parts = new Dictionary<VisitorLabel, IReadOnlyList<VisitorRow>>();
            foreach (var l in NotPeople)
            {
                var part = Panel.Try(() => d.Analytics.Visitors(q, l, offsets[l], PageSize));
                if (part is null) return ((IReadOnlyList<VisitorRow>?)null, false);
                parts[l] = part;
            }
            var page = parts.Values.SelectMany(p => p)
                .OrderByDescending(r => r.Requests).ThenBy(r => r.VisitorId).Take(PageSize).ToList();
            foreach (var r in page) offsets[r.Label] = offsets[r.Label] + 1;
            // More if a label filled its page, or rows were left over.
            bool left = parts.Values.Any(p => p.Count == PageSize) || parts.Values.Sum(p => p.Count) > page.Count;
            return ((IReadOnlyList<VisitorRow>?)page, left);
        });
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (v != _version) return;
            VisitorsUnavailable = rows is null;
            _loaded = offset + (rows?.Count ?? 0);
            foreach (var (l, n) in offsets) _labelOffsets[l] = n;
            var items = (rows ?? Array.Empty<VisitorRow>())
                .Select(r => new VisitorItem(this, r, _main.ShowIp(r.Ip), When(r.LastUtc, info.Zone),
                    _main.Row((FilterField.Ip, r.Ip), (FilterField.Agent, r.Agent), (FilterField.Country, _main.CountryOf(r.Ip)))
                        .WithSeeLines(_main, r.Label)))
                .ToList();
            Visitors = append ? Visitors.Concat(items).ToList() : items;
            CanLoadMore = more;
            VisitorsNote = botsOnly ? "People are left out of this list; choose Everyone to see them." : "";
        });
    }

    /// <summary>
    /// Saves a label override (null = back to Auto) for every site, and
    /// recalculates everything (REQUIREMENTS 7.3, 7.4, 7.8). The flag the
    /// visitor had is replaced, also when it covered the whole IP and the
    /// new one doesn't, or the other way round.
    /// </summary>
    public Task SetOverrideAsync(VisitorItem item, VisitorLabel? label)
    {
        var row = item.Row;
        var had = item.Flag;
        var flag = label is { } l ? new VisitorFlag(row.Ip, item.WholeIp ? null : row.Agent, l) : null;
        item.Flag = flag;
        return _main.Flags.ChangeAsync(flags =>
        {
            if (had is not null && (flag is null || !flag.Covers(had))) flags = VisitorFlags.Remove(flags, had);
            return flag is null ? flags : VisitorFlags.Set(flags, flag);
        });
    }

    private static string When(DateTime utc, TimeZoneInfo zone) =>
        TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), zone).ToString("MMM d, HH:mm");
}
