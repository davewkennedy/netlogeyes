using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Services;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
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
        IReadOnlyList<MenuChoice> menu, IRelayCommand list)
    {
        Label = label;
        Share = share;
        Counts = counts;
        Blurb = blurb;
        Menu = menu;
        ListCommand = list;
    }

    public VisitorLabel Label { get; }
    protected override VisitorLabel StyleLabel => Label;
    public string Share { get; }
    public string Counts { get; }
    public string Blurb { get; }
    public IReadOnlyList<MenuChoice> Menu { get; }
    /// <summary>Click: list the visitors with this label.</summary>
    public IRelayCommand ListCommand { get; }
}

/// <summary>A row of the top bots table.</summary>
public sealed class BotItem : LabelStyled
{
    public BotItem(BotRow row, string lastSeen, IReadOnlyList<MenuChoice> menu)
    {
        Row = row;
        LastSeen = lastSeen;
        Menu = menu;
    }

    public BotRow Row { get; }
    protected override VisitorLabel StyleLabel => Row.Label;
    public string Name => Row.Name;
    public string VisitorsText => Row.Visitors.ToString("N0");
    public string RequestsText => Row.Requests.ToString("N0");
    public string LastSeen { get; }
    public IReadOnlyList<MenuChoice> Menu { get; }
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
public sealed partial class VisitorItem : ObservableObject
{
    private readonly BotsViewModel _owner;
    private bool _loading = true;

    public VisitorItem(BotsViewModel owner, VisitorRow row, string ip, string lastSeen, IReadOnlyList<MenuChoice> menu)
    {
        _owner = owner;
        Row = row;
        Ip = ip;
        LastSeen = lastSeen;
        Menu = menu;
        _override = OverrideOption.All.First(o => o.Label == (row.Overridden ? row.Label : null));
        _loading = false;
    }

    public VisitorRow Row { get; }
    public string Name => Row.Browser is { Length: > 0 } b && b != "Other"
        ? (Row.Os is { Length: > 0 } os && os != "Unknown" ? $"{b} · {os}" : b)
        : Short(Row.Agent);
    public string Ip { get; }
    public string AgentToolTip => Row.Agent;
    public string LabelText => VisitorLabels.Display(Row.Label) + (Row.Overridden ? " (yours)" : "");
    public bool IsPerson => Row.Label == VisitorLabel.Person;
    public bool IsUnsure => Row.Label == VisitorLabel.Unsure;
    public bool IsLikely => Row.Label == VisitorLabel.LikelyBot;
    public bool IsKnown => Row.Label == VisitorLabel.KnownBot;
    public string Reason => Row.Overridden ? "You set this label. " + Row.Reason : Row.Reason;
    public string RequestsText => Row.Requests.ToString("N0");
    public string PagesText => Row.Pages.ToString("N0");
    public string LastSeen { get; }
    public IReadOnlyList<MenuChoice> Menu { get; }
    public IReadOnlyList<OverrideOption> Options => OverrideOption.All;

    [ObservableProperty] private OverrideOption _override;

    partial void OnOverrideChanged(OverrideOption value)
    {
        if (!_loading) _ = _owner.SetOverrideAsync(this, value.Label);
    }

    private static string Short(string s) => s.Length <= 60 ? s : s[..57] + "...";
}

/// <summary>A choice of which visitors to list.</summary>
public sealed record VisitorListOption(string Text, VisitorLabel? Label)
{
    public override string ToString() => Text;
}

/// <summary>The Bots screen (REQUIREMENTS 7). Bot queries ignore People only.</summary>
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

    /// <summary>"People only" is on, but this screen still shows bots.</summary>
    public bool PeopleOnlyNote => _main.PeopleOnly;

    // The panel is "why visitors were labelled bots": known and likely bots
    // only, merged, busiest reason first.
    private static IReadOnlyList<Ranked> BotReasons(Analytics a, QueryScope q, int limit) =>
        a.Reasons(q, VisitorLabel.KnownBot, limit).Concat(a.Reasons(q, VisitorLabel.LikelyBot, limit))
            .GroupBy(r => r.Name).Select(g => new Ranked(g.Key, g.Sum(r => r.Count)))
            .OrderByDescending(r => r.Count).ThenBy(r => r.Name, StringComparer.Ordinal).Take(limit).ToList();

    public async Task RefreshAsync(ScopeInfo info)
    {
        _info = info;
        OnPropertyChanged(nameof(PeopleOnlyNote));
        int version = ++_version;
        var q = info.WithBots;
        var (labels, bots, reasons) = await _data.RunAsync(d => (
            Panel.Try(() => d.Analytics.LabelBreakdown(q)),
            Panel.Try(() => d.Analytics.TopBots(q, 12)),
            Panel.Try(() => BotReasons(d.Analytics, q, 12))));

        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (version != _version) return;
            Action<FilterField, string, FilterAction> filter = _main.AddFilter;
            TilesUnavailable = labels is null;
            Tiles = MakeTiles(labels ?? Array.Empty<LabelCount>(), filter);
            TopBotsUnavailable = bots is null;
            TopBots = (bots ?? Array.Empty<BotRow>()).Select(b => new BotItem(b, When(b.LastSeenUtc, info.Zone),
                FilterMenu.For(filter, (FilterField.Browser, b.Name)))).ToList();
            Reasons.Set(reasons, null, filter);
        });
        await LoadVisitorsAsync(info, append: false, version);
    }

    private IReadOnlyList<LabelTile> MakeTiles(IReadOnlyList<LabelCount> counts, Action<FilterField, string, FilterAction> filter)
    {
        long all = counts.Sum(c => c.Visitors);
        var order = new (VisitorLabel Label, string Blurb)[]
        {
            (VisitorLabel.Person, "browser agent, loads CSS and images"),
            (VisitorLabel.KnownBot, "search engines, link previews, monitors"),
            (VisitorLabel.LikelyBot, "behaviour: probes, no assets, too fast"),
            (VisitorLabel.Unsure, "counted as people by default; your call"),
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
                FilterMenu.For(FilterField.Label, VisitorLabels.Display(o.Label), filter),
                new RelayCommand(() => ListFilter = option));
        }).ToList();
    }

    [RelayCommand]
    private Task LoadMore() => _info is { } i ? LoadVisitorsAsync(i, append: true) : Task.CompletedTask;

    private async Task LoadVisitorsAsync(ScopeInfo info, bool append, int? version = null)
    {
        int v = version ?? _version;
        var q = info.WithBots;
        var option = ListFilter;
        bool botsOnly = option == ListOptions[0];
        int offset = append ? _loaded : 0;
        // "Bots and unsure" = everyone but people; the query takes one label,
        // so it asks for everyone and leaves out people here.
        var rows = await _data.RunAsync(d => Panel.Try(() => d.Analytics.Visitors(q, option.Label, offset, PageSize)));
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (v != _version) return;
            VisitorsUnavailable = rows is null;
            _loaded = offset + (rows?.Count ?? 0);
            var items = (rows ?? Array.Empty<VisitorRow>())
                .Where(r => !botsOnly || r.Label != VisitorLabel.Person)
                .Select(r => new VisitorItem(this, r, IpMask.Show(r.Ip, false), When(r.LastUtc, info.Zone),
                    FilterMenu.For(_main.AddFilter, (FilterField.Ip, r.Ip), (FilterField.Agent, r.Agent))))
                .ToList();
            Visitors = append ? Visitors.Concat(items).ToList() : items;
            CanLoadMore = rows is { Count: PageSize };
            VisitorsNote = botsOnly ? "People are left out of this list; choose Everyone to see them." : "";
        });
    }

    /// <summary>Saves a label override (null = back to Auto) and recalculates everything (REQUIREMENTS 7.3, 7.4).</summary>
    public async Task SetOverrideAsync(VisitorItem item, VisitorLabel? label)
    {
        long id = item.Row.VisitorId;
        await _data.RunAsync(d => { d.Store.SetLabelOverride(id, label); return 0; });
        await Dispatcher.UIThread.InvokeAsync(_main.Refresh);
    }

    private static string When(DateTime utc, TimeZoneInfo zone) =>
        TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), zone).ToString("MMM d, HH:mm");
}

/// <summary>Masks the last part of an address for the screen (REQUIREMENTS 11.8).</summary>
public static class IpMask
{
    public static string Show(string ip, bool mask)
    {
        if (!mask) return ip;
        int dot = ip.LastIndexOf('.');
        if (dot > 0 && ip.IndexOf(':') < 0) return ip[..(dot + 1)] + "x";
        int colon = ip.LastIndexOf(':');
        return colon > 0 ? ip[..(colon + 1)] + "x" : ip;
    }
}
