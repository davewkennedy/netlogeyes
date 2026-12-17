using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Services;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Signatures;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>A column of the Attacks screen's CVE list, to sort on.</summary>
public enum AttackSort { Cve, Severity, Requests, Addresses, Answered, FirstSeen, LastSeen }

/// <summary>One CVE (REQUIREMENTS 15): click = its lines in the raw log.</summary>
public sealed record CveAttackItem(CveAttack Attack, string FirstSeen, string LastSeen, RowFilter Filter) : IFilterableRow
{
    public string Cve => Attack.Cve;
    public string Name => Attack.Name;
    public string Severity => Attack.Severity;
    /// <summary>Critical and High: bold in the error colour, as everywhere (CveColour).</summary>
    public bool High => CveColour.High(Attack.Severity);
    /// <summary>Medium: bold in the warning colour.</summary>
    public bool Medium => CveColour.Medium(Attack.Severity);
    public string RequestsText => Attack.Requests.ToString("N0");
    public string AddressesText => Attack.Addresses.ToString("N0");
    public string AnsweredText => Attack.Answered.ToString("N0");
    /// <summary>Some got a 2xx: flagged.</summary>
    public bool WasAnswered => Attack.Answered > 0;
    public string? AnsweredTip => WasAnswered ? AttacksViewModel.AnsweredTip : null;
    public string ToolTip => Name.Length > 0 ? $"{Cve}: {Name}" : Cve;
}

/// <summary>Attack lines with no CVE, for one threat: click = them in the raw log.</summary>
public sealed record ThreatAttackItem(ThreatAttack Attack, string FirstSeen, string LastSeen, RowFilter Filter) : IFilterableRow
{
    public string Threat => Attack.Threat;
    public string RequestsText => Attack.Requests.ToString("N0");
    public string AddressesText => Attack.Addresses.ToString("N0");
    public string AnsweredText => Attack.Answered.ToString("N0");
    public bool WasAnswered => Attack.Answered > 0;
    public string? AnsweredTip => WasAnswered ? AttacksViewModel.AnsweredTip : null;
}

/// <summary>
/// The Attacks screen (REQUIREMENTS 15): the CVEs that requests probed
/// for, with how often, from how many addresses and how the server
/// answered; then the other attack lines, by threat. A row opens the raw
/// log showing only its lines.
/// </summary>
public sealed partial class AttacksViewModel : ObservableObject
{
    public const string AnsweredTip =
        "The server answered some of these with a 2xx (success). That doesn't mean the attack worked: " +
        "many pages answer 200 to anything. But these are the ones to look at first.";

    private readonly MainViewModel _main;
    private readonly DataService _data;
    private int _version;
    private AttackSummary? _summary;
    private ScopeInfo? _info;

    public AttacksViewModel(MainViewModel main, DataService data)
    {
        _main = main;
        _data = data;
    }

    public TableState Cves { get; } = new("No request in this range looks like a known CVE probe.");
    public TableState Threats { get; } = new("No other attack lines in this range.");

    /// <summary>"1,234 requests probed for 12 CVEs": above the list.</summary>
    [ObservableProperty] private string _summaryText = "";
    /// <summary>Under the list: a request with several CVEs counts toward each.</summary>
    [ObservableProperty] private string _severalText = "";
    [ObservableProperty] private string _threatSummary = "";
    /// <summary>"40 attack requests hidden by People only", with Show them; null when none are.</summary>
    [ObservableProperty] private string? _hiddenText;

    public string CveHelp => CveMatcher.Explanation;
    public string ThreatHelp => ThreatSignals.Explanation;

    [RelayCommand]
    private void ShowHidden() => _main.Group = VisitorGroup.All;

    // ---------------------------------------------------------------- sort

    [ObservableProperty] private AttackSort _sortBy = AttackSort.Requests;
    [ObservableProperty] private bool _sortDescending = true;
    public string CveGlyph => Glyph(AttackSort.Cve);
    public string SeverityGlyph => Glyph(AttackSort.Severity);
    public string RequestsGlyph => Glyph(AttackSort.Requests);
    public string AddressesGlyph => Glyph(AttackSort.Addresses);
    public string AnsweredGlyph => Glyph(AttackSort.Answered);
    public string FirstSeenGlyph => Glyph(AttackSort.FirstSeen);
    public string LastSeenGlyph => Glyph(AttackSort.LastSeen);
    private string Glyph(AttackSort s) => SortBy == s ? (SortDescending ? " ▼" : " ▲") : "";

    [RelayCommand]
    private void SortOn(AttackSort by)
    {
        // A new column starts in its natural order: worst, busiest, newest first.
        if (SortBy == by) SortDescending = !SortDescending;
        else { SortBy = by; SortDescending = by is not AttackSort.Cve; }
        foreach (var n in new[] { nameof(CveGlyph), nameof(SeverityGlyph), nameof(RequestsGlyph), nameof(AddressesGlyph),
                     nameof(AnsweredGlyph), nameof(FirstSeenGlyph), nameof(LastSeenGlyph) })
            OnPropertyChanged(n);
        if (_summary is { } s && _info is { } i) ShowCves(s, i);
    }

    private IEnumerable<CveAttack> Sorted(IEnumerable<CveAttack> rows)
    {
        // Severity descending = worst first (rank 0 is Critical).
        IOrderedEnumerable<CveAttack> o = SortBy switch
        {
            AttackSort.Cve => SortDescending ? rows.OrderByDescending(c => c.Cve, StringComparer.OrdinalIgnoreCase)
                : rows.OrderBy(c => c.Cve, StringComparer.OrdinalIgnoreCase),
            AttackSort.Severity => SortDescending ? rows.OrderBy(c => c.SeverityRank) : rows.OrderByDescending(c => c.SeverityRank),
            AttackSort.Addresses => By(rows, c => c.Addresses),
            AttackSort.Answered => By(rows, c => c.Answered),
            AttackSort.FirstSeen => By(rows, c => c.FirstUtc.Ticks),
            AttackSort.LastSeen => By(rows, c => c.LastUtc.Ticks),
            _ => By(rows, c => c.Requests),
        };
        return o.ThenByDescending(c => c.Requests).ThenBy(c => c.Cve, StringComparer.OrdinalIgnoreCase);
    }

    private IOrderedEnumerable<CveAttack> By(IEnumerable<CveAttack> rows, Func<CveAttack, long> key) =>
        SortDescending ? rows.OrderByDescending(key) : rows.OrderBy(key);

    // ------------------------------------------------------------- refresh

    public async Task RefreshAsync(ScopeInfo info)
    {
        int version = ++_version;
        // Each list leaves out its own field's Show only filters, so a click
        // on one row doesn't take the others away (as the ranked panels do).
        var qCves = info.Facet(FilterField.Cve);
        var qThreats = info.Facet(FilterField.Threat);
        var (ran, result) = await _data.RunAsync(d => version != _version
            ? (false, null)
            : (true, Panel.Try(() => d.Analytics.Attacks(qCves, qThreats))));
        if (ran) await Dispatcher.UIThread.InvokeAsync(() => { if (version == _version) Show(result, info); });
    }

    private void Show(AttackSummary? s, ScopeInfo info)
    {
        _summary = s;
        _info = info;
        if (s is null)
        {
            Cves.Set<CveAttack>(null, _ => new object());
            Threats.Set<ThreatAttack>(null, _ => new object());
            SummaryText = SeveralText = ThreatSummary = "";
            HiddenText = null;
            return;
        }
        ShowCves(s, info);
        Threats.Set(s.Threats, t => new ThreatAttackItem(t, ErrorsViewModel.When(t.FirstUtc, info.Zone),
            ErrorsViewModel.When(t.LastUtc, info.Zone), ThreatFilter(t)));
        SummaryText = s.Cves.Count == 0 ? ""
            : $"{s.CveRequests:N0} {Plural(s.CveRequests, "request")} probed for {s.Cves.Count:N0} known " +
              $"{Plural(s.Cves.Count, "vulnerability", "vulnerabilities")}" +
              (s.Cves.Count(c => c.Answered > 0) is var answered and > 0
                  ? $" · {answered:N0} answered with a 2xx" : "");
        SeveralText = "A request that matches several CVEs counts toward each of them" +
                      (s.SeveralCves > 0 ? $" ({s.SeveralCves:N0} {Plural(s.SeveralCves, "request")} here)." : ".");
        ThreatSummary = s.Threats.Count == 0 ? "" : $"{s.ThreatRequests:N0} {Plural(s.ThreatRequests, "request")}";
        var group = info.Scope.Group;
        HiddenText = s.Hidden > 0 && group != VisitorGroup.All
            ? $"{s.Hidden:N0} attack {Plural(s.Hidden, "request")} hidden by {(group == VisitorGroup.People ? "People only" : "Bots only")}"
            : null;
    }

    private void ShowCves(AttackSummary s, ScopeInfo info) =>
        Cves.Set(Sorted(s.Cves).ToList(), c => new CveAttackItem(c, ErrorsViewModel.When(c.FirstUtc, info.Zone),
            ErrorsViewModel.When(c.LastUtc, info.Zone), CveFilter(c)));

    private static string Plural(long n, string one, string? many = null) => n == 1 ? one : many ?? one + "s";

    // --------------------------------------------------------------- clicks

    /// <summary>
    /// A CVE row stands for every CVE cell that holds it (one line can match
    /// several). Left-click: its lines in the raw log; Ctrl+click: add it to
    /// the CVEs shown, staying here; the menu: Show only or Hide, staying.
    /// </summary>
    private RowFilter CveFilter(CveAttack a)
    {
        var cells = a.Cells;
        bool selected = cells.Count > 0 && cells.All(c => _main.IsShownOnly(FilterField.Cve, c));
        var menu = new List<MenuChoice>();
        if (cells.Any(c => _main.IsFiltered(FilterField.Cve, c)))
            menu.Add(new MenuChoice($"Clear the filter on {a.Cve}", new RelayCommand(() => _main.ClearFilters(FilterField.Cve, cells))));
        menu.Add(new MenuChoice("Clear all filters", _main.HasClearable ? new RelayCommand(_main.ClearAllFilters) : null));
        menu.Add(new MenuChoice($"Show only {a.Cve}", selected ? null : new RelayCommand(() => _main.ClickFilters(FilterField.Cve, cells, add: false))));
        menu.Add(new MenuChoice($"Hide {a.Cve}", new RelayCommand(() => _main.AddFilters(FilterField.Cve, cells, FilterAction.Hide))));
        return ToRawLog(new RowFilter(menu, selected, add => _main.ClickFilters(FilterField.Cve, cells, add)));
    }

    /// <summary>
    /// A threat row is its threat and "no CVE" (two chips, so the raw log
    /// shows the same lines the row counts); Ctrl+click adds another threat.
    /// </summary>
    private RowFilter ThreatFilter(ThreatAttack t) =>
        ToRawLog(_main.RowGroup($"{t.Threat} with no CVE", (FilterField.Cve, ""), (FilterField.Threat, t.Threat)));

    // Left-click opens the raw log with the row shown only (unless it is
    // already); Ctrl+click changes the selection here; the menu starts with
    // "See its lines in the raw log".
    private RowFilter ToRawLog(RowFilter f)
    {
        var see = f.WithSeeLines(_main);
        return new RowFilter(see.Menu, see.IsSelected, add =>
        {
            if (add) { f.Click(true); return; }
            if (!f.IsSelected) f.Click(false);
            _main.ShowRawLogCommand.Execute(null);
        });
    }
}
