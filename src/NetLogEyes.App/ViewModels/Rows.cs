using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Export;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>
/// What clicking a row does: left-click = Show only its value (Ctrl adds),
/// right-click = the menu. Built by <see cref="MainViewModel.Row"/>, which
/// knows the current filters (for the selected look and "Clear this filter").
/// </summary>
public sealed class RowFilter
{
    private readonly Action<bool>? _click;

    public RowFilter(IReadOnlyList<MenuChoice> menu, bool isSelected, Action<bool>? click)
    {
        Menu = menu;
        IsSelected = isSelected;
        _click = click;
    }

    public static RowFilter None { get; } = new(FilterMenu.None, false, null);

    public IReadOnlyList<MenuChoice> Menu { get; }
    /// <summary>This row's value is shown-only right now.</summary>
    public bool IsSelected { get; }
    public bool CanClick => _click is not null;

    /// <summary>Left-click; <paramref name="add"/> = Ctrl held (add to the field instead of replacing).</summary>
    public void Click(bool add) => _click?.Invoke(add);

    /// <summary>The same, with one more menu entry at the end.</summary>
    public RowFilter With(MenuChoice extra) => new(Menu.Append(extra).ToList(), IsSelected, _click);

    /// <summary>
    /// The same, with "See its lines in the raw log" first: Show only this
    /// row (as a left-click would, unless it already is) and go to the raw
    /// log, in one step. A row that stands for visitors of one label also
    /// goes back to All visitors for the session when People only or Bots
    /// only would hide every one of its lines.
    /// </summary>
    public RowFilter WithSeeLines(MainViewModel main, VisitorLabel? label = null)
    {
        if (_click is null) return this;
        var see = new MenuChoice("See its lines in the raw log", new RelayCommand(() =>
        {
            if (!IsSelected) Click(false);
            if (label is { } l && main.Group == (VisitorLabels.IsPeople(l) ? VisitorGroup.Bots : VisitorGroup.People))
                main.Group = VisitorGroup.All;
            main.ShowRawLogCommand.Execute(null);
        }));
        return new(Menu.Prepend(see).ToList(), IsSelected, _click);
    }
}

/// <summary>A row that filters when clicked (see Controls.RowClick).</summary>
public interface IFilterableRow
{
    RowFilter Filter { get; }
}

/// <summary>One row of a ranked panel (top pages, sources, browsers...).</summary>
public sealed partial class RankedRow : ObservableObject, IFilterableRow
{
    public RankedRow(string name, long count, long max, FilterField? field,
        MainViewModel main, long total = 0, int index = 0, MenuChoice? extra = null, bool seeLines = false,
        RowFilter? local = null)
    {
        Name = name;
        Shown = main.Display(field, name);
        Count = count;
        Share = max == 0 ? 0 : (double)count / max;
        Total = total;
        Index = index;
        Field = field;
        // A local filter (an IP entry's own Raw lines) instead of a session one.
        Filter = local ?? (field is { } f ? main.Row((f, name)) : RowFilter.None);
        if (seeLines) Filter = Filter.WithSeeLines(main);
        if (extra is not null) Filter = Filter.With(extra);
    }

    public RowFilter Filter { get; }

    public string Name { get; }
    /// <summary>The name as shown: addresses in it masked when Mask IP addresses is on (referrers can be bare addresses).</summary>
    public string Shown { get; }
    public long Count { get; }
    /// <summary>When set, the count shows as a share of this total.</summary>
    public long Total { get; }
    public string CountText => Total > 0 ? ((double)Count / Total).ToString("P0") : Count.ToString("N0");
    public string ToolTip => Total > 0 ? $"{Shown}: {Count:N0}" : Shown;
    /// <summary>0..1, for the bar behind the row.</summary>
    public double Share { get; }
    public double BarWidth => Math.Max(2, Share * 160);
    /// <summary>Position in the panel, for colour swatches (device split).</summary>
    public int Index { get; }
    public bool Sw0 => Index == 0;
    public bool Sw1 => Index == 1;
    public bool Sw2 => Index >= 2;
    public FilterField? Field { get; }
}

/// <summary>A titled list of ranked rows.</summary>
public sealed partial class RankedPanel : ObservableObject
{
    public RankedPanel(string title, string unit, bool percent = false, bool seeLines = false, string? emptyText = null)
    {
        Title = title;
        Unit = unit;
        Percent = percent;
        SeeLines = seeLines;
        _emptyText = emptyText ?? "Nothing in this range.";
    }

    public string Title { get; }
    public string Unit { get; }
    /// <summary>Counts show as a share of the total.</summary>
    public bool Percent { get; }
    [ObservableProperty] private IReadOnlyList<RankedRow> _rows = Array.Empty<RankedRow>();
    [ObservableProperty] private bool _unavailable;
    /// <summary>Not filled yet: the panel says "Loading..." until its first Set.</summary>
    [ObservableProperty] private bool _loading = true;
    private readonly string _emptyText;
    /// <summary>Rows offer "See its lines in the raw log" first in their menu.</summary>
    public bool SeeLines { get; }
    public bool IsEmpty => Rows.Count == 0;
    public string EmptyText => Loading ? "Loading..." : Unavailable ? Panel.NotAvailable : _emptyText;
    /// <summary>The raw counts, for a split bar.</summary>
    public IReadOnlyList<long> Counts => Rows.Select(r => r.Count).ToList();

    partial void OnRowsChanged(IReadOnlyList<RankedRow> value)
    {
        OnPropertyChanged(nameof(IsEmpty));
        OnPropertyChanged(nameof(Counts));
    }

    partial void OnUnavailableChanged(bool value) => OnPropertyChanged(nameof(EmptyText));
    partial void OnLoadingChanged(bool value) => OnPropertyChanged(nameof(EmptyText));

    /// <summary>Fills the panel. Null items = the query isn't available yet.</summary>
    /// <param name="local">Instead of session filters: what a row's click does (an IP entry's own Raw lines).</param>
    public void Set(IReadOnlyList<Ranked>? items, FilterField? field, MainViewModel main, long total = 0,
        Func<string, RowFilter>? local = null)
    {
        Unavailable = items is null;
        items ??= Array.Empty<Ranked>();
        long max = items.Count == 0 ? 0 : items.Max(i => i.Count);
        if (Percent && total <= 0) total = items.Sum(i => i.Count);
        var all = items;
        var copy = new MenuChoice("Copy this table as CSV", new AsyncRelayCommand(() => CopyCsvAsync(all, main)));
        Rows = items.Select((i, n) => new RankedRow(i.Name, i.Count, max, field, main, Percent ? total : 0, n, copy,
            SeeLines && field is not null, local?.Invoke(i.Name))).ToList();
        Loading = false;
    }

    /// <summary>The panel as CSV (Name,Count) on the clipboard (12.8).</summary>
    public async Task CopyCsvAsync(IReadOnlyList<Ranked> items, MainViewModel main)
    {
        try
        {
            var w = new StringWriter();
            CsvExport.WriteRanked(items, Title, char.ToUpperInvariant(Unit[0]) + Unit[1..], w);
            if (main.CopyText is { } copy) await copy(w.ToString());
            main.JobDone($"Copied {Title.ToLowerInvariant()} ({items.Count} rows) as CSV.");
        }
        catch (NotImplementedException)
        {
            main.JobDone("CSV export is " + Panel.NotAvailable.ToLowerInvariant());
        }
    }
}

/// <summary>One entry of a right-click menu. No command = shown greyed out.</summary>
public sealed record MenuChoice(string Header, IRelayCommand? Command)
{
    public bool IsEnabled => Command is not null;
}

/// <summary>Right-click "Show only" / "Hide" menus (REQUIREMENTS 8.2).</summary>
public static class FilterMenu
{
    public static readonly IReadOnlyList<MenuChoice> None = new[] { new MenuChoice("Can't filter by this", null) };

    // The value goes through MainViewModel.Display: masked when Mask IP addresses is on.
    public static string ShowOnlyText(MainViewModel main, FilterField f, string value) =>
        $"Show only {FilterDefinition.FieldName(f).ToLowerInvariant()} \"{Short(main.Display(f, value))}\"";

    public static string HideText(MainViewModel main, FilterField f, string value) =>
        $"Hide {FilterDefinition.FieldName(f).ToLowerInvariant()} \"{Short(main.Display(f, value))}\"";

    public static string ClearText(MainViewModel main, FilterField f, string value) =>
        $"Clear the filter on {FilterDefinition.FieldName(f).ToLowerInvariant()} \"{Short(main.Display(f, value))}\"";

    public static string Short(string s) => s.Length <= 40 ? s : s[..37] + "...";
}

/// <summary>A filter shown as a chip in the filter bar.</summary>
public sealed partial class FilterChip : ObservableObject
{
    private readonly MainViewModel _owner;

    public FilterChip(FilterDefinition filter, MainViewModel owner, bool allProfiles = false)
    {
        Filter = filter;
        _owner = owner;
        _enabled = filter.Enabled;
        AllProfiles = allProfiles;
    }

    /// <summary>
    /// A saved filter kept in the shared All profiles set (REQUIREMENTS 9.2)
    /// rather than the active profile. Means nothing for session filters.
    /// </summary>
    public bool AllProfiles { get; }
    public bool InProfile => IsSaved && !AllProfiles;
    public bool InAllProfiles => IsSaved && AllProfiles;
    /// <summary>"Move to profile "Work"" on an All profiles filter's menu.</summary>
    public string MoveToProfileText => $"Move to profile \"{_owner.ActiveProfile}\"";
    public string SaveAlwaysOnText => $"Save as Always On in \"{_owner.ActiveProfile}\"";
    public string SaveOnDemandText => $"Save as On Demand in \"{_owner.ActiveProfile}\"";

    // The label, edited in place on the Filters screen.
    [ObservableProperty] private bool _editingLabel;
    [ObservableProperty] private string _labelDraft = "";
    [RelayCommand]
    private void EditLabel()
    {
        LabelDraft = Filter.Label ?? "";
        EditingLabel = true;
    }
    [RelayCommand] private void SaveLabel() { EditingLabel = false; _owner.SetLabel(this, LabelDraft); }
    [RelayCommand] private void CancelLabel() => EditingLabel = false;
    // The Filters screen's row: "Hide" IP 198.51.100.10 · Me (home).
    public string ActionText => IsHide ? "Hide" : "Show only";
    public string FieldText => FilterDefinition.FieldName(Filter.Field);
    public string? LabelShown => Filter.Label is { Length: > 0 } l && l != Filter.Value ? "· " + _owner.Display(l) : null;

    /// <summary>The active profile changed name or was switched: menu texts follow.</summary>
    public void ProfileRenamed()
    {
        OnPropertyChanged(nameof(MoveToProfileText));
        OnPropertyChanged(nameof(SaveAlwaysOnText));
        OnPropertyChanged(nameof(SaveOnDemandText));
    }
    public string LabelText => Filter.Label is { Length: > 0 } l ? _owner.Display(l) : "no label";

    public FilterDefinition Filter { get; }

    [ObservableProperty] private bool _enabled;

    partial void OnEnabledChanged(bool value)
    {
        Filter.Enabled = value;
        OnPropertyChanged(nameof(LifetimeText));
        OnPropertyChanged(nameof(ToolTip));
        _owner.FiltersChanged(saveFile: false);
    }

    public string Text => Filter.Field == FilterField.RawQuery && Filter.Label is not { Length: > 0 }
        ? (Filter.Action == FilterAction.Hide ? "Not (" + DisplayValue + ")" : "Where " + DisplayValue)   // a query (10.10)
        : (Filter.Action == FilterAction.Hide ? "Hide " : "Only ")
        + FilterDefinition.FieldName(Filter.Field).ToLowerInvariant() + ": "
        + (Filter.Label is { Length: > 0 } l ? _owner.Display(l) : DisplayValue);   // a label can name an address too

    /// <summary>The value as shown: a single address is masked when Mask IP addresses is on (11.8); no value is "(empty)", as in the value lists.</summary>
    public string DisplayValue => Filter.Value.Length == 0 ? "(empty)" : _owner.Display(Filter.Field, Filter.Value);

    /// <summary>Mask IP addresses was switched: the text follows.</summary>
    public void MaskChanged()
    {
        OnPropertyChanged(nameof(Text));
        OnPropertyChanged(nameof(DisplayValue));
        OnPropertyChanged(nameof(LabelShown));
        OnPropertyChanged(nameof(LabelText));
        OnPropertyChanged(nameof(ToolTip));
    }

    /// <summary>
    /// Includes "off for this session" when an Always On filter is turned off
    /// (by hand, a click elsewhere or the autofilter): it is still saved and
    /// comes back next time.
    /// </summary>
    public string LifetimeText => Filter.Lifetime switch
    {
        FilterLifetime.AlwaysOn => Enabled ? "Always on" : "Always on · off for this session",
        FilterLifetime.OnDemand => "On demand",
        _ => "This session",
    } + (Filter.Scope == FilterScope.RawLogOnly ? " · raw log only" : "")
      + (InAllProfiles ? " · all profiles" : "");
    public string ScopeText => Filter.Scope == FilterScope.RawLogOnly ? "Raw log only" : "Everywhere";
    public string LifetimeOnlyText => Filter.Lifetime switch
    {
        FilterLifetime.AlwaysOn => "Always on",
        FilterLifetime.OnDemand => "On demand",
        _ => "This session",
    };

    public string ToolTip => $"{Text}\n{LifetimeText}\nClick to turn on or off; right-click for more.";
    public bool IsHide => Filter.Action == FilterAction.Hide;
    public bool IsShowOnly => Filter.Action == FilterAction.ShowOnly;
    public bool IsSession => Filter.Lifetime == FilterLifetime.Session;
    public bool IsSaved => !IsSession;
    public bool IsRawLogOnly => Filter.Scope == FilterScope.RawLogOnly;
    public bool CanMakeAlwaysOn => Filter.Lifetime != FilterLifetime.AlwaysOn;
    public bool CanMakeOnDemand => Filter.Lifetime != FilterLifetime.OnDemand;

    [RelayCommand] private void Toggle() => Enabled = !Enabled;
    [RelayCommand] private void Remove() => _owner.RemoveFilter(this);
    [RelayCommand] private void MakeAlwaysOn() => _owner.SetLifetime(this, FilterLifetime.AlwaysOn);
    [RelayCommand] private void MakeOnDemand() => _owner.SetLifetime(this, FilterLifetime.OnDemand);
    [RelayCommand] private void MakeSession() => _owner.SetLifetime(this, FilterLifetime.Session);
    /// <summary>Saved to All profiles instead of the active profile (9.12).</summary>
    [RelayCommand] private void MakeAlwaysOnAll() => _owner.SetLifetime(this, FilterLifetime.AlwaysOn, allProfiles: true);
    [RelayCommand] private void MakeOnDemandAll() => _owner.SetLifetime(this, FilterLifetime.OnDemand, allProfiles: true);
    [RelayCommand] private void MoveToAllProfiles() => _owner.SetLifetime(this, Filter.Lifetime, allProfiles: true);
    [RelayCommand] private void MoveToProfile() => _owner.SetLifetime(this, Filter.Lifetime, allProfiles: false);
    [RelayCommand] private void ScopeEverywhere() => _owner.SetScope(this, FilterScope.Everywhere);
    [RelayCommand] private void ScopeRawLogOnly() => _owner.SetScope(this, FilterScope.RawLogOnly);
}

/// <summary>A headline number.</summary>
public sealed record Kpi(string Title, string Value, string Note);

/// <summary>A recent visitor's address in the Exclude picker (8.8.2).</summary>
public sealed record RecentAddressItem(string Ip, string Ago, string Agent, string Requests, bool Hidden = false, string? Shown = null)
{
    /// <summary>The address's country (6.7).</summary>
    public string Country { get; init; } = "";
    public string CountryTip => NetLogEyes.Core.Geo.CountryTable.NameOf(Country);

    /// <summary>"hidden" when an Exclude (or Hide) filter that is on already covers it.</summary>
    public string? HiddenText => Hidden ? "hidden" : null;

    /// <summary>The address as shown (masked when Mask IP addresses is on); picking it uses the full one.</summary>
    public string ShownIp => Shown ?? Ip;

    /// <summary>Right-click: Add to IP Addresses (14.5).</summary>
    public CommunityToolkit.Mvvm.Input.IRelayCommand? AddToList { get; init; }
}
