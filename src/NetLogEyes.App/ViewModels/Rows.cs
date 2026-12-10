using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.App.ViewModels;

/// <summary>One row of a ranked panel (top pages, sources, browsers...).</summary>
public sealed partial class RankedRow : ObservableObject
{
    public RankedRow(string name, long count, long max, FilterField? field,
        Action<FilterField, string, FilterAction> filter, long total = 0, int index = 0)
    {
        Name = name;
        Count = count;
        Share = max == 0 ? 0 : (double)count / max;
        Total = total;
        Index = index;
        Field = field;
        Menu = field is { } f ? FilterMenu.For(f, name, filter) : FilterMenu.None;
    }

    public string Name { get; }
    public long Count { get; }
    /// <summary>When set, the count shows as a share of this total.</summary>
    public long Total { get; }
    public string CountText => Total > 0 ? ((double)Count / Total).ToString("P0") : Count.ToString("N0");
    public string ToolTip => Total > 0 ? $"{Name}: {Count:N0}" : Name;
    /// <summary>0..1, for the bar behind the row.</summary>
    public double Share { get; }
    public double BarWidth => Math.Max(2, Share * 160);
    /// <summary>Position in the panel, for colour swatches (device split).</summary>
    public int Index { get; }
    public bool Sw0 => Index == 0;
    public bool Sw1 => Index == 1;
    public bool Sw2 => Index >= 2;
    public FilterField? Field { get; }
    /// <summary>Right-click menu: Show only / Hide (REQUIREMENTS 8.2).</summary>
    public IReadOnlyList<MenuChoice> Menu { get; }
}

/// <summary>A titled list of ranked rows.</summary>
public sealed partial class RankedPanel : ObservableObject
{
    public RankedPanel(string title, string unit, bool percent = false)
    {
        Title = title;
        Unit = unit;
        Percent = percent;
    }

    public string Title { get; }
    public string Unit { get; }
    /// <summary>Counts show as a share of the total.</summary>
    public bool Percent { get; }
    [ObservableProperty] private IReadOnlyList<RankedRow> _rows = Array.Empty<RankedRow>();
    [ObservableProperty] private bool _unavailable;
    public bool IsEmpty => Rows.Count == 0;
    public string EmptyText => Unavailable ? Panel.NotAvailable : "Nothing in this range.";
    /// <summary>The raw counts, for a split bar.</summary>
    public IReadOnlyList<long> Counts => Rows.Select(r => r.Count).ToList();

    partial void OnRowsChanged(IReadOnlyList<RankedRow> value)
    {
        OnPropertyChanged(nameof(IsEmpty));
        OnPropertyChanged(nameof(Counts));
    }

    partial void OnUnavailableChanged(bool value) => OnPropertyChanged(nameof(EmptyText));

    /// <summary>Fills the panel. Null items = the query isn't available yet.</summary>
    public void Set(IReadOnlyList<Ranked>? items, FilterField? field,
        Action<FilterField, string, FilterAction> filter, long total = 0)
    {
        Unavailable = items is null;
        items ??= Array.Empty<Ranked>();
        long max = items.Count == 0 ? 0 : items.Max(i => i.Count);
        if (Percent && total <= 0) total = items.Sum(i => i.Count);
        Rows = items.Select((i, n) => new RankedRow(i.Name, i.Count, max, field, filter, Percent ? total : 0, n)).ToList();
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

    public static string ShowOnlyText(FilterField f, string value) =>
        $"Show only {FilterDefinition.FieldName(f).ToLowerInvariant()} \"{Short(value)}\"";

    public static string HideText(FilterField f, string value) =>
        $"Hide {FilterDefinition.FieldName(f).ToLowerInvariant()} \"{Short(value)}\"";

    public static IReadOnlyList<MenuChoice> For(FilterField f, string value,
        Action<FilterField, string, FilterAction> filter) =>
        new[]
        {
            new MenuChoice(ShowOnlyText(f, value), new RelayCommand(() => filter(f, value, FilterAction.ShowOnly))),
            new MenuChoice(HideText(f, value), new RelayCommand(() => filter(f, value, FilterAction.Hide))),
        };

    /// <summary>Menus for several fields of one row, in order. Empty values are skipped.</summary>
    public static IReadOnlyList<MenuChoice> For(Action<FilterField, string, FilterAction> filter,
        params (FilterField Field, string? Value)[] items)
    {
        var list = items.Where(i => !string.IsNullOrEmpty(i.Value))
            .SelectMany(i => For(i.Field, i.Value!, filter)).ToList();
        return list.Count > 0 ? list : None;
    }

    public static string Short(string s) => s.Length <= 40 ? s : s[..37] + "...";
}

/// <summary>A filter shown as a chip in the filter bar.</summary>
public sealed partial class FilterChip : ObservableObject
{
    private readonly MainViewModel _owner;

    public FilterChip(FilterDefinition filter, MainViewModel owner)
    {
        Filter = filter;
        _owner = owner;
        _enabled = filter.Enabled;
    }

    public FilterDefinition Filter { get; }

    [ObservableProperty] private bool _enabled;

    partial void OnEnabledChanged(bool value)
    {
        Filter.Enabled = value;
        _owner.FiltersChanged(saveFile: false);
    }

    public string Text => (Filter.Action == FilterAction.Hide ? "Hide " : "Only ")
        + FilterDefinition.FieldName(Filter.Field).ToLowerInvariant() + ": "
        + (Filter.Label is { Length: > 0 } l ? l : Filter.Value);

    public string LifetimeText => Filter.Lifetime switch
    {
        FilterLifetime.AlwaysOn => "Always on",
        FilterLifetime.OnDemand => "On demand",
        _ => "This session",
    } + (Filter.Scope == FilterScope.RawLogOnly ? " · raw log only" : "");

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
    [RelayCommand] private void ScopeEverywhere() => _owner.SetScope(this, FilterScope.Everywhere);
    [RelayCommand] private void ScopeRawLogOnly() => _owner.SetScope(this, FilterScope.RawLogOnly);
}

/// <summary>A headline number.</summary>
public sealed record Kpi(string Title, string Value, string Note);
