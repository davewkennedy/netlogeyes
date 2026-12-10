using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.App.ViewModels;

/// <summary>One row of a ranked panel (top pages, sources, browsers...).</summary>
public sealed partial class RankedRow : ObservableObject
{
    public RankedRow(string name, long count, long max, FilterField field, Action<FilterField, string, FilterAction> filter)
    {
        Name = name;
        Count = count;
        Share = max == 0 ? 0 : (double)count / max;
        Field = field;
        ShowOnlyCommand = new RelayCommand(() => filter(field, name, FilterAction.ShowOnly));
        HideCommand = new RelayCommand(() => filter(field, name, FilterAction.Hide));
    }

    public string Name { get; }
    public long Count { get; }
    public string CountText => Count.ToString("N0");
    /// <summary>0..1, for the bar behind the row.</summary>
    public double Share { get; }
    public double BarWidth => Math.Max(2, Share * 160);
    public FilterField Field { get; }
    public string ShowOnlyText => $"Show only {FilterDefinition.FieldName(Field).ToLowerInvariant()} \"{Short(Name)}\"";
    public string HideText => $"Hide {FilterDefinition.FieldName(Field).ToLowerInvariant()} \"{Short(Name)}\"";
    public IRelayCommand ShowOnlyCommand { get; }
    public IRelayCommand HideCommand { get; }

    private static string Short(string s) => s.Length <= 40 ? s : s[..37] + "...";
}

/// <summary>A titled list of ranked rows.</summary>
public sealed partial class RankedPanel : ObservableObject
{
    public RankedPanel(string title, string unit) { Title = title; Unit = unit; }
    public string Title { get; }
    public string Unit { get; }
    [ObservableProperty] private IReadOnlyList<RankedRow> _rows = Array.Empty<RankedRow>();
    public bool IsEmpty => Rows.Count == 0;
    partial void OnRowsChanged(IReadOnlyList<RankedRow> value) => OnPropertyChanged(nameof(IsEmpty));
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
    public bool CanMakeAlwaysOn => Filter.Lifetime != FilterLifetime.AlwaysOn;
    public bool CanMakeOnDemand => Filter.Lifetime != FilterLifetime.OnDemand;

    [RelayCommand] private void Toggle() => Enabled = !Enabled;
    [RelayCommand] private void Remove() => _owner.RemoveFilter(this);
    [RelayCommand] private void MakeAlwaysOn() => _owner.SetLifetime(this, FilterLifetime.AlwaysOn);
    [RelayCommand] private void MakeOnDemand() => _owner.SetLifetime(this, FilterLifetime.OnDemand);
    [RelayCommand] private void MakeSession() => _owner.SetLifetime(this, FilterLifetime.Session);
}

/// <summary>A headline number.</summary>
public sealed record Kpi(string Title, string Value, string Note);
