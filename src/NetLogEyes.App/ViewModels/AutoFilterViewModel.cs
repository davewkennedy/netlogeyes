using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.App.ViewModels;

/// <summary>A value in an autofilter checkbox list, with how many lines have it.</summary>
public sealed partial class ValueChoice : ObservableObject
{
    public ValueChoice(string value, long count, bool isChecked)
    {
        Value = value;
        Count = count;
        _isChecked = isChecked;
    }

    public string Value { get; }
    public string Text => Value.Length == 0 ? "(empty)" : Value;
    public long Count { get; }
    public string CountText => Count.ToString("N0");
    [ObservableProperty] private bool _isChecked;
}

/// <summary>
/// The menu under a raw log column heading (REQUIREMENTS 10.9): sort, then a
/// checkbox list of values (few values) or a live search of the column (many).
/// Every choice becomes a This session filter (10.9.8).
/// </summary>
public sealed partial class AutoFilterViewModel : ObservableObject
{
    private readonly RawLogViewModel _owner;
    private CancellationTokenSource? _search;

    public AutoFilterViewModel(RawLogViewModel owner, RawColumnVM column)
    {
        _owner = owner;
        Column = column;
        IsTime = column.Column == RawColumn.Time;
        if (IsTime) Message = null;
        else if (column.Field is null) Message = "This column can't be filtered yet; sort it instead.";
        else _ = LoadAsync();
    }

    public RawColumnVM Column { get; }
    public string Title => Column.Name;
    public bool IsTime { get; }
    public MainViewModel Main => _owner.Main;
    public string FieldName => Column.Field is { } f ? FilterDefinition.FieldName(f).ToLowerInvariant() : "";

    [ObservableProperty] private bool _loading;
    [ObservableProperty] private string? _message;
    [ObservableProperty] private bool _isList;
    [ObservableProperty] private bool _isSearch;
    /// <summary>Filters made here apply to the raw log only, instead of everywhere (REQUIREMENTS 8.7).</summary>
    [ObservableProperty] private bool _rawLogOnly;
    public bool HasMessage => Message is not null;
    partial void OnMessageChanged(string? value) => OnPropertyChanged(nameof(HasMessage));

    // -------------------------------------------------------------- sort

    [RelayCommand] private void SortAscending() => _owner.Sort(Column.Column, descending: false);
    [RelayCommand] private void SortDescending() => _owner.Sort(Column.Column, descending: true);

    // -------------------------------------------------- checkbox list

    public ObservableCollection<ValueChoice> Values { get; } = new();

    private async Task LoadAsync()
    {
        if (_owner.Info is not { } info || Column.Field is not { } field) { Message = "Nothing loaded yet."; return; }
        Loading = true;
        var col = Column.Column;
        var values = await _owner.Data.RunAsync(d => Panel.Try(() => d.RawLog.DistinctValues(info.RawLog, col)));
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            Loading = false;
            if (values is null) { Message = "Filtering by value is " + Panel.NotAvailable.ToLowerInvariant(); return; }
            if (values.Count > RawLog.CheckboxListMax)
            {
                IsSearch = true;
                return;
            }
            // Tick what the current filters let through.
            var mine = Main.Filters.Where(c => c.Enabled && c.Filter.Field == field).Select(c => c.Filter).ToList();
            var shown = mine.Where(f => f.Action == FilterAction.ShowOnly).Select(f => f.Value).ToList();
            var hidden = mine.Where(f => f.Action == FilterAction.Hide).Select(f => f.Value).ToList();
            RawLogOnly = mine.Count > 0 && mine.All(f => f.Scope == FilterScope.RawLogOnly);
            foreach (var v in values)
            {
                bool on = (shown.Count == 0 || shown.Contains(v.Value, StringComparer.OrdinalIgnoreCase))
                          && !hidden.Contains(v.Value, StringComparer.OrdinalIgnoreCase);
                Values.Add(new ValueChoice(v.Value, v.Count, on));
            }
            IsList = true;
        });
    }

    [RelayCommand] private void SelectAll() { foreach (var v in Values) v.IsChecked = true; }
    [RelayCommand] private void SelectNone() { foreach (var v in Values) v.IsChecked = false; }

    /// <summary>
    /// Turns the ticks into filters, using the smaller set: Show only the
    /// ticked values, or Hide the unticked ones. All ticked = no filter.
    /// </summary>
    public static IReadOnlyList<(string Value, FilterAction Action)> FiltersFor(
        IReadOnlyCollection<string> ticked, IReadOnlyCollection<string> unticked)
    {
        if (unticked.Count == 0) return Array.Empty<(string, FilterAction)>();
        return ticked.Count > 0 && ticked.Count < unticked.Count
            ? ticked.Select(v => (v, FilterAction.ShowOnly)).ToList()
            : unticked.Select(v => (v, FilterAction.Hide)).ToList();
    }

    [RelayCommand]
    private void Apply()
    {
        if (Column.Field is not { } field || !IsList) return;
        var wanted = FiltersFor(
            Values.Where(v => v.IsChecked).Select(v => v.Value).ToList(),
            Values.Where(v => !v.IsChecked).Select(v => v.Value).ToList());
        Main.SetFieldFilters(field, wanted, Scope);
    }

    [RelayCommand]
    private void Clear()
    {
        if (Column.Field is { } field) Main.SetFieldFilters(field, Array.Empty<(string, FilterAction)>(), Scope);
    }

    private FilterScope Scope => RawLogOnly ? FilterScope.RawLogOnly : FilterScope.Everywhere;

    // ------------------------------------------------------------- search

    [ObservableProperty] private string _searchText = "";
    [ObservableProperty] private IReadOnlyList<ValueCount> _matches = Array.Empty<ValueCount>();
    [ObservableProperty] private string _matchText = "Type to search this column.";
    /// <summary>The one checkbox that selects every match (REQUIREMENTS 10.9.5).</summary>
    [ObservableProperty] private bool _allMatches;
    [ObservableProperty] private string _allMatchesText = "All matches";
    public bool CanApplySearch => AllMatches && SearchText.Trim().Length > 0;
    partial void OnAllMatchesChanged(bool value) => OnPropertyChanged(nameof(CanApplySearch));

    partial void OnSearchTextChanged(string value)
    {
        OnPropertyChanged(nameof(CanApplySearch));
        _search?.Cancel();
        var cts = _search = new CancellationTokenSource();
        _ = SearchAsync(value.Trim(), cts.Token);
    }

    /// <summary>Live search of this column only, about 250 ms after typing stops (REQUIREMENTS 10.9.3, 10.9.4).</summary>
    private async Task SearchAsync(string text, CancellationToken ct)
    {
        try { await Task.Delay(250, ct); }
        catch (TaskCanceledException) { return; }
        if (text.Length == 0)
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                Matches = Array.Empty<ValueCount>();
                MatchText = "Type to search this column.";
                AllMatches = false;
            });
            return;
        }
        if (_owner.Info is not { } info) return;
        var col = Column.Column;
        var found = await _owner.Data.RunAsync(d => Panel.Try(() => d.RawLog.Search(info.RawLog, col, text)));
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (ct.IsCancellationRequested) return;
            if (found is null) { MatchText = "Search is " + Panel.NotAvailable.ToLowerInvariant(); return; }
            Matches = found;
            long lines = found.Sum(m => m.Count);
            string more = found.Count >= 200 ? "200+" : found.Count.ToString("N0");
            MatchText = found.Count == 0 ? "No values contain that." : $"{more} values, {lines:N0} lines";
            AllMatchesText = $"All {more} matching values (\"*{text}*\")";
            AllMatches = found.Count > 0;
        });
    }

    /// <summary>Show only every value containing the text: one filter "*text*".</summary>
    [RelayCommand]
    private void ApplySearch() => SearchFilter(FilterAction.ShowOnly);

    [RelayCommand]
    private void HideSearch() => SearchFilter(FilterAction.Hide);

    private void SearchFilter(FilterAction action)
    {
        var text = SearchText.Trim();
        if (Column.Field is not { } field || text.Length == 0 || !AllMatches) return;
        Main.SetFieldFilters(field, new[] { ($"*{text}*", action) }, Scope);
    }
}
