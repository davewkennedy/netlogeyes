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
    public ValueChoice(string value, long count, bool isChecked, string? shown = null)
    {
        Value = value;
        Count = count;
        _isChecked = isChecked;
        Shown = shown ?? value;
    }

    public string Value { get; }
    /// <summary>The value as shown (MainViewModel.Display: masked when Mask IP addresses is on).</summary>
    public string Shown { get; }
    public string Text => Value.Length == 0 ? "(empty)" : Shown;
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
        if (IsTime) StartTimeRange();
        else if (column.IsExtra) Message = "This field is shown as the log wrote it; it can't be sorted or filtered.";
        else if (column.Column == RawColumn.Site)
            Message = "To see fewer sites, untick them on the Sites screen, or pick one in the site box.";
        else if (column.Field is null) Message = "This column can't be filtered yet; sort it instead.";
        else _ = LoadAsync();
    }

    /// <summary>Sort buttons: every column but the site's extra fields.</summary>
    public bool CanSort => !Column.IsExtra;

    // -------------------------------------------------- time range (10.9.6)

    private const string TimeFormat = "yyyy-MM-dd HH:mm";
    private static readonly string[] TimeFormats = { "yyyy-MM-dd HH:mm", "yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd H:mm", "yyyy-MM-dd" };

    [ObservableProperty] private string _fromText = "";
    [ObservableProperty] private string _toText = "";
    [ObservableProperty] private string? _rangeError;
    public string ZoneHint => "In " + ScopeInfo.ZoneName(Main.Zone) + ", as yyyy-mm-dd hh:mm. Leave one empty for no limit; the end is not included. A time that happens twice (when daylight saving ends) takes in both.";

    private void StartTimeRange()
    {
        FromText = _owner.FromUtc is { } f ? Local(f) : "";
        ToText = _owner.ToUtc is { } t ? Local(t) : "";
    }

    private string Local(DateTime utc) =>
        TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), Main.Zone)
            .ToString(TimeFormat, System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>
    /// Text in the app's zone to UTC; null if empty, false if it can't be read.
    /// A typed time in the app's zone, as UTC. A time that happens twice
    /// (the repeated hour when daylight saving ends) is read the widest way:
    /// a start is the first one, an end the second, so the range covers
    /// both and no line in that hour is left out (<paramref name="twice"/>: it
    /// did). The chip then shows each such time with its UTC offset.
    /// </summary>
    private bool TryUtc(string text, bool isEnd, out DateTime? utc, out bool twice)
    {
        utc = null;
        twice = false;
        if (string.IsNullOrWhiteSpace(text)) return true;
        if (!DateTime.TryParseExact(text.Trim(), TimeFormats, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.None, out var local)) return false;
        local = DateTime.SpecifyKind(local, DateTimeKind.Unspecified);
        // A time skipped by a daylight saving change: the first one that exists.
        for (int i = 0; i < 240 && Main.Zone.IsInvalidTime(local); i++) local = local.AddMinutes(1);
        if (Main.Zone.IsAmbiguousTime(local))
        {
            var offsets = Main.Zone.GetAmbiguousTimeOffsets(local);
            // The first time has the larger offset (daylight time), the second the smaller.
            var offset = isEnd ? offsets.Min() : offsets.Max();
            utc = DateTime.SpecifyKind(local - offset, DateTimeKind.Utc);
            twice = true;
            return true;
        }
        utc = TimeZoneInfo.ConvertTimeToUtc(local, Main.Zone);
        return true;
    }

    /// <summary>Show the lines from/to the typed times. True = applied (the menu can close).</summary>
    public bool ApplyRange()
    {
        if (!TryUtc(FromText, false, out var from, out _)) { RangeError = $"\"{FromText}\" isn't a time like 2026-12-09 14:00."; return false; }
        if (!TryUtc(ToText, true, out var to, out _)) { RangeError = $"\"{ToText}\" isn't a time like 2026-12-09 15:00."; return false; }
        if (from is { } f && to is { } t && t <= f) { RangeError = "The end must be after the start."; return false; }
        RangeError = null;
        _owner.SetTimeRange(from, to);
        return true;
    }

    /// <summary>A quick choice: "hour", "day" (last 24 hours), "today" or "yesterday".</summary>
    public void Quick(string which)
    {
        var now = DateTime.UtcNow;
        var (from, to) = which switch
        {
            "hour" => RawLogRange.LastHour(now),
            "day" => RawLogRange.LastHours(now, 24),
            "today" => RawLogRange.Today(Main.Zone, now),
            _ => RawLogRange.Yesterday(Main.Zone, now),
        };
        FromText = Local(from);
        ToText = Local(to);
        RangeError = null;
        _owner.SetTimeRange(from, to);
    }

    public void ClearRange()
    {
        FromText = ToText = "";
        RangeError = null;
        _owner.ClearTimeRange();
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
        var scope = _owner.MenuScope(info);
        var values = await _owner.Data.ValuesAsync(v => v.DistinctValues(scope, col), r => r.DistinctValues(scope, col));
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            Loading = false;
            if (values.Count > RawLog.CheckboxListMax)
            {
                IsSearch = true;
                return;
            }
            // Tick what the current filters let through.
            var mine = Main.Filters.Where(c => c.Enabled && c.Filter.Field == field).Select(c => c.Filter).ToList();
            var shown = mine.Where(f => f.Action == FilterAction.ShowOnly).Select(f => f.Value).ToList();
            var hidden = mine.Where(f => f.Action == FilterAction.Hide).Select(f => f.Value).ToList();
            RawLogOnly = mine.Count > 0 ? mine.All(f => f.Scope == FilterScope.RawLogOnly) : Main.DefaultScope == FilterScope.RawLogOnly;
            foreach (var v in values)
            {
                bool on = (shown.Count == 0 || shown.Contains(v.Value, StringComparer.OrdinalIgnoreCase))
                          && !hidden.Contains(v.Value, StringComparer.OrdinalIgnoreCase);
                Values.Add(new ValueChoice(v.Value, v.Count, on, Main.Display(field, v.Value)));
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
        _owner.FilterUsed?.Invoke();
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
        var scope = _owner.MenuScope(info);
        var found = await _owner.Data.ValuesAsync(v => v.Search(scope, col, text), r => r.Search(scope, col, text));
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (ct.IsCancellationRequested) return;
            Matches = found.Select(m => m with { Value = Main.Display(Column.Field, m.Value) }).ToList();   // for the screen only
            long lines = found.Sum(m => m.Count);
            string more = found.Count >= 200 ? "200+" : found.Count.ToString("N0");
            MatchText = found.Count == 0 ? "No values contain that." : $"{more} values, {lines:N0} lines";
            AllMatchesText = $"All {more} matching values (\"*{Main.Display(text)}*\")";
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
        _owner.FilterUsed?.Invoke();
    }
}
