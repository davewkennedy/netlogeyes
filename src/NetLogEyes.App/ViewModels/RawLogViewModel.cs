using System.Collections.ObjectModel;
using System.Globalization;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Services;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Export;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>A raw log column: heading, width, place, filter and sort state.</summary>
public sealed partial class RawColumnVM : ObservableObject
{
    private readonly RawLogViewModel _owner;

    public RawColumnVM(RawLogViewModel owner, RawColumn column)
    {
        _owner = owner;
        Column = column;
        Field = RawLog.FilterFieldFor(column);
    }

    public RawColumn Column { get; }
    public FilterField? Field { get; }
    public string Header => RawColumns.Header(Column);
    public string Name => RawColumns.Name(Column);
    public double Width => RawColumns.Width(Column, _owner.AgentText);
    public bool RightAlign => RawColumns.RightAlign(Column);

    [ObservableProperty] private bool _isVisible;
    [ObservableProperty] private bool _isFiltered;
    [ObservableProperty] private string _sortGlyph = "";
    /// <summary>The autofilter menu while it is open.</summary>
    [ObservableProperty] private AutoFilterViewModel? _menu;

    partial void OnIsVisibleChanged(bool value) => _owner.ColumnsChanged();

    public void WidthChanged() => OnPropertyChanged(nameof(Width));

    [RelayCommand] private void Open() => Menu = new AutoFilterViewModel(_owner, this);
    [RelayCommand] private void MoveUp() => _owner.Move(this, -1);
    [RelayCommand] private void MoveDown() => _owner.Move(this, +1);
}

/// <summary>One cell of a raw log line.</summary>
public sealed class RawCellVM
{
    public RawCellVM(RawRowVM row, RawColumnVM column, string text, string? filterValue)
    {
        Row = row;
        Column = column;
        Text = text;
        FilterValue = filterValue;
    }

    public RawRowVM Row { get; }
    public RawColumnVM Column { get; }
    public string Text { get; }
    /// <summary>The value a Show only / Hide on this cell uses; null = can't filter.</summary>
    public string? FilterValue { get; }
    public double Width => Column.Width;
    public bool RightAlign => Column.RightAlign;
    public bool Mono => Column.Column is RawColumn.Time or RawColumn.Ip or RawColumn.Method or RawColumn.Page
        or RawColumn.Query or RawColumn.Status or RawColumn.ServerIp;
    private int Status => Row.Row.Status;
    public bool S2 => Column.Column == RawColumn.Status && Status is >= 200 and < 300;
    public bool S3 => Column.Column == RawColumn.Status && Status is >= 300 and < 400;
    public bool S4 => Column.Column == RawColumn.Status && Status is >= 400 and < 500;
    public bool S5 => Column.Column == RawColumn.Status && Status >= 500;
    private bool IsLabel => Column.Column == RawColumn.Label;
    public bool LUnsure => IsLabel && Row.Row.Label == VisitorLabel.Unsure;
    public bool LLikely => IsLabel && Row.Row.Label == VisitorLabel.LikelyBot;
    public bool LKnown => IsLabel && Row.Row.Label == VisitorLabel.KnownBot;
    public string ToolTip => Text.Length > 24 ? Text : "";
}

/// <summary>One line of the raw log, expandable to its full detail (REQUIREMENTS 10.7).</summary>
public sealed partial class RawRowVM : ObservableObject
{
    public RawRowVM(RawRow row) => Row = row;

    public RawRow Row { get; }
    [ObservableProperty] private IReadOnlyList<RawCellVM> _cells = Array.Empty<RawCellVM>();
    [ObservableProperty] private bool _isExpanded;
    [ObservableProperty] private RawDetailVM? _detail;
    [ObservableProperty] private string? _detailMessage;
}

public sealed record RawFieldItem(string Name, string Value);

/// <summary>The expanded part of a line: every field, the original line, file and reason.</summary>
public sealed class RawDetailVM
{
    public RawDetailVM(RawDetail d, TimeZoneInfo zone, Func<string, string> showIp)
    {
        var t = DateTime.SpecifyKind(d.Row.TimestampUtc, DateTimeKind.Utc);
        var local = TimeZoneInfo.ConvertTimeFromUtc(t, zone);
        var offset = zone.GetUtcOffset(t);
        string ip = d.Row.Ip, shown = showIp(ip);
        string Masked(string s) => shown == ip || ip.Length == 0 ? s : s.Replace(ip, shown);
        Fields = d.Fields.Select(f => new RawFieldItem(f.Key, Masked(f.Value))).ToList();
        HasOriginal = d.OriginalLine is not null;
        OriginalLine = d.OriginalLine is { } line ? Masked(line) : "The log file has moved or changed since it was imported, so the original line can't be shown.";
        FileText = $"{Path.GetFileName(d.FilePath)}, line {d.LineNumber:N0}";
        FilePath = d.FilePath;
        TimeText = new DateTimeOffset(DateTime.SpecifyKind(local, DateTimeKind.Unspecified), offset)
            .ToString(offset == TimeSpan.Zero ? "yyyy-MM-dd'T'HH:mm:ss'Z'" : "yyyy-MM-dd'T'HH:mm:sszzz", CultureInfo.InvariantCulture);
        LabelText = VisitorLabels.Display(d.Row.Label) + (d.Row.LabelOverridden ? " (set by you)" : "");
        Reason = d.Row.Reason;
        AgentText = d.Row.Agent;
    }

    public IReadOnlyList<RawFieldItem> Fields { get; }
    public bool HasOriginal { get; }
    public string OriginalLine { get; }
    public string FileText { get; }
    public string FilePath { get; }
    public string TimeText { get; }
    public string LabelText { get; }
    public string Reason { get; }
    public string AgentText { get; }
}

/// <summary>Column names, headings, widths and the defaults (REQUIREMENTS 10.5).</summary>
public static class RawColumns
{
    public static readonly IReadOnlyList<RawColumn> Defaults = new[]
    {
        RawColumn.Time, RawColumn.Ip, RawColumn.Method, RawColumn.Page, RawColumn.Query, RawColumn.Status,
        RawColumn.TimeTaken, RawColumn.Referrer, RawColumn.Agent, RawColumn.Label,
    };

    public static string Header(RawColumn c) => c switch
    {
        RawColumn.Ip => "IP",
        RawColumn.TimeTaken => "MS",
        RawColumn.Agent => "AGENT",
        RawColumn.SubStatus => "SUB",
        RawColumn.Win32Status => "WIN32",
        RawColumn.BrowserVersion => "VERSION",
        RawColumn.Os => "OS",
        RawColumn.ServerIp => "SERVER IP",
        RawColumn.UserName => "USER",
        RawColumn.BytesSent => "SENT",
        RawColumn.BytesReceived => "RECEIVED",
        _ => c.ToString().ToUpperInvariant(),
    };

    public static string Name(RawColumn c) => c switch
    {
        RawColumn.Time => "Date and time",
        RawColumn.Ip => "IP address",
        RawColumn.Query => "Query string",
        RawColumn.Status => "Status",
        RawColumn.SubStatus => "Sub-status",
        RawColumn.Win32Status => "Win32 status",
        RawColumn.TimeTaken => "Time taken (ms)",
        RawColumn.Agent => "User agent (browser · OS)",
        RawColumn.BrowserVersion => "Browser version",
        RawColumn.Os => "Operating system",
        RawColumn.ServerIp => "Server IP",
        RawColumn.UserName => "User name",
        RawColumn.BytesSent => "Bytes sent",
        RawColumn.BytesReceived => "Bytes received",
        _ => c.ToString(),
    };

    public static double Width(RawColumn c, bool agentText) => c switch
    {
        // The defaults add up to about 1,080 px: the table fits a 1,360 px window.
        RawColumn.Time => 128,
        RawColumn.Ip => 126,
        RawColumn.Method => 80,
        RawColumn.Page => 160,
        RawColumn.Query => 96,
        RawColumn.Status => 76,
        RawColumn.SubStatus or RawColumn.Port => 52,
        RawColumn.Win32Status => 62,
        RawColumn.TimeTaken => 50,
        RawColumn.Referrer => 128,
        RawColumn.Agent => agentText ? 360 : 160,
        RawColumn.Browser => 110,
        RawColumn.BrowserVersion => 74,
        RawColumn.Os => 96,
        RawColumn.Device => 80,
        RawColumn.Label => 96,
        RawColumn.ServerIp => 118,
        RawColumn.Host => 140,
        _ => 90,
    };

    public static bool RightAlign(RawColumn c) =>
        c is RawColumn.TimeTaken or RawColumn.BytesSent or RawColumn.BytesReceived or RawColumn.Port;

    /// <summary>The text a cell shows.</summary>
    public static string Text(RawRow r, RawColumn c, TimeZoneInfo zone, bool agentText, bool maskIp) => c switch
    {
        RawColumn.Time => TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(r.TimestampUtc, DateTimeKind.Utc), zone)
            .ToString("MMM d HH:mm:ss", CultureInfo.CurrentCulture),
        RawColumn.Ip => maskIp ? IpRange.Mask(r.Ip) : r.Ip,
        RawColumn.Method => r.Method,
        RawColumn.Page => r.Page,
        RawColumn.Query => r.Query ?? "",
        RawColumn.Status => r.Status.ToString(CultureInfo.InvariantCulture),
        RawColumn.SubStatus => r.SubStatus?.ToString(CultureInfo.InvariantCulture) ?? "",
        RawColumn.Win32Status => r.Win32Status?.ToString(CultureInfo.InvariantCulture) ?? "",
        RawColumn.TimeTaken => r.TimeTakenMs?.ToString("N0", CultureInfo.CurrentCulture) ?? "",
        RawColumn.Referrer => r.Referrer ?? "",
        RawColumn.Agent => agentText ? r.Agent : ParsedAgent(r),
        RawColumn.Browser => r.Browser,
        RawColumn.BrowserVersion => r.BrowserVersion,
        RawColumn.Os => r.Os,
        RawColumn.Device => r.Device,
        RawColumn.Label => VisitorLabels.Display(r.Label) + (r.LabelOverridden ? "*" : ""),
        RawColumn.ServerIp => r.ServerIp ?? "",
        RawColumn.Port => r.Port?.ToString(CultureInfo.InvariantCulture) ?? "",
        RawColumn.UserName => r.UserName ?? "",
        RawColumn.Host => r.Host ?? "",
        RawColumn.BytesSent => r.BytesSent?.ToString("N0", CultureInfo.CurrentCulture) ?? "",
        RawColumn.BytesReceived => r.BytesReceived?.ToString("N0", CultureInfo.CurrentCulture) ?? "",
        _ => "",
    };

    /// <summary>The value a Show only / Hide on a cell uses: the stored value, not the display text.</summary>
    public static string? FilterValue(RawRow r, RawColumn c) => RawLog.FilterFieldFor(c) is null ? null : c switch
    {
        RawColumn.Ip => r.Ip,
        RawColumn.Method => r.Method,
        RawColumn.Page => r.Page,
        RawColumn.Query => string.IsNullOrEmpty(r.Query) ? null : r.Query,
        RawColumn.Status => r.Status.ToString(CultureInfo.InvariantCulture),
        RawColumn.Referrer => string.IsNullOrEmpty(r.Referrer) ? null : r.Referrer,
        RawColumn.Agent => r.Agent,
        RawColumn.Browser => r.Browser,
        RawColumn.Os => r.Os,
        RawColumn.Device => r.Device,
        RawColumn.Label => VisitorLabels.Display(r.Label),
        _ => null,
    };

    private static string ParsedAgent(RawRow r)
    {
        var b = string.IsNullOrEmpty(r.BrowserVersion) ? r.Browser : $"{r.Browser} {Major(r.BrowserVersion)}";
        return r.Os is { Length: > 0 } os && os != "Unknown" ? $"{b} · {os}" : b;
    }

    private static string Major(string v) => v.Split('.')[0];
}

/// <summary>
/// The Raw log screen (REQUIREMENTS 10): one page of lines at a time, newest
/// first, with a column chooser, autofilter menus and expandable lines.
/// </summary>
public sealed partial class RawLogViewModel : ObservableObject
{
    public const int PageSize = 200;

    private readonly MainViewModel _main;
    private readonly DataService _data;
    private readonly AppSettings _settings;
    private ScopeInfo? _info;
    private int _version;
    private bool _loadingColumns;

    public RawLogViewModel(MainViewModel main, DataService data, AppSettings settings)
    {
        _main = main;
        _data = data;
        _settings = settings;
        _agentText = settings.RawAgentText;
        LoadColumns();
        Sort(RawColumn.Time, true);
    }

    public MainViewModel Main => _main;
    public DataService Data => _data;

    // ------------------------------------------------------------- columns

    /// <summary>Every column in display order; hidden ones after the visible ones.</summary>
    public ObservableCollection<RawColumnVM> AllColumns { get; } = new();
    [ObservableProperty] private IReadOnlyList<RawColumnVM> _columns = Array.Empty<RawColumnVM>();
    [ObservableProperty] private double _tableWidth;

    private void LoadColumns()
    {
        _loadingColumns = true;
        var saved = (_settings.RawColumns ?? new List<string>())
            .Select(n => Enum.TryParse<RawColumn>(n, out var c) ? c : (RawColumn?)null)
            .OfType<RawColumn>().Distinct().ToList();
        if (saved.Count == 0) saved = RawColumns.Defaults.ToList();
        AllColumns.Clear();
        foreach (var c in saved) AllColumns.Add(new RawColumnVM(this, c) { IsVisible = true });
        foreach (var c in Enum.GetValues<RawColumn>().Except(saved)) AllColumns.Add(new RawColumnVM(this, c));
        _loadingColumns = false;
        ColumnsChanged(save: false);
    }

    /// <summary>A column was shown, hidden or moved (REQUIREMENTS 10.3, 10.4).</summary>
    public void ColumnsChanged(bool save = true)
    {
        if (_loadingColumns) return;
        if (!AllColumns.Any(c => c.IsVisible))
        {
            // Keep at least one column so the table can't vanish.
            _loadingColumns = true;
            AllColumns[0].IsVisible = true;
            _loadingColumns = false;
        }
        Columns = AllColumns.Where(c => c.IsVisible).ToList();
        TableWidth = Columns.Sum(c => c.Width) + 8;
        if (save) _settings.RawColumns = Columns.Select(c => c.Column.ToString()).ToList();
        RebuildCells();
    }

    public void Move(RawColumnVM column, int by)
    {
        int i = AllColumns.IndexOf(column), j = i + by;
        if (i < 0 || j < 0 || j >= AllColumns.Count) return;
        AllColumns.Move(i, j);
        ColumnsChanged();
    }

    [RelayCommand]
    private void ResetColumns()
    {
        _settings.RawColumns = null;
        LoadColumns();
        foreach (var c in AllColumns) c.SortGlyph = c.Column == SortBy ? (SortDescending ? "▼" : "▲") : "";
        FiltersChanged();
    }

    /// <summary>Agent column: "Browser · OS" or the text as written (REQUIREMENTS 10.6).</summary>
    [ObservableProperty] private bool _agentText;
    partial void OnAgentTextChanged(bool value)
    {
        _settings.RawAgentText = value;
        foreach (var c in AllColumns) c.WidthChanged();
        ColumnsChanged(save: false);
    }

    /// <summary>Mask the last part of addresses on screen (REQUIREMENTS 11.8): the one saved setting.</summary>
    public bool MaskIps
    {
        get => _main.MaskIps;
        set => _main.MaskIps = value;
    }

    /// <summary>The mask setting changed (here or on the Bots screen).</summary>
    public void MaskChanged()
    {
        OnPropertyChanged(nameof(MaskIps));
        RebuildCells();
        // Open lines were built with the old setting: close them and read again when opened.
        foreach (var r in Rows) { r.IsExpanded = false; r.Detail = null; }
    }

    /// <summary>Called when filters change: funnel icons on filtered columns (REQUIREMENTS 10.9.7).</summary>
    public void FiltersChanged()
    {
        var active = _main.Filters.Where(c => c.Enabled).Select(c => c.Filter.Field).ToHashSet();
        foreach (var c in AllColumns) c.IsFiltered = c.Field is { } f && active.Contains(f);
        // The time column follows the global range.
        foreach (var c in AllColumns.Where(c => c.Column == RawColumn.Time)) c.IsFiltered = _main.SelectedRange.Days > 0;
    }

    // ---------------------------------------------------------------- sort

    [ObservableProperty] private RawColumn _sortBy = RawColumn.Time;
    [ObservableProperty] private bool _sortDescending = true;
    public bool IsSorted => !(SortBy == RawColumn.Time && SortDescending);
    public string SortText => IsSorted
        ? $"Sorted by {RawColumns.Name(SortBy).ToLowerInvariant()}, {(SortDescending ? "descending" : "ascending")} (raw log only)"
        : "Newest first";

    /// <summary>Sorts the raw log only; shown, not saved (REQUIREMENTS 10.9.1, 10.9.9).</summary>
    public void Sort(RawColumn column, bool descending)
    {
        SortBy = column;
        SortDescending = descending;
        foreach (var c in AllColumns) c.SortGlyph = c.Column == column ? (descending ? "▼" : "▲") : "";
        OnPropertyChanged(nameof(IsSorted));
        OnPropertyChanged(nameof(SortText));
        if (_info is { } i) _ = RefreshAsync(i, resetPage: true);
    }

    [RelayCommand] private void ClearSort() => Sort(RawColumn.Time, true);

    // --------------------------------------------------------------- lines

    [ObservableProperty] private IReadOnlyList<RawRowVM> _rows = Array.Empty<RawRowVM>();
    [ObservableProperty] private long? _total;
    [ObservableProperty] private int _offset;
    [ObservableProperty] private string? _message;
    [ObservableProperty] private string _pageText = "";
    [ObservableProperty] private string _zoneText = "";
    [ObservableProperty] private bool _canNewer;
    [ObservableProperty] private bool _canOlder;
    public bool HasMessage => Message is not null;
    partial void OnMessageChanged(string? value) => OnPropertyChanged(nameof(HasMessage));

    // ------------------------------------------------------------- CSV export
    // Every matching line (not one page), in the visible columns and their
    // order, sorted as on screen (12.8-12.10).

    [ObservableProperty] private bool _csvOpen;
    [ObservableProperty] private bool _csvUtc;
    [ObservableProperty] private bool _csvMask;
    [ObservableProperty] private bool _csvBusy;
    [ObservableProperty] private string? _csvText;
    private CancellationTokenSource? _csvCancel;

    public string CsvZoneApp => "Times as in the app (" + ScopeInfo.ZoneName(_main.Zone) + ")";
    public string CsvIntro => (Total is { } t ? $"All {t:N0} lines that match" : "All the lines that match")
        + " the range and filters, not just this page, in the columns shown and their order, sorted as on screen. "
        + "Times are ISO 8601 with the offset.";

    [RelayCommand]
    private void OpenCsv()
    {
        CsvUtc = _main.UseUtc;
        CsvMask = _main.MaskIps;
        CsvText = null;
        OnPropertyChanged(nameof(CsvZoneApp));
        OnPropertyChanged(nameof(CsvIntro));
        CsvOpen = true;
    }

    [RelayCommand]
    private void CloseCsv()
    {
        if (CsvBusy) _csvCancel?.Cancel();
        else CsvOpen = false;
    }

    [RelayCommand]
    private async Task SaveCsvAsync()
    {
        if (_main.PickSavePath is not { } pick) return;
        var path = await pick("Export the raw log as CSV",
            $"netlogeyes-raw-log-{DateTime.Now:yyyy-MM-dd}.csv", "csv");
        if (path is not null) await ExportCsvAsync(path);
    }

    /// <summary>Writes the CSV to <paramref name="path"/>; Cancel stops it and removes the part file.</summary>
    public async Task<long?> ExportCsvAsync(string path)
    {
        if (_info is not { } info) return null;
        var q = new RawLogQuery { Scope = info.RawLog, SortBy = SortBy, Descending = SortDescending, Offset = 0, Limit = int.MaxValue };
        var columns = Columns.Select(c => c.Column).ToList();
        var zone = CsvUtc ? TimeZoneInfo.Utc : _main.Zone;
        bool mask = CsvMask;
        // Stop, or closing the app, cancels it.
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(_main.ShutdownToken);
        _csvCancel = cts;
        CsvBusy = true;
        CsvText = Total is { } t ? $"Writing {t:N0} lines..." : "Writing...";
        var temp = PartFile.For(path);
        bool done = false;
        try
        {
            long n = await _data.RunAsync(d =>
            {
                // Removed here, on the data thread, when it stops: the UI
                // thread may be closing the app and never come back to it.
                try
                {
                    using (var w = new StreamWriter(temp, false, new System.Text.UTF8Encoding(false)))
                    {
                        long lines = CsvExport.WriteRawLog(d.RawLog, q, columns, zone, mask, w, cts.Token);
                        w.Flush();
                        cts.Token.ThrowIfCancellationRequested();
                        return lines;
                    }
                }
                catch
                {
                    PartFile.Delete(temp);
                    throw;
                }
            });
            File.Move(temp, path, overwrite: true);
            done = true;
            CsvText = null;
            CsvOpen = false;
            _main.Status = $"Saved {n:N0} lines to {Path.GetFileName(path)}.";
            return n;
        }
        catch (OperationCanceledException)
        {
            CsvText = "Stopped. Nothing was saved.";
        }
        catch (NotImplementedException)
        {
            CsvText = "CSV export is " + Panel.NotAvailable.ToLowerInvariant();
        }
        catch (Exception e)
        {
            // Never out of the command: say what happened instead.
            CsvText = "Couldn't write the file: " + e.Message;
            AppLog.Write("CSV export failed: " + e);
        }
        finally
        {
            if (!done) PartFile.Delete(temp);
            CsvBusy = false;
            _csvCancel = null;
        }
        return null;
    }

    /// <summary>"N lines hidden by People only", or null.</summary>
    [ObservableProperty] private string? _hiddenText;

    /// <summary>One click: turn People only off to see the hidden lines.</summary>
    [RelayCommand]
    private void ShowHidden() => _main.PeopleOnly = false;

    public async Task RefreshAsync(ScopeInfo info, bool resetPage)
    {
        _info = info;
        if (resetPage) Offset = 0;
        int version = ++_version;
        var q = new RawLogQuery
        {
            Scope = info.RawLog, SortBy = SortBy, Descending = SortDescending, Offset = Offset, Limit = PageSize,
        };
        bool people = q.Scope.PeopleOnly;
        var (rows, total, all) = await _data.RunAsync(d => (
            Panel.Try(() => d.RawLog.Rows(q)),
            Panel.TryValue(() => d.RawLog.Count(q.Scope)),
            // People only hides bot lines here too: say how many (same scope, bots in).
            people ? Panel.TryValue(() => d.RawLog.Count(info.RawLogWithBots)) : null));
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (version != _version) return;
            Total = total;
            long hidden = total is { } shown && all is { } every ? every - shown : 0;
            HiddenText = hidden > 0 ? $"{hidden:N0} lines hidden by People only" : null;
            Message = rows is null ? "The raw log is " + Panel.NotAvailable.ToLowerInvariant()
                : rows.Count == 0 ? "No lines match the range and filters." : null;
            Rows = (rows ?? Array.Empty<RawRow>()).Select(r => new RawRowVM(r)).ToList();
            RebuildCells();
            int first = Rows.Count == 0 ? 0 : Offset + 1, last = Offset + Rows.Count;
            PageText = total is { } t
                ? (Rows.Count == 0 ? $"{t:N0} lines" : $"Lines {first:N0}-{last:N0} of {t:N0}")
                : (Rows.Count == 0 ? "" : $"Lines {first:N0}-{last:N0}");
            ZoneText = (UseUtcText(info.Zone));
            CanNewer = Offset > 0;
            CanOlder = rows is { Count: PageSize } && (total is null || last < total);
        });
    }

    private static string UseUtcText(TimeZoneInfo zone) =>
        "times in " + ScopeInfo.ZoneName(zone);

    [RelayCommand]
    private void Older()
    {
        if (_info is null || !CanOlder) return;
        Offset += PageSize;
        _ = RefreshAsync(_info, resetPage: false);
    }

    [RelayCommand]
    private void Newer()
    {
        if (_info is null || Offset == 0) return;
        Offset = Math.Max(0, Offset - PageSize);
        _ = RefreshAsync(_info, resetPage: false);
    }

    private void RebuildCells()
    {
        var zone = _info?.Zone ?? _main.Zone;
        var cols = Columns;
        foreach (var row in Rows)
            row.Cells = cols.Select(c => new RawCellVM(row, c,
                RawColumns.Text(row.Row, c.Column, zone, AgentText, MaskIps),
                RawColumns.FilterValue(row.Row, c.Column))).ToList();
    }

    /// <summary>Click a line: show or hide its full detail (REQUIREMENTS 10.7).</summary>
    public async Task ToggleAsync(RawRowVM row)
    {
        if (row.IsExpanded) { row.IsExpanded = false; return; }
        foreach (var r in Rows) r.IsExpanded = false;
        row.IsExpanded = true;
        if (row.Detail is not null) return;
        row.DetailMessage = "Loading...";
        var zone = _info?.Zone ?? _main.Zone;
        long id = row.Row.Id;
        try
        {
            var (detail, available) = await _data.RunAsync(d =>
            {
                try { return (d.RawLog.Detail(id), true); }
                catch (NotImplementedException) { return ((RawDetail?)null, false); }
            });
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                row.Detail = detail is null ? null : new RawDetailVM(detail, zone, _main.ShowIp);
                row.DetailMessage = detail is not null ? null
                    : available ? "This line is no longer in the database; try Refresh."
                    : "The full line is " + Panel.NotAvailable.ToLowerInvariant();
            });
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            await Dispatcher.UIThread.InvokeAsync(() => row.DetailMessage = "Couldn't read the log file: " + e.Message);
        }
    }

    /// <summary>Right-click a cell: Show only / Hide, everywhere or in the raw log only.</summary>
    public IReadOnlyList<MenuChoice> CellMenu(RawCellVM cell)
    {
        if (cell.Column.Field is not { } f || cell.FilterValue is not { } v) return FilterMenu.None;
        void Add(FilterAction a, FilterScope s) => _main.AddFilter(f, v, a, s);
        var menu = new List<MenuChoice>();
        if (_main.IsFiltered(f, v))
            menu.Add(new MenuChoice(FilterMenu.ClearText(f, v), new RelayCommand(() => _main.ClearFilter(f, v))));
        menu.Add(new MenuChoice("Clear all filters", _main.HasClearable ? new RelayCommand(_main.ClearAllFilters) : null));
        menu.AddRange(new[]
        {
            new MenuChoice(FilterMenu.ShowOnlyText(f, v), new RelayCommand(() => Add(FilterAction.ShowOnly, FilterScope.Everywhere))),
            new MenuChoice(FilterMenu.HideText(f, v), new RelayCommand(() => Add(FilterAction.Hide, FilterScope.Everywhere))),
            new MenuChoice(FilterMenu.ShowOnlyText(f, v) + " in the raw log only", new RelayCommand(() => Add(FilterAction.ShowOnly, FilterScope.RawLogOnly))),
            new MenuChoice(FilterMenu.HideText(f, v) + " in the raw log only", new RelayCommand(() => Add(FilterAction.Hide, FilterScope.RawLogOnly))),
        });
        return menu;
    }

    /// <summary>The current scope for an autofilter menu, or null before the first load.</summary>
    public ScopeInfo? Info => _info;
}
