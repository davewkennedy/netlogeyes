using System.Collections.ObjectModel;
using System.Globalization;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Services;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Export;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Geo;
using NetLogEyes.Core.Signatures;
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

    /// <summary>
    /// A field this site's logs have that NetLogEyes doesn't know
    /// ("cs(Cookie)", say): shown as written, but it can't be sorted or
    /// filtered (Core keeps those values as they are, unindexed).
    /// </summary>
    public RawColumnVM(RawLogViewModel owner, string extraField)
    {
        _owner = owner;
        Column = ExtraColumn;
        Extra = extraField;
    }

    /// <summary>Stands in for <see cref="Column"/> on extra-field columns; never a real column.</summary>
    public const RawColumn ExtraColumn = (RawColumn)(-1);

    public RawColumn Column { get; }
    /// <summary>The field's name when this is an extra-field column, else null.</summary>
    public string? Extra { get; }
    public bool IsExtra => Extra is not null;
    /// <summary>How the column is saved in settings: the RawColumn name, or "extra:" and the field name.</summary>
    public string Key => Extra is { } x ? "extra:" + x : Column.ToString();
    public FilterField? Field { get; }
    public string Header => Extra ?? RawColumns.Header(Column);
    public string Name => Extra is { } x ? x + " (extra field)" : RawColumns.Name(Column);
    /// <summary>The heading's tooltip: what the column is, where that needs saying.</summary>
    public string HeaderTip => (IsExtra ? null : RawColumns.Explanation(Column)) is { } why
        ? why + "\nSort or filter by this column."
        : "Sort or filter by this column";
    public double Width => _customWidth ?? (IsExtra ? 150 : RawColumns.Width(Column, _owner.AgentText));

    // A width the user dragged (or auto-fitted); null = the column's default.
    private double? _customWidth;
    public const double MinWidth = 40, MaxWidth = 1600;
    public bool HasCustomWidth => _customWidth is not null;

    /// <summary>Dragged or auto-fitted: kept in settings with the column ("Agent@260").</summary>
    public void SetWidth(double width)
    {
        _customWidth = Math.Round(Math.Clamp(width, MinWidth, MaxWidth));
        OnPropertyChanged(nameof(Width));
        _owner.WidthsChanged();
    }

    internal void LoadWidth(double? width) => _customWidth = width is { } w ? Math.Round(Math.Clamp(w, MinWidth, MaxWidth)) : null;

    /// <summary>How the column is saved: its key, and "@width" when the user set one.</summary>
    public string SavedKey => _customWidth is { } w ? $"{Key}@{w.ToString("0", CultureInfo.InvariantCulture)}" : Key;

    /// <summary>A saved entry split into its key and width ("Agent@260" = Agent, 260).</summary>
    public static (string Key, double? Width) ParseSaved(string saved)
    {
        int at = saved.LastIndexOf('@');
        if (at > 0 && double.TryParse(saved[(at + 1)..], NumberStyles.Float, CultureInfo.InvariantCulture, out var w))
            return (saved[..at], w);
        return (saved, null);
    }
    public bool RightAlign => !IsExtra && RawColumns.RightAlign(Column);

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
    /// <summary>The Threat cell of a flagged line: shown in the error colour.</summary>
    public bool Threat => Column.Column == RawColumn.Threat && Row.Row.Threat.Length > 0;
    private bool IsCve => Column.Column is RawColumn.Cve or RawColumn.CveSeverity;
    /// <summary>The CVE and severity cells of a line whose worst match is Critical or High: bold, in the error colour (CveColour).</summary>
    public bool Cve => IsCve && CveColour.High(Row.Row.CveSeverity);
    /// <summary>The same cells when the worst match is Medium: bold, in the warning colour.</summary>
    public bool CveMedium => IsCve && CveColour.Medium(Row.Row.CveSeverity);
    private bool IsLabel => Column.Column == RawColumn.Label;
    public bool LUnsure => IsLabel && Row.Row.Label == VisitorLabel.Unsure;
    public bool LLikely => IsLabel && Row.Row.Label == VisitorLabel.LikelyBot;
    public bool LKnown => IsLabel && Row.Row.Label == VisitorLabel.KnownBot;
    /// <summary>A Country cell: its code with the country's flag before it (Controls/CountryFlags), and its name on hover.</summary>
    public bool IsCountry => Column.Column == RawColumn.Country && !Column.IsExtra;
    /// <summary>The whole text when it may be cut short; a country's name for its code.</summary>
    public string ToolTip => IsCountry ? CountryTable.NameOf(Text)
        : Text.Length > 24 ? Text : "";
}

/// <summary>One line of the raw log, expandable to its full detail (REQUIREMENTS 10.7).</summary>
public sealed partial class RawRowVM : ObservableObject
{
    private readonly RawLogViewModel _owner;

    public RawRowVM(RawRow row, RawLogViewModel owner)
    {
        Row = row;
        _owner = owner;
    }

    public RawRow Row { get; }
    /// <summary>The line looks like an attack (ThreatSignals) or a CVE's probe: the row is tinted.</summary>
    public bool IsThreat => Row.Threat.Length > 0 || Row.Cve.Length > 0;

    /// <summary>
    /// The cells in the columns shown, made each time the line is put on
    /// screen and not kept: with half a million lines loaded (10.15), cells
    /// for all of them would take more memory than the lines themselves.
    /// </summary>
    public IReadOnlyList<RawCellVM> Cells => _owner.CellsOf(this);

    /// <summary>The columns or how they show changed: a line on screen makes its cells again.</summary>
    public void CellsChanged() => OnPropertyChanged(CellsArgs);

    // One for every line (a million lines, a million changes).
    private static readonly System.ComponentModel.PropertyChangedEventArgs CellsArgs = new(nameof(Cells));

    [ObservableProperty] private bool _isExpanded;
    [ObservableProperty] private RawDetailVM? _detail;
    [ObservableProperty] private string? _detailMessage;
}

public sealed record RawFieldItem(string Name, string Value);

/// <summary>The expanded part of a line: every field, the original line, file and reason.</summary>
public sealed class RawDetailVM
{
    public RawDetailVM(RawDetail d, TimeZoneInfo zone, bool mask)
    {
        var t = DateTime.SpecifyKind(d.Row.TimestampUtc, DateTimeKind.Utc);
        var local = TimeZoneInfo.ConvertTimeFromUtc(t, zone);
        var offset = zone.GetUtcOffset(t);
        // Every address in the line and its fields (agents, referrers and
        // queries can carry some too), not only the visitor's.
        string Masked(string s) => mask ? IpRange.MaskText(s) : s;
        Fields = d.Fields.Select(f => new RawFieldItem(f.Key, Masked(f.Value))).ToList();
        HasOriginal = d.OriginalLine is not null;
        OriginalLine = d.OriginalLine is { } line ? Masked(line) : "The log file has moved or changed since it was imported, so the original line can't be shown.";
        FileText = $"{Path.GetFileName(d.FilePath)}, line {d.LineNumber:N0}";
        FilePath = d.FilePath;
        TimeText = new DateTimeOffset(DateTime.SpecifyKind(local, DateTimeKind.Unspecified), offset)
            .ToString(offset == TimeSpan.Zero ? "yyyy-MM-dd'T'HH:mm:ss'Z'" : "yyyy-MM-dd'T'HH:mm:sszzz", CultureInfo.InvariantCulture);
        LabelText = VisitorLabels.Display(d.Row.Label) + (d.Row.LabelOverridden ? " (set by you)" : "");
        Reason = d.Row.Reason;
        AgentText = Masked(d.Row.Agent);
        TypeText = d.Row.Type + " (by extension)";
        ThreatText = d.Row.Threat;
        CountryCode = d.Row.Country;
        CountryText = CountryTable.Label(d.Row.Country);
        Cves = d.Cves.Select(c => new CveItem(string.Join(", ", c.Cves), c.Severity, c.Name)).ToList();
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
    /// <summary>The Type column's guess, said to be one: "Image (by extension)".</summary>
    public string TypeText { get; }
    public string TypeTip => UriTypes.Explanation;
    /// <summary>The attack signal, if any; empty when the line looks clean.</summary>
    public string ThreatText { get; }
    public bool HasThreat => ThreatText.Length > 0;
    public string ThreatTip => ThreatSignals.Explanation;
    /// <summary>"DE": the address's country code, for its flag; "LAN" or empty too.</summary>
    public string CountryCode { get; }
    /// <summary>"DE (Germany)": the address's country, or empty.</summary>
    public string CountryText { get; }
    public bool HasCountry => CountryText.Length > 0;
    public string CountryTip => RawColumns.CountryExplanation;
    /// <summary>The known vulnerabilities the request looks like a probe for, worst first.</summary>
    public IReadOnlyList<CveItem> Cves { get; }
    public bool HasCves => Cves.Count > 0;
    public string CveTip => CveMatcher.Explanation;
}

/// <summary>One matched signature in the expanded line: "CVE-2021-41773", "Critical", what it is.</summary>
public sealed record CveItem(string Cve, string Severity, string Name)
{
    /// <summary>Its CVE in the error colour, as in the CVE column.</summary>
    public bool High => CveColour.High(Severity);
    /// <summary>Its CVE in the warning colour.</summary>
    public bool Medium => CveColour.Medium(Severity);
}

/// <summary>
/// How a CVE shows by its severity, everywhere it is shown (REQUIREMENTS
/// 10.13.9; David, 2026-12-16): Critical and High bold in the error colour,
/// Medium bold in the warning colour, Low, Info and Unknown plain. The
/// row's red tint doesn't depend on it.
/// </summary>
public static class CveColour
{
    public static bool High(string severity) => severity is "Critical" or "High";
    public static bool Medium(string severity) => severity is "Medium";
}

/// <summary>Column names, headings, widths and the defaults (REQUIREMENTS 10.5).</summary>
public static class RawColumns
{
    public static readonly IReadOnlyList<RawColumn> Defaults = new[]
    {
        // Site is only shown with several sites shown (16.7): next to the time.
        // Country after the address it belongs to (6.7).
        RawColumn.Time, RawColumn.Site, RawColumn.Ip, RawColumn.Country, RawColumn.Method, RawColumn.Page, RawColumn.Query, RawColumn.Status,
        RawColumn.TimeTaken, RawColumn.Referrer, RawColumn.Agent, RawColumn.Label,
        // On by default (David, 2026-12-11), at the right-hand end.
        RawColumn.Type,
        // The attack signal: on by default, so a threat is seen without
        // asking (David, 2026-12-12). The row is tinted too.
        RawColumn.Threat,
        RawColumn.Cve,
    };

    /// <summary>
    /// Default columns that came after layouts could be saved: a saved
    /// layout gets each one on its right-hand end once, the first time it
    /// is opened by a version that has it (Site after Time, Country after
    /// the address, see After).
    /// </summary>
    public static readonly IReadOnlyList<RawColumn> AddedLater = new[] { RawColumn.Type, RawColumn.Threat, RawColumn.Cve, RawColumn.Site, RawColumn.Country };

    /// <summary>The column a later one goes after in a saved layout that has it, rather than on the end.</summary>
    public static RawColumn? After(RawColumn c) => c switch
    {
        RawColumn.Site => RawColumn.Time,
        RawColumn.Country => RawColumn.Ip,
        _ => null,
    };

    /// <summary>A column shown only while more than one site is (16.7); ticked, it waits until then.</summary>
    public static bool OnlyWithSeveralSites(RawColumn c) => c == RawColumn.Site;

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
        RawColumn.CveSeverity => "SEVERITY",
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
        RawColumn.Type => "Type (by extension)",
        RawColumn.Threat => "Threat (attack signals)",
        RawColumn.Cve => "CVE (known vulnerability)",
        RawColumn.CveSeverity => "CVE severity",
        RawColumn.Site => "Site (when several are shown)",
        _ => c.ToString(),
    };

    /// <summary>What a column is, for its heading's tooltip, when the name alone could mislead; else null.</summary>
    public static string? Explanation(RawColumn c) => c switch
    {
        RawColumn.Type => UriTypes.Explanation,
        RawColumn.Threat => ThreatSignals.Explanation,
        RawColumn.Cve => CveMatcher.Explanation,
        RawColumn.CveSeverity => "The worst severity of the line's CVEs, as the Nuclei templates rate them.",
        RawColumn.Site => "The site the line is from. Shown when more than one site is ticked on the Sites screen.",
        RawColumn.Country => CountryExplanation,
        _ => null,
    };

    public const string CountryExplanation =
        "Where the address's network is registered, from the DB-IP file (Settings): not where the person is. "
        + "LAN is a private address; empty is unknown, or no file yet. Point at a code for the country's name.";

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
        RawColumn.Type => 80,
        RawColumn.Cve => 130,
        RawColumn.Threat => 150,   // room for "Cross-site scripting"
        RawColumn.Site => 130,
        RawColumn.Country => 76,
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
        RawColumn.Page => T(r.Page, maskIp),
        RawColumn.Query => T(r.Query, maskIp),
        RawColumn.Status => r.Status.ToString(CultureInfo.InvariantCulture),
        RawColumn.SubStatus => r.SubStatus?.ToString(CultureInfo.InvariantCulture) ?? "",
        RawColumn.Win32Status => r.Win32Status?.ToString(CultureInfo.InvariantCulture) ?? "",
        RawColumn.TimeTaken => r.TimeTakenMs?.ToString("N0", CultureInfo.CurrentCulture) ?? "",
        RawColumn.Referrer => T(r.Referrer, maskIp),
        RawColumn.Agent => agentText ? T(r.Agent, maskIp) : ParsedAgent(r),
        RawColumn.Browser => r.Browser,
        RawColumn.BrowserVersion => r.BrowserVersion,
        RawColumn.Os => r.Os,
        RawColumn.Device => r.Device,
        RawColumn.Label => VisitorLabels.Display(r.Label) + (r.LabelOverridden ? "*" : ""),
        RawColumn.ServerIp => r.ServerIp is { } sip && maskIp ? IpRange.Mask(sip) : r.ServerIp ?? "",
        RawColumn.Port => r.Port?.ToString(CultureInfo.InvariantCulture) ?? "",
        RawColumn.UserName => T(r.UserName, maskIp),
        RawColumn.Host => T(r.Host, maskIp),
        RawColumn.BytesSent => r.BytesSent?.ToString("N0", CultureInfo.CurrentCulture) ?? "",
        RawColumn.BytesReceived => r.BytesReceived?.ToString("N0", CultureInfo.CurrentCulture) ?? "",
        RawColumn.Type => r.Type,
        RawColumn.Threat => r.Threat,
        RawColumn.Cve => r.Cve,
        RawColumn.CveSeverity => r.CveSeverity,
        RawColumn.Site => r.Site,
        RawColumn.Country => r.Country,
        _ => "",
    };

    /// <summary>Free text as shown: addresses inside it masked when Mask IP addresses is on (11.8).</summary>
    public static string T(string? s, bool mask) => s is null ? "" : mask ? IpRange.MaskText(s) : s;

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
        RawColumn.Type => r.Type,
        RawColumn.Threat => string.IsNullOrEmpty(r.Threat) ? null : r.Threat,
        RawColumn.Cve => string.IsNullOrEmpty(r.Cve) ? null : r.Cve,
        RawColumn.CveSeverity => string.IsNullOrEmpty(r.CveSeverity) ? null : r.CveSeverity,
        RawColumn.Country => string.IsNullOrEmpty(r.Country) ? null : r.Country,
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
    // The first page shows the newest 1,000 lines (David, 2026-12-12); the
    // toolbar's Older/Newer step by this, and PageText reports the count shown.
    public const int PageSize = 1000;

    /// <summary>
    /// The most lines held at once (10.15.5): Load more stops there. Its
    /// choices are the next 1,000, 10,000, 100,000 or 500,000 lines
    /// (RawLogView; 500,000 added by David, 2026-12-16). STATUS has what
    /// the most costs in time and memory.
    /// </summary>
    public const int MaxLines = 1_000_000;

    // Load more reads a block in parts this big: each is one turn on the
    // database, so other screens and Stop get a word in between.
    private const int LoadPart = 5_000;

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
        QueryBox = new QueryBoxViewModel(this, settings);
        LoadColumns();
        Sort(RawColumn.Time, true);
    }

    public MainViewModel Main => _main;

    /// <summary>A cell menu or column filter made a session filter (an IP Addresses entry turns its filters on).</summary>
    public Action? FilterUsed { get; set; }

    /// <summary>The query box on the toolbar (10.10).</summary>
    public QueryBoxViewModel QueryBox { get; }
    public DataService Data => _data;

    // ------------------------------------------------------------- columns

    /// <summary>Every column in display order; hidden ones after the visible ones.</summary>
    public ObservableCollection<RawColumnVM> AllColumns { get; } = new();
    [ObservableProperty] private IReadOnlyList<RawColumnVM> _columns = Array.Empty<RawColumnVM>();
    [ObservableProperty] private double _tableWidth;

    /// <summary>Fields this site's logs have that NetLogEyes doesn't know (Core's RawLog.ExtraFields).</summary>
    private IReadOnlyList<string> _extraFields = Array.Empty<string>();

    private void LoadColumns()
    {
        _loadingColumns = true;
        var keys = (_settings.RawColumns ?? new List<string>()).Distinct().ToList();
        var saved = new List<RawColumnVM>();
        foreach (var entry in keys)
        {
            var (k, width) = RawColumnVM.ParseSaved(entry);
            RawColumnVM? col = null;
            if (k.StartsWith("extra:", StringComparison.Ordinal))
            {
                // Kept only while this site's logs have the field.
                var name = k["extra:".Length..];
                if (_extraFields.Contains(name) && !saved.Any(s => s.Extra == name)) col = new RawColumnVM(this, name) { IsVisible = true };
            }
            else if (Enum.TryParse<RawColumn>(k, out var c) && Enum.IsDefined(c) && !saved.Any(s => !s.IsExtra && s.Column == c))
                col = new RawColumnVM(this, c) { IsVisible = true };
            if (col is null) continue;
            col.LoadWidth(width);
            saved.Add(col);
        }
        // A layout saved before a default column existed gets it on the end,
        // once; one the user hid afterwards stays hidden.
        var offered = _settings.RawColumnsOffered ?? new List<string>();
        var late = RawColumns.AddedLater.Where(c => !offered.Contains(c.ToString())).ToList();
        if (saved.Count > 0)
            foreach (var c in late.Where(c => !saved.Any(s => !s.IsExtra && s.Column == c)))
            {
                int after = RawColumns.After(c) is { } a ? saved.FindIndex(s => !s.IsExtra && s.Column == a) : -1;
                saved.Insert(after >= 0 ? after + 1 : saved.Count, new RawColumnVM(this, c) { IsVisible = true });
            }
        if (late.Count > 0)
        {
            _settings.RawColumnsOffered = offered.Concat(late.Select(c => c.ToString())).ToList();
            // Added to the saved list as it is: extra-field columns in it may
            // not be loaded yet (the site's fields come later).
            if (_settings.RawColumns is { Count: > 0 } list)
            {
                var upgraded = list.ToList();
                foreach (var c in late.Where(c => !upgraded.Any(x => RawColumnVM.ParseSaved(x).Key == c.ToString())))
                {
                    int after = RawColumns.After(c) is { } a ? upgraded.FindIndex(x => RawColumnVM.ParseSaved(x).Key == a.ToString()) : -1;
                    upgraded.Insert(after >= 0 ? after + 1 : upgraded.Count, c.ToString());
                }
                _settings.RawColumns = upgraded;
            }
        }
        if (saved.Count == 0) saved = RawColumns.Defaults.Select(c => new RawColumnVM(this, c) { IsVisible = true }).ToList();
        AllColumns.Clear();
        foreach (var c in saved) AllColumns.Add(c);
        foreach (var c in Enum.GetValues<RawColumn>().Where(c => !saved.Any(s => !s.IsExtra && s.Column == c)))
            AllColumns.Add(new RawColumnVM(this, c));
        foreach (var x in _extraFields.Where(x => !saved.Any(s => s.Extra == x)))
            AllColumns.Add(new RawColumnVM(this, x));
        foreach (var c in AllColumns) c.SortGlyph = !c.IsExtra && c.Column == SortBy ? (SortDescending ? "▼" : "▲") : "";
        _loadingColumns = false;
        ColumnsChanged(save: false);
    }

    /// <summary>The site's extra fields are known (or changed with the site): the column chooser offers them.</summary>
    private void SetExtraFields(IReadOnlyList<string> names)
    {
        if (names.SequenceEqual(_extraFields)) return;
        // Keep what's ticked now (the saved list may not have been written yet).
        var ticked = Ticked;
        _settings.RawColumns = ticked.Select(c => c.SavedKey).Concat(
            (_settings.RawColumns ?? new List<string>()).Where(k => k.StartsWith("extra:", StringComparison.Ordinal)
                && !ticked.Any(c => c.Key == RawColumnVM.ParseSaved(k).Key))).ToList();
        _extraFields = names;
        LoadColumns();
        FiltersChanged();
    }

    /// <summary>The columns ticked in the chooser, in order: what is saved. Site among them waits for several sites.</summary>
    private List<RawColumnVM> Ticked => AllColumns.Where(c => c.IsVisible).ToList();

    /// <summary>More than one site is in the scope: a ticked Site column shows (16.7).</summary>
    private bool _severalSites;

    /// <summary>A column was shown, hidden or moved (REQUIREMENTS 10.3, 10.4).</summary>
    public void ColumnsChanged(bool save = true)
    {
        if (_loadingColumns) return;
        if (!AllColumns.Any(c => c.IsVisible && Shows(c)))
        {
            // Keep at least one column so the table can't vanish.
            _loadingColumns = true;
            AllColumns.First(Shows).IsVisible = true;
            _loadingColumns = false;
        }
        Columns = AllColumns.Where(c => c.IsVisible && Shows(c)).ToList();
        TableWidth = Columns.Sum(c => c.Width) + 8;
        if (save) _settings.RawColumns = Ticked.Select(c => c.SavedKey).ToList();
        RebuildCells();
    }

    private bool Shows(RawColumnVM c) => c.IsExtra || !RawColumns.OnlyWithSeveralSites(c.Column) || _severalSites;

    /// <summary>The scope covers one site or several: the Site column comes or goes (16.7).</summary>
    private void SetSeveralSites(bool several)
    {
        if (several == _severalSites) return;
        _severalSites = several;
        ColumnsChanged(save: false);
    }

    /// <summary>A column was resized: the table and the saved setting follow (the cells bind to the column's width).</summary>
    public void WidthsChanged()
    {
        TableWidth = Columns.Sum(c => c.Width) + 8;
        _settings.RawColumns = Ticked.Select(c => c.SavedKey).ToList();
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
        foreach (var c in AllColumns.Where(c => c.Column == RawColumn.Time)) c.IsFiltered = _main.SelectedRange.Days > 0 || HasTimeRange;
    }

    // ---------------------------------------------------------------- sort

    [ObservableProperty] private RawColumn _sortBy = RawColumn.Time;
    [ObservableProperty] private bool _sortDescending = true;
    public bool IsSorted => !(SortBy == RawColumn.Time && SortDescending);
    public string SortText => IsSorted
        ? $"Sorted by {(SortBy == RawColumn.Site ? "site" : RawColumns.Name(SortBy).ToLowerInvariant())}, {(SortDescending ? "descending" : "ascending")} (raw log only)"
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

    // ------------------------------------------------------------ load more
    // Load more (REQUIREMENTS 10.15) adds the next older lines below the
    // ones shown, in parts, while a bar says how far it has got; Stop keeps
    // what has come. A new view (sort, filter, range, Older, Newer) starts
    // again from one page.

    /// <summary>The lines shown, as a list Load more adds to (one change per part, not per line).</summary>
    private Avalonia.Collections.AvaloniaList<RawRowVM> _rowList = new();
    /// <summary>The text the lines of this block share (Core RowPool): new with each new view.</summary>
    private RowPool? _pool;
    /// <summary>The last read filled what it asked for: there may be older lines.</summary>
    private bool _more;
    private bool _stopLoading;
    /// <summary>New lines came in while a block was loading: keep the place once it's done.</summary>
    private ScopeInfo? _refreshAfterLoad;

    /// <summary>Working: the bar, its text and Stop show instead of the paging buttons.</summary>
    [ObservableProperty] private bool _isLoadingMore;
    /// <summary>Working out which lines come next (a sort over every line can take a while): the bar just moves.</summary>
    [ObservableProperty] private bool _loadMoreFinding;
    [ObservableProperty] private int _loadMoreDone;
    [ObservableProperty] private int _loadMoreTarget = 1;
    [ObservableProperty] private string _loadMoreText = "";
    /// <summary>Finished: how many came and how long it took, or that it was stopped. Until the next view.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowLoaded))]
    private string? _loadedText;
    /// <summary>The finished message is about a stop or a failure: the warning colour, not the tick's.</summary>
    [ObservableProperty] private bool _loadedWarn;
    public bool ShowLoaded => LoadedText is not null && !IsLoadingMore;
    partial void OnIsLoadingMoreChanged(bool value) => OnPropertyChanged(nameof(ShowLoaded));
    [RelayCommand] private void DismissLoaded() => LoadedText = null;
    [ObservableProperty] private bool _canLoadMore;
    /// <summary>What Load more's button says when it can't: the end, or the most lines at once.</summary>
    [ObservableProperty] private string _loadMoreTip = LoadMoreTipText;

    public const string LoadMoreTipText = "Add older lines below these, without leaving them";

    /// <summary>The page text, Older, Newer and Load more, from what is shown now.</summary>
    private void UpdatePaging()
    {
        int first = Rows.Count == 0 ? 0 : Offset + 1, last = Offset + Rows.Count;
        PageText = Total is { } t
            ? (Rows.Count == 0 ? $"{t:N0} lines" : $"Lines {first:N0}-{last:N0} of {t:N0}")
            : (Rows.Count == 0 ? "" : $"Lines {first:N0}-{last:N0}");
        bool older = _more && Rows.Count > 0 && (Total is null || last < Total);
        CanNewer = Offset > 0 && !IsLoadingMore;
        CanOlder = older && !IsLoadingMore;
        CanLoadMore = CanOlder && Rows.Count < MaxLines;
        LoadMoreTip = Rows.Count >= MaxLines && older
            ? $"{MaxLines:N0} lines is the most at once: Older lines shows the ones after these, or narrow them with a filter or a query"
            : LoadMoreTipText;
    }

    private static string Progress(int done, int of) => $"Loading {done:N0} of {of:N0} more lines...";

    private static string Took(TimeSpan t) => t.TotalSeconds < 1 ? "under a second" : $"{t.TotalSeconds:N1} s";

    /// <summary>
    /// Adds up to <paramref name="count"/> older lines below the ones shown
    /// (10.15.1): first which lines (the bar just moves), then their text in
    /// parts (the bar fills), with Stop between parts (10.15.3).
    /// </summary>
    public async Task LoadMoreAsync(int count)
    {
        if (_info is not { } info || IsLoadingMore || !CanLoadMore || count <= 0) return;
        var list = _rowList;
        int want = Math.Min(count, MaxLines - list.Count);
        int version = _version;
        var q = Query(info.RawLog, Offset + list.Count, want);
        var pool = _pool ??= new RowPool();
        _stopLoading = false;
        IsLoadingMore = true;
        LoadedText = null;
        LoadMoreFinding = true;
        LoadMoreDone = 0;
        LoadMoreTarget = want;
        LoadMoreText = "Finding the next lines...";
        UpdatePaging();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        int added = 0, found = 0;
        bool stopped = false;
        string? failed = null;
        try
        {
            var ids = await _data.RunAsync(d => d.RawLog.Ids(q));
            found = ids.Count;
            // New lines may have moved the block down since it was read: a
            // line already shown isn't added again.
            var shown = new HashSet<long>(list.Skip(Math.Max(0, list.Count - MaxAnchorSearch)).Select(r => r.Row.Id));
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                if (version != _version) return;
                LoadMoreFinding = false;
                LoadMoreTarget = Math.Max(1, ids.Count);
                LoadMoreText = Progress(0, ids.Count);
            });
            for (int i = 0; i < ids.Count && version == _version; i += LoadPart)
            {
                if (_stopLoading) { stopped = true; break; }
                var part = ids.GetRange(i, Math.Min(LoadPart, ids.Count - i));
                var rows = await _data.RunAsync(d => d.RawLog.RowsByIds(part, pool));
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    // Stopped while this part was read: the count stops where
                    // it was when Stop was pressed.
                    if (version != _version || _stopLoading) return;
                    var fresh = new List<RawRowVM>(rows.Count);
                    foreach (var r in rows)
                        if (shown.Add(r.Id)) fresh.Add(new RawRowVM(r, this));
                    list.AddRange(fresh);
                    added += fresh.Count;
                    LoadMoreDone = i + part.Count;
                    LoadMoreText = Progress(LoadMoreDone, ids.Count);
                    UpdatePaging();
                });
            }
            // Stop during the last part counts too.
            stopped |= _stopLoading;
        }
        catch (Exception e)
        {
            // Whatever went wrong, the bar mustn't stay up as if still at work.
            failed = e.Message;
        }
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            // A new view took over: it put the paging right itself.
            if (version != _version) return;
            if (!stopped && failed is null) _more = found == want;
            IsLoadingMore = false;
            LoadedWarn = stopped || failed is not null;
            LoadedText = failed is not null ? $"Couldn't load more lines: {failed} ({added:N0} loaded)"
                : stopped ? $"Stopped: {added:N0} more lines loaded."
                : added == 0 ? "No more lines."
                : $"✓ {added:N0} more lines loaded in {Took(clock.Elapsed)}."
                  + (found < want ? " That's all of them."
                     : want < count ? $" {MaxLines:N0} lines is the most at once." : "");
            UpdatePaging();
            if (_refreshAfterLoad is { } later)
            {
                _refreshAfterLoad = null;
                _ = RefreshAsync(later, resetPage: false, keepPlace: true);
            }
        });
    }

    [RelayCommand]
    private Task LoadMore(string? size) => LoadMoreAsync(int.TryParse(size, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : PageSize);

    /// <summary>Stop (10.15.3): the parts already read stay.</summary>
    [RelayCommand]
    private void StopLoading()
    {
        if (!IsLoadingMore) return;
        _stopLoading = true;
        LoadMoreText = "Stopping...";
    }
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
        var q = Query(info.RawLog, 0, int.MaxValue);
        var columns = Columns.Where(c => !c.IsExtra).Select(c => c.Column).ToList();
        var extras = Columns.Where(c => c.IsExtra).Select(c => c.Extra!).ToList();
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
                        long lines = CsvExport.WriteRawLog(d.RawLog, q, columns, zone, mask, w, cts.Token, extras);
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
            _main.JobDone($"Saved {n:N0} lines to {Path.GetFileName(path)}.");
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

    /// <summary>"N lines hidden by People only" (or Bots only), or null.</summary>
    [ObservableProperty] private string? _hiddenText;

    /// <summary>One click: show all visitors, to see the hidden lines.</summary>
    [RelayCommand]
    private void ShowHidden() => _main.Group = VisitorGroup.All;

    // ------------------------------------------------------- time range

    /// <summary>
    /// The raw log's own from/to (10.9.6), inside the global date range: it
    /// only narrows it. A session filter: shown as a chip, gone on Clear
    /// filters, not saved.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasTimeRange), nameof(TimeRangeText))]
    private DateTime? _fromUtc;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasTimeRange), nameof(TimeRangeText))]
    private DateTime? _toUtc;

    public bool HasTimeRange => FromUtc is not null || ToUtc is not null;

    /// <summary>The app's time zone changed: the chip's text follows.</summary>
    public void ZoneChanged() => OnPropertyChanged(nameof(TimeRangeText));

    /// <summary>The chip: "Time: Dec 9 14:00 to Dec 9 15:00", in the app's zone.</summary>
    public string? TimeRangeText
    {
        get
        {
            if (!HasTimeRange) return null;
            var zone = _main.Zone;
            // A time in the hour that happens twice (daylight saving ends)
            // shows its UTC offset, so the chip says which one it is.
            string Show(DateTime utc)
            {
                var u = DateTime.SpecifyKind(utc, DateTimeKind.Utc);
                var local = TimeZoneInfo.ConvertTimeFromUtc(u, zone);
                var text = local.ToString("MMM d HH:mm", CultureInfo.CurrentCulture);
                if (!zone.IsAmbiguousTime(local)) return text;
                var off = zone.GetUtcOffset(u);
                return text + $" (UTC{(off < TimeSpan.Zero ? "-" : "+")}{off.Duration():hh\\:mm})";
            }
            return FromUtc is { } f && ToUtc is { } t ? $"Time: {Show(f)} to {Show(t)}"
                : FromUtc is { } f2 ? $"Time: from {Show(f2)}" : $"Time: before {Show(ToUtc!.Value)}";
        }
    }

    /// <summary>Sets (or with nulls, clears) the raw log's time range and reloads.</summary>
    public void SetTimeRange(DateTime? fromUtc, DateTime? toUtc)
    {
        FromUtc = fromUtc;
        ToUtc = toUtc;
        FiltersChanged();
        if (_info is { } info) _ = RefreshAsync(info, resetPage: true);
        _main.TimeRangeChanged();
    }

    [RelayCommand]
    public void ClearTimeRange()
    {
        if (HasTimeRange) SetTimeRange(null, null);
    }

    /// <summary>The query for these rows: scope, sort, page and time range.</summary>
    public RawLogQuery Query(QueryScope scope, int offset, int limit) => new()
    {
        Scope = scope, SortBy = SortBy, Descending = SortDescending, Offset = offset, Limit = limit,
        FromUtc = FromUtc, ToUtc = ToUtc,
    };

    /// <summary>For column menus: the scope inside the time range, so their values match the rows.</summary>
    public QueryScope MenuScope(ScopeInfo info) => Query(info.RawLog, 0, 1).ScopeInRange;

    /// <summary>
    /// From the view: the first line on screen and how far its top is below
    /// the top of the lines (negative when part of it is scrolled away).
    /// </summary>
    public Func<(long Id, double Top)?>? FirstVisibleRow { get; set; }
    /// <summary>To the view: put this line back at that height (keeping the place, 5.8.5).</summary>
    public event Action<long, double>? ShowRowAt;

    /// <summary>The most new lines looked through to find the line the user was on.</summary>
    private const int MaxAnchorSearch = 20000;

    public async Task RefreshAsync(ScopeInfo info, bool resetPage, bool keepPlace = false)
    {
        // New lines came in while a block loads: its place is kept once it's
        // done. Anything else is a new view, and the block goes with the old one.
        if (keepPlace && IsLoadingMore) { _refreshAfterLoad = info; return; }
        if (IsLoadingMore) { _stopLoading = true; IsLoadingMore = false; }
        _refreshAfterLoad = null;
        if (!keepPlace) LoadedText = null;
        _info = info;
        // Back to one site, the Site column goes (16.7), and a sort on it
        // with it: newest first again.
        if (SortBy == RawColumn.Site && info.Scope.Sites.Count == 1)
        {
            SortBy = RawColumn.Time;
            SortDescending = true;
            foreach (var c in AllColumns) c.SortGlyph = !c.IsExtra && c.Column == RawColumn.Time ? "▼" : "";
            OnPropertyChanged(nameof(IsSorted));
            OnPropertyChanged(nameof(SortText));
            resetPage = true;
        }
        if (resetPage) Offset = 0;
        int version = ++_version;
        if (keepPlace && Rows.Count > PageSize && !HasSitesChange(info))
        {
            await KeepBlockAsync(info, version);
            return;
        }
        // Keeping the place (new lines came in, 5.8.5): the line the user
        // was on stays on screen at the same height. New lines can only push
        // it later (newest first, they go in at the top), so it is found
        // within that many lines of where it was, and the page follows it.
        var anchor = keepPlace ? FirstVisibleRow?.Invoke() ?? (Rows.Count > 0 ? ((long, double)?)(Rows[0].Row.Id, 0d) : null) : null;
        int anchorIndex = anchor is { } a ? Rows.ToList().FindIndex(r => r.Row.Id == a.Id) : -1;
        if (anchorIndex < 0) anchor = null;
        long totalBefore = Total ?? 0;
        int offset = Offset;
        var scope = info.RawLog;
        var everyone = Query(info.RawLogEveryone, 0, 1);
        var group = scope.Group;
        var sites = info.Scope.Sites;
        var (rows, total, all, extras, newOffset) = await _data.RunAsync(d =>
        {
            var total = Panel.TryValue(() => d.RawLog.Count(Query(scope, offset, PageSize)));
            int at = offset;
            if (anchor is { } an && total is { } t)
            {
                int grew = (int)Math.Clamp(t - totalBefore, 0, MaxAnchorSearch);
                var window = Panel.Try(() => d.RawLog.Rows(Query(scope, offset + anchorIndex, grew + 1)));
                int j = window?.ToList().FindIndex(r => r.Id == an.Id) ?? -1;
                if (j > 0) at = offset + j;
            }
            return (Panel.Try(() => d.RawLog.Rows(Query(scope, at, PageSize))), total,
                // People only and Bots only hide lines here too: say how many.
                group != VisitorGroup.All ? Panel.TryValue(() => d.RawLog.Count(everyone)) : null,
                Panel.Try(() => d.RawLog.ExtraFields(sites)), at);
        });
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (version != _version) return;
            Offset = newOffset;
            SetSeveralSites(sites.Count > 1);
            SetExtraFields(extras ?? Array.Empty<string>());
            Total = total;
            long hidden = total is { } shown && all is { } every ? every - shown : 0;
            HiddenText = hidden > 0 ? $"{hidden:N0} lines hidden by {(group == VisitorGroup.People ? "People only" : "Bots only")}" : null;
            Message = rows is null ? "The raw log is " + Panel.NotAvailable.ToLowerInvariant()
                : rows.Count == 0 ? "No lines match the range and filters." : null;
            // Keeping the place: an open line stays open, and the view puts
            // the line the user was on back where it was.
            var open = keepPlace ? Rows.Where(r => r.IsExpanded).ToDictionary(r => r.Row.Id) : null;
            _rowList = new Avalonia.Collections.AvaloniaList<RawRowVM>((rows ?? Array.Empty<RawRow>()).Select(r => new RawRowVM(r, this)));
            _pool = null;
            Rows = _rowList;
            if (open is { Count: > 0 })
                foreach (var r in Rows)
                    if (open.TryGetValue(r.Row.Id, out var was))
                    {
                        r.Detail = was.Detail;
                        r.DetailMessage = was.DetailMessage;
                        r.IsExpanded = true;
                    }
            RebuildCells();
            if (anchor is { } kept && Rows.Any(r => r.Row.Id == kept.Id)) ShowRowAt?.Invoke(kept.Id, kept.Top);
            ZoneText = (UseUtcText(info.Zone));
            _more = rows is { Count: PageSize };
            UpdatePaging();
        });
    }

    // The Site column comes or goes with the sites shown (16.7): a new view.
    private bool HasSitesChange(ScopeInfo info) => (info.Scope.Sites.Count > 1) != _severalSites;

    /// <summary>
    /// New lines came in with a block from Load more on screen (5.8.5,
    /// 10.15.7): the block isn't read again (that could be a million lines),
    /// it stays as it is and where it is. Newest first, the new lines are
    /// above it, so only its place in the count moves: by as many as came in
    /// before its first line.
    /// </summary>
    private async Task KeepBlockAsync(ScopeInfo info, int version)
    {
        var scope = info.RawLog;
        var everyone = Query(info.RawLogEveryone, 0, 1);
        var group = scope.Group;
        long totalBefore = Total ?? 0;
        int offset = Offset;
        long firstId = Rows[0].Row.Id;
        var sites = info.Scope.Sites;
        var (total, moved, all, extras) = await _data.RunAsync(d =>
        {
            var total = Panel.TryValue(() => d.RawLog.Count(Query(scope, offset, PageSize)));
            int j = 0;
            if (total is { } t && t > totalBefore)
            {
                int grew = (int)Math.Clamp(t - totalBefore, 0, MaxAnchorSearch);
                j = Panel.Try(() => d.RawLog.Ids(Query(scope, offset, grew + 1)))?.IndexOf(firstId) ?? -1;
            }
            return (total, Math.Max(0, j), group != VisitorGroup.All ? Panel.TryValue(() => d.RawLog.Count(everyone)) : null,
                Panel.Try(() => d.RawLog.ExtraFields(sites)));
        });
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (version != _version) return;
            Offset = offset + moved;
            // New lines may bring a field the old ones didn't have (a column to tick).
            SetExtraFields(extras ?? Array.Empty<string>());
            ZoneText = UseUtcText(info.Zone);
            Total = total;
            long hidden = total is { } shown && all is { } every ? every - shown : 0;
            HiddenText = hidden > 0 ? $"{hidden:N0} lines hidden by {(group == VisitorGroup.People ? "People only" : "Bots only")}" : null;
            UpdatePaging();
        });
    }

    private static string UseUtcText(TimeZoneInfo zone) =>
        "times in " + ScopeInfo.ZoneName(zone);

    /// <summary>The lines after all of these, one page of them (with a block loaded, after the block).</summary>
    [RelayCommand]
    private void Older()
    {
        if (_info is null || !CanOlder) return;
        Offset += Rows.Count;
        _ = RefreshAsync(_info, resetPage: false);
    }

    [RelayCommand]
    private void Newer()
    {
        if (_info is null || Offset == 0 || IsLoadingMore) return;
        Offset = Math.Max(0, Offset - PageSize);
        _ = RefreshAsync(_info, resetPage: false);
    }

    /// <summary>A line's cells in the columns shown, made as it comes on screen (RawRowVM.Cells).</summary>
    internal IReadOnlyList<RawCellVM> CellsOf(RawRowVM row)
    {
        var zone = _info?.Zone ?? _main.Zone;
        var cols = Columns;
        var cells = new RawCellVM[cols.Count];
        for (int i = 0; i < cells.Length; i++)
        {
            var c = cols[i];
            cells[i] = new RawCellVM(row, c,
                c.Extra is { } x ? RawColumns.T(row.Row.Extra?.GetValueOrDefault(x), MaskIps) : RawColumns.Text(row.Row, c.Column, zone, AgentText, MaskIps),
                c.IsExtra ? null : RawColumns.FilterValue(row.Row, c.Column));
        }
        return cells;
    }

    /// <summary>The columns or how they show changed: the lines on screen make their cells again.</summary>
    private void RebuildCells()
    {
        foreach (var row in Rows) row.CellsChanged();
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
                row.Detail = detail is null ? null : new RawDetailVM(detail, zone, _main.MaskIps);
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
        void Add(FilterAction a, FilterScope s) { _main.AddFilter(f, v, a, s); FilterUsed?.Invoke(); }
        var menu = new List<MenuChoice>();
        if (_main.IsFiltered(f, v))
            menu.Add(new MenuChoice(FilterMenu.ClearText(_main, f, v), new RelayCommand(() => _main.ClearFilter(f, v))));
        menu.Add(new MenuChoice("Clear all filters", _main.HasClearable ? new RelayCommand(_main.ClearAllFilters) : null));
        menu.AddRange(new[]
        {
            new MenuChoice(FilterMenu.ShowOnlyText(_main, f, v), new RelayCommand(() => Add(FilterAction.ShowOnly, FilterScope.Everywhere))),
            new MenuChoice(FilterMenu.HideText(_main, f, v), new RelayCommand(() => Add(FilterAction.Hide, FilterScope.Everywhere))),
            new MenuChoice(FilterMenu.ShowOnlyText(_main, f, v) + " in the raw log only", new RelayCommand(() => Add(FilterAction.ShowOnly, FilterScope.RawLogOnly))),
            new MenuChoice(FilterMenu.HideText(_main, f, v) + " in the raw log only", new RelayCommand(() => Add(FilterAction.Hide, FilterScope.RawLogOnly))),
        });
        if (f == FilterField.Ip && System.Net.IPAddress.TryParse(v, out _)) menu.Add(_main.AddToIpAddresses(v));
        return menu;
    }

    /// <summary>The current scope for an autofilter menu, or null before the first load.</summary>
    public ScopeInfo? Info => _info;
}
