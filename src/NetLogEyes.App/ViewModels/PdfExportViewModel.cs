using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Controls;
using NetLogEyes.App.Services;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Export;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>What a panel turns into in the PDF: a picture source and/or a table.</summary>
public sealed record PdfPanelData(
    string Title,
    IReadOnlyList<Ranked>? Ranked = null,
    string Unit = "",
    IReadOnlyList<DayCount>? Days = null,
    IReadOnlyList<long>? Bars = null,
    IReadOnlyList<string>? BarLabels = null,
    IReadOnlyList<string>? Headers = null,
    IReadOnlyList<IReadOnlyList<string>>? Rows = null,
    bool Unavailable = false);

/// <summary>A panel the user can tick in the Export PDF dialog.</summary>
public sealed partial class PdfPanelChoice : ObservableObject
{
    public PdfPanelChoice(string screen, string title, Func<PdfContext, PdfPanelData> load)
    {
        Screen = screen;
        Title = title;
        Load = load;
    }

    public string Screen { get; }
    public string Title { get; }
    public Func<PdfContext, PdfPanelData> Load { get; }
    [ObservableProperty] private bool _selected;
}

/// <summary>The panels of one screen, for the dialog's groups.</summary>
public sealed record PdfPanelGroup(string Screen, IReadOnlyList<PdfPanelChoice> Panels);

/// <summary>What a panel's data query gets (data thread).</summary>
public sealed record PdfContext(DataService Data, ScopeInfo Info, int Rows, bool Mask)
{
    public string Ip(string ip) => Mask ? IpRange.Mask(ip) : ip;
    public string When(DateTime utc) => PdfExportViewModel.Time(utc, Info.Zone);
}

public sealed record PaperOption(string Text, PaperSize Size)
{
    public override string ToString() => Text;
}

/// <summary>
/// The Export PDF dialog (REQUIREMENTS 12.1-12.7, 12.9, 12.10). Panels of
/// every data screen can be chosen; the current screen's are ticked. Data
/// is queried again for the export (so the time zone can differ from the
/// screen's), pictures are rendered off-screen in the Light theme (12.7)
/// and the PDF is written on the data thread.
/// </summary>
public sealed partial class PdfExportViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    private readonly DataService _data;

    public PdfExportViewModel(MainViewModel main, DataService data)
    {
        _main = main;
        _data = data;
        Groups = BuildGroups();
        foreach (var p in AllPanels) p.PropertyChanged += (_, _) => OnPropertyChanged(nameof(EstimateText));
        _paper = Papers[System.Globalization.RegionInfo.CurrentRegion.IsMetric ? 1 : 0];
        _rowsPerTable = RowChoices[1];
    }

    public IReadOnlyList<PdfPanelGroup> Groups { get; }
    public IEnumerable<PdfPanelChoice> AllPanels => Groups.SelectMany(g => g.Panels);

    public static IReadOnlyList<int> RowChoices { get; } = new[] { 5, 10, 25, 50 };
    public static IReadOnlyList<PaperOption> Papers { get; } =
        new[] { new PaperOption("Letter", PaperSize.Letter), new PaperOption("A4", PaperSize.A4) };

    [ObservableProperty] private bool _includeTables = true;
    [ObservableProperty] private int _rowsPerTable;
    [ObservableProperty] private PaperOption _paper;
    [ObservableProperty] private bool _maskIps;
    /// <summary>Export times in UTC instead of the app's zone (12.9).</summary>
    [ObservableProperty] private bool _useUtc;
    [ObservableProperty] private bool _isOpen;

    /// <summary>The last report built (also when writing it failed): for checks and tests.</summary>
    public PdfReport? LastReport { get; private set; }

    partial void OnIncludeTablesChanged(bool value) => OnPropertyChanged(nameof(EstimateText));
    partial void OnRowsPerTableChanged(int value) => OnPropertyChanged(nameof(EstimateText));

    public string ZoneChoiceApp => "Times as in the app (" + ScopeInfo.ZoneName(_main.Zone) + ")";
    public string IntroText { get; private set; } = "";

    public string EstimateText
    {
        get
        {
            int n = AllPanels.Count(p => p.Selected);
            if (n == 0) return "Choose at least one panel.";
            // Roughly two panels a page with small tables, one with big ones.
            double perPage = !IncludeTables ? 2 : RowsPerTable <= 10 ? 1.5 : 1;
            int pages = 1 + (int)Math.Ceiling(n / perPage);
            return $"{n} panel{(n == 1 ? "" : "s")}{(IncludeTables ? " with tables" : "")}: about {pages} pages "
                   + "including the cover. PDFs always print on a white background, whatever the app theme.";
        }
    }

    /// <summary>Opens the dialog with the current screen's panels ticked.</summary>
    public void Open()
    {
        string screen = _main.IsDataPage && _main.Page != MainViewModel.RawLogPage ? _main.Page : MainViewModel.OverviewPage;
        foreach (var p in AllPanels) p.Selected = p.Screen == screen;
        MaskIps = _main.MaskIps;
        UseUtc = _main.UseUtc;
        int filters = _main.Filters.Count(c => c.Enabled);
        IntroText = $"Uses what's on screen now: {_main.RangeText}, {(filters == 0 ? "no filters" : filters == 1 ? "1 filter" : $"{filters} filters")}"
                    + ". Panels from every screen can be included. The cover page lists the date range and every active filter.";
        OnPropertyChanged(nameof(IntroText));
        OnPropertyChanged(nameof(ZoneChoiceApp));
        OnPropertyChanged(nameof(EstimateText));
        IsOpen = true;
    }

    [RelayCommand]
    private void Cancel() => IsOpen = false;

    /// <summary>Save PDF...: asks where, then builds it.</summary>
    [RelayCommand]
    private async Task SaveAsync()
    {
        if (!AllPanels.Any(p => p.Selected) || _main.PickSavePath is not { } pick) return;
        string site = _main.SelectedSite?.Name ?? "site";
        var path = await pick("Save the PDF", $"netlogeyes-{Safe(site)}-{DateTime.Now:yyyy-MM-dd}.pdf", "pdf");
        if (path is null) return;
        IsOpen = false;
        await ExportAsync(path);
    }

    /// <summary>Builds the PDF at <paramref name="path"/> (the Shots tool calls this directly).</summary>
    public async Task<bool> ExportAsync(string path)
    {
        var inputs = _main.CaptureScope();
        if (inputs is null) { _main.Status = "Nothing to export: add a site first."; return false; }
        if (UseUtc) inputs = inputs with { Zone = TimeZoneInfo.Utc };
        var chosen = AllPanels.Where(p => p.Selected).ToList();
        int rows = RowsPerTable;
        bool mask = MaskIps, tables = IncludeTables;
        var paper = Paper.Size;
        var filters = _main.Filters.Where(c => c.Enabled).Select(c => mask && c.Filter.Field == FilterField.Ip
            ? c.Text.Replace(c.Filter.Value, IpRange.Mask(c.Filter.Value)) + " (" + c.LifetimeText + ")"
            : c.Text + " (" + c.LifetimeText + ")").ToList();
        string title = $"{_main.Page} report";
        try
        {
            _main.Status = "Making the PDF: reading the data...";
            var (info, data, kpis) = await _data.RunAsync<(ScopeInfo?, IReadOnlyList<PdfPanelData>?, IReadOnlyList<Kpi>?)>(d =>
            {
                var info = ScopeInfo.Resolve(d, inputs);
                if (info is null) return (null, (IReadOnlyList<PdfPanelData>?)null, (IReadOnlyList<Kpi>?)null);
                var ctx = new PdfContext(d, info, rows, mask);
                var list = chosen.Select(p =>
                {
                    try { return p.Load(ctx); }
                    catch (NotImplementedException) { return new PdfPanelData(p.Title, Unavailable: true); }
                }).ToList();
                return (info, (IReadOnlyList<PdfPanelData>?)list, MainViewModel.MakeKpis(d.Analytics.Totals(info.Scope), info.Scope.PeopleOnly));
            });
            if (info is null || data is null || kpis is null) { _main.Status = "Nothing to export in this range."; return false; }

            var panels = new List<PdfPanel>();
            for (int i = 0; i < data.Count; i++)
            {
                _main.Status = $"Making the PDF: drawing panel {i + 1} of {data.Count}...";
                var p = data[i];
                byte[]? png = null;
                if (!p.Unavailable && Picture(p) is { } control && _main.RenderLight is { } render)
                    png = await render(control, 760);
                var (headers, body) = tables || png is null ? (p.Headers, p.Rows) : (null, null);
                if (p.Unavailable) (headers, body) = (new[] { "" }, new[] { (IReadOnlyList<string>)new[] { Panel.NotAvailable } });
                panels.Add(new PdfPanel(p.Title, png, headers, body?.Take(rows).ToList()));
            }

            var report = new PdfReport(title, _main.SelectedSite?.Name ?? "", info.RangeText,
                "Times in " + ScopeInfo.ZoneName(info.Zone), filters,
                kpis.Select(k => new KeyValuePair<string, string>(k.Title, k.Value)).ToList(),
                panels, paper, DateTime.UtcNow);
            LastReport = report;
            _main.Status = "Making the PDF: writing the file...";
            await _data.RunAsync(_ =>
            {
                var temp = path + ".part";
                using (var file = File.Create(temp)) PdfExport.Write(report, file);
                File.Move(temp, path, overwrite: true);
                return 0;
            });
            _main.Status = $"Saved {Path.GetFileName(path)} ({panels.Count} panel{(panels.Count == 1 ? "" : "s")}).";
            return true;
        }
        catch (NotImplementedException)
        {
            TryDelete(path + ".part");
            _main.Status = "PDF export is " + Panel.NotAvailable.ToLowerInvariant();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException
                                       or ArgumentException or Microsoft.Data.Sqlite.SqliteException)
        {
            TryDelete(path + ".part");
            _main.Status = "Couldn't make the PDF: " + e.Message;
        }
        return false;
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private static string Safe(string s) => string.Concat(s.Select(ch => char.IsLetterOrDigit(ch) || ch is '.' or '-' ? ch : '-'));

    /// <summary>An ISO 8601 time with offset (12.10); our own if Core's isn't there yet.</summary>
    public static string Time(DateTime utc, TimeZoneInfo zone)
    {
        try { return Iso8601.Format(utc, zone); }
        catch (NotImplementedException)
        {
            var u = DateTime.SpecifyKind(utc, DateTimeKind.Utc);
            if (zone == TimeZoneInfo.Utc) return u.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);
            var offset = zone.GetUtcOffset(u);
            return new DateTimeOffset(TimeZoneInfo.ConvertTimeFromUtc(u, zone), offset)
                .ToString("yyyy-MM-dd'T'HH:mm:sszzz", System.Globalization.CultureInfo.InvariantCulture);
        }
    }

    // ------------------------------------------------------------ pictures

    /// <summary>
    /// A fresh copy of the panel, built from the export's data (not the one
    /// on screen), for off-screen light rendering. Null = table only.
    /// </summary>
    private Control? Picture(PdfPanelData p)
    {
        if (p.Ranked is { } ranked)
        {
            // No title in the picture: the PDF puts the panel title above it.
            var panel = new RankedPanel("", p.Unit);
            panel.Set(ranked, null, _main);
            return new ContentControl { Content = panel };
        }
        Control? chart = null;
        if (p.Days is { } days)
        {
            var c = new DayChart { Height = 210, Days = days };
            c.Bind(DayChart.PeopleBrushProperty, c.GetResourceObservable("AccBrush"));
            c.Bind(DayChart.BotBrushProperty, c.GetResourceObservable("BotBrush"));
            c.Bind(DayChart.TextBrushProperty, c.GetResourceObservable("MutedBrush"));
            c.Bind(DayChart.LineBrushProperty, c.GetResourceObservable("LineBrush"));
            chart = c;
        }
        else if (p.Bars is { } bars)
        {
            var c = new BarChart { Height = 170, Values = bars, Labels = p.BarLabels };
            c.Bind(BarChart.BarBrushProperty, c.GetResourceObservable("AccBrush"));
            c.Bind(BarChart.TextBrushProperty, c.GetResourceObservable("MutedBrush"));
            c.Bind(BarChart.LineBrushProperty, c.GetResourceObservable("LineBrush"));
            chart = c;
        }
        if (chart is null) return null;
        var border = new Border { Child = chart };
        border.Classes.Add("panel");
        return border;
    }

    // --------------------------------------------------------- the panels

    private static IReadOnlyList<IReadOnlyList<string>> Table<T>(IEnumerable<T> rows, Func<T, string[]> cells) =>
        rows.Select(r => (IReadOnlyList<string>)cells(r)).ToList();

    private static PdfPanelData RankedData(string title, string unit, IReadOnlyList<Ranked> items) =>
        new(title, Ranked: items, Unit: unit, Headers: new[] { title, char.ToUpperInvariant(unit[0]) + unit[1..] },
            Rows: Table(items, r => new[] { r.Name, r.Count.ToString("N0") }));

    private IReadOnlyList<PdfPanelGroup> BuildGroups()
    {
        const string O = MainViewModel.OverviewPage, A = MainViewModel.AudiencePage, B = MainViewModel.BotsPage;
        var list = new List<PdfPanelChoice>
        {
            new(O, "Headline numbers", c =>
            {
                var k = MainViewModel.MakeKpis(c.Data.Analytics.Totals(c.Info.Scope), c.Info.Scope.PeopleOnly);
                return new PdfPanelData("Headline numbers", Headers: new[] { "", "Value", "" },
                    Rows: Table(k, x => new[] { x.Title, x.Value, x.Note }));
            }),
            new(O, "Visits per day", c =>
            {
                var days = c.Data.Analytics.VisitsPerDay(c.Info.Scope, c.Info.Zone, c.Info.FirstDay, c.Info.LastDay);
                return new PdfPanelData("Visits per day", Days: days, Headers: new[] { "Day", "People", "Bots" },
                    Rows: Table(days.OrderByDescending(d => d.Day), d => new[] { d.Day.ToString("yyyy-MM-dd"), d.People.ToString("N0"), d.Bots.ToString("N0") }));
            }),
            new(O, "Top pages", c => RankedData("Top pages", "views", c.Data.Analytics.TopPages(c.Info.Scope, c.Rows))),
            new(O, "Where visits come from", c => RankedData("Where visits come from", "visits", c.Data.Analytics.Sources(c.Info.Scope, c.Rows))),
            new(O, "Referring sites", c => RankedData("Referring sites", "visits", c.Data.Analytics.ReferrerHosts(c.Info.Scope, c.Rows))),
            new(O, "Browsers", c => RankedData("Browsers", "visits", c.Data.Analytics.AgentBreakdown(c.Info.Scope, "browser", c.Rows))),
            new(O, "Operating systems", c => RankedData("Operating systems", "visits", c.Data.Analytics.AgentBreakdown(c.Info.Scope, "os", c.Rows))),
            new(O, "Devices", c => RankedData("Devices", "visits", c.Data.Analytics.AgentBreakdown(c.Info.Scope, "device", c.Rows))),

            new(A, "Visits by hour of day", c =>
            {
                var v = c.Data.Analytics.VisitsByHour(c.Info.Scope, c.Info.Zone);
                return new PdfPanelData("Visits by hour of day", Bars: v, BarLabels: AudienceViewModel.HourLabels,
                    Headers: new[] { "Hour", "Visits" }, Rows: Table(Enumerable.Range(0, v.Length), h => new[] { $"{h:00}:00", v[h].ToString("N0") }));
            }),
            new(A, "Visits by day of week", c =>
            {
                var v = c.Data.Analytics.VisitsByWeekday(c.Info.Scope, c.Info.Zone);
                return new PdfPanelData("Visits by day of week", Bars: v, BarLabels: AudienceViewModel.WeekdayLabels,
                    Headers: new[] { "Day", "Visits" },
                    Rows: Table(Enumerable.Range(0, v.Length), i => new[] { AudienceViewModel.WeekdayLabels[i], v[i].ToString("N0") }));
            }),
            new(A, "New vs returning", c =>
            {
                var (n, r) = c.Data.Analytics.NewVsReturning(c.Info.Scope);
                return new PdfPanelData("New vs returning visitors", Headers: new[] { "", "Visitors" },
                    Rows: new[] { (IReadOnlyList<string>)new[] { "New", n.ToString("N0") }, new[] { "Returning", r.ToString("N0") } });
            }),
            new(A, "Landing pages", c => RankedData("Landing pages", "visits", c.Data.Analytics.LandingPages(c.Info.Scope, c.Rows))),
            new(A, "Browser versions", c => new PdfPanelData("Browser versions", Headers: new[] { "Browser", "Version", "Visits" },
                Rows: Table(c.Data.Analytics.BrowserVersions(c.Info.Scope, c.Rows), v => new[] { v.Browser, v.Version, v.Visits.ToString("N0") }))),
            new(A, "Errors", c => new PdfPanelData("Errors (4xx and 5xx)", Headers: new[] { "Page", "Status", "Requests", "From bots" },
                Rows: Table(c.Data.Analytics.Errors(c.Info.Scope, c.Rows), e => new[] { e.Page, e.Status.ToString(), e.Count.ToString("N0"), e.FromBots.ToString("N0") }))),

            new(B, "Who's visiting (labels)", c => new PdfPanelData("Visitors by label", Headers: new[] { "Label", "Visitors", "Requests" },
                Rows: Table(c.Data.Analytics.LabelBreakdown(c.Info.WithBots), l => new[] { VisitorLabels.Display(l.Label), l.Visitors.ToString("N0"), l.Requests.ToString("N0") }))),
            new(B, "Top bots", c => new PdfPanelData("Top bots", Headers: new[] { "Name", "Label", "Visitors", "Requests", "Last seen" },
                Rows: Table(c.Data.Analytics.TopBots(c.Info.WithBots, c.Rows), b => new[] { b.Name, VisitorLabels.Display(b.Label), b.Visitors.ToString("N0"), b.Requests.ToString("N0"), c.When(b.LastSeenUtc) }))),
            new(B, "Why visitors were labelled bots", c => RankedData("Why visitors were labelled bots", "visitors",
                BotsViewModel.BotReasons(c.Data.Analytics, c.Info.WithBots, c.Rows))),
            new(B, "Busiest visitors", c => new PdfPanelData("Busiest visitors", Headers: new[] { "Address", "Browser", "Label", "Requests", "Last seen" },
                Rows: Table(c.Data.Analytics.Visitors(c.Info.WithBots, null, 0, c.Rows),
                    v => new[] { c.Ip(v.Ip), $"{v.Browser} · {v.Os}", VisitorLabels.Display(v.Label), v.Requests.ToString("N0"), c.When(v.LastUtc) }))),
        };
        return list.GroupBy(p => p.Screen).Select(g => new PdfPanelGroup(g.Key, g.ToList())).ToList();
    }
}
