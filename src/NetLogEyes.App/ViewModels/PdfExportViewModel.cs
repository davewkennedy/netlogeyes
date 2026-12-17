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
    bool Unavailable = false,
    /// <summary>After the title: "top 10 of 37" when a table is cut short.</summary>
    string? Note = null,
    /// <summary>Days are 4xx and 5xx errors, not people and bots: error colours.</summary>
    bool ErrorDays = false);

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
            // No page estimate: it depends on how much data each panel has,
            // which isn't known until the export runs (Peggy: 13 said, 6 made).
            int n = AllPanels.Count(p => p.Selected);
            if (n == 0) return "Choose at least one panel.";
            return $"{n} panel{(n == 1 ? "" : "s")} after a cover page. "
                   + (IncludeTables ? "Charts come with their numbers; lists print as tables. " : "Charts and lists print as pictures. ")
                   + "PDFs always print on a white background, whatever the app theme.";
        }
    }

    /// <summary>Opens the dialog with the current screen's panels ticked.</summary>
    public void Open()
    {
        string screen = _main.IsDataPage && _main.Page != MainViewModel.RawLogPage ? _main.Page : MainViewModel.OverviewPage;
        // Pages & referrers also takes the page and referrer lists other screens own.
        foreach (var p in AllPanels)
            p.Selected = p.Screen == screen || (screen == MainViewModel.PagesPage && p.Title is "Top pages" or "Referring sites" or "Landing pages");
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
        string site = _main.SelectedSite is null ? "site" : string.Join("+", _main.ShownSites.Select(s => s.Name));
        var path = await pick("Save the PDF", $"netlogeyes-{Safe(site)}-{DateTime.Now:yyyy-MM-dd}.pdf", "pdf");
        if (path is null) return;
        IsOpen = false;
        await ExportAsync(path);
    }

    /// <summary>
    /// Builds the PDF at <paramref name="path"/> (the Shots tool calls this
    /// directly). Only the queries hold the database; pictures are drawn on
    /// the UI thread and the file is written on a worker, outside the gate.
    /// Closing the app cancels it. Never throws: errors go to the status line.
    /// </summary>
    public async Task<bool> ExportAsync(string path)
    {
        var temp = PartFile.For(path);
        bool done = false;
        var ct = _main.ShutdownToken;
        try
        {
            var inputs = _main.CaptureScope();
            if (inputs is null) { _main.JobDone("Nothing to export: add a site first."); return false; }
            if (UseUtc) inputs = inputs with { Zone = TimeZoneInfo.Utc };
            var chosen = AllPanels.Where(p => p.Selected).ToList();
            int rows = RowsPerTable;
            bool mask = MaskIps, tables = IncludeTables;
            var paper = Paper.Size;
            // Every filter on the cover (12.6); raw-log-only ones say they don't apply here.
            var filters = _main.Filters.Where(c => c.Enabled).Select(c =>
            {
                var text = mask ? IpRange.MaskText(c.Text) : c.Text;
                return c.IsRawLogOnly
                    ? $"{text} (raw log only: not applied to this report)"
                    : $"{text} ({c.LifetimeText})";
            }).ToList();
            string title = $"{_main.Page} report";

            _main.Job("Making the PDF: reading the data...");
            var (info, data, kpis) = await _data.RunAsync<(ScopeInfo?, IReadOnlyList<PdfPanelData>?, IReadOnlyList<Kpi>?)>(d =>
            {
                var info = ScopeInfo.Resolve(d, inputs);
                if (info is null) return (null, (IReadOnlyList<PdfPanelData>?)null, (IReadOnlyList<Kpi>?)null);
                var ctx = new PdfContext(d, info, rows, mask);
                var list = new List<PdfPanelData>();
                foreach (var p in chosen)
                {
                    ct.ThrowIfCancellationRequested();
                    try { list.Add(p.Load(ctx)); }
                    catch (NotImplementedException) { list.Add(new PdfPanelData(p.Title, Unavailable: true)); }
                }
                return (info, list, MainViewModel.MakeKpis(d.Analytics.Totals(info.Scope), info.Scope.Group));
            });
            if (info is null || data is null || kpis is null) { _main.JobDone("Nothing to export in this range."); return false; }

            var panels = new List<PdfPanel>();
            for (int i = 0; i < data.Count; i++)
            {
                ct.ThrowIfCancellationRequested();
                _main.Job($"Making the PDF: drawing panel {i + 1} of {data.Count}...");
                var p = data[i];
                // Masking (12.5): addresses inside any text too (referrers,
                // pages, agents), not only the address columns.
                if (mask)
                    p = p with
                    {
                        Ranked = p.Ranked?.Select(r => r with { Name = IpRange.MaskText(r.Name) }).ToList(),
                        Rows = p.Rows?.Select(r => (IReadOnlyList<string>)r.Select(IpRange.MaskText).ToList()).ToList(),
                    };
                if (p.Unavailable)
                {
                    panels.Add(new PdfPanel(p.Title, null, new[] { "" }, new[] { (IReadOnlyList<string>)new[] { Panel.NotAvailable } }));
                    continue;
                }
                // Charts: picture, plus their numbers with tables on. Lists:
                // a table with tables on (the picture would repeat it), else
                // the picture.
                bool picture = p.Ranked is null || !tables;
                byte[]? png = null;
                if (picture && Picture(p) is { } control && _main.RenderLight is { } render)
                    png = await render(control, 760);
                bool table = tables || png is null;
                panels.Add(new PdfPanel(p.Title + (p.Note is { } note ? $" ({note})" : ""), png,
                    table ? p.Headers : null, table ? p.Rows : null));
            }

            // The cover's "Generated" line is in the report's zone too.
            var now = DateTime.UtcNow;
            string zoneText = "Times in " + ScopeInfo.ZoneName(info.Zone);
            var report = new PdfReport(title, _main.ShownSitesName, info.RangeText,
                zoneText, filters,
                kpis.Select(k => new KeyValuePair<string, string>(k.Title, k.Value)).ToList(),
                panels, paper, now) { Zone = info.Zone };
            LastReport = report;
            _main.Job("Making the PDF: writing the file...");
            await Task.Run(() =>
            {
                try
                {
                    using (var file = File.Create(temp)) PdfExport.Write(report, file);
                    ct.ThrowIfCancellationRequested();
                    File.Move(temp, path, overwrite: true);
                }
                catch
                {
                    PartFile.Delete(temp);
                    throw;
                }
            }, CancellationToken.None);
            done = true;
            _main.JobDone($"Saved {Path.GetFileName(path)} ({panels.Count} panel{(panels.Count == 1 ? "" : "s")}).");
            return true;
        }
        catch (OperationCanceledException)
        {
            _main.JobDone("PDF stopped.");
        }
        catch (NotImplementedException)
        {
            _main.JobDone("PDF export is " + Panel.NotAvailable.ToLowerInvariant());
        }
        catch (Exception e)
        {
            // Anything else too: an async command must never throw out.
            _main.JobDone("Couldn't make the PDF: " + e.Message);
            AppLog.Write("PDF export failed: " + e);
        }
        finally
        {
            if (!done) PartFile.Delete(temp);
        }
        return false;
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
            c.Bind(DayChart.PeopleBrushProperty, c.GetResourceObservable(p.ErrorDays ? "WarnFgBrush" : "AccBrush"));
            c.Bind(DayChart.BotBrushProperty, c.GetResourceObservable(p.ErrorDays ? "ErrBrush" : "BotBrush"));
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

    /// <summary>
    /// Ranked lists: the top <paramref name="rows"/>, and "top N of M" after
    /// the title when there are more (M counted up to 1,000).
    /// </summary>
    private static PdfPanelData RankedData(string title, string unit, Func<int, IReadOnlyList<Ranked>> query, int rows)
    {
        var all = query(1000);
        var items = all.Take(rows).ToList();
        return new(title, Ranked: items, Unit: unit, Note: Note(all.Count, rows, 1000),
            Headers: new[] { title, char.ToUpperInvariant(unit[0]) + unit[1..] },
            Rows: Table(items, r => new[] { r.Name, r.Count.ToString("N0") }));
    }

    /// <summary>Other lists: asked for up to 1,000, the first <paramref name="rows"/> shown.</summary>
    private static (List<T> Rows, string? Note) Cap<T>(IEnumerable<T> all, int rows)
    {
        var list = all.ToList();
        return (list.Take(rows).ToList(), Note(list.Count, rows, 1000));
    }

    private static string? Note(int total, int rows, int limit) =>
        total > rows ? $"top {rows} of {(total >= limit ? limit.ToString("N0") + "+" : total.ToString("N0"))}" : null;

    private IReadOnlyList<PdfPanelGroup> BuildGroups()
    {
        const string O = MainViewModel.OverviewPage, A = MainViewModel.AudiencePage, P = MainViewModel.PagesPage,
            E = MainViewModel.ErrorsPage, B = MainViewModel.BotsPage;
        // Time series (day, hour, weekday) are never cut short: a table that
        // stops at 09:00 reads as "no visits after nine" (Peggy, milestone 3).
        var list = new List<PdfPanelChoice>
        {
            new(O, "Headline numbers", c =>
            {
                var k = MainViewModel.MakeKpis(c.Data.Analytics.Totals(c.Info.Scope), c.Info.Scope.Group);
                return new PdfPanelData("Headline numbers", Headers: new[] { "", "Value", "" },
                    Rows: Table(k, x => new[] { x.Title, x.Value, x.Note }));
            }),
            new(O, "Visits per day", c =>
            {
                var days = c.Data.Analytics.VisitsPerDay(c.Info.Scope, c.Info.Zone, c.Info.FirstDay, c.Info.LastDay);
                return new PdfPanelData("Visits per day", Days: days, Headers: new[] { "Day", "People", "Bots" },
                    Rows: Table(days.OrderByDescending(d => d.Day), d => new[] { d.Day.ToString("yyyy-MM-dd"), d.People.ToString("N0"), d.Bots.ToString("N0") }));
            }),
            new(O, "Top pages", c => RankedData("Top pages", "views", n => c.Data.Analytics.TopPages(c.Info.Scope, n), c.Rows)),
            new(O, "Where visits come from", c => RankedData("Where visits come from", "visits", n => c.Data.Analytics.Sources(c.Info.Scope, n), c.Rows)),
            new(O, "Referring sites", c => RankedData("Referring sites", "visits", n => c.Data.Analytics.ReferrerHosts(c.Info.Scope, n), c.Rows)),
            new(O, "Browsers", c => RankedData("Browsers", "visits", n => c.Data.Analytics.AgentBreakdown(c.Info.Scope, "browser", n), c.Rows)),
            new(O, "Operating systems", c => RankedData("Operating systems", "visits", n => c.Data.Analytics.AgentBreakdown(c.Info.Scope, "os", n), c.Rows)),
            new(O, "Devices", c => RankedData("Devices", "visits", n => c.Data.Analytics.AgentBreakdown(c.Info.Scope, "device", n), c.Rows)),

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
            new(A, "Landing pages", c => RankedData("Landing pages", "visits", n => c.Data.Analytics.LandingPages(c.Info.Scope, n), c.Rows)),
            new(A, "Browser versions", c =>
            {
                var (rows, note) = Cap(c.Data.Analytics.BrowserVersions(c.Info.Scope, 1000), c.Rows);
                return new PdfPanelData("Browser versions", Note: note, Headers: new[] { "Browser", "Version", "Visits" },
                    Rows: Table(rows, v => new[] { v.Browser, v.Version, v.Visits.ToString("N0") }));
            }),
            new(A, "Errors", c =>
            {
                var (rows, note) = Cap(c.Data.Analytics.Errors(c.Info.Scope, 1000), c.Rows);
                return new PdfPanelData("Errors (4xx and 5xx)", Note: note, Headers: new[] { "Page", "Status", "Requests", "From bots" },
                    Rows: Table(rows, e => new[] { e.Page, e.Status.ToString(), e.Count.ToString("N0"), e.FromBots.ToString("N0") }));
            }),

            new(P, "Exit pages", c => RankedData("Exit pages", "visits", n => c.Data.Analytics.ExitPages(c.Info.Scope, n), c.Rows)),
            new(P, "Referring pages", c => RankedData("Referring pages", "visits", n => c.Data.Analytics.ReferrerUrls(c.Info.Scope, n), c.Rows)),
            new(P, "Search terms", c => RankedData("Search terms", "visits", n => c.Data.Analytics.SearchTerms(c.Info.Scope, n), c.Rows)),

            new(E, "Errors per day", c =>
            {
                var days = c.Data.Analytics.ErrorsPerDay(c.Info.Scope, c.Info.Zone, c.Info.FirstDay, c.Info.LastDay);
                return new PdfPanelData("Errors per day (4xx, 5xx)", ErrorDays: true,
                    Days: days.Select(d => new DayCount(d.Day, d.People4xx + d.Bots4xx, d.People5xx + d.Bots5xx)).ToList(),
                    Headers: new[] { "Day", "4xx", "5xx", "From bots" },
                    Rows: Table(days.OrderByDescending(d => d.Day), d => new[] { d.Day.ToString("yyyy-MM-dd"),
                        (d.People4xx + d.Bots4xx).ToString("N0"), (d.People5xx + d.Bots5xx).ToString("N0"), (d.Bots4xx + d.Bots5xx).ToString("N0") }));
            }),
            new(E, "Status codes", c => new PdfPanelData("Status codes", Headers: new[] { "Status", "Requests", "From bots" },
                Rows: Table(c.Data.Analytics.StatusBreakdown(c.Info.Scope), s => new[] { s.Status.ToString(), s.Requests.ToString("N0"), s.FromBots.ToString("N0") }))),
            new(E, "Broken links", c =>
            {
                var (rows, note) = Cap(c.Data.Analytics.BrokenLinks(c.Info.Scope, 1000), c.Rows);
                return new PdfPanelData("Broken links", Note: note, Headers: new[] { "Missing page", "Linked from", "Requests", "Last seen" },
                    Rows: Table(rows, b => new[] { b.Page, b.FromPage, b.Count.ToString("N0"), c.When(b.LastSeenUtc) }));
            }),
            new(E, "Server errors", c =>
            {
                var (rows, note) = Cap(c.Data.Analytics.ServerErrors(c.Info.Scope, 1000), c.Rows);
                return new PdfPanelData("Server errors (5xx)", Note: note, Headers: new[] { "Page", "Status", "Requests", "Mostly from", "Last seen" },
                    Rows: Table(rows, s => new[] { s.Page, s.CommonStatus.ToString(), s.Count.ToString("N0"), s.TopAgent, c.When(s.LastSeenUtc) }));
            }),
            new(E, "Missing pages people asked for", c =>
            {
                var (rows, note) = Cap(c.Data.Analytics.NotFoundByPeople(c.Info.Scope, 1000), c.Rows);
                return new PdfPanelData("Missing pages people asked for", Note: note, Headers: new[] { "Page", "Requests", "Visitors", "Mostly came from", "Last seen" },
                    Rows: Table(rows, n => new[] { n.Page, n.Hits.ToString("N0"), n.Visitors.ToString("N0"), n.TopReferrer ?? "(none)", c.When(n.LastSeenUtc) }));
            }),

            new(B, "Who's visiting (labels)", c => new PdfPanelData("Visitors by label", Headers: new[] { "Label", "Visitors", "Requests" },
                Rows: Table(c.Data.Analytics.LabelBreakdown(c.Info.Everyone), l => new[] { VisitorLabels.Display(l.Label), l.Visitors.ToString("N0"), l.Requests.ToString("N0") }))),
            new(B, "Top bots", c =>
            {
                var (rows, note) = Cap(c.Data.Analytics.TopBots(c.Info.Everyone, 1000), c.Rows);
                return new PdfPanelData("Top bots", Note: note, Headers: new[] { "Name", "Label", "Visitors", "Requests", "Last seen" },
                    Rows: Table(rows, b => new[] { b.Name, VisitorLabels.Display(b.Label), b.Visitors.ToString("N0"), b.Requests.ToString("N0"), c.When(b.LastSeenUtc) }));
            }),
            new(B, "Why visitors were labelled bots", c => RankedData("Why visitors were labelled bots", "visitors",
                n => BotsViewModel.BotReasons(c.Data.Analytics, c.Info.Everyone, n), c.Rows)),
            new(B, "Busiest visitors", c =>
            {
                var (rows, note) = Cap(c.Data.Analytics.Visitors(c.Info.Everyone, null, 0, 1000), c.Rows);
                return new PdfPanelData("Busiest visitors", Note: note, Headers: new[] { "Address", "Browser", "Label", "Requests", "Last seen" },
                    Rows: Table(rows, v => new[] { c.Ip(v.Ip), $"{v.Browser} · {v.Os}", VisitorLabels.Display(v.Label), v.Requests.ToString("N0"), c.When(v.LastUtc) }));
            }),
        };
        return list.GroupBy(p => p.Screen).Select(g => new PdfPanelGroup(g.Key, g.ToList())).ToList();
    }
}
