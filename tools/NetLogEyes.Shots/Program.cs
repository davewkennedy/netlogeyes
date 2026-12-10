using Avalonia;
using Avalonia.Headless;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;
using NetLogEyes.App;
using NetLogEyes.App.Services;
using NetLogEyes.App.ViewModels;
using NetLogEyes.App.Views;

// Usage: NetLogEyes.Shots <database> <out-folder> [width] [height]
// Every run starts clean: settings, filters and the app log go to a fresh
// "config" folder inside <out-folder>, never your own (and a run left
// half-way can't change the next one).
if (args.Length < 2) { Console.Error.WriteLine("usage: <database> <out-folder> [width] [height]"); return 1; }
int w = args.Length > 2 ? int.Parse(args[2]) : 1360, h = args.Length > 3 ? int.Parse(args[3]) : 1000;
Directory.CreateDirectory(args[1]);
var config = Path.GetFullPath(Path.Combine(args[1], "config"));
if (Directory.Exists(config)) Directory.Delete(config, recursive: true);
Directory.CreateDirectory(config);
Environment.SetEnvironmentVariable("NETLOGEYES_CONFIG", config);
Environment.SetEnvironmentVariable("NETLOGEYES_DATA", config);

AppBuilder.Configure<App>()
    .UseSkia()
    .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
    .WithInterFont()
    .SetupWithoutStarting();

using var data = new DataService(args[0]);
var settings = new AppSettings();
var vm = new MainViewModel(data, settings);
var win = new MainWindow { DataContext = vm, Width = w, Height = h };
win.Show();

void Pump(Task? until = null, int ms = 400)
{
    var end = DateTime.UtcNow.AddMilliseconds(ms);
    while (DateTime.UtcNow < end || (until is not null && !until.IsCompleted))
    {
        Dispatcher.UIThread.RunJobs();
        AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        Thread.Sleep(15);
    }
}

void Shot(string name, TopLevel? of = null)
{
    Pump(ms: 1500);
    var frame = (of ?? win).CaptureRenderedFrame();
    var path = Path.Combine(args[1], name + ".png");
    frame!.Save(path);
    Console.WriteLine(path);
}

// Shows a page and waits until its numbers are in.
void Page(Action show)
{
    show();
    Pump(vm.RefreshNowAsync(), 300);
}

// Start-up. A database imported under older rules is rechecked first:
// catch its banner if it shows (a fresh import never needs one).
var start = vm.StartAsync();
bool sawRecheck = false;
while (!start.IsCompleted)
{
    Dispatcher.UIThread.RunJobs();
    AvaloniaHeadlessPlatform.ForceRenderTimerTick();
    if (!sawRecheck && vm.RecheckText is not null)
    {
        sawRecheck = true;
        Dispatcher.UIThread.RunJobs();
        AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        win.CaptureRenderedFrame()!.Save(Path.Combine(args[1], "00-recheck-banner.png"));
        Console.WriteLine("recheck banner seen: " + vm.RecheckText);
    }
    Thread.Sleep(5);
}
Pump(ms: 500);
var site = vm.SelectedSite;
Console.WriteLine(site is null ? "no site" : "needs recheck after start: " + data.Store.NeedsRecheck(site.Id));
Shot("01-overview-dark");
vm.PeopleOnly = false;
Shot("02-overview-with-bots");
vm.PeopleOnly = true;
vm.AddFilter(FilterField.ReferrerGroup, "LinkedIn", FilterAction.ShowOnly);
Shot("03-overview-filtered");
vm.IsLight = true;
Shot("04-overview-light");
vm.IsLight = false;
vm.ShowSourcesCommand.Execute(null);
Shot("05-sources");
vm.ClearAllFiltersCommand.Execute(null);

// Click to filter, with real pointer and key events (not VM calls), and checks.
int failures = 0;
void Check(bool ok, string what)
{
    Console.WriteLine((ok ? "CHECK ok   " : "CHECK FAIL ") + what);
    if (!ok) failures++;
}
string Chips() => string.Join(", ", vm.Filters.Select(c => (c.Enabled ? "" : "off:") + c.Filter));
void ClickAt(Visual target, RawInputModifiers mods = RawInputModifiers.None, MouseButton button = MouseButton.Left)
{
    var p = target.TranslatePoint(new Point(target.Bounds.Width / 2, target.Bounds.Height / 2), win)!.Value;
    win.MouseMove(p, mods);
    win.MouseDown(p, button, mods);
    win.MouseUp(p, button, mods);
    Pump(ms: 900);
}
Border RankedRowBorder(string panel, string name) => win.GetVisualDescendants().OfType<Border>()
    .First(b => b.Classes.Contains("row") && b.DataContext is RankedRow r && r.Name == name
        && b.FindAncestorOfType<ContentControl>()?.Content is RankedPanel p && p.Title == panel);

Page(() => vm.ShowOverviewCommand.Execute(null));
vm.NewExcludedAddress = "203.0.113.250";     // an Always On filter that must survive clears
vm.AddExcludedAddressCommand.Execute(null);
Pump(vm.RefreshNowAsync(), 300);
ClickAt(RankedRowBorder("Top pages", "/blog/"));
Check(vm.IsShownOnly(FilterField.Page, "/blog/"), "click a page row = show only that page: " + Chips());
ClickAt(RankedRowBorder("Top pages", "/about/"));
Check(vm.IsShownOnly(FilterField.Page, "/about/") && !vm.IsShownOnly(FilterField.Page, "/blog/"),
    "click another page replaces it: " + Chips());
ClickAt(RankedRowBorder("Top pages", "/blog/"), RawInputModifiers.Control);
Check(vm.IsShownOnly(FilterField.Page, "/about/") && vm.IsShownOnly(FilterField.Page, "/blog/"),
    "Ctrl+click adds to the field: " + Chips());
ClickAt(RankedRowBorder("Browsers", "Chrome"));
Check(vm.IsShownOnly(FilterField.Browser, "Chrome") && vm.Filters.Count(c => c.Enabled) == 4,
    "a different field stacks: " + Chips());
Check(RankedRowBorder("Top pages", "/blog/").Classes.Contains("selected"), "selected row is styled");
Shot("15-click-filtered");
ClickAt(RankedRowBorder("Top pages", "/about/"));
Check(!vm.IsShownOnly(FilterField.Page, "/about/") && vm.IsShownOnly(FilterField.Page, "/blog/"),
    "click a shown-only row again turns it off: " + Chips());
var title = win.GetVisualDescendants().OfType<TextBlock>().First(t => t.Classes.Contains("title") && t.IsEffectivelyVisible);
ClickAt(title, button: MouseButton.Right);
Check(vm.Filters.Count(c => c.IsSession) == 2, "right-click on empty space does not clear");
ClickAt(title);
Check(vm.Filters.All(c => !c.IsSession) && vm.CanUndo, "click on empty space clears session filters: " + Chips());
Check(vm.Filters.Any(c => c.Filter.Value == "203.0.113.250" && c.Enabled), "Always On excluded address survives");
Shot("16-cleared-undo");
win.KeyPress(Key.Z, RawInputModifiers.Control, PhysicalKey.Z, "z");
win.KeyRelease(Key.Z, RawInputModifiers.Control, PhysicalKey.Z, "z");
Pump(ms: 900);
Check(vm.IsShownOnly(FilterField.Page, "/blog/") && vm.IsShownOnly(FilterField.Browser, "Chrome") && !vm.CanUndo,
    "Ctrl+Z brings them back: " + Chips());
var combo = win.GetVisualDescendants().OfType<ComboBox>().First(c => c.IsEffectivelyVisible);
ClickAt(combo);
Check(vm.Filters.Count(c => c.IsSession) == 2, "a press on a combo box does not clear");
combo.IsDropDownOpen = false;
Pump(ms: 600);
vm.ClearAllFiltersCommand.Execute(null);
Page(() => vm.ShowBotsCommand.Execute(null));
var visitorRow = win.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.Classes.Contains("row") && b.DataContext is VisitorItem);
if (visitorRow?.DataContext is VisitorItem visitor)
{
    ClickAt(visitorRow);
    Check(vm.IsShownOnly(FilterField.Ip, visitor.Row.Ip), "click a visitor = show only its IP: " + Chips());
}
else Check(false, "visitor rows on Bots");
vm.ClearAllFiltersCommand.Execute(null);   // a bot IP plus People only leaves no lines
Page(() => vm.ShowRawLogCommand.Execute(null));
var line = win.GetVisualDescendants().OfType<ItemsControl>().FirstOrDefault(i => i.DataContext is RawRowVM);
if (line?.DataContext is RawRowVM rawRow)
{
    int before = vm.Filters.Count;
    ClickAt(line);
    Check(rawRow.IsExpanded && vm.Filters.Count == before, "raw log: click a line expands it and keeps filters");
}
else Check(false, "raw log lines (the data methods may be stubs)");
vm.ClearAllFiltersCommand.Execute(null);

// Review fixes (Peggy, milestone 1-2).
FilterChip Saved() => vm.Filters.First(c => c.Filter.Value == "203.0.113.250");
Page(() => vm.ShowOverviewCommand.Execute(null));
vm.AddFilter(FilterField.Ip, "203.0.113.250", FilterAction.ShowOnly);
Check(vm.Filters.Contains(Saved()) && Saved().IsSaved && !Saved().Enabled
      && Saved().LifetimeText.Contains("off for this session") && vm.IsShownOnly(FilterField.Ip, "203.0.113.250"),
    "the opposite action on a saved filter turns it off, never deletes it: " + Chips());
vm.ClearAllFiltersCommand.Execute(null);
Saved().Enabled = true;
vm.SetFieldFilters(FilterField.Ip, new[] { ("198.51.100.*", FilterAction.ShowOnly) }, FilterScope.Everywhere);
Check(Saved().Enabled, "the autofilter leaves a saved Hide alone: " + Chips());
vm.ClearAllFiltersCommand.Execute(null);
vm.RemoveFilter(Saved());
Check(vm.Confirm is not null && vm.Filters.Any(c => c.Filter.Value == "203.0.113.250"), "deleting a saved filter asks first");
Shot("17-confirm-delete-saved");
vm.ConfirmNoCommand.Execute(null);
Check(vm.Confirm is null && vm.Filters.Any(c => c.Filter.Value == "203.0.113.250"), "Cancel keeps it");
vm.AddFilter(FilterField.Ip, "203.0.113.77", FilterAction.Hide);
vm.RemoveFilter(vm.Filters.First(c => c.Filter.Value == "203.0.113.77"));
Check(vm.Confirm is null && !vm.Filters.Any(c => c.Filter.Value == "203.0.113.77"), "a session filter goes without asking");
vm.AddFilter(FilterField.Ip, "203.0.113.77", FilterAction.Hide);
vm.NewExcludedAddress = "203.0.113.77";
vm.AddExcludedAddressCommand.Execute(null);
var promoted = vm.Filters.Where(c => c.Filter.Value == "203.0.113.77").ToList();
Check(promoted.Count == 1 && promoted[0].Filter.Lifetime == FilterLifetime.AlwaysOn && promoted[0].Enabled,
    "Exclude promotes a session filter on that address to Always On: " + Chips());
vm.RemoveFilter(promoted[0]);
vm.ConfirmYesCommand.Execute(null);
Check(!vm.Filters.Any(c => c.Filter.Value == "203.0.113.77"), "Delete after Yes");
vm.NewExcludedAddress = "198.51.100";
vm.AddExcludedAddressCommand.Execute(null);
Check(vm.ExcludedError?.Contains("\"198.51.100.\"") == true && vm.ExcludedError.Contains("198.51.100.0/24"),
    "a short address suggests the prefix and the range: " + vm.ExcludedError);
vm.NewExcludedAddress = "";

Page(() => vm.ShowBotsCommand.Execute(null));
var group = vm.Bots.TopBots.FirstOrDefault(b => b.Row.Label == VisitorLabel.LikelyBot);
if (group is not null)
{
    int rows = vm.Bots.TopBots.Count;
    group.Filter.Click(false);
    Pump(vm.RefreshNowAsync(), 300);
    Check(vm.IsShownOnly(FilterField.Label, "Likely bot") && vm.IsShownOnly(FilterField.Browser, group.Name == "No user agent" ? "None" : group.Name)
          && vm.Bots.TopBots.Count == rows && vm.Bots.TopBots.Any(b => b.Filter.IsSelected),
        $"a likely-bot group filters on label AND browser, the list stays whole ({rows} rows): " + Chips());
    Shot("18-bots-group-filtered");
    vm.ClearAllFiltersCommand.Execute(null);
}
else Check(false, "a likely-bot row in top bots");
vm.Bots.ListFilter = vm.Bots.ListOptions[0];
Pump(vm.RefreshNowAsync(), 300);
Check(vm.Bots.Visitors.Count > 0 && vm.Bots.Visitors.All(v => v.Row.Label != VisitorLabel.Person)
      && vm.Bots.Visitors.Zip(vm.Bots.Visitors.Skip(1)).All(p => p.First.Row.Requests >= p.Second.Row.Requests),
    $"Bots and unsure: {vm.Bots.Visitors.Count} visitors, no people, busiest first");
vm.MaskIps = true;
Pump(ms: 900);
Check(vm.Bots.Visitors.Count > 0 && vm.Bots.Visitors.All(v => v.Ip.EndsWith("x")) && settings.MaskIps && vm.RawLog.MaskIps,
    "Mask IP addresses: one saved setting, Bots list masked");
Shot("19-bots-masked");
vm.MaskIps = false;

vm.PeopleOnly = true;
Page(() => vm.ShowRawLogCommand.Execute(null));
Check(vm.RawLog.HiddenText is { } hiddenText && hiddenText.EndsWith("hidden by People only"),
    "raw log says how many lines People only hides: " + vm.RawLog.HiddenText);
Shot("20-raw-log-people-only-hidden");
vm.RawLog.ShowHiddenCommand.Execute(null);
Pump(vm.RefreshNowAsync(), 300);
Check(!vm.PeopleOnly && vm.RawLog.HiddenText is null, "Show them turns People only off");
vm.PeopleOnly = true;

var brazilLike = TimeZoneInfo.CreateCustomTimeZone("Test", TimeSpan.FromHours(-3), "Test", "Test standard", "Test daylight",
    new[] { TimeZoneInfo.AdjustmentRule.CreateAdjustmentRule(new DateTime(2000, 1, 1), new DateTime(2030, 12, 31), TimeSpan.FromHours(1),
        TimeZoneInfo.TransitionTime.CreateFixedDateRule(new DateTime(1, 1, 1, 0, 0, 0), 11, 4),
        TimeZoneInfo.TransitionTime.CreateFixedDateRule(new DateTime(1, 1, 1, 0, 0, 0), 2, 17)) });
DateTime? dstStart = null;
try { dstStart = ScopeInfo.MidnightUtc(new DateOnly(2018, 11, 4), brazilLike); } catch (ArgumentException) { }
Check(dstStart == new DateTime(2018, 11, 4, 3, 0, 0), $"a day whose local midnight doesn't exist starts at 01:00 ({dstStart:u})");

var scratch = Path.Combine(Path.GetTempPath(), "nle-shots-" + Guid.NewGuid().ToString("N")[..8]);
Directory.CreateDirectory(Path.Combine(scratch, "W3SVC1"));
File.WriteAllText(Path.Combine(scratch, "W3SVC1", "u_ex260101.log"), "#Remark: NetLogEyes generated sample\n");
Pump(vm.AddFolderAsync(scratch), 300);
Check(vm.Confirm?.Text.Contains("W3SVC1") == true, "a folder with logs only in sub-folders offers them: " + vm.Confirm?.Text);
vm.ShowSourcesCommand.Execute(null);
Shot("21-sources-subfolders");
vm.ConfirmNoCommand.Execute(null);
Directory.Delete(scratch, recursive: true);
Shot("22-sources");

// ---------------------------------------------------------- milestone 3
// Exports and filter import. Core's side may still be stubs: then each
// feature must say "not available yet" and change nothing.
T Wait<T>(Task<T> task) { Pump(task, 200); return task.Result; }
bool Stub(string? text) => text?.Contains("not available yet", StringComparison.OrdinalIgnoreCase) == true;
var m3 = Path.Combine(Path.GetTempPath(), "nle-shots-m3-" + Guid.NewGuid().ToString("N")[..8]);
Directory.CreateDirectory(m3);
string? nextSave = null, nextOpen = null, clipboard = null;
vm.PickSavePath = (_, _, _) => Task.FromResult(nextSave);
vm.PickOpenPath = (_, _) => Task.FromResult(nextOpen);
vm.CopyText = text => { clipboard = text; return Task.CompletedTask; };

// Off-screen light rendering while the app is dark (12.7).
Page(() => vm.ShowOverviewCommand.Execute(null));
var light = Wait(vm.RenderLight!(new ContentControl { Content = vm.TopPages }, 760));
Check(light is { Length: > 1000 }, $"a panel renders off-screen in the light theme ({light?.Length ?? 0} bytes)");
if (light is not null) File.WriteAllBytes(Path.Combine(args[1], "23-light-render-top-pages.png"), light);

// PDF: the dialog, then the export (pictures are made even if Core's writer is a stub).
vm.OpenPdfCommand.Execute(null);
Check(vm.Pdf.IsOpen && vm.Pdf.AllPanels.Where(p => p.Selected).All(p => p.Screen == "Overview")
      && vm.Pdf.AllPanels.Any(p => p.Selected) && vm.Pdf.AllPanels.Any(p => p.Screen == "Bots"),
    "Export PDF opens with this screen's panels ticked, every screen's on offer");
Shot("24-pdf-dialog");
vm.Pdf.AllPanels.First(p => p.Title == "Visits by hour of day").Selected = true;
vm.Pdf.AllPanels.First(p => p.Title == "Busiest visitors").Selected = true;
vm.Pdf.MaskIps = true;
vm.Pdf.UseUtc = true;
var pdfPath = Path.Combine(m3, "report.pdf");
nextSave = pdfPath;
vm.AddFilter(FilterField.Method, "HEAD", FilterAction.Hide, FilterScope.RawLogOnly);
Pump(vm.Pdf.SaveCommand.ExecuteAsync(null), 300);
var report = vm.Pdf.LastReport;
Check(report?.Filters.Any(f => f.Contains("HEAD") && f.Contains("not applied to this report")) == true,
    "a raw-log-only filter is listed on the cover as not applied");
foreach (var c in vm.Filters.Where(c => c.Filter.Value == "HEAD").ToList()) vm.RemoveFilter(c);
Check(!vm.Pdf.IsOpen && report is not null && report.Panels.Count == vm.Pdf.AllPanels.Count(p => p.Selected)
      && report.ZoneText == "Times in UTC" && report.Filters.Count > 0 && report.Headlines.Count == 5,
    $"the report: {report?.Panels.Count} panels, {report?.ZoneText}, filters [{string.Join("; ", report?.Filters ?? Array.Empty<string>())}]");
Check(report?.Panels.First(p => p.Title.StartsWith("Busiest visitors")).TableRows?.All(r => r[0].EndsWith("x")) == true,
    "masked addresses in the PDF tables");
// With tables on: charts get a picture and their numbers, lists a table only.
var charts = new[] { "Visits per day", "Visits by hour of day" };
Check(report?.Panels.Where(p => charts.Contains(p.Title)).All(p => p.Png is not null && p.TableRows is { Count: > 0 }) == true
      && report.Panels.Where(p => p.Title.StartsWith("Top pages") || p.Title.StartsWith("Browsers")).All(p => p.Png is null && p.TableRows is { Count: > 0 }),
    $"charts have a light picture, lists a table only: {string.Join("; ", report?.Panels.Select(p => p.Title + (p.Png is null ? "" : " [png]")) ?? Array.Empty<string>())}");
var hours = report?.Panels.First(p => p.Title == "Visits by hour of day").TableRows;
Check(hours is { Count: 24 } && hours[23][0] == "23:00", $"Visits by hour lists all 24 hours, not the first {vm.Pdf.RowsPerTable}: {hours?.Count}");
var cut = report?.Panels.Where(p => p.TableRows?.Count == vm.Pdf.RowsPerTable && p.Title.Contains("(top ")).Select(p => p.Title).ToList();
Check(cut is { Count: > 0 } && cut.All(t => System.Text.RegularExpressions.Regex.IsMatch(t, @"\(top \d+ of [\d,]+\+?\)")),
    "lists cut short say so: " + string.Join("; ", cut ?? new()));
Check(!File.Exists(pdfPath + ".part"), "no .part file left after the PDF");
foreach (var (p, i) in (report?.Panels ?? Array.Empty<NetLogEyes.Core.Export.PdfPanel>()).Select((p, i) => (p, i)))
    if (p.Png is not null && (p.Title is "Visits per day" or "Visits by hour of day" or "Top pages"))
        File.WriteAllBytes(Path.Combine(args[1], $"25-pdf-picture-{i}.png"), p.Png);
Check(File.Exists(pdfPath) ? File.ReadAllText(pdfPath).StartsWith("%PDF") : Stub(vm.Status) && !File.Exists(pdfPath + ".part"),
    "PDF written, or 'not available yet' and no file: " + vm.Status);
// A PDF that can't be written says so (no throw) and leaves nothing behind.
// (A page refresh finishing meanwhile may set the status again: keep every one.)
var badPdf = Path.Combine(m3, "no-such-folder", "x.pdf");
var statuses = new List<string>();
void OnStatus(object? s, System.ComponentModel.PropertyChangedEventArgs e) { if (e.PropertyName == nameof(vm.Status) && vm.Status is { Length: > 0 } t) statuses.Add(t); }
vm.PropertyChanged += OnStatus;
bool badOk = Wait(vm.Pdf.ExportAsync(badPdf));
vm.PropertyChanged -= OnStatus;
var badMsg = statuses.LastOrDefault(t => t.StartsWith("Couldn't"));
Check(!badOk && badMsg?.StartsWith("Couldn't make the PDF") == true && !File.Exists(badPdf + ".part"),
    "an unwritable PDF path: " + badMsg);

// CSV: ranked panel to the clipboard; the raw log to a file.
var copy = vm.TopPages.Rows[0].Filter.Menu.Last();
Check(copy.Header == "Copy this table as CSV", "ranked rows' menus end with Copy this table as CSV");
copy.Command!.Execute(null);
Pump(ms: 300);
Check(clipboard is { Length: > 0 } || Stub(vm.Status), "copied as CSV, or not available yet: " + (clipboard?.Split('\n')[0] ?? vm.Status));
Page(() => vm.ShowRawLogCommand.Execute(null));
vm.RawLog.OpenCsvCommand.Execute(null);
Shot("26-csv-dialog");
var csvPath = Path.Combine(m3, "raw.csv");
var lines = Wait(vm.RawLog.ExportCsvAsync(csvPath));
Check(lines is > 0 ? File.Exists(csvPath) && lines == vm.RawLog.Total : Stub(vm.RawLog.CsvText) && !File.Exists(csvPath) && !File.Exists(csvPath + ".part"),
    $"raw log CSV: {lines?.ToString() ?? vm.RawLog.CsvText}");
Shot("27-csv-result");
// Stopped half-way, or unwritable: a message, never a throw, no .part left.
var stopPath = Path.Combine(m3, "stopped.csv");
var stopping = vm.RawLog.ExportCsvAsync(stopPath);
vm.RawLog.CloseCsvCommand.Execute(null);
Check(Wait(stopping) is null && !File.Exists(stopPath) && !File.Exists(stopPath + ".part"),
    "a stopped CSV leaves no file and no .part: " + vm.RawLog.CsvText);
var badCsv = Path.Combine(m3, "no-such-folder", "x.csv");
Check(Wait(vm.RawLog.ExportCsvAsync(badCsv)) is null && vm.RawLog.CsvText?.StartsWith("Couldn't write") == true && !File.Exists(badCsv + ".part"),
    "an unwritable CSV path: " + vm.RawLog.CsvText);
vm.RawLog.CloseCsvCommand.Execute(null);

// Saved filters: export, a broken import, then a real one.
vm.ShowSourcesCommand.Execute(null);
var exported = Path.Combine(m3, "export.json");
Check(vm.Import.Export(exported) && File.Exists(exported) && !File.ReadAllText(exported).Contains("This session"),
    "export copies the saved filters: " + vm.Import.Message);
var broken = Path.Combine(m3, "broken.json");
File.WriteAllText(broken, "{ this is not a filter file");
var chipsBefore = string.Join(",", vm.Filters.Select(c => c.Filter.Value));
var fileBefore = File.ReadAllText(NetLogEyes.Core.AppPaths.FilterFile);
vm.Import.Start(broken);
Check(!vm.Import.IsOpen && vm.Import.Message?.Contains("Couldn't import") == true
      && chipsBefore == string.Join(",", vm.Filters.Select(c => c.Filter.Value)) && fileBefore == File.ReadAllText(NetLogEyes.Core.AppPaths.FilterFile),
    "a broken file shows its error and changes nothing: " + vm.Import.Message);
var incoming = Path.Combine(m3, "laptop.json");
FilterFile.Save(incoming, new[]
{
    new FilterDefinition { Field = FilterField.Ip, Value = "203.0.113.250", Action = FilterAction.ShowOnly, Lifetime = FilterLifetime.AlwaysOn, Label = "Office" },
    new FilterDefinition { Field = FilterField.Page, Value = "/wp-login.php", Action = FilterAction.Hide, Lifetime = FilterLifetime.OnDemand, Label = "WordPress probes" },
    new FilterDefinition { Field = FilterField.Agent, Value = "*python-requests*", Action = FilterAction.Hide, Lifetime = FilterLifetime.AlwaysOn, Label = "Scripts" },
    new FilterDefinition { Field = FilterField.Agent, Value = "*python-requests*", Action = FilterAction.Hide, Lifetime = FilterLifetime.OnDemand },
});
vm.Import.Start(incoming);
if (vm.Import.IsOpen)
{
    Check(vm.Import.Summary?.Contains("1 left out") == true, "the summary counts the repeat it leaves out: " + vm.Import.Summary);
    Shot("28-import-summary");
    vm.Import.DecideCommand.Execute(null);
    vm.Import.NewItems.First(n => n.Filter.Value == "/wp-login.php").Add = false;
    Shot("29-import-decide");
    vm.Import.SaveChoicesCommand.Execute(null);
    Pump(ms: 500);
    Check(vm.Filters.Any(c => c.Filter.Value == "*python-requests*") && !vm.Filters.Any(c => c.Filter.Value == "/wp-login.php")
          && File.Exists(NetLogEyes.Core.AppPaths.FilterFile + ".bak"), "import applied my choices, with a backup: " + vm.Import.Message);

    // A second import keeps this session's on/off for filters it didn't
    // change, and an imported filter never sits next to an opposite session
    // filter on the same value.
    var scripts = vm.Filters.First(c => c.Filter.Value == "*python-requests*");
    scripts.Enabled = false;
    vm.AddFilter(FilterField.Page, "/about/", FilterAction.Hide);
    var second = Path.Combine(m3, "second.json");
    FilterFile.Save(second, new[]
    {
        new FilterDefinition { Field = FilterField.Page, Value = "/about/", Action = FilterAction.ShowOnly, Lifetime = FilterLifetime.AlwaysOn },
    });
    vm.Import.Start(second);
    if (vm.Import.IsOpen) vm.Import.AcceptAllCommand.Execute(null);
    Pump(ms: 300);
    var about = vm.Filters.Where(c => c.Filter.Value == "/about/").ToList();
    Check(about.Count == 1 && about[0].IsSaved && about[0].Filter.Action == FilterAction.ShowOnly,
        "an imported Show only drops the session Hide on the same page: " + Chips());
    Check(vm.Filters.First(c => c.Filter.Value == "*python-requests*").Enabled == false,
        "an Always On filter turned off for this session stays off after an import");
    foreach (var c in about) { vm.RemoveFilter(c); vm.ConfirmYesCommand.Execute(null); }
    vm.Filters.First(c => c.Filter.Value == "*python-requests*").Enabled = true;
}
else Check(Stub(vm.Import.Message) && chipsBefore == string.Join(",", vm.Filters.Select(c => c.Filter.Value)),
    "import says not available yet and changes nothing: " + vm.Import.Message);
Shot("30-sources-saved-filters");

// Recent visitors picker (8.8.2).
var recentButton = win.GetVisualDescendants().OfType<Button>().First(b => b.Name == "RecentButton");
recentButton.BringIntoView();
Pump(vm.LoadRecentAsync(), 300);
// Hide the second newest visitor: the list must then mark it "hidden".
string? hiddenIp = vm.RecentAddresses.Count > 1 ? vm.RecentAddresses[1].Ip : null;
if (hiddenIp is not null) vm.AddFilter(FilterField.Ip, hiddenIp, FilterAction.Hide);
ClickAt(recentButton);
Pump(ms: 800);
Check(vm.RecentAddresses.Count > 0 || Stub(vm.RecentText), $"recent visitors: {vm.RecentAddresses.Count} ({vm.RecentText})");
Check(hiddenIp is null || vm.RecentAddresses.All(r => r.Hidden == (r.Ip == hiddenIp)),
    $"recent visitors already hidden say so: {string.Join(", ", vm.RecentAddresses.Where(r => r.Hidden).Select(r => r.Ip))}");
if (recentButton.Flyout is Flyout recentFlyout && recentFlyout.Content is Control recentContent && TopLevel.GetTopLevel(recentContent) is { } recentPopup)
    Shot("31-recent-visitors", recentPopup);
if (vm.RecentAddresses.Count > 0)
{
    var pick = win.GetVisualDescendants().Concat(TopLevel.GetTopLevel((Control)((Flyout)recentButton.Flyout!).Content!)!.GetVisualDescendants())
        .OfType<Button>().First(b => b.DataContext is RecentAddressItem);
    var pickedIp = ((RecentAddressItem)pick.DataContext!).Ip;
    ClickAt(pick);
    Check(vm.NewExcludedAddress == pickedIp && recentButton.Flyout?.IsOpen != true, "picking a recent visitor fills the Exclude box: " + vm.NewExcludedAddress);
    vm.NewExcludedAddress = "";
}
recentButton.Flyout?.Hide();
Pump(ms: 400);
if (hiddenIp is not null) foreach (var c in vm.Filters.Where(c => c.Filter.Value == hiddenIp && c.IsSession).ToList()) vm.RemoveFilter(c);
foreach (var keep in new[] { "report.pdf", "raw.csv" })
    if (File.Exists(Path.Combine(m3, keep))) File.Copy(Path.Combine(m3, keep), Path.Combine(args[1], keep), true);
Directory.Delete(m3, recursive: true);

foreach (var c in vm.Filters.Where(c => c.Filter.Value == "203.0.113.250").ToList()) { vm.RemoveFilter(c); vm.ConfirmYesCommand.Execute(null); }
Console.WriteLine(failures == 0 ? "ALL CHECKS PASSED" : $"{failures} CHECK(S) FAILED");

// Milestone 2 screens, dark then light.
Page(() => vm.ShowAudienceCommand.Execute(null));
Shot("06-audience-dark");
Page(() => vm.ShowBotsCommand.Execute(null));
Shot("07-bots-dark");
Page(() => vm.ShowRawLogCommand.Execute(null));
Shot("08-raw-log-dark");

// A line expanded, a cell filter in the chips, and a column's autofilter menu.
if (vm.RawLog.Rows.Count > 2)
{
    Pump(vm.RawLog.ToggleAsync(vm.RawLog.Rows[1]), 300);
    vm.AddFilter(FilterField.Method, "GET", FilterAction.ShowOnly, FilterScope.RawLogOnly);
    Pump(vm.RefreshNowAsync(), 300);
    Pump(vm.RawLog.ToggleAsync(vm.RawLog.Rows[1]), 300);
}
Shot("09-raw-log-expanded");
foreach (var (column, name, search) in new[] { (RawColumn.Status, "10-raw-log-autofilter-list", ""),
                                               (RawColumn.Ip, "11-raw-log-autofilter-search", "100.1") })
{
    var heading = win.GetVisualDescendants().OfType<Button>()
        .FirstOrDefault(b => b.DataContext is RawColumnVM c && c.Column == column);
    if (heading?.DataContext is not RawColumnVM col || heading.Flyout is not Flyout flyout) continue;
    col.OpenCommand.Execute(null);
    flyout.ShowAt(heading);
    Pump(ms: 800);
    if (search.Length > 0 && col.Menu is { IsSearch: true } menu) menu.SearchText = search;
    Pump(ms: 800);
    // The menu is a popup: capture its own top level.
    if (flyout.Content is ContentControl content && TopLevel.GetTopLevel(content) is { } popup) Shot(name, popup);
    flyout.Hide();
}

vm.ClearAllFiltersCommand.Execute(null);
vm.IsLight = true;
Page(() => vm.ShowAudienceCommand.Execute(null));
Shot("12-audience-light");
Page(() => vm.ShowBotsCommand.Execute(null));
Shot("13-bots-light");
Page(() => vm.ShowRawLogCommand.Execute(null));
Shot("14-raw-log-light");

// Closing during a CSV export (Peggy, milestone 3: a 91 MB .part was left
// and the window hung): the export stops, the database lets go well inside
// the 5 s limit, and the part file is gone.
var lastCsv = Path.Combine(args[1], "closing.csv");
var closing = vm.RawLog.ExportCsvAsync(lastCsv);
var clock = System.Diagnostics.Stopwatch.StartNew();
vm.Shutdown();
bool closed = data.Close(TimeSpan.FromSeconds(5));
long ms = clock.ElapsedMilliseconds;
Pump(closing, 100);
Check(closed && ms < 5000 && closing.Result is null && !File.Exists(lastCsv) && !File.Exists(lastCsv + ".part"),
    $"closing during a CSV export: database let go after {ms} ms, no file left ({vm.RawLog.CsvText})");
Console.WriteLine(failures == 0 ? "ALL CHECKS PASSED (with shutdown)" : $"{failures} CHECK(S) FAILED");
return failures == 0 ? 0 : 2;
