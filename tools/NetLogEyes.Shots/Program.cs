using Avalonia;
using Avalonia.Headless;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.App;
using NetLogEyes.App.Services;
using NetLogEyes.App.ViewModels;
using NetLogEyes.App.Views;

// Usage: NetLogEyes.Shots <database> <out-folder> [width] [height]
// Set NETLOGEYES_CONFIG to a scratch folder so your own filters aren't used.
if (args.Length < 2) { Console.Error.WriteLine("usage: <database> <out-folder> [width] [height]"); return 1; }
int w = args.Length > 2 ? int.Parse(args[2]) : 1360, h = args.Length > 3 ? int.Parse(args[3]) : 1000;
Directory.CreateDirectory(args[1]);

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

Pump(vm.StartAsync(), 500);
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
foreach (var c in vm.Filters.Where(c => c.Filter.Value == "203.0.113.250").ToList()) vm.RemoveFilter(c);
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
return 0;
