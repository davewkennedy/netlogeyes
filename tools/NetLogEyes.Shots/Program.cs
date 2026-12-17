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
// A made-up country file where the app looks for one (6.7): the addresses
// of the generated logs get countries at start.
var countryFile = NetLogEyes.Core.Testing.FakeCountryFile.Write(Path.Combine(config, "geo"),
    NetLogEyes.Core.Testing.FakeCountryFile.Name("2026-11"));

AppBuilder.Configure<App>()
    .UseSkia()
    .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
    .WithInterFont()
    .SetupWithoutStarting();

using var data = new DataService(args[0]);
// Generated data only: the run changes the database and writes log files
// into its folders (automatic import), so it refuses anything else.
var notGenerated = data.RunAsync(d => d.Store.Sites().SelectMany(s => d.Store.Sources(s.Id)).Select(s => s.Path).Distinct()
    .SelectMany(folder => Directory.Exists(folder)
        ? Directory.GetFiles(folder, "*.log").Where(f => !File.ReadLines(f).Take(10).Contains(NetLogEyes.Core.Testing.FakeLogGenerator.Marker))
        : new[] { folder + " (missing)" })
    .ToList()).GetAwaiter().GetResult();
if (notGenerated.Count > 0)
{
    Console.Error.WriteLine("Shots runs on generated data only (NetLogEyes.Cli generate, then import into a scratch");
    Console.Error.WriteLine("database): it changes the database and writes log files into its folders. These are not");
    Console.Error.WriteLine($"generated sample logs (no \"{NetLogEyes.Core.Testing.FakeLogGenerator.Marker[..34]}...\" header):");
    foreach (var f in notGenerated.Take(5)) Console.Error.WriteLine("  " + f);
    if (notGenerated.Count > 5) Console.Error.WriteLine($"  ...and {notGenerated.Count - 5} more");
    return 3;
}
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
string? attackBanner = null;   // the attack index being added (an older version's database)
string? countryBanner = null;   // each address's country being worked out (a database imported without the file)
while (!start.IsCompleted)
{
    Dispatcher.UIThread.RunJobs();
    AvaloniaHeadlessPlatform.ForceRenderTimerTick();
    if (attackBanner is null && vm.RecheckText is { } banner && banner.Contains("for the Attacks screen")) attackBanner = banner;
    if (countryBanner is null && vm.RecheckText is { } cb && cb.Contains("country of each address")) countryBanner = cb;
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
vm.Group = VisitorGroup.All;
Shot("02-overview-with-bots");
vm.Group = VisitorGroup.People;
vm.AddFilter(FilterField.ReferrerGroup, "LinkedIn", FilterAction.ShowOnly);
Shot("03-overview-filtered");
vm.IsLight = true;
Shot("04-overview-light");
vm.IsLight = false;
vm.ShowSourcesCommand.Execute(null);
Shot("05-sources");
vm.ClearAllFiltersCommand.Execute(null);

// The leak finder (used by the mask walk and the IP Addresses checks): a
// full documentation address. Fixed help text that shows an example range
// is the only text allowed to hold one; everything else, shown or hidden,
// is scanned (Peggy's round 4, CHECK 10).
var fullIp = new System.Text.RegularExpressions.Regex(
    @"(?<![\d.])(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}(?![\d.])|(?>2001:db8[0-9a-fA-F:]*)(?!x)");   // masked v6 ends ":x"
var helpText = new HashSet<string>
{
    "One address, a prefix like 198.51.100. or a range like 198.51.100.0/24.",
    "Type an address, a prefix like 198.51.100. or a range like 198.51.100.0/24.",
    vm.RawLog.QueryBox!.HelpGrammar,
};

// Click to filter, with real pointer and key events (not VM calls), and checks.
int failures = 0;

// A database an older version filled gets the attack index at start, under
// the banner (REQUIREMENTS 15.14); a new one has it from the first import.
Check(!data.RunAsync(d => d.Store.NeedsAttackIndex).GetAwaiter().GetResult(),
    "after start the database has the attack index" + (attackBanner is null ? "" : $" (added under the banner: \"{attackBanner}\")"));
// The country file was read at start, and the addresses the command line
// imported without it got their countries, under a banner (6.7).
Check(vm.Countries?.FileName == Path.GetFileName(countryFile) && !data.RunAsync(d => d.Store.NeedsCountries).GetAwaiter().GetResult(),
    $"after start the country file is in use ({vm.CountryFileText}) and every address has its country"
    + (countryBanner is null ? "" : $" (worked out under the banner: \"{countryBanner}\")"));
void Check(bool ok, string what)
{
    var when = Environment.GetEnvironmentVariable("NLE_TIMES") is not null ? $"[{DateTime.Now:HH:mm:ss}] " : "";
    Console.WriteLine(when + (ok ? "CHECK ok   " : "CHECK FAIL ") + what);
    if (!ok) failures++;
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_REAL") is not null)   // quick runs while working on them
{
    RealInputChecks();
    Console.WriteLine(failures == 0 ? "REAL INPUT PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_BACK") is not null)   // the back/forward checks alone
{
    BackForwardChecks();
    Console.WriteLine(failures == 0 ? "ALL CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    return failures;
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_COLUMNS") is not null)   // the table column checks alone (after the CVE and Attacks checks, as in a full run, so both Attacks tables have rows)
{
    CveChecks();
    AttacksChecks();
    TableColumnChecks();
    Console.WriteLine(failures == 0 ? "ALL CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    return failures;
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_CVE") is not null)   // the CVE checks alone
{
    CveChecks();
    Console.WriteLine(failures == 0 ? "ALL CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    return failures;
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_ATTACKS") is not null)   // the Attacks checks alone (after the CVE probes)
{
    CveChecks();
    AttacksChecks();
    Console.WriteLine(failures == 0 ? "ALL CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    return failures;
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_TYPE") is not null)   // the Type column checks alone
{
    TypeColumnChecks();
    Console.WriteLine(failures == 0 ? "TYPE CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_QUERY") is not null)   // the query box checks alone
{
    QueryChecks();
    Console.WriteLine(failures == 0 ? "QUERY CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_SAVED") is not null)   // the saved query checks alone
{
    SavedQueryChecks();
    Console.WriteLine(failures == 0 ? "SAVED QUERY CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_NARROW") is not null)   // an IP entry's narrowing checks alone
{
    NarrowChecks();
    Console.WriteLine(failures == 0 ? "NARROW CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_AUTO") is not null)   // the automatic import checks alone
{
    AutoImportChecks();
    vm.StopWatchers();
    Console.WriteLine(failures == 0 ? "AUTO IMPORT CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_ALERTS") is not null)   // the watch alert checks alone (and those after)
{
    AlertChecks();
    Console.WriteLine(failures == 0 ? "ALERT CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_TRAPS") is not null)   // the trap path checks (and those after) alone
{
    TrapChecks();
    Console.WriteLine(failures == 0 ? "TRAP CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_REMOVE") is not null)   // the Remove site checks alone
{
    // As in the full run, another site is there too.
    var home = vm.SelectedSite!.Name;
    var extra = Path.Combine(Path.GetTempPath(), "nle-remove-extra-" + Guid.NewGuid().ToString("N")[..8]);
    NetLogEyes.Core.Testing.FakeLogGenerator.Generate(extra, DateOnly.FromDateTime(DateTime.Today).AddDays(-1), 1, seed: 3,
        siteHost: "extras.example");
    Page(() => vm.ShowSourcesCommand.Execute(null));
    vm.NewSiteName = "extras.example";
    Pump(vm.AddFolderAsync(extra), 300);
    vm.SelectedSite = vm.Sites.First(s => s.Name == home);
    Pump(ms: 300);
    RemoveSiteChecks();
    Check(vm.Sites.Select(s => s.Name).Order().SequenceEqual(new[] { "extras.example", home }.Order()),
        $"remove site: both sites are back afterwards ({string.Join(", ", vm.Sites.Select(s => s.Name))})");
    Directory.Delete(extra, recursive: true);
    vm.StopWatchers();
    Console.WriteLine(failures == 0 ? "REMOVE SITE CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_SITES") is not null)   // the Sites screen checks alone
{
    SitesChecks();
    vm.StopWatchers();
    Console.WriteLine(failures == 0 ? "SITES CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_COUNTRY") is not null)   // the country checks alone
{
    CountryChecks();
    Console.WriteLine(failures == 0 ? "COUNTRY CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_FLAGS") is not null)   // the country flag checks alone
{
    CountryFlagChecks();
    Console.WriteLine(failures == 0 ? "FLAG CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_SCROLL") is not null)   // the raw log scroll bar checks alone
{
    ScrollBarChecks();
    Console.WriteLine(failures == 0 ? "SCROLL BAR CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_LOADMORE") is not null)   // the Load more checks alone
{
    LoadMoreChecks();
    Console.WriteLine(failures == 0 ? "LOAD MORE CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
if (Environment.GetEnvironmentVariable("NLE_ONLY_IP") is not null)   // the IP Addresses checks alone
{
    IpChecks();
    Console.WriteLine(failures == 0 ? "IP CHECKS PASSED" : $"{failures} CHECK(S) FAILED");
    Environment.Exit(failures == 0 ? 0 : 2);
}
string Chips() =>string.Join(", ", vm.Filters.Select(c => (c.Enabled ? "" : "off:") + c.Filter));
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

vm.Group = VisitorGroup.People;
Page(() => vm.ShowRawLogCommand.Execute(null));
Check(vm.RawLog.HiddenText is { } hiddenText && hiddenText.EndsWith("hidden by People only"),
    "raw log says how many lines People only hides: " + vm.RawLog.HiddenText);
Shot("20-raw-log-people-only-hidden");
vm.RawLog.ShowHiddenCommand.Execute(null);
Pump(vm.RefreshNowAsync(), 300);
Check(!vm.PeopleOnly && vm.RawLog.HiddenText is null, "Show them goes back to all visitors");
vm.Group = VisitorGroup.People;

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
Check(File.Exists(pdfPath) ? File.ReadAllText(pdfPath).StartsWith("%PDF") : Stub(vm.JobStatus) && !File.Exists(pdfPath + ".part"),
    "PDF written, or 'not available yet' and no file: " + vm.JobStatus);
// A PDF that can't be written says so (no throw) and leaves nothing behind.
// The message has its own slot: a refresh finishing meanwhile (here, a
// filter change) must not replace it.
var badPdf = Path.Combine(m3, "no-such-folder", "x.pdf");
var badRun = vm.Pdf.ExportAsync(badPdf);
vm.AddFilter(FilterField.Method, "OPTIONS", FilterAction.Hide);
bool badOk = Wait(badRun);
Pump(vm.RefreshNowAsync(), 300);
Check(!badOk && vm.JobStatus?.StartsWith("Couldn't make the PDF") == true && !File.Exists(badPdf + ".part"),
    $"an unwritable PDF path, still shown after a refresh: {vm.JobStatus} (refresh status '{vm.Status}')");
Shot("25b-job-status");
foreach (var c in vm.Filters.Where(c => c.Filter.Value == "OPTIONS").ToList()) vm.RemoveFilter(c);
vm.DismissJobCommand.Execute(null);

// CSV: ranked panel to the clipboard; the raw log to a file.
var copy = vm.TopPages.Rows[0].Filter.Menu.Last();
Check(copy.Header == "Copy this table as CSV", "ranked rows' menus end with Copy this table as CSV");
copy.Command!.Execute(null);
Pump(ms: 300);
Check(clipboard is { Length: > 0 } || Stub(vm.JobStatus), "copied as CSV, or not available yet: " + (clipboard?.Split('\n')[0] ?? vm.JobStatus));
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

// Filter profiles (REQUIREMENTS 9): a saved filter in the active profile,
// a broken import refused, a real one made a new profile, switching (a
// session filter wins over the profile's opposite one), export, delete.
vm.ShowRawLogCommand.Execute(null);
vm.AddFilter(FilterField.Agent, "*python-requests*", FilterAction.Hide);
var scriptsChip = vm.Filters.First(c => c.Filter.Value == "*python-requests*");
vm.SetLifetime(scriptsChip, FilterLifetime.AlwaysOn);
vm.SetLabel(vm.Filters.First(c => c.Filter.Value == "*python-requests*"), "Scripts");
var activeFile = vm.ProfileStore.List().First(p => p.Name == vm.ActiveProfile).Path;
Check(vm.ActiveProfile == "Default" && File.ReadAllText(activeFile).Contains("python-requests") && File.ReadAllText(activeFile).Contains("Scripts")
      && vm.Filters.First(c => c.Filter.Value == "*python-requests*").InProfile,
    $"Save as Always On goes to the active profile \"{vm.ActiveProfile}\" with its label");
vm.ShowFiltersCommand.Execute(null);
Pump(ms: 300);
var fs = vm.FiltersScreen;
var broken = Path.Combine(m3, "broken.json");
File.WriteAllText(broken, "{ this is not a filter file");
var profilesBefore = string.Join(",", vm.ProfileNames);
nextOpen = broken;
Pump(fs.ImportCommand.ExecuteAsync(null), 200);
Check(fs.Message?.StartsWith("Couldn't import it") == true && profilesBefore == string.Join(",", vm.ProfileNames),
    "a broken file is refused and makes no profile: " + fs.Message);
var incoming = Path.Combine(m3, "laptop.json");
FilterFile.Save(incoming, new[]
{
    new FilterDefinition { Field = FilterField.Ip, Value = "203.0.113.250", Action = FilterAction.ShowOnly, Lifetime = FilterLifetime.AlwaysOn, Label = "Office" },
    new FilterDefinition { Field = FilterField.Page, Value = "/wp-login.php", Action = FilterAction.Hide, Lifetime = FilterLifetime.OnDemand, Label = "WordPress probes" },
    new FilterDefinition { Field = FilterField.Page, Value = "/about/", Action = FilterAction.Hide, Lifetime = FilterLifetime.AlwaysOn },
});
nextOpen = incoming;
Pump(fs.ImportCommand.ExecuteAsync(null), 300);
Check(vm.ProfileNames.Contains("laptop") && fs.SelectedProfile == "laptop" && fs.SelectedIsOther && fs.OtherFilters.Count == 3
      && vm.ActiveProfile == "Default",
    $"import makes the new profile \"laptop\", shown but not active: {fs.Message}");
Check(!vm.Filters.Any(c => c.Filter.Value == "/wp-login.php"), "an imported profile changes no filters until it is made active");
Shot("28-filters-other-profile");

// Switching keeps session filters; the session's Show only /about/ beats laptop's Hide /about/ (9.6).
vm.AddFilter(FilterField.Page, "/about/", FilterAction.ShowOnly);
fs.MakeActiveCommand.Execute(null);
Pump(vm.RefreshNowAsync(), 300);
var aboutChips = vm.Filters.Where(c => c.Filter.Value == "/about/").ToList();
Check(vm.ActiveProfile == "laptop" && aboutChips.Count == 2 && aboutChips.Single(c => c.IsSession).Enabled
      && !aboutChips.Single(c => c.IsSaved).Enabled && !vm.Filters.Any(c => c.Filter.Value == "*python-requests*")
      && vm.Filters.Any(c => c.Filter.Value == "203.0.113.250" && c.InProfile && c.IsShowOnly) && settings.Profiles?.GetValueOrDefault(vm.SelectedSite?.Name ?? "?") == "laptop",
    $"Make active switches: Default's filters go, laptop's come, the session filter stays and wins over the opposite saved one; remembered for the site: {Chips()}");
Shot("29-filters-profiles");
var exported = Path.Combine(m3, "export.json");
nextSave = exported;
Pump(fs.ExportCommand.ExecuteAsync(null), 200);
Check(File.Exists(exported) && File.ReadAllText(exported).Contains("wp-login") && !File.ReadAllText(exported).Contains("This session"),
    "export copies the profile's file: " + fs.Message);
// Back to Default from the picker.
vm.SelectedProfileChoice = vm.ProfileChoices.First(c => c.Name == "Default");
Pump(vm.RefreshNowAsync(), 300);
Check(vm.ActiveProfile == "Default" && vm.Filters.Any(c => c.Filter.Value == "*python-requests*" && c.Enabled)
      && !vm.Filters.Any(c => c.Filter.Value == "203.0.113.250" && c.IsShowOnly) && settings.Profiles?.GetValueOrDefault(vm.SelectedSite?.Name ?? "?") == "Default",
    "the picker switches back in one step: " + Chips());
// Rename, duplicate, delete.
fs.SelectedProfile = "laptop";
fs.RenameCommand.Execute(null);
fs.NameDraft = "Default";
Check(fs.NameError is not null, "a taken name is refused as you type: " + fs.NameError);
fs.NameDraft = "Laptop at home";
fs.NameOkCommand.Execute(null);
Check(vm.ProfileNames.Contains("Laptop at home") && !vm.ProfileNames.Contains("laptop") && fs.SelectedProfile == "Laptop at home",
    "rename: " + fs.Message);
fs.DuplicateCommand.Execute(null);
fs.NameOkCommand.Execute(null);
Check(vm.ProfileNames.Count == 3, "duplicate: " + fs.Message);
foreach (var extra in vm.ProfileNames.Where(n => n != "Default").ToList())
{
    fs.SelectedProfile = extra;
    fs.DeleteCommand.Execute(null);
    vm.ConfirmYesCommand.Execute(null);
}
Check(vm.ProfileNames.SequenceEqual(new[] { "Default" }) && !fs.CanDelete, "delete asks first; the last profile can't be deleted");
foreach (var c in vm.Filters.Where(c => c.IsSession && c.Filter.Value == "/about/").ToList()) vm.RemoveFilter(c);
vm.ShowSourcesCommand.Execute(null);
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

// ---------------------------------------------------------- milestone 4
// Settings (REQUIREMENTS 11), the keyboard, masking in chips.
void Press(Key key, RawInputModifiers mods = RawInputModifiers.None)
{
    win.KeyPress(key, mods, PhysicalKey.None, null);
    win.KeyRelease(key, mods, PhysicalKey.None, null);
    Pump(ms: 300);
}
vm.ShowSettingsCommand.Execute(null);
vm.DismissJobCommand.Execute(null);   // the CSV toast from the last check
Shot("32-settings");
vm.ThemeSystem = true;
Check(Application.Current!.RequestedThemeVariant == Avalonia.Styling.ThemeVariant.Default && settings.Theme == "System" && !vm.IsLight,
    "Match Windows follows the system theme and is saved: " + settings.Theme);
vm.ThemeDark = true;
vm.Settings.ZoneOther = true;
Pump(ms: 300);
Press(Key.F, RawInputModifiers.Control);
Check(win.FocusManager?.GetFocusedElement() is TextBox, "Ctrl+F on Settings goes to the time zone search");
vm.Settings.ZoneSearch = "tokyo";
var tokyo = vm.Settings.ZoneList.FirstOrDefault();
if (tokyo is not null) vm.Settings.SelectedZone = tokyo;
Check(tokyo is not null && vm.Zone.BaseUtcOffset == TimeSpan.FromHours(9) && settings.TimeZone == tokyo.Id && !tokyo.Id.Contains(' '),
    $"a chosen zone is used and saved by its IANA id: {settings.TimeZone} ({tokyo?.Name})");
Shot("33-settings-time-zone");

// About (REQUIREMENTS 11.11): its own screen below Settings.
vm.ShowAboutCommand.Execute(null);
Pump(ms: 300);
var aboutBtn = win.GetVisualDescendants().OfType<Button>().Select(b => b.Content as string).ToList();
int iSettings = aboutBtn.IndexOf("Settings"), iAbout = aboutBtn.IndexOf("About");
Check(vm.IsAbout && !vm.IsSettings && !vm.IsDataPage && iAbout == iSettings + 1,
    $"About has its own screen, right below Settings (Settings {iSettings}, About {iAbout})");
Check(System.Text.RegularExpressions.Regex.IsMatch(vm.About.Version, @"^20\d\d\.\d\d\.\d\d\.\d+$"),
    "About shows the version as YYYY.MM.DD.N: " + vm.About.Version);
Check(DateTime.TryParseExact(vm.About.BuildDate, "yyyy-MM-dd HH:mm", null, System.Globalization.DateTimeStyles.None, out var built)
      && vm.About.Version.StartsWith(built.ToString("yyyy.MM.dd")),
    $"About shows the build date, the same day as the version: {vm.About.BuildDate}");
Check(NetLogEyes.App.ViewModels.AboutViewModel.LicenseUrl.EndsWith("/blob/main/LICENSE") && vm.About.Credits.Count >= 9,
    "About links the licence on GitHub and lists the third-party parts");
Check(NetLogEyes.App.ViewModels.AboutViewModel.SplitVersion("2026.12.04.2+0123456789abcdef") == ("2026.12.04.2", "0123456"),
    "the commit hash is split off the version and shortened");
Shot("71-about");
Page(() => vm.ShowRawLogCommand.Execute(null));
var firstRow = vm.RawLog.Rows.FirstOrDefault();
var tokyoTime = firstRow is null ? null
    : DateTime.SpecifyKind(firstRow.Row.TimestampUtc, DateTimeKind.Utc).AddHours(9).ToString("MMM d HH:mm:ss", System.Globalization.CultureInfo.CurrentCulture);
Check(vm.ZoneText.Contains(ScopeInfo.ZoneName(vm.Zone)) && firstRow?.Cells.Any(c => c.Text == tokyoTime) == true,
    $"screens follow the zone: {vm.ZoneText}; first line at {tokyoTime}");
Press(Key.F, RawInputModifiers.Control);
for (int wait = 0; wait < 40 && !vm.RawLog.Columns.Any(c => c.Menu?.IsSearch == true); wait++) Pump(ms: 250);
Pump(ms: 500);
// Page has few values in the generated logs (a checkbox list), so Ctrl+F
// moves on to the first column that has a search.
var searchHeading = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.DataContext is RawColumnVM rc && rc.Menu?.IsSearch == true && b.Flyout?.IsOpen == true);
var pageSearch = ((searchHeading?.Flyout as Flyout)?.Content as Control)?.GetVisualDescendants().OfType<TextBox>().FirstOrDefault(t => t.IsEffectivelyVisible);
Check(pageSearch?.IsFocused == true,
    $"Ctrl+F in the raw log opens a column search, cursor in the box: {(searchHeading?.DataContext as RawColumnVM)?.Name}; menus: {string.Join(", ", vm.RawLog.Columns.Where(c => c.Menu is not null).Select(c => $"{c.Name} search={c.Menu!.IsSearch} list={c.Menu.IsList} loading={c.Menu.Loading}"))}");
if (pageSearch is not null && TopLevel.GetTopLevel(pageSearch) is { } searchPopup) Shot("35-raw-log-ctrl-f", searchPopup);
Press(Key.Escape);
vm.ZoneChoice = NetLogEyes.App.Services.Zones.Local;
vm.Settings.ZoneSearch = "";

// Masking: chips and the Excluded addresses list.
vm.AddFilter(FilterField.Ip, "198.51.100.23", FilterAction.Hide);
vm.MaskIps = true;
var maskedChip = vm.Filters.First(c => c.Filter.Value == "198.51.100.23");
Check(maskedChip.Text.EndsWith("198.51.100.x") && maskedChip.Filter.Value == "198.51.100.23", "chips mask addresses: " + maskedChip.Text);
Page(() => vm.ShowOverviewCommand.Execute(null));
Shot("34-chips-masked");
vm.MaskIps = false;
vm.RemoveFilter(maskedChip);

// Esc closes a dialog; an opened dialog takes the focus.
vm.OpenPdfCommand.Execute(null);
Pump(ms: 400);
var focused = win.FocusManager?.GetFocusedElement() as Visual;
Check(focused?.GetVisualAncestors().OfType<PdfExportView>().Any() == true, "the PDF dialog takes the keyboard focus: " + focused?.GetType().Name);
Press(Key.Escape);
Check(!vm.Pdf.IsOpen, "Esc closes the PDF dialog");
vm.RawLog.OpenCsvCommand.Execute(null);
Press(Key.Escape);
Check(!vm.RawLog.CsvOpen, "Esc closes the CSV dialog");

// The raw log's own time range (10.9.6): a quick choice, the chip, clear
// and undo.
Page(() => vm.ShowRawLogCommand.Execute(null));
long? allLines = vm.RawLog.Total;
var timeCol = vm.RawLog.AllColumns.First(c => c.Column == RawColumn.Time);
timeCol.OpenCommand.Execute(null);
timeCol.Menu!.Quick("yesterday");
Pump(vm.RefreshNowAsync(), 300);
long? dayLines = vm.RawLog.Total;
Check(vm.ShowTimeChip && vm.RawLog.TimeRangeText?.StartsWith("Time: ") == true && dayLines > 0 && dayLines < allLines && timeCol.IsFiltered,
    $"Yesterday narrows the raw log ({dayLines:N0} of {allLines:N0} lines), shown as a chip: {vm.RawLog.TimeRangeText}");
var timeHeading = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.DataContext == timeCol);
if (timeHeading?.Flyout is Flyout timeFlyout)
{
    timeCol.OpenCommand.Execute(null);
    timeFlyout.ShowAt(timeHeading);
    Pump(ms: 600);
    if (timeFlyout.Content is Control tc && TopLevel.GetTopLevel(tc) is { } timePopup) Shot("36-raw-log-time-range", timePopup);
    timeFlyout.Hide();
}
Shot("37-raw-log-time-chip");
timeCol.Menu!.FromText = "2026-12-09 15:00";
timeCol.Menu.ToText = "2026-12-09 14:00";
Check(!timeCol.Menu.ApplyRange() && timeCol.Menu.RangeError?.Contains("after") == true, "an end before the start is refused: " + timeCol.Menu.RangeError);
timeCol.Menu.FromText = "yesterday at noon";
Check(!timeCol.Menu.ApplyRange() && timeCol.Menu.RangeError?.Contains("isn't a time") == true, "text that isn't a time is refused: " + timeCol.Menu.RangeError);
vm.ClearAllFilters();
Pump(vm.RefreshNowAsync(), 300);
Check(!vm.RawLog.HasTimeRange && vm.RawLog.Total == allLines, "Clear filters removes the time range too");
vm.UndoClear();
Pump(vm.RefreshNowAsync(), 300);
Check(vm.RawLog.HasTimeRange && vm.RawLog.Total == dayLines, "Undo brings it back");
vm.RawLog.ClearTimeRange();
Pump(vm.RefreshNowAsync(), 300);

// Masking inside free text (agents, referrers, queries) and the expanded line.
vm.MaskIps = true;
vm.RawLog.AgentText = true;
Pump(vm.RefreshNowAsync(), 300);
var textCols = new[] { RawColumn.Agent, RawColumn.Referrer, RawColumn.Query };
bool allMasked = vm.RawLog.Rows.All(r => r.Cells.Where(c => textCols.Contains(c.Column.Column))
    .All(c => c.Text == NetLogEyes.App.ViewModels.RawColumns.T(c.Column.Column switch
    {
        RawColumn.Agent => r.Row.Agent, RawColumn.Referrer => r.Row.Referrer, _ => r.Row.Query,
    }, true)));
Check(allMasked, "agent, referrer and query cells mask addresses inside the text");
vm.RawLog.AgentText = false;
vm.MaskIps = false;

// Mask IP addresses hides every full address on screen (11.8; Peggy's bug
// 1): each page, every right-click menu, the autofilter lists and
// searches, an expanded line and the filter import dialog. Only text the
// user typed (a search box, the Exclude box) may still hold one.
Check(new[] { "198.51.100.7", "x 203.0.113.250)", "2001:db8::5", "2001:db8:85a3::1" }.All(s => fullIp.IsMatch(s))
      && !new[] { "198.51.100.x", "2001:db8:0:x", "Chrome/120.0.0.0", "203.0.113.x/24" }.Any(s => fullIp.IsMatch(s)),
    "the leak finder finds full addresses and passes masked ones");
var leaks = new List<string>();
int scanned = 0;
void Scan(string where, IEnumerable<string?> texts)
{
    foreach (var t in texts)
    {
        if (string.IsNullOrEmpty(t) || helpText.Contains(t)) continue;
        scanned++;
        if (fullIp.Match(t) is { Success: true } m) leaks.Add($"{where}: {m.Value} in \"{(t.Length > 90 ? t[..90] : t)}\"");
    }
}
IEnumerable<string?> OnScreen(Visual root) => root.GetVisualDescendants()
    // Hidden ones too: a page once shown stays in the tree and shows again
    // as it was. Only what the user typed (a text box) is left out.
    .Where(v => v is not TextBox && !v.GetVisualAncestors().OfType<TextBox>().Any())
    .SelectMany(v => v switch
    {
        TextBlock tb => new[] { tb.Text ?? string.Concat(tb.Inlines?.OfType<Avalonia.Controls.Documents.Run>().Select(r => r.Text) ?? Array.Empty<string>()),
                                ToolTip.GetTip(tb) as string },
        Control c => new[] { ToolTip.GetTip(c) as string },
        _ => Array.Empty<string?>(),
    });
IEnumerable<string?> RowMenus(Visual root) => root.GetVisualDescendants().OfType<Control>()
    .Select(c => c.DataContext).OfType<IFilterableRow>().Distinct()
    .SelectMany(r => r.Filter.Menu.Select(m => m.Header));
void MaskWalk(string tag)
{
    var groupWas = vm.Group;
    vm.Group = VisitorGroup.All;   // bots too: their agents and reasons
    vm.MaskIps = true;
    foreach (var (name, show) in new (string, Action)[]
    {
        ("Overview", () => vm.ShowOverviewCommand.Execute(null)), ("Audience", () => vm.ShowAudienceCommand.Execute(null)),
        ("Bots", () => vm.ShowBotsCommand.Execute(null)), ("Log sources", () => vm.ShowSourcesCommand.Execute(null)),
        ("Raw log", () => vm.ShowRawLogCommand.Execute(null)),
    })
    {
        Page(show);
        Pump(ms: 300);
        Scan($"{tag} {name}", OnScreen(win));
        Scan($"{tag} {name} menu", RowMenus(win));
    }
    // IP Addresses, with a message that names an address (Peggy, CHECK 5:
    // "Added ...", "... is already in the list", Core's import refusals).
    vm.IpAddresses.Message = "198.51.100.7 is already in the list.";
    Page(() => vm.ShowIpAddressesCommand.Execute(null));
    Pump(ms: 300);
    Scan($"{tag} IP Addresses", OnScreen(win));
    Scan($"{tag} IP Addresses menu", RowMenus(win));
    vm.IpAddresses.Message = null;
    // The raw log: agents as written, every cell's menu, an expanded line.
    vm.RawLog.AgentText = true;
    Pump(vm.RefreshNowAsync(), 300);
    if (vm.RawLog.Rows.Count > 0) Pump(vm.RawLog.ToggleAsync(vm.RawLog.Rows[0]), 300);
    Scan($"{tag} raw log, line open", OnScreen(win));
    Scan($"{tag} raw log cell menu", vm.RawLog.Rows.SelectMany(r => r.Cells).SelectMany(c => vm.RawLog.CellMenu(c).Select(m => m.Header)));
    // Every autofilter: its value list, or a search that matches most values.
    foreach (var col in vm.RawLog.Columns.Where(c => c.Field is not null && !c.IsExtra).ToList())
    {
        col.OpenCommand.Execute(null);
        for (int i = 0; i < 40 && col.Menu is { } m0 && (m0.Loading || !(m0.IsList || m0.IsSearch || m0.HasMessage)); i++) Pump(ms: 100);
        if (col.Menu is not { } menu) continue;
        Scan($"{tag} {col.Name} list", menu.Values.Select(v => v.Text));
        if (menu.IsSearch)
        {
            foreach (var probe in new[] { ".", "1" })
            {
                menu.SearchText = probe;
                Pump(ms: 700);
                Scan($"{tag} {col.Name} search \"{probe}\"", menu.Matches.Select(v => v.Value).Append(menu.AllMatchesText));
            }
            menu.SearchText = "";
        }
    }
    if (vm.RawLog.Rows.Count > 0 && vm.RawLog.Rows[0].IsExpanded) Pump(vm.RawLog.ToggleAsync(vm.RawLog.Rows[0]), 300);
    vm.RawLog.AgentText = false;
    // The filter import dialog: values and labels.
    var withIps = Path.Combine(Path.GetTempPath(), "nle-shots-mask-" + Guid.NewGuid().ToString("N")[..8] + ".json");
    FilterFile.Save(withIps, new[]
    {
        new FilterDefinition { Field = FilterField.Ip, Value = "198.51.100.23", Action = FilterAction.ShowOnly, Lifetime = FilterLifetime.AlwaysOn, Label = "gateway 198.51.100.1" },
        new FilterDefinition { Field = FilterField.Ip, Value = "198.51.100.77", Action = FilterAction.Hide, Lifetime = FilterLifetime.AlwaysOn, Label = "lab 203.0.113.9" },
        new FilterDefinition { Field = FilterField.Referrer, Value = "*203.0.113.5*", Action = FilterAction.Hide, Lifetime = FilterLifetime.OnDemand },
    });
    // Imported as a profile: the Filters screen lists it (not active), and
    // the active profile's and All profiles' rows are on screen too.
    var maskProfile = vm.ImportProfile(withIps);
    vm.ShowFiltersCommand.Execute(null);
    vm.FiltersScreen.SelectedProfile = maskProfile;
    Pump(ms: 300);
    Scan($"{tag} Filters screen, another profile", OnScreen(win));
    Scan($"{tag} another profile's rows", vm.FiltersScreen.OtherFilters.SelectMany(c => new[] { c.DisplayValue, c.LabelShown ?? "", c.Text }));
    vm.FiltersScreen.SelectedProfile = vm.ActiveProfile;
    Pump(ms: 300);
    Scan($"{tag} Filters screen, the active profile", OnScreen(win));
    vm.DeleteProfile(maskProfile);
    File.Delete(withIps);
    vm.MaskIps = false;
    vm.Group = groupWas;
    Pump(vm.RefreshNowAsync(), 300);
}

// A field NetLogEyes doesn't know becomes a plain column (no sort, no filter).
var extraDir = Path.Combine(Path.GetTempPath(), "nle-shots-extra-" + Guid.NewGuid().ToString("N")[..8]);
Directory.CreateDirectory(extraDir);
var when = DateTime.UtcNow.AddHours(-3);
File.WriteAllText(Path.Combine(extraDir, $"u_ex{when:yyMMdd}.log"),
    "#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n" +
    $"#Date: {when:yyyy-MM-dd HH:mm:ss}\n" +
    "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken cs(Cookie)\n" +
    $"{when:yyyy-MM-dd HH:mm:ss} 192.0.2.1 GET / next=203.0.113.5 443 - 203.0.113.9 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/120.0.0.0+Safari/537.36 http://198.51.100.77/admin/ 200 0 0 12 theme=dark\n" +
    $"{when.AddMinutes(-1):yyyy-MM-dd HH:mm:ss} 192.0.2.1 GET /admin/ - 443 - 203.0.113.66 Scanner/1.0+(+http://203.0.113.66/bot) - 404 0 0 3 -\n");
var homeSite = vm.SelectedSite;
vm.Group = VisitorGroup.All;   // the one line is a script: a bot
vm.NewSiteName = "extras.example";
Pump(vm.AddFolderAsync(extraDir), 600);
Page(() => vm.ShowRawLogCommand.Execute(null));
var cookie = vm.RawLog.AllColumns.FirstOrDefault(c => c.Extra == "cs(Cookie)");
if (cookie is not null) cookie.IsVisible = true;
Pump(ms: 300);
Check(cookie is not null && vm.RawLog.Rows.FirstOrDefault()?.Cells.Any(c => c.Column == cookie && c.Text == "theme=dark") == true,
    $"an extra field is offered as a column and shows its values ({vm.SelectedSite?.Name}): {string.Join(", ", vm.RawLog.AllColumns.Where(c => c.IsExtra).Select(c => c.Header))}; shown {string.Join(",", vm.RawLog.Columns.Select(c => c.Key))}; rows {vm.RawLog.Rows.Count}");
if (cookie is not null)
{
    cookie.OpenCommand.Execute(null);
    Check(cookie.Menu?.CanSort == false && cookie.Menu.HasMessage, "an extra column offers no sort or filter: " + cookie.Menu?.Message);
}
var narrow = vm.RawLog.AllColumns.Where(c => c.IsVisible && c.Column is RawColumn.Query or RawColumn.Referrer or RawColumn.Method).ToList();
foreach (var c in narrow) c.IsVisible = false;
Pump(ms: 300);
Shot("38-raw-log-extra-field");
if (cookie is not null) cookie.IsVisible = false;
foreach (var c in narrow) c.IsVisible = true;
// Addresses in this site's query, referrer and agent: the mask walk.
var showAll = vm.RawLog.AllColumns.Where(c => !c.IsVisible && !c.IsExtra).ToList();
foreach (var c in showAll) c.IsVisible = true;
MaskWalk("extras.example");
foreach (var c in showAll) c.IsVisible = false;
vm.SelectedSite = vm.Sites.First(s => s.Name == homeSite!.Name);   // the list was reloaded
vm.Group = VisitorGroup.People;
Pump(vm.RefreshNowAsync(), 300);
Check(vm.SelectedSite?.Name == homeSite!.Name && vm.RawLog.Rows.Count > 0, $"back on the first site with its lines ({vm.SelectedSite?.Name})");
MaskWalk("demo");
Check(leaks.Count == 0 && scanned > 1000,
    $"with Mask IP addresses on, no full address anywhere on screen ({scanned:N0} texts): " + string.Join(" | ", leaks.Take(8)));
Directory.Delete(extraDir, recursive: true);

// Settings are saved about a second after a change, not only at shutdown
// (Peggy's bug 4); the default scope for new filters (8.7.3) is one.
var autosave = SettingsAutoSave.Start(settings, NetLogEyes.Core.AppPaths.SettingsFile);
bool SettingsSay(string v) => File.Exists(NetLogEyes.Core.AppPaths.SettingsFile)
    && File.ReadAllText(NetLogEyes.Core.AppPaths.SettingsFile).Contains("\"NewFiltersRawLogOnly\": " + v);
vm.Settings.NewRawLogOnly = true;
var savedAt = System.Diagnostics.Stopwatch.StartNew();
for (int i = 0; i < 60 && !SettingsSay("true"); i++) Pump(ms: 100);
Console.WriteLine($"settings file written after {savedAt.ElapsedMilliseconds} ms");
Check(File.Exists(NetLogEyes.Core.AppPaths.SettingsFile)
      && File.ReadAllText(NetLogEyes.Core.AppPaths.SettingsFile).Contains("\"NewFiltersRawLogOnly\": true"),
    "a setting is in the settings file about a second after it changes");
vm.AddFilter(FilterField.Method, "HEAD", FilterAction.Hide);
Page(() => vm.ShowOverviewCommand.Execute(null));
var topPage = win.GetVisualDescendants().OfType<Control>().Select(c => c.DataContext).OfType<RankedRow>()
    .FirstOrDefault(r => r.Field == FilterField.Page);
topPage?.Filter.Click(false);
Pump(ms: 300);
Check(vm.Filters.First(c => c.Filter.Value == "HEAD").IsRawLogOnly
      && topPage is not null && vm.Filters.First(c => c.Filter.Value == topPage.Name).IsRawLogOnly,
    "with \"New filters apply: Raw log only\", a right-click filter and a click filter are raw log only: " + Chips());
vm.ClearAllFilters();
vm.Settings.NewEverywhere = true;
vm.AddFilter(FilterField.Method, "HEAD", FilterAction.Hide);
Check(!vm.Filters.First(c => c.Filter.Value == "HEAD").IsRawLogOnly, "and back to Everywhere");
vm.ClearAllFilters();
for (int i = 0; i < 60 && !SettingsSay("false"); i++) Pump(ms: 100);
autosave.Dispose();
Check(File.ReadAllText(NetLogEyes.Core.AppPaths.SettingsFile).Contains("\"NewFiltersRawLogOnly\": false"), "the change back is saved too");

// "See its lines": Show only that bot's address and go to the raw log, in
// one step; People only is turned off, or every line would be hidden.
Page(() => vm.ShowBotsCommand.Execute(null));
var botRow = vm.Bots.Visitors.FirstOrDefault(v => v.IsKnown || v.IsLikely);
var see = botRow?.Filter.Menu.FirstOrDefault(m => m.Header.StartsWith("See its lines"));
see?.Command?.Execute(null);
Pump(vm.RefreshNowAsync(), 300);
Check(botRow is not null && see is not null && vm.IsRawLog && !vm.PeopleOnly && vm.RawLog.Rows.Count > 0
      && vm.RawLog.Rows.All(r => r.Row.Ip == botRow.Row.Ip),
    $"\"See its lines\" on a bot shows only its lines in the raw log ({vm.RawLog.Total:N0}): " + Chips());
var topBot = vm.Bots.TopBots.FirstOrDefault();
Check(topBot?.Filter.Menu.FirstOrDefault()?.Header.StartsWith("See its lines") == true, "top bots offer it too");
vm.ClearAllFilters();
vm.Group = VisitorGroup.People;
Pump(vm.RefreshNowAsync(), 300);

// The hour that happens twice when daylight saving ends (New York,
// 2026-11-01 01:00-02:00): a start is the first one, an end the second.
vm.ZoneChoice = "America/New_York";
Page(() => vm.ShowRawLogCommand.Execute(null));
var fallCol = vm.RawLog.AllColumns.First(c => c.Column == RawColumn.Time);
fallCol.OpenCommand.Execute(null);
fallCol.Menu!.FromText = "2026-11-01 01:30";
fallCol.Menu.ToText = "2026-11-01 01:45";
bool fallApplied = fallCol.Menu.ApplyRange();
Check(fallApplied && vm.RawLog.FromUtc == new DateTime(2026, 11, 1, 5, 30, 0) && vm.RawLog.ToUtc == new DateTime(2026, 11, 1, 6, 45, 0)
      && vm.RawLog.TimeRangeText?.Contains("UTC-04:00") == true && vm.RawLog.TimeRangeText.Contains("UTC-05:00"),
    $"01:30 to 01:45 on fall-back day takes in both repeated hours: {vm.RawLog.FromUtc:u} to {vm.RawLog.ToUtc:u}; {vm.RawLog.TimeRangeText}");
vm.RawLog.ClearTimeRange();
vm.ZoneChoice = NetLogEyes.App.Services.Zones.Local;
Pump(vm.RefreshNowAsync(), 300);

// One bad item in the app's own filter file: the rest load, the banner
// says what was skipped, and saving is paused so the file isn't lost.
var bentName = vm.CreateProfile("Hand edited");
var ownFile = vm.ProfileStore.List().First(p => p.Name == bentName).Path;
FilterFile.Save(ownFile, new[]
{
    new FilterDefinition { Field = FilterField.Ip, Value = "198.51.100.200", Action = FilterAction.Hide, Lifetime = FilterLifetime.AlwaysOn },
    new FilterDefinition { Field = FilterField.Ip, Value = "198.51.100.201", Action = FilterAction.Hide, Lifetime = FilterLifetime.AlwaysOn },
});
File.WriteAllText(ownFile, File.ReadAllText(ownFile).Replace("198.51.100.201", "198.51.100"));
var badText = File.ReadAllText(ownFile);
var allFile = vm.ProfileStore.AllProfilesPath;
var allBefore = File.Exists(allFile) ? File.ReadAllText(allFile) : "";
vm.SwitchProfile(bentName);
var kept = vm.Filters.FirstOrDefault(c => c.Filter.Value == "198.51.100.200");
if (kept is not null) vm.SetLifetime(kept, FilterLifetime.OnDemand);   // would save the file
Pump(ms: 300);
Check(kept is not null && vm.ProfileError?.StartsWith("Profile \"Hand edited\": 1 saved filter was skipped: Filter 2") == true
      && vm.ProfileError.Contains("is paused") && File.ReadAllText(ownFile) == badText && vm.AllProfilesError is null,
    "a bad item in a profile is skipped and named, the rest load, and that file isn't saved over: " + vm.FilterFileError);
// The banner is per file: All profiles still saves.
vm.NewExcludedAddress = "198.51.100.250";
vm.AddExcludedAddressCommand.Execute(null);
Check(File.Exists(allFile) && File.ReadAllText(allFile).Contains("198.51.100.250") && File.ReadAllText(ownFile) == badText,
    "All profiles still saves while the profile's file is paused");
Page(() => vm.ShowOverviewCommand.Execute(null));
Shot("39-filter-file-skipped");
foreach (var c in vm.Filters.Where(c => c.Filter.Value == "198.51.100.250").ToList()) { vm.RemoveFilter(c); vm.ConfirmYesCommand.Execute(null); }
vm.SwitchProfile("Default");
vm.DeleteProfile(bentName);
Check(vm.FilterFileError is null && !vm.Filters.Any(c => c.Filter.Value == "198.51.100.200") && vm.ActiveProfile == "Default",
    "back on Default: the banner goes and the filters are Default's again");

TypeColumnChecks();
CveChecks();
AttacksChecks();
TableColumnChecks();
BackForwardChecks();
RealInputChecks();
Console.WriteLine(failures == 0 ? "ALL CHECKS PASSED" : $"{failures} CHECK(S) FAILED");

// ------------------------------------------------------- back and forward
// The mouse's side buttons go through screens and views (11.10).
void BackForwardChecks()
{
    void Side(MouseButton b)
    {
        win.MouseMove(new Point(w / 2.0, h / 2.0));
        win.MouseDown(new Point(w / 2.0, h / 2.0), b);
        win.MouseUp(new Point(w / 2.0, h / 2.0), b);
        Pump(ms: 400);
    }
    void Back() => Side(MouseButton.XButton1);
    void Forward() => Side(MouseButton.XButton2);
    void Do(Action a) { a(); Pump(ms: 300); }
    string State() => $"{vm.Page} | {vm.SelectedRange.Days} | {vm.Group} | {Chips()} | {vm.RawLog.FromUtc:s}";
    string File1() { var f = Path.Combine(NetLogEyes.Core.AppPaths.ConfigFolder); return string.Join("\n", Directory.GetFiles(f, "*.json", SearchOption.AllDirectories)
        .Where(p => !p.EndsWith("settings.json")).Order().Select(p => p + File.ReadAllText(p))); }

    vm.ClearAllFilters();
    vm.Group = VisitorGroup.All;
    Page(() => vm.ShowOverviewCommand.Execute(null));
    Pump(ms: 300);
    var states = new List<string> { State() };
    void Step(Action a) { Do(a); states.Add(State()); }
    var range = vm.SelectedRange;
    Step(() => vm.ShowPagesCommand.Execute(null));
    Step(() => vm.AddFilter(FilterField.Method, "GET", FilterAction.ShowOnly));
    Step(() => { vm.AddFilter(FilterField.Status, "404", FilterAction.ShowOnly); vm.ShowRawLogCommand.Execute(null); });   // "See the lines"
    Step(() => vm.RawLog.SetTimeRange(DateTime.UtcNow.Date.AddDays(-3), DateTime.UtcNow.Date));
    Step(() => vm.Group = VisitorGroup.Bots);
    Step(() => vm.SelectedRange = vm.Ranges.First(r => r != range));
    Step(() => vm.ShowBotsCommand.Execute(null));
    Step(() => vm.ClearAllFilters());
    bool every = true;
    for (int i = states.Count - 2; i >= 0; i--) { Back(); if (State() != states[i]) { every = false; Console.WriteLine($"  back to {i}: {State()}\n  wanted: {states[i]}"); } }
    Check(every && states.Distinct().Count() == states.Count, $"the back button retraces {states.Count - 1} steps, one per click");
    every = true;
    for (int i = 1; i < states.Count; i++) { Forward(); if (State() != states[i]) { every = false; Console.WriteLine($"  forward to {i}: {State()}\n  wanted: {states[i]}"); } }
    Forward();
    Check(every && State() == states[^1] && !vm.CanGoForward, "the forward button goes through them again, and stops at the last");

    Back(); Back();
    Do(() => vm.ShowErrorsCommand.Execute(null));
    Check(vm.CanGoBack && !vm.CanGoForward, "going somewhere new drops the forward steps");
    Pump(vm.RefreshNowAsync(), 400);
    Check(!vm.CanGoForward, "a refresh isn't a step");

    // Saved filters: saved, edited and deleted ones stay as they are now.
    vm.ClearAllFilters();
    Do(() => vm.ShowPagesCommand.Execute(null));
    Do(() => vm.AddFilter(FilterField.Status, "404", FilterAction.Hide));
    Do(() => vm.ShowErrorsCommand.Execute(null));
    var chip = vm.Filters.First(c => c.IsSession && c.Filter.Value == "404");
    Do(() => vm.SetLifetime(chip, FilterLifetime.OnDemand));
    var files = File1();
    int savedCount = vm.Filters.Count(c => c.IsSaved);
    Back();
    Check(vm.IsPages && vm.Filters.Count(c => c.Filter.Value == "404") == 1 && vm.Filters.First(c => c.Filter.Value == "404") is { IsSaved: true, Enabled: true },
        "back to a view whose filter has been saved since: the saved one, once: " + Chips());
    Back();
    Check(vm.IsPages && vm.Filters.Count == savedCount && vm.Filters.First(c => c.Filter.Value == "404") is { IsSaved: true, Enabled: false } && File1() == files,
        "further back, the saved filter is there but off, and the filter files haven't changed: " + Chips());
    Do(() => { vm.RemoveFilter(vm.Filters.First(c => c.Filter.Value == "404")); vm.ConfirmYes(); });
    files = File1();
    Forward(); Back();
    Check(vm.Filters.All(c => !(c.IsSaved && c.Filter.Value == "404")) && File1() == files, "a deleted saved filter doesn't come back: " + Chips());

    // A dialog that is open keeps the buttons from doing anything.
    Do(() => vm.ShowSettingsCommand.Execute(null));
    vm.Ask("Test?", "Yes", () => { });
    Back();
    Check(vm.IsSettings && vm.Confirm is not null, "the side buttons do nothing under a dialog");
    vm.ConfirmNo();
    Back();
    Check(!vm.IsSettings, "Settings is a step like any other screen: " + vm.Page);
    vm.ClearAllFilters();
    vm.Group = VisitorGroup.All;
    vm.SelectedRange = range;
    Pump(ms: 300);
}

// ------------------------------------------------------- table columns
// Every table's columns resize by dragging, with the mouse (11.9): the
// heading and the rows stay in line, the widths are saved, a table too
// wide scrolls, and Reset goes back to filling the width.
void TableColumnChecks()
{
    vm.ClearAllFilters();
    vm.Group = VisitorGroup.All;
    // A flag and a listed range, so those two tables have rows.
    void WithFlag()
    {
        vm.ShowBotsCommand.Execute(null);
        Pump(vm.RefreshNowAsync(), 500);
        if (vm.Flags.Items.Count == 0 && vm.Bots.Visitors.FirstOrDefault() is { } v) v.Override = v.Options.First(o => o.Label == VisitorLabel.LikelyBot);
        Pump(ms: 500);
    }
    void WithRange()
    {
        vm.ShowIpAddressesCommand.Execute(null);
        Pump(vm.RefreshNowAsync(), 500);
        var ips = vm.IpAddresses;
        if (!ips.Rows.Any(r => r.AddressShown == "203.0.113.0/24"))
        {
            ips.AddCommand.Execute(null);
            ips.DraftAddress = "203.0.113.0/24";
            ips.SaveEditCommand.Execute(null);
            Pump(ms: 500);
        }
        ips.Selected = ips.Rows.FirstOrDefault(r => r.AddressShown == "203.0.113.0/24");
        WaitFor(() => ips.Detail is { IsRange: true });
        ips.Detail?.ListMembersCommand.Execute(null);
        WaitFor(() => ips.Detail?.Members.Count > 0);
    }
    var seen = new HashSet<string>();
    foreach (var (name, show) in new (string, Action)[]
             {
                 ("bots", WithFlag), ("audience", () => vm.ShowAudienceCommand.Execute(null)),
                 ("errors", () => vm.ShowErrorsCommand.Execute(null)), ("ip-addresses", WithRange),
                 ("attacks", () => vm.ShowAttacksCommand.Execute(null)), ("sites", () => vm.ShowSitesCommand.Execute(null)),
             })
    {
        Page(show);
        Pump(vm.RefreshNowAsync(), 500);
        foreach (var t in win.GetVisualDescendants().OfType<NetLogEyes.App.Controls.ResizableTable>().Where(t => t.IsEffectivelyVisible).ToList())
        {
            string key = t.TableKey;
            List<Grid> Grids(string part) => t.GetVisualDescendants().OfType<Grid>()
                .Where(g => NetLogEyes.App.Controls.ResizableTable.GetPart(g) == part && g.IsEffectivelyVisible).ToList();
            var head = Grids("Head").FirstOrDefault();
            var rows = Grids("Row");
            if (head is null) { Check(false, $"{key}: the table has a heading"); continue; }
            if (!seen.Add(key)) continue;
            vm.DismissJobCommand.Execute(null);
            head.BringIntoView(new Rect(0, -60, 10, head.Bounds.Height + 180));   // clear of the window's edges
            Pump(ms: 300);
            var grips = head.Children.OfType<Avalonia.Controls.Primitives.Thumb>().ToList();
            double[] Now(Grid g) => g.ColumnDefinitions.Select(c => c.ActualWidth).ToArray();
            bool InLine() => Grids("Row").All(g => Now(g).Zip(Now(head)).All(p => Math.Abs(p.First - p.Second) < 1.01));
            var before = Now(head);
            bool filled = t.Extent.Width <= t.Viewport.Width + 0.5 || w < 1200 && before.Min() >= 24;
            void Drag(int column, double by)
            {
                var g = grips[column];
                var at = g.TranslatePoint(new Point(g.Bounds.Width / 2, g.Bounds.Height / 2), win)!.Value;
                win.MouseMove(at); win.MouseDown(at, MouseButton.Left);
                for (int i = 1; i <= 5; i++) { win.MouseMove(at + new Vector(by * i / 5, 0)); Pump(ms: 30); }
                win.MouseUp(at + new Vector(by, 0), MouseButton.Left);
                Pump(ms: 200);
            }
            int col = before.Length > 4 ? 1 : 0;
            Drag(col, 37);
            var after = Now(head);
            bool only = after.Where((_, i) => i != col).Zip(before.Where((_, i) => i != col)).All(p => Math.Abs(p.First - p.Second) <= 1.01);
            Check(grips.Count == before.Length && filled && Math.Abs(after[col] - before[col] - 37) <= 1.5 && only && InLine()
                  && settings.TableColumns?.ContainsKey(key) == true && vm.Filters.All(f => !f.IsSession),
                $"{key}: dragging column {col + 1}'s edge widens it and no other, {rows.Count} rows in line, saved: "
                + string.Join(",", before.Select(x => x.ToString("0"))) + " -> " + string.Join(",", after.Select(x => x.ToString("0"))));

            Pump(ms: 1500);   // the pointer rests on the grip: nothing may open over it
            Drag(col, 400);
            Check(t.Extent.Width > t.Viewport.Width + 100 && InLine(), $"{key}: made wider than the screen, it scrolls sideways ({t.Extent.Width:0} in {t.Viewport.Width:0}; rows {string.Join(" / ", Grids("Row").Select(g => string.Join(",", Now(g).Select(x => x.ToString("0")))).Distinct())})");
            if (key is "bots.visitors" or "ips.entries") Shot("70-columns-" + key.Replace('.', '-'));
            t.Fit(col);
            Pump(ms: 200);
            Check(Now(head)[col] is >= 24 and <= 712 && InLine(), $"{key}: fitted to its text: {Now(head)[col]:0}");
            t.Reset();
            Pump(ms: 200);
            Check(Now(head).Zip(before).All(p => Math.Abs(p.First - p.Second) < 1.01) && InLine() && (t.Extent.Width <= t.Viewport.Width + 0.5 || w < 1200)
                  && !settings.TableColumns!.ContainsKey(key), $"{key}: Reset goes back to filling the width: " + string.Join(",", Now(head).Select(x => x.ToString("0"))) + $" ({t.Extent.Width:0} in {t.Viewport.Width:0}; rows {string.Join(" / ", Grids("Row").Select(g => string.Join(",", Now(g).Select(x => x.ToString("0")))).Distinct())})");
        }
    }
    Check(seen.Count == 13, $"all thirteen tables were checked ({seen.Count}): " + string.Join(", ", seen.OrderBy(k => k)));
}

// ------------------------------------------------------- CVE columns
// Four well-known probes are added to a generated log, as a scanner would
// leave them: the raw log names their CVEs, and the column, the expanded
// line, a query and the Settings refresh work. Their colours follow the
// severity (10.13.9; David, 2026-12-16), as drawn, in both themes, and
// readable on the row's red tint.
void CveChecks()
{
    vm.ClearAllFilters();
    vm.Group = VisitorGroup.All;
    var source = data.RunAsync(d => d.Store.Sites().SelectMany(s => d.Store.Sources(s.Id)).First()).GetAwaiter().GetResult();
    var log = Directory.GetFiles(source.Path, "*.log").OrderBy(f => f).Last();
    var old = File.ReadAllLines(log);
    var names = old.Last(l => l.StartsWith("#Fields:")).Split(' ')[1..];
    string Probe(string method, string page, string query = "-")
    {
        var f = old.Last(l => !l.StartsWith('#')).Split(' ');
        foreach (var (name, value) in new[] { ("cs-method", method), ("cs-uri-stem", page), ("cs-uri-query", query), ("sc-status", "404"),
                     ("c-ip", "198.51.100.77"), ("cs(User-Agent)", "Mozilla/5.0+zgrab/0.x") })
            if (Array.IndexOf(names, name) is var i and >= 0) f[i] = value;
        return string.Join(' ', f);
    }
    File.AppendAllLines(log, new[]
    {
        Probe("POST", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"),
        Probe("GET", "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd"),
        Probe("GET", "/wp-content/plugins/wp-easycart/inc/admin/phpinfo.php"),   // CVE-2014-4942, Medium
        Probe("GET", "/login/", "next=https://interact.sh"),                     // CVE-2024-53995, Low
    });
    data.RunAsync(d => d.Store.Import(source.Id)).GetAwaiter().GetResult();
    Page(() => vm.ShowRawLogCommand.Execute(null));
    vm.AddFilter(NetLogEyes.Core.Filtering.FilterField.RawQuery, "cve != ''", NetLogEyes.Core.Filtering.FilterAction.ShowOnly);
    Pump(vm.RefreshNowAsync(), 400);
    var rows = vm.RawLog.Rows.ToList();
    Check(rows.Count >= 2 && rows.Any(r => r.Row.Cve.Contains("CVE-2017-9841")) && rows.Any(r => r.Row.Cve.Contains("CVE-2021-41773")),
        "cve != '' shows the probes, each with its CVE: " + string.Join(" | ", rows.Take(4).Select(r => r.Row.Cve)));
    var cell = rows.Where(r => CveColour.High(r.Row.CveSeverity)).SelectMany(r => r.Cells).FirstOrDefault(c => c.Column.Column == RawColumn.Cve);
    Check(cell is { Cve: true, Text.Length: > 0 } && cell.Column.HeaderTip.Contains("not that it worked"),
        $"the CVE column is on by default, in the error colour, and says what it doesn't mean: {cell?.Text} / {cell?.Column.HeaderTip}");
    if (cell is null) return;
    CveColourChecks(rows);
    var text = win.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => t.DataContext is RawCellVM c && c.Row == cell.Row && c.Column.Column == RawColumn.Page);
    if (text is not null) ClickOn(text);
    WaitFor(() => cell.Row.Detail is not null);
    Check(cell.Row.Detail is { HasCves: true } d1 && d1.Cves.All(c => c.Name.Length > 0 && c.Severity.Length > 0),
        "the expanded line names what matched: " + string.Join(" | ", cell.Row.Detail?.Cves.Select(c => $"{c.Cve} {c.Severity} {c.Name}") ?? Array.Empty<string>()));
    Shot("68-raw-log-cve");
    vm.IsLight = true;
    Shot("68b-raw-log-cve-light");
    vm.IsLight = false;
    Pump(ms: 300);
    vm.ClearAllFilters();

    // Settings: a failed download says so and keeps what there is. The
    // checks never use the network.
    Page(() => vm.ShowSettingsCommand.Execute(null));
    var realHttp = vm.Settings.MakeHttp;
    vm.Settings.MakeHttp = () => new HttpClient(new NoNetwork());
    var was = vm.Settings.CveText;
    var button = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.Content as string == "Get the latest signatures");
    if (button is not null) { button.BringIntoView(); Pump(ms: 300); ClickOn(button); }
    WaitFor(() => vm.Settings.CveStatus?.StartsWith("Couldn't") == true);
    Check(button is not null && vm.Settings.CveStatus?.Contains("are kept") == true && vm.Settings.CveText == was,
        $"Settings: a failed signature download says so and keeps the old ones: {vm.Settings.CveText} / {vm.Settings.CveStatus}");
    Shot("69-settings-cve");
    vm.Settings.MakeHttp = realHttp;
    vm.Settings.CveStatus = null;
}

// ------------------------------------------------------------- attacks
// The Attacks screen (REQUIREMENTS 15): after CveChecks' probes, a few more
// (one the server answered, threats with no CVE), then the screen, its
// colours, its sorting, and real clicks through to the raw log and back.
void AttacksChecks()
{
    vm.ClearAllFilters();
    vm.Group = VisitorGroup.People;   // the probes are bots: the note says so
    var source = data.RunAsync(d => d.Store.Sites().SelectMany(s => d.Store.Sources(s.Id)).First()).GetAwaiter().GetResult();
    var log = Directory.GetFiles(source.Path, "*.log").OrderBy(f => f).Last();
    var old = File.ReadAllLines(log);
    var names = old.Last(l => l.StartsWith("#Fields:")).Split(' ')[1..];
    string Probe(string method, string page, string query, string status, string ip)
    {
        var f = old.Last(l => !l.StartsWith('#')).Split(' ');
        foreach (var (name, value) in new[] { ("cs-method", method), ("cs-uri-stem", page), ("cs-uri-query", query), ("sc-status", status),
                     ("c-ip", ip), ("cs(User-Agent)", "Mozilla/5.0+zgrab/0.x") })
            if (Array.IndexOf(names, name) is var i and >= 0) f[i] = value;
        return string.Join(' ', f);
    }
    File.AppendAllLines(log, new[]
    {
        Probe("GET", "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd", "-", "200", "198.51.100.78"),   // answered
        Probe("GET", "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd", "-", "403", "198.51.100.79"),
        Probe("GET", "/search", "q=1'+OR+'1'='1", "200", "203.0.113.81"),                       // SQL injection, no CVE
        Probe("GET", "/search", "q=1'+OR+'1'='1", "404", "203.0.113.82"),
        Probe("GET", "/news", "c=%3Cscript%3Ealert(1)%3C/script%3E", "404", "203.0.113.83"),   // cross-site scripting
    });
    data.RunAsync(d => d.Store.Import(source.Id)).GetAwaiter().GetResult();
    Page(() => vm.ShowAttacksCommand.Execute(null));
    var a = vm.Attacks;
    string Chips() => string.Join(", ", vm.Filters.Where(c => c.Enabled).Select(c => c.Text));

    // People only hides them all: the note says how many, and Show them works.
    var showThem = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.Name == "ShowHidden" && b.IsEffectivelyVisible);
    Check(a.HiddenText is { } hidden && hidden.Contains("hidden by People only") && showThem is not null && a.Cves.IsEmpty,
        $"People only: \"{a.HiddenText}\", with Show them; the list is empty");
    if (showThem is not null) ClickOn(showThem);
    Pump(vm.RefreshNowAsync(), 400);
    var cves = a.Cves.Items.OfType<CveAttackItem>().ToList();
    var threats = a.Threats.Items.OfType<ThreatAttackItem>().ToList();
    Check(vm.Group == VisitorGroup.All && a.HiddenText is null && cves.Count >= 4,
        $"Show them: everyone, {cves.Count} CVEs: " + string.Join(" | ", cves.Select(c => $"{c.Cve} {c.Severity} {c.RequestsText}")));
    Check(cves.Select(c => c.Attack.Requests).SequenceEqual(cves.Select(c => c.Attack.Requests).OrderDescending()),
        "the list starts busiest first");
    var traversal = cves.FirstOrDefault(c => c.Cve == "CVE-2021-41773");
    Check(traversal is { WasAnswered: true, Attack.Requests: >= 3, Attack.Addresses: >= 3 } && traversal.Attack.Cells.Count > 0,
        $"CVE-2021-41773: {traversal?.RequestsText} requests from {traversal?.AddressesText} addresses, {traversal?.AnsweredText} answered; cells: "
        + string.Join(" | ", traversal?.Attack.Cells ?? Array.Empty<string>()));
    Check(threats.Any(t => t.Threat == "SQL injection" && t.Attack.Requests >= 2 && t.WasAnswered) && threats.Any(t => t.Threat == "Cross-site scripting")
          && !threats.Any(t => t.Attack.Requests > 1000),
        "other attacks, by threat: " + string.Join(" | ", threats.Select(t => $"{t.Threat} {t.RequestsText}")));
    var several = win.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => t.Text?.StartsWith("A request that matches several CVEs") == true);
    Check(several is { IsEffectivelyVisible: true }, "under the list: " + several?.Text);

    // Colours, as drawn: Critical and High red, Medium amber, both bold; Low plain; answered red.
    win.MouseMove(new Point(1, 1));
    Pump(ms: 300);
    TextBlock? Cell(CveAttackItem item, string text) => win.GetVisualDescendants().OfType<TextBlock>()
        .FirstOrDefault(t => ReferenceEquals(t.DataContext, item) && t.Text == text && t.IsEffectivelyVisible);
    Avalonia.Media.Color Res(Control c, string key) =>
        c.TryFindResource(key, c.ActualThemeVariant, out var v) && v is Avalonia.Media.ISolidColorBrush b ? b.Color : default;
    Avalonia.Media.Color Fg(TextBlock? t) => t?.Foreground is Avalonia.Media.ISolidColorBrush s ? s.Color : default;
    var high = cves.FirstOrDefault(c => c.High);
    var medium = cves.FirstOrDefault(c => c.Medium);
    var low = cves.FirstOrDefault(c => c.Severity == "Low");
    var (th, tm, tl) = (high is null ? null : Cell(high, high.Cve), medium is null ? null : Cell(medium, medium.Cve), low is null ? null : Cell(low, low.Cve));
    Check(th is not null && tm is not null && tl is not null
          && Fg(th) == Res(th, "ErrBrush") && th.FontWeight == Avalonia.Media.FontWeight.Bold
          && Fg(tm) == Res(tm, "WarnFgBrush") && tm.FontWeight == Avalonia.Media.FontWeight.Bold
          && Fg(tl) != Res(tl, "ErrBrush") && Fg(tl) != Res(tl, "WarnFgBrush") && tl.FontWeight == Avalonia.Media.FontWeight.Normal,
        $"severity colours: {high?.Cve} {high?.Severity} {Fg(th)}, {medium?.Cve} Medium {Fg(tm)}, {low?.Cve} Low {Fg(tl)}");
    var answered = traversal is null ? null : Cell(traversal, traversal.AnsweredText);
    Check(answered is not null && Fg(answered) == Res(answered, "ErrBrush") && ToolTip.GetTip(answered) is string tip && tip.Contains("2xx"),
        $"answered is flagged: {traversal?.AnsweredText} in {Fg(answered)}");

    // Sorting by the headings, with a real click.
    Button? Head(AttackSort s) => win.GetVisualDescendants().OfType<Button>()
        .FirstOrDefault(b => b.Classes.Contains("sorthead") && b.CommandParameter is AttackSort x && x == s && b.IsEffectivelyVisible);
    var bySeverity = Head(AttackSort.Severity);
    if (bySeverity is not null) ClickOn(bySeverity);
    var ranks = a.Cves.Items.OfType<CveAttackItem>().Select(c => c.Attack.SeverityRank).ToList();
    Check(bySeverity is not null && a.SortBy == AttackSort.Severity && ranks.SequenceEqual(ranks.Order()) && a.SeverityGlyph == " ▼",
        "Severity sorts worst first: " + string.Join(",", ranks));
    var byRequests = Head(AttackSort.Requests);
    if (byRequests is not null) ClickOn(byRequests);
    Check(a.SortBy == AttackSort.Requests && a.RequestsGlyph == " ▼", "and Requests back to busiest first");
    Shot("74-attacks");
    vm.IsLight = true;
    Shot("74b-attacks-light");
    vm.IsLight = false;
    Pump(ms: 300);

    // A click opens the raw log with the CVE's cells shown only.
    var pick = a.Cves.Items.OfType<CveAttackItem>().FirstOrDefault(c => c.Cve == "CVE-2021-41773") ?? a.Cves.Items.OfType<CveAttackItem>().First();
    var rowBorder = win.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => ReferenceEquals(b.DataContext, pick) && NetLogEyes.App.Controls.RowClick.GetEnabled(b));
    if (rowBorder is not null) ClickOn(rowBorder);
    Pump(vm.RefreshNowAsync(), 500);
    var cveChips = vm.Filters.Where(c => c.Enabled && c.Filter.Field == FilterField.Cve && c.Filter.Action == FilterAction.ShowOnly)
        .Select(c => c.Filter.Value).Order().ToList();
    var rawRows = vm.RawLog.Rows.ToList();
    Check(rowBorder is not null && vm.Page == MainViewModel.RawLogPage && cveChips.SequenceEqual(pick.Attack.Cells.Order())
          && rawRows.Count == pick.Attack.Requests && rawRows.All(r => r.Row.Cve.Split(", ").Contains(pick.Cve)),
        $"a click on {pick.Cve} opens the raw log showing its {pick.Attack.Requests} requests: {rawRows.Count} lines; {Chips()}");
    Shot("75-attacks-to-raw-log");
    vm.GoBack();
    Pump(vm.RefreshNowAsync(), 400);
    Check(vm.Page == MainViewModel.AttacksPage && !vm.Filters.Any(c => c.Enabled && c.Filter.Field == FilterField.Cve),
        $"Back returns to Attacks, without the chip: {vm.Page}; {Chips()}");

    // Right-click: Hide, staying on the screen.
    CloseMenus();
    pick = a.Cves.Items.OfType<CveAttackItem>().First(c => c.Cve == pick.Cve);
    rowBorder = win.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => ReferenceEquals(b.DataContext, pick) && NetLogEyes.App.Controls.RowClick.GetEnabled(b));
    if (rowBorder is not null) ClickOn(rowBorder, MouseButton.Right);
    Pump(ms: 300);
    var hide = InPopup<MenuItem>(m => m.Header is string h && h == $"Hide {pick.Cve}");
    if (hide is not null) ClickOn(hide);
    Pump(vm.RefreshNowAsync(), 400);
    Check(hide is not null && vm.Page == MainViewModel.AttacksPage
          && pick.Attack.Cells.All(v => vm.Filters.Any(c => c.Enabled && c.Filter.Field == FilterField.Cve && c.Filter.Value == v && c.Filter.Action == FilterAction.Hide))
          && !a.Cves.Items.OfType<CveAttackItem>().Any(c => c.Cve == pick.Cve),
        $"right-click, Hide {pick.Cve}: it goes, and the screen stays; {Chips()}");
    vm.ClearAllFilters();
    Pump(vm.RefreshNowAsync(), 400);

    // Right-click: Show only, staying; the other rows stay to click.
    CloseMenus();
    pick = a.Cves.Items.OfType<CveAttackItem>().First(c => c.Cve == pick.Cve);
    rowBorder = win.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => ReferenceEquals(b.DataContext, pick) && NetLogEyes.App.Controls.RowClick.GetEnabled(b));
    if (rowBorder is not null) ClickOn(rowBorder, MouseButton.Right);
    Pump(ms: 300);
    var only = InPopup<MenuItem>(m => m.Header is string h && h == $"Show only {pick.Cve}");
    if (only is not null) ClickOn(only);
    Pump(vm.RefreshNowAsync(), 400);
    var after = a.Cves.Items.OfType<CveAttackItem>().ToList();
    Check(only is not null && vm.Page == MainViewModel.AttacksPage && after.Count == cves.Count
          && after.Single(c => c.Cve == pick.Cve).Filter.IsSelected
          && after.Where(c => c.Filter.IsSelected).All(c => c.Attack.Cells.All(pick.Attack.Cells.Contains)),
        $"right-click, Show only {pick.Cve}: selected, the screen stays, every CVE still listed; {Chips()}");
    vm.ClearAllFilters();
    Pump(vm.RefreshNowAsync(), 400);

    // A threat row: the raw log with its threat and "no CVE".
    CloseMenus();
    var sqli = a.Threats.Items.OfType<ThreatAttackItem>().FirstOrDefault(t => t.Threat == "SQL injection");
    var threatBorder = win.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => ReferenceEquals(b.DataContext, sqli) && NetLogEyes.App.Controls.RowClick.GetEnabled(b));
    if (threatBorder is not null) { threatBorder.BringIntoView(); Pump(ms: 300); ClickOn(threatBorder); }
    Pump(vm.RefreshNowAsync(), 500);
    rawRows = vm.RawLog.Rows.ToList();
    var noCve = vm.Filters.FirstOrDefault(c => c.Enabled && c.Filter.Field == FilterField.Cve && c.Filter.Value == "" && c.Filter.Action == FilterAction.ShowOnly);
    Check(sqli is not null && vm.Page == MainViewModel.RawLogPage && noCve?.Text == "Only cve: (empty)"
          && vm.Filters.Any(c => c.Enabled && c.Filter.Field == FilterField.Threat && c.Filter.Value == "SQL injection")
          && rawRows.Count == sqli.Attack.Requests && rawRows.All(r => r.Row.Threat == "SQL injection" && r.Row.Cve == ""),
        $"a click on SQL injection opens the raw log with its {sqli?.Attack.Requests} requests: {rawRows.Count} lines; {Chips()}");
    vm.GoBack();
    Pump(vm.RefreshNowAsync(), 400);
    Check(vm.Page == MainViewModel.AttacksPage && !vm.Filters.Any(c => c.Enabled && c.Filter.Field is FilterField.Cve or FilterField.Threat),
        $"and Back again: {vm.Page}; {Chips()}");
    vm.ClearAllFilters();
}

// The CVE cells and the expanded line, by severity, as drawn: Critical
// and High red, Medium amber, both bold; Low plain. The row's tint stays.
void CveColourChecks(List<RawRowVM> rows)
{
    win.MouseMove(new Point(1, 1));   // no row under the pointer: its hover colour would hide the tint
    Pump(ms: 300);
    RawRowVM? Row(string sev) => rows.FirstOrDefault(r => r.Row.CveSeverity == sev);
    var (critical, medium, low) = (Row("Critical"), Row("Medium"), Row("Low"));
    Check(critical is not null && medium is not null && low is not null,
        "a Critical, a Medium and a Low probe are listed: " + string.Join(" | ", rows.Select(r => $"{r.Row.Cve} {r.Row.CveSeverity}")));
    if (critical is null || medium is null || low is null) return;
    TextBlock? CveText(RawRowVM r) => win.GetVisualDescendants().OfType<TextBlock>()
        .FirstOrDefault(t => t.DataContext is RawCellVM c && c.Row == r && c.Column.Column == RawColumn.Cve);
    Avalonia.Media.Color Res(Control c, string key) =>
        c.TryFindResource(key, c.ActualThemeVariant, out var v) && v is Avalonia.Media.ISolidColorBrush b ? b.Color : default;
    Avalonia.Media.Color Fg(Avalonia.Media.IBrush? b) => b is Avalonia.Media.ISolidColorBrush s ? s.Color : default;
    // What sits behind a control: its own and its ancestors' backgrounds,
    // blended down to the first opaque one.
    Avalonia.Media.Color Behind(Visual v)
    {
        var layers = new List<Avalonia.Media.Color>();
        for (var x = v; x is not null && (layers.Count == 0 || layers[^1].A < 255); x = x.GetVisualParent())
            if ((x switch
                {
                    Border b => b.Background,
                    Avalonia.Controls.Panel p => p.Background,
                    Avalonia.Controls.Presenters.ContentPresenter cp => cp.Background,
                    Avalonia.Controls.Primitives.TemplatedControl t => t.Background,
                    _ => null,
                }) is Avalonia.Media.ISolidColorBrush { Color.A: > 0, Opacity: > 0 } s)
                layers.Add(Avalonia.Media.Color.FromArgb((byte)Math.Round(s.Color.A * s.Opacity), s.Color.R, s.Color.G, s.Color.B));
        double r = 0, g = 0, bl = 0;
        for (int i = layers.Count - 1; i >= 0; i--)
        {
            var c = layers[i];
            double a = c.A / 255.0;
            (r, g, bl) = (c.R * a + r * (1 - a), c.G * a + g * (1 - a), c.B * a + bl * (1 - a));
        }
        return Avalonia.Media.Color.FromRgb((byte)Math.Round(r), (byte)Math.Round(g), (byte)Math.Round(bl));
    }
    // WCAG 2 contrast ratio: 4.5 or more is readable at this size.
    double Contrast(Avalonia.Media.Color a, Avalonia.Media.Color b)
    {
        static double Lum(Avalonia.Media.Color c)
        {
            static double L(byte v) { double x = v / 255.0; return x <= 0.04045 ? x / 12.92 : Math.Pow((x + 0.055) / 1.055, 2.4); }
            return 0.2126 * L(c.R) + 0.7152 * L(c.G) + 0.0722 * L(c.B);
        }
        double la = Lum(a), lb = Lum(b);
        return (Math.Max(la, lb) + 0.05) / (Math.Min(la, lb) + 0.05);
    }
    foreach (var light in new[] { false, true })
    {
        vm.IsLight = light;
        Pump(ms: 400);
        string theme = light ? "light" : "dark";
        var (tc, tm, tl) = (CveText(critical), CveText(medium), CveText(low));
        if (tc is null || tm is null || tl is null) { Check(false, $"CVE colours ({theme}): the cells are on screen"); continue; }
        var (err, warn, text) = (Res(tm, "ErrBrush"), Res(tm, "WarnFgBrush"), Res(tm, "TextBrush"));
        var mc = (RawCellVM)tm.DataContext!;
        Check(Fg(tc.Foreground) == err && tc.FontWeight == Avalonia.Media.FontWeight.Bold
              && mc is { CveMedium: true, Cve: false } && Fg(tm.Foreground) == warn && tm.FontWeight == Avalonia.Media.FontWeight.Bold
              && Fg(tl.Foreground) != err && Fg(tl.Foreground) != warn && tl.FontWeight == Avalonia.Media.FontWeight.Normal,
            $"CVE cells ({theme}): Critical {Fg(tc.Foreground)} {tc.FontWeight}, Medium {Fg(tm.Foreground)} {tm.FontWeight} (amber {warn}), "
            + $"Low {Fg(tl.Foreground)} {tl.FontWeight}");
        var row = tm.GetVisualAncestors().OfType<Border>().FirstOrDefault(b => b.Classes.Contains("rawrow"));
        var back = Behind(tm);
        double cm = Contrast(Fg(tm.Foreground), back), cc = Contrast(Fg(tc.Foreground), Behind(tc));
        Check(row?.Classes.Contains("threat") == true && back != Res(tm, "PanelBrush") && back != Res(tm, "BgBrush") && cm >= 4.5,
            $"Medium on the tinted row ({theme}): {Fg(tm.Foreground)} on {back}, contrast {cm:N2}:1 (Critical's red {cc:N2}:1)");
        // The expanded line: the CVE in its colour, Low plain.
        foreach (var (r, want, bold) in new[] { (critical, err, true), (medium, warn, true), (low, text, false) })
        {
            if (!r.IsExpanded) Pump(vm.RawLog.ToggleAsync(r), 300);
            Pump(ms: 300);
            var run = win.GetVisualDescendants().OfType<TextBlock>()
                .Where(t => t.DataContext is CveItem item && r.Detail?.Cves.Contains(item) == true)
                .SelectMany(t => t.Inlines?.OfType<Avalonia.Controls.Documents.Run>() ?? Enumerable.Empty<Avalonia.Controls.Documents.Run>())
                .FirstOrDefault(x => x.Text?.StartsWith("CVE-") == true);
            Check(run is not null && Fg(run.Foreground) == want
                  && run.FontWeight == (bold ? Avalonia.Media.FontWeight.Bold : Avalonia.Media.FontWeight.Normal),
                $"expanded {r.Row.CveSeverity} line ({theme}): \"Looks like a probe for {run?.Text}\" in {Fg(run?.Foreground)} {run?.FontWeight}, wanted {want}");
            Pump(vm.RawLog.ToggleAsync(r), 300);
        }
    }
    vm.IsLight = false;
    Pump(ms: 300);
}

// ------------------------------------------------------- type column
// The raw log's Type column (David, 2026-12-11): a guess from the path's
// extension, on by default at the right-hand end (David's call, the same
// day), added once to a layout saved before it; a column like the others: its heading
// says what it is, it sorts, lists its values with counts, filters from a
// cell, takes a query and shows in the expanded line.
void TypeColumnChecks()
{
    bool maskWas = vm.MaskIps;
    var groupWas = vm.Group;
    vm.ClearAllFilters();
    vm.Group = VisitorGroup.People;
    vm.MaskIps = false;
    Page(() => vm.ShowRawLogCommand.Execute(null));
    Pump(ms: 300);
    var typeCol = vm.RawLog.AllColumns.FirstOrDefault(c => c.Column == RawColumn.Type);
    Check(typeCol is { IsVisible: true } && vm.RawLog.Columns[^3] == typeCol && vm.RawLog.Columns[^2].Column == RawColumn.Threat && vm.RawLog.Columns[^1].Column == RawColumn.Cve && typeCol.Name == "Type (by extension)"
          && typeCol.HeaderTip.Contains("not the Content-Type"),
        $"the Type column is on by default, at the right-hand end but for Threat and CVE, and says it is a guess: {typeCol?.Name} / {typeCol?.HeaderTip}");
    if (typeCol is null) return;

    // A layout saved by an older version gets it on the end once; hidden
    // after that, it stays hidden.
    var layoutWas = settings.RawColumns;
    var offeredWas = settings.RawColumnsOffered;
    settings.RawColumns = new List<string> { "Time", "Ip@140", "Page", "extra:cs(Cookie)" };
    settings.RawColumnsOffered = null;
    var upgraded = new RawLogViewModel(vm, data, settings);
    // (Site goes after Time instead, shown only with several sites, and
    // Country after the address.)
    Check(upgraded.Columns.Select(c => c.Key).SequenceEqual(new[] { "Time", "Ip", "Country", "Page", "Type", "Threat", "Cve" })
          && upgraded.AllColumns.Where(c => c.IsVisible).Select(c => c.Key).Take(2).SequenceEqual(new[] { "Time", "Site" })
          && settings.RawColumns.SequenceEqual(new[] { "Time", "Site", "Ip@140", "Country", "Page", "extra:cs(Cookie)", "Type", "Threat", "Cve" })
          && settings.RawColumnsOffered?.Contains("Type") == true && settings.RawColumnsOffered?.Contains("Site") == true
          && settings.RawColumnsOffered?.Contains("Country") == true,
        $"an older saved layout gets Type, Threat and CVE on its end, Site after Time and Country after the address, once: {string.Join(",", upgraded.Columns.Select(c => c.Key))}; saved {string.Join(",", settings.RawColumns)}");
    settings.RawColumns = new List<string> { "Time", "Ip", "Page" };   // the user hid it
    var later = new RawLogViewModel(vm, data, settings);
    Check(!later.Columns.Any(c => c.Column == RawColumn.Type) && later.AllColumns.Any(c => c.Column == RawColumn.Type),
        "hidden after that, it stays hidden (still in the chooser): " + string.Join(",", later.Columns.Select(c => c.Key)));
    settings.RawColumns = layoutWas;
    settings.RawColumnsOffered = offeredWas;

    // Shown, it joins the end of the row: moved next to Page, as a user would with the arrows.
    int typeMoves = 0;
    while (vm.RawLog.AllColumns.IndexOf(typeCol) > vm.RawLog.AllColumns.IndexOf(vm.RawLog.AllColumns.First(c => c.Column == RawColumn.Page)) + 1
           && typeMoves++ < 40)
        typeCol.MoveUpCommand.Execute(null);
    Pump(vm.RefreshNowAsync(), 300);
    var cells = vm.RawLog.Rows.Select(r => r.Cells.FirstOrDefault(c => c.Column == typeCol)).ToList();
    Check(cells.Count > 0 && cells.All(c => c is not null && c.Text == UriTypes.Of(c.Row.Row.Page) && c.FilterValue == c.Text),
        "turned on, each line shows its path's type: " + string.Join(",", cells.Take(6).Select(c => c?.Text)));

    // Its heading: a click opens the list of types with counts.
    var head = Heading(RawColumn.Type);
    Check(head is not null && ToolTip.GetTip(head) as string == typeCol.HeaderTip, "the Type heading is on screen with its tooltip");
    if (head is null) return;
    ClickOn(head);
    WaitFor(() => typeCol.Menu is { Loading: false, IsList: true });
    var values = typeCol.Menu?.Values.ToList() ?? new();
    Check(values.Count > 1 && values.Any(v => v.Value == "Page") && values.Any(v => v.Value == "Image")
          && values.All(v => v.Count > 0 && UriTypes.All.Contains(v.Value)),
        "its menu lists the types with counts: " + string.Join(", ", values.Select(v => $"{v.Value} {v.Count}")));
    if (head.Flyout is Flyout typeFlyout && typeFlyout.Content is Control tc && TopLevel.GetTopLevel(tc) is { } typePopup)
        Shot("66-raw-log-type-column", typePopup);
    else Shot("66-raw-log-type-column");

    // Untick Page and click OK: the pages go.
    var tickPage = InPopup<CheckBox>(c => c.DataContext is ValueChoice v && v.Value == "Page");
    if (tickPage is not null) ClickOn(tickPage);
    var ok = InPopup<Button>(b => b.Content as string == "OK");
    if (ok is not null) ClickOn(ok);
    Pump(vm.RefreshNowAsync(), 300);
    Check(tickPage is not null && ok is not null && typeCol.IsFiltered && vm.RawLog.Rows.Count > 0
          && vm.RawLog.Rows.All(r => r.Row.Type != "Page"),
        "unticking Page and clicking OK hides the pages, and the heading shows a filter: " + Chips());
    CloseMenus();
    vm.ClearAllFilters();
    Pump(vm.RefreshNowAsync(), 300);

    // A cell's menu: Show only this type.
    var styleCell = vm.RawLog.Rows.SelectMany(r => r.Cells).FirstOrDefault(c => c.Column == typeCol && c.Text == "Style");
    var showStyle = styleCell is null ? null : vm.RawLog.CellMenu(styleCell).FirstOrDefault(m => m.Header == "Show only type \"Style\"");
    showStyle?.Command?.Execute(null);
    Pump(vm.RefreshNowAsync(), 300);
    Check(showStyle is not null && vm.IsShownOnly(FilterField.Type, "Style") && vm.RawLog.Rows.Count > 0
          && vm.RawLog.Rows.All(r => r.Row.Type == "Style"),
        "right-click a type, Show only: only those lines: " + Chips());
    vm.ClearAllFilters();

    // Sorted by type: the first line going up is the first type by name,
    // going down the last, and they differ (a page of one type alone
    // would prove nothing: Peggy's review).
    var typesShown = values.Select(v => v.Value).OrderBy(t => t, StringComparer.Ordinal).ToList();
    vm.RawLog.Sort(RawColumn.Type, descending: false);
    Pump(vm.RefreshNowAsync(), 300);
    var up = vm.RawLog.Rows.Select(r => r.Row.Type).ToList();
    vm.RawLog.Sort(RawColumn.Type, descending: true);
    Pump(vm.RefreshNowAsync(), 300);
    var down = vm.RawLog.Rows.Select(r => r.Row.Type).ToList();
    Check(typesShown.Count > 1 && up.Count > 0 && down.Count > 0 && up[0] == typesShown[0] && down[0] == typesShown[^1]
          && up.SequenceEqual(up.OrderBy(t => t, StringComparer.Ordinal))
          && down.SequenceEqual(down.OrderByDescending(t => t, StringComparer.Ordinal)),
        $"sorting by type: ascending starts with {up.FirstOrDefault()}, descending with {down.FirstOrDefault()} (types {string.Join(",", typesShown)})");
    vm.RawLog.Sort(RawColumn.Time, true);

    // A query: type in (Script, Style).
    var q = vm.RawLog.QueryBox;
    q.Text = "type in (Script, Style)";
    q.Apply();
    Pump(vm.RefreshNowAsync(), 300);
    Check(vm.Filters.Any(c => c.Filter.Field == FilterField.RawQuery && c.Filter.Value == "type in (Script, Style)")
          && vm.RawLog.Rows.Count > 0 && vm.RawLog.Rows.All(r => r.Row.Type is "Script" or "Style"),
        "the query type in (Script, Style) shows only scripts and styles: " + Chips());
    Check(q.HelpColumns.Any(c => c.Name == "type" && c.Examples.Contains("not the server's Content-Type")),
        "the query help lists type and says it is by extension");
    q.Text = "content type = Image";
    q.Check();
    Check(q.HasError && q.Error!.Contains("Did you mean type?") && q.Error.Contains("guess by extension"),
        "content type points at type and says it is a guess: " + q.Error);
    q.Text = "type = ";
    q.CaretMoved(q.Text.Length);
    q.Suggest();
    Check(q.Suggestions.Any(s => s.Text == "Image"), "after type = the types are suggested: " + string.Join(",", q.Suggestions.Select(s => s.Text)));
    q.CloseSuggestions();
    q.Text = "";
    vm.ClearAllFilters();
    Pump(vm.RefreshNowAsync(), 300);

    // The expanded line names it too.
    var row = vm.RawLog.Rows.FirstOrDefault();
    if (row is not null) Pump(vm.RawLog.ToggleAsync(row), 300);
    Check(row?.Detail?.TypeText == row?.Row.Type + " (by extension)", "the expanded line shows the type: " + row?.Detail?.TypeText);
    if (row is { IsExpanded: true }) Pump(vm.RawLog.ToggleAsync(row), 100);
    vm.RawLog.ResetColumnsCommand.Execute(null);   // back to the defaults: Type on the end
    vm.MaskIps = maskWas;
    vm.Group = groupWas;
    Pump(ms: 200);
}

// ------------------------------------------------------- real input
// David, on real data: "the column filters/sorters don't do anything".
// The buttons closed their menu before their command ran, and the checks
// above call view models directly, so they never saw it. These click,
// right-click and press like a person: pointer events at the control's
// middle, on whichever window (main or popup) shows it.
void ClickOn(Control c, MouseButton button = MouseButton.Left, RawInputModifiers mods = RawInputModifiers.None)
{
    var top = TopLevel.GetTopLevel(c) ?? throw new InvalidOperationException("not on screen: " + c);
    // A tooltip left open by the last pointer position can sit over the
    // target and take the click (Peggy's round 4, CHECK 8): close them first.
    if (Avalonia.Controls.Primitives.OverlayLayer.GetOverlayLayer(win)?.GetVisualDescendants().OfType<ToolTip>().Any() == true)
    {
        foreach (var t in win.GetVisualDescendants().OfType<Control>().Where(ToolTip.GetIsOpen).ToList()) ToolTip.SetIsOpen(t, false);
        Dispatcher.UIThread.RunJobs();
    }
    var p = c.TranslatePoint(new Point(c.Bounds.Width / 2, c.Bounds.Height / 2), top)
            ?? throw new InvalidOperationException("no position: " + c);
    if (Environment.GetEnvironmentVariable("NLE_CLICK_DEBUG") is not null)   // what a click lands on
        Console.WriteLine($"click {c.GetType().Name} at {p} on {top.GetType().Name}: hits {(top as IInputElement)?.InputHitTest(p)?.GetType().Name} {((top.InputHitTest(p) as Visual)?.GetSelfAndVisualAncestors().OfType<Control>().Select(x => x.GetType().Name + (x.Name is { } n ? "#" + n : "")).Take(6).Aggregate((a, b) => a + "<" + b))}");
    top.MouseMove(p, mods);
    // Just after one closes, the next tooltip opens at once on the move
    // (ToolTip.BetweenShowDelay); near the window's bottom edge it is moved
    // up over the pointer and takes the press (Load more, 2026-12-17).
    if (Avalonia.Controls.Primitives.OverlayLayer.GetOverlayLayer(win)?.GetVisualDescendants().OfType<ToolTip>().Any() == true)
    {
        if (Environment.GetEnvironmentVariable("NLE_CLICK_DEBUG") is not null)
            Console.WriteLine($"  (a tooltip opened on the move to {p}: {string.Join(", ", Avalonia.Controls.Primitives.OverlayLayer.GetOverlayLayer(win)!.GetVisualDescendants().OfType<ToolTip>().Select(t => $"{t.Content} at {t.TranslatePoint(default, win)} size {t.Bounds.Size}"))})");
        foreach (var t in win.GetVisualDescendants().OfType<Control>().Where(ToolTip.GetIsOpen).ToList()) ToolTip.SetIsOpen(t, false);
        Dispatcher.UIThread.RunJobs();
    }
    top.MouseDown(p, button, mods);
    top.MouseUp(p, button, mods);
    Pump(ms: 250);
}

// What an open flyout or context menu shows. Headless, popups are drawn in
// the window's overlay layer (OverlayPopupHost), so they are found there.
T? InPopup<T>(Func<T, bool> match) where T : Control =>
    Avalonia.Controls.Primitives.OverlayLayer.GetOverlayLayer(win)?.GetVisualDescendants().OfType<T>()
        .LastOrDefault(t => t.IsEffectivelyVisible && match(t));

// After a failed check, a menu left open would swallow the next click.
void CloseMenus()
{
    foreach (var b in win.GetVisualDescendants().OfType<Button>()) b.Flyout?.Hide();
    foreach (var m in Avalonia.Controls.Primitives.OverlayLayer.GetOverlayLayer(win)?.GetVisualDescendants().OfType<ContextMenu>().ToList() ?? new()) m.Close();
    Pump(ms: 500);
}

// The one on screen: an IP Addresses entry's Raw lines has a raw log too,
// hidden but still there once shown, and a click on that would land on
// whatever is in its place (the full run's country check, 2026-12-17).
Button? Heading(RawColumn col) => win.GetVisualDescendants().OfType<Button>()
    .FirstOrDefault(b => b.DataContext is RawColumnVM c && c.Column == col && b.Flyout is not null && b.IsEffectivelyVisible);

bool WaitFor(Func<bool> ok, int ms = 5000)
{
    var end = DateTime.UtcNow.AddMilliseconds(ms);
    while (!ok() && DateTime.UtcNow < end) Pump(ms: 100);
    return ok();
}

void RealInputChecks()
{
    vm.ClearAllFilters();
    vm.Group = VisitorGroup.People;
    Page(() => vm.ShowRawLogCommand.Execute(null));
    Pump(ms: 500);

    // Sort descending, from the Status heading's menu.
    var status = Heading(RawColumn.Status);
    Check(status is not null, "the Status heading is on screen");
    if (status is null) return;
    ClickOn(status);
    var statusCol = (RawColumnVM)status.DataContext!;
    WaitFor(() => statusCol.Menu is { Loading: false, IsList: true });
    var sortDown = InPopup<Button>(b => b.Content as string == "Sort descending");
    Check(sortDown is not null && status.Flyout!.IsOpen, "a click on a heading opens its menu");
    if (sortDown is not null) ClickOn(sortDown);
    Pump(vm.RefreshNowAsync(), 300);
    WaitFor(() => vm.RawLog.SortBy == RawColumn.Status);
    var statuses = vm.RawLog.Rows.Select(r => r.Row.Status).ToList();
    Check(vm.RawLog.SortBy == RawColumn.Status && vm.RawLog.SortDescending && statuses.Count > 0
          && statuses.SequenceEqual(statuses.OrderByDescending(s => s)) && statuses[0] > 200 && !status.Flyout!.IsOpen,
        $"clicking Sort descending sorts the lines and closes the menu (first {statuses.FirstOrDefault()})");

    CloseMenus();
    // A checkbox list: untick 200, click OK.
    ClickOn(status);
    WaitFor(() => statusCol.Menu is { Loading: false, IsList: true });
    var tick200 = InPopup<CheckBox>(c => c.DataContext is ValueChoice v && v.Value == "200");
    if (tick200 is not null) ClickOn(tick200);
    var ok = InPopup<Button>(b => b.Content as string == "OK");
    Check(tick200 is not null && ok is not null && statusCol.Menu?.Values.First(v => v.Value == "200").IsChecked == false,
        "a click unticks a value in the list");
    if (ok is not null) ClickOn(ok);
    Pump(vm.RefreshNowAsync(), 300);
    Check(vm.Filters.Any(c => c.Enabled && c.Filter.Field == FilterField.Status) && vm.RawLog.Rows.Count > 0
          && vm.RawLog.Rows.All(r => r.Row.Status != 200) && !status.Flyout!.IsOpen,
        "clicking OK filters the lines (no 200s left) and closes the menu: " + Chips());

    CloseMenus();
    // Clear this column's filters, by click.
    ClickOn(status);
    WaitFor(() => statusCol.Menu is { Loading: false });
    var clearCol = InPopup<Button>(b => b.Content as string == "Clear this column's filters");
    if (clearCol is not null) ClickOn(clearCol);
    Pump(vm.RefreshNowAsync(), 300);
    Check(clearCol is not null && !vm.Filters.Any(c => c.Enabled && c.Filter.Field == FilterField.Status),
        "clicking Clear this column's filters clears them: " + Chips());

    CloseMenus();
    // A search: type, then click Show only these.
    var ipHead = Heading(RawColumn.Ip);
    if (ipHead is not null)
    {
        var ipCol = (RawColumnVM)ipHead.DataContext!;
        ClickOn(ipHead);
        WaitFor(() => ipCol.Menu is { Loading: false, IsSearch: true });
        var box = InPopup<TextBox>(_ => true);
        if (box is not null)
        {
            ClickOn(box);
            TopLevel.GetTopLevel(box)!.KeyTextInput("100.1");
            Pump(ms: 300);
        }
        WaitFor(() => ipCol.Menu?.CanApplySearch == true);
        var showOnly = InPopup<Button>(b => b.Content as string == "Show only these");
        if (showOnly is not null) ClickOn(showOnly);
        Pump(vm.RefreshNowAsync(), 300);
        Check(box is not null && showOnly is not null && vm.Filters.Any(c => c.Filter.Value == "*100.1*")
              && vm.RawLog.Rows.Count > 0 && vm.RawLog.Rows.All(r => r.Row.Ip.Contains("100.1")),
            "typing in a column search and clicking Show only these filters the lines: " + Chips());
        vm.ClearAllFilters();
    }

    CloseMenus();
    // The time column's quick choice, by click.
    var timeHead = Heading(RawColumn.Time);
    if (timeHead is not null)
    {
        ClickOn(timeHead);
        Pump(ms: 300);
        var yesterday = InPopup<Button>(b => b.Content as string == "Yesterday");
        if (yesterday is not null) ClickOn(yesterday);
        Pump(vm.RefreshNowAsync(), 300);
        Check(yesterday is not null && vm.RawLog.HasTimeRange && !timeHead.Flyout!.IsOpen, "clicking Yesterday in the time menu sets the range");
        vm.RawLog.ClearTimeRange();
        vm.RawLog.Sort(RawColumn.Time, true);
    }

    CloseMenus();
    // A row on the Overview: left-click = Show only.
    Page(() => vm.ShowOverviewCommand.Execute(null));
    Pump(ms: 300);
    var rowBorder = win.GetVisualDescendants().OfType<Border>()
        .FirstOrDefault(b => b.DataContext is RankedRow { Field: FilterField.Page } && NetLogEyes.App.Controls.RowClick.GetEnabled(b));
    var page = (rowBorder?.DataContext as RankedRow)?.Name;
    if (rowBorder is not null) ClickOn(rowBorder);
    Pump(vm.RefreshNowAsync(), 300);
    Check(page is not null && vm.Filters.Any(c => c.Enabled && c.Filter.Field == FilterField.Page && c.Filter.Value == page
          && c.Filter.Action == FilterAction.ShowOnly), $"a click on a top page shows only it: {page}; {Chips()}");

    CloseMenus();
    // Right-click the same row: its menu, then Hide.
    var other = win.GetVisualDescendants().OfType<Border>()
        .FirstOrDefault(b => b.DataContext is RankedRow { Field: FilterField.Browser } && NetLogEyes.App.Controls.RowClick.GetEnabled(b));
    var browser = (other?.DataContext as RankedRow)?.Name;
    if (other is not null) ClickOn(other, MouseButton.Right);
    Pump(ms: 300);
    var hide = InPopup<MenuItem>(m => m.Header is string h && h.StartsWith("Hide browser"));
    if (hide is not null) ClickOn(hide);
    Pump(vm.RefreshNowAsync(), 300);
    Check(hide is not null && vm.Filters.Any(c => c.Enabled && c.Filter.Field == FilterField.Browser && c.Filter.Value == browser
          && c.Filter.Action == FilterAction.Hide), $"right-click on a browser, then Hide, hides it: {browser}; {Chips()}");

    CloseMenus();
    // A chip: a click turns it off.
    var chipBorder = win.GetVisualDescendants().OfType<Border>()
        .FirstOrDefault(b => b.DataContext is FilterChip { Filter.Field: FilterField.Browser } && b.Classes.Contains("chip"));
    if (chipBorder is not null) ClickOn(chipBorder);
    Pump(ms: 300);
    Check(chipBorder?.DataContext is FilterChip { Enabled: false }, "a click on a chip turns it off");

    // Empty space: clears the filters; Ctrl+Z brings them back.
    int before = vm.Filters.Count(c => c.IsSession);
    Pump(ms: 500);   // a press just after a menu closed is not "empty space"
    var empty = win.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == "DataArea")
                ?? win.GetVisualDescendants().OfType<ScrollViewer>().First(s => s.IsEffectivelyVisible);
    var top = TopLevel.GetTopLevel(empty)!;
    var spot = empty.TranslatePoint(new Point(empty.Bounds.Width - 4, empty.Bounds.Height - 3), top)!.Value;
    top.MouseDown(spot, MouseButton.Left);
    top.MouseUp(spot, MouseButton.Left);
    Pump(vm.RefreshNowAsync(), 300);
    bool cleared = !vm.Filters.Any(c => c.IsSession) && vm.CanUndo;
    Press(Key.Z, RawInputModifiers.Control);
    Pump(vm.RefreshNowAsync(), 300);
    Check(cleared && vm.Filters.Count(c => c.IsSession) == before,
        $"a click on empty space clears the filters ({before} session ones) and Ctrl+Z brings them back: {Chips()}");
    vm.ClearAllFilters();

    // A chip's own right-click menu: Delete.
    vm.AddFilter(FilterField.Method, "HEAD", FilterAction.Hide);
    Pump(ms: 300);
    var headChip = win.GetVisualDescendants().OfType<Border>()
        .FirstOrDefault(b => b.DataContext is FilterChip { Filter.Value: "HEAD" } && b.Classes.Contains("chip"));
    if (headChip is not null) ClickOn(headChip, MouseButton.Right);
    var delete = InPopup<MenuItem>(m => m.Header as string == "Delete");
    if (delete is not null) ClickOn(delete);
    Check(delete is not null && !vm.Filters.Any(c => c.Filter.Value == "HEAD"), "right-click a chip, Delete: it goes");
    CloseMenus();

    // Log sources: Pick from recent visitors, then click one.
    Page(() => vm.ShowSourcesCommand.Execute(null));
    var recentButton = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.Name == "RecentButton");
    if (recentButton is not null) ClickOn(recentButton);
    WaitFor(() => InPopup<Button>(b => b.DataContext is RecentAddressItem) is not null);
    var recent = InPopup<Button>(b => b.DataContext is RecentAddressItem);
    var recentIp = (recent?.DataContext as RecentAddressItem)?.Ip;
    if (recent is not null) ClickOn(recent);
    Check(recentIp is not null && vm.NewExcludedAddress == recentIp && recentButton?.Flyout?.IsOpen == false,
        "Pick from recent visitors, then a click on one, puts it in the Exclude box");
    vm.NewExcludedAddress = "";

    CloseMenus();
    // Bots: right-click a visitor, See its lines.
    Page(() => vm.ShowBotsCommand.Execute(null));
    Pump(ms: 300);
    var botLine = win.GetVisualDescendants().OfType<Border>()
        .FirstOrDefault(b => b.DataContext is VisitorItem { IsKnown: true } && NetLogEyes.App.Controls.RowClick.GetEnabled(b));
    var botIp = (botLine?.DataContext as VisitorItem)?.Row.Ip;   // the row goes when the page changes
    if (botLine is not null) ClickOn(botLine, MouseButton.Right);
    Pump(ms: 300);
    var seeLines = InPopup<MenuItem>(m => m.Header is string h && h.StartsWith("See its lines"));
    if (seeLines is not null) ClickOn(seeLines);
    Pump(vm.RefreshNowAsync(), 300);
    Check(seeLines is not null && vm.IsRawLog && vm.RawLog.Rows.Count > 0
          && vm.RawLog.Rows.All(r => r.Row.Ip == botIp),
        "right-click a bot, See its lines: the raw log shows only its lines: " + Chips());
    vm.ClearAllFilters();
    vm.Group = VisitorGroup.People;
    Pump(vm.RefreshNowAsync(), 300);
    CloseMenus();

    // Bots: the Override drop-down inside a visitor row opens, and choosing
    // from it sets the override, without the row also filtering (David saw
    // one click do both, 2026-12-10).
    Page(() => vm.ShowBotsCommand.Execute(null));
    Pump(ms: 300);
    var combo = win.GetVisualDescendants().OfType<ComboBox>().FirstOrDefault(c => c.DataContext is VisitorItem);
    var comboItem = combo?.DataContext as VisitorItem;
    int chipsBefore = vm.Filters.Count;
    if (combo is not null) ClickOn(combo);
    Pump(ms: 300);
    bool opened = combo?.IsDropDownOpen == true;
    int chipsAfterOpen = vm.Filters.Count;
    var choice = InPopup<ComboBoxItem>(i => i.DataContext is OverrideOption o && o != comboItem?.Override);
    var chosen = choice?.DataContext as OverrideOption;
    if (choice is not null) ClickOn(choice);
    Pump(ms: 400);
    Check(combo is not null && opened && chipsAfterOpen == chipsBefore && chosen is not null
          && comboItem?.Override == chosen && vm.Filters.Count == chipsBefore,
        $"Bots: the Override drop-down opens and sets the override, and the row doesn't filter too ({Chips()})");
    if (comboItem is not null) comboItem.Override = comboItem.Options[0];   // back to Auto
    Pump(ms: 600);
    Check(NetLogEyes.Core.Filtering.FlagFile.Read(NetLogEyes.Core.AppPaths.FlagFile).Count == 0 && vm.Flags.IsEmpty,
        "Auto takes the flag out of the file again, even before the list is read again");
    FlagChecks();
    vm.ClearAllFilters();
    vm.Group = VisitorGroup.People;
    Pump(vm.RefreshNowAsync(), 300);
    CloseMenus();

    // Resizing a raw log column: drag the heading's right edge; the cells
    // follow and the width is saved. A double-click on the edge fits the
    // text; Back to the default columns resets it.
    Page(() => vm.ShowRawLogCommand.Execute(null));
    Pump(ms: 400);
    // The lines first: the fit measures them (Peggy, CHECK 6).
    WaitFor(() => win.GetVisualDescendants().OfType<TextBlock>().Any(t => t.DataContext is RawCellVM c && c.Column.Column == RawColumn.Page));
    var pageCol = vm.RawLog.Columns.First(c => c.Column == RawColumn.Page);
    var grip = win.GetVisualDescendants().OfType<Avalonia.Controls.Primitives.Thumb>().FirstOrDefault(t => t.DataContext == pageCol);
    double w0 = pageCol.Width;
    if (grip is not null)
    {
        var p = grip.TranslatePoint(new Point(grip.Bounds.Width / 2, grip.Bounds.Height / 2), win)!.Value;
        win.MouseMove(p);
        win.MouseDown(p, MouseButton.Left);
        for (int dx = 10; dx <= 80; dx += 10) { win.MouseMove(p + new Vector(dx, 0)); Pump(ms: 30); }
        win.MouseUp(p + new Vector(80, 0), MouseButton.Left);
        WaitFor(() => Math.Abs(pageCol.Width - (w0 + 80)) < 2 && settings.RawColumns?.Contains($"Page@{pageCol.Width:0}") == true, 3000);
        Pump(ms: 100);
    }
    var pageCell = win.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => t.DataContext is RawCellVM c && c.Column == pageCol);
    {
        bool widened = Math.Abs(pageCol.Width - (w0 + 80)) < 2, cells = pageCell is not null && Math.Abs(pageCell.Bounds.Width - pageCol.Width) < 1,
             saved = settings.RawColumns?.Contains($"Page@{pageCol.Width:0}") == true, cursor = grip?.Cursor is not null;
        Check(grip is not null && widened && cells && saved && cursor,
            $"dragging the Page heading's edge 80 px widens the column and its cells ({w0} -> {pageCol.Width}; widened {widened}, cells {cells}, saved {saved}, cursor {cursor}): {string.Join(",", settings.RawColumns ?? new())}");
    }
    Shot("41-raw-log-resized-column");
    double dragged = pageCol.Width;
    // Both clicks back to back. A double-click is timed on the real clock,
    // so a stall between them on a busy machine reads as two clicks: once
    // more if so (Peggy, CHECK 6).
    for (int attempt = 0; attempt < 3 && grip is not null && Math.Abs(pageCol.Width - dragged) < 0.5; attempt++)
    {
        if (attempt > 0) Console.WriteLine("  note: the edge double-click read as two clicks; once more");
        var p = grip.TranslatePoint(new Point(grip.Bounds.Width / 2, grip.Bounds.Height / 2), win)!.Value;
        win.MouseDown(p, MouseButton.Left); win.MouseUp(p, MouseButton.Left);
        win.MouseDown(p, MouseButton.Left); win.MouseUp(p, MouseButton.Left);
        WaitFor(() => Math.Abs(pageCol.Width - dragged) >= 0.5, 2000);
    }
    double fitted = pageCol.Width;
    // What the fit itself works out for these lines: running it again changes nothing.
    win.GetVisualDescendants().OfType<RawLogView>().FirstOrDefault(v => v.IsEffectivelyVisible)?.AutoFit(pageCol);
    Pump(ms: 100);
    double measured = pageCol.Width;
    Check(Math.Abs(fitted - measured) < 1 && fitted >= RawColumnVM.MinWidth && Math.Abs(fitted - dragged) >= 0.5,
        $"a double-click on the edge fits the column to its text ({dragged} -> {fitted}; the fit measures {measured})");
    var columnsButton = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.Content as string == "Columns...");
    if (columnsButton is not null) ClickOn(columnsButton);
    var reset = InPopup<Button>(b => b.Content as string == "Back to the default columns");
    if (reset is not null) ClickOn(reset);
    RawColumnVM PageAgain() => vm.RawLog.Columns.First(c => c.Column == RawColumn.Page);
    WaitFor(() => !PageAgain().HasCustomWidth && Math.Abs(PageAgain().Width - w0) < 1 && settings.RawColumns?.Any(k => k.Contains('@')) != true, 3000);
    {
        var pageAgain = PageAgain();
        bool custom = pageAgain.HasCustomWidth, width = Math.Abs(pageAgain.Width - w0) < 1, saved = settings.RawColumns?.Any(k => k.Contains('@')) == true;
        Check(reset is not null && !custom && width && !saved,
            $"Back to the default columns resets the widths too (menu item {reset is not null}, still custom {custom}, width {pageAgain.Width} vs {w0}, a width still saved {saved})");
    }
    CloseMenus();
    PagesChecks();
    ControlsSweep();
}

// Every screen: a real click on each drop-down, tick box, switch and text
// box does only its own job. It never also filters (a row's click), clears
// the filters (a click on empty space) or toggles twice (David found the
// Bots Override drop-down filtering its row, 2026-12-10). Buttons are left
// out: they run actions, and Button marks its press handled anyway.
void ControlsSweep()
{
    var pages = new (string Name, Action Show)[]
    {
        ("Overview", () => vm.ShowOverviewCommand.Execute(null)), ("Audience", () => vm.ShowAudienceCommand.Execute(null)),
        ("Pages", () => vm.ShowPagesCommand.Execute(null)), ("Errors", () => vm.ShowErrorsCommand.Execute(null)),
        ("Bots", () => vm.ShowBotsCommand.Execute(null)), ("IP Addresses", () => vm.ShowIpAddressesCommand.Execute(null)),
        ("Raw log", () => vm.ShowRawLogCommand.Execute(null)),
        ("Filters", () => vm.ShowFiltersCommand.Execute(null)), ("Log sources", () => vm.ShowSourcesCommand.Execute(null)),
        ("Settings", () => vm.ShowSettingsCommand.Execute(null)),
    };
    int tried = 0, skipped = 0;
    var problems = new List<string>();
    foreach (var (name, show) in pages)
    {
        CloseMenus();
        vm.ClearAllFilters();
        vm.AddFilter(NetLogEyes.Core.Filtering.FilterField.Page, "/sweep-check/", NetLogEyes.Core.Filtering.FilterAction.Hide);
        Page(show);
        Pump(vm.RefreshNowAsync(), 400);
        var controls = win.GetVisualDescendants().OfType<Control>()
            .Where(c => c is ComboBox or CheckBox or ToggleSwitch or TextBox && c.IsEffectivelyVisible && c.IsEffectivelyEnabled)
            .ToList();
        foreach (var c in controls)
        {
            if (!c.IsEffectivelyVisible || TopLevel.GetTopLevel(c) != win) continue;
            c.BringIntoView();
            Pump(ms: 120);
            var mid = c.TranslatePoint(new Point(c.Bounds.Width / 2, c.Bounds.Height / 2), win);
            if (mid is not { } p || c.Bounds.Width < 2 || win.InputHitTest(p) is not Visual hit
                || !(hit == c || c.IsVisualAncestorOf(hit))) { skipped++; continue; }
            string what = $"{name}: {c.GetType().Name} {DescribeControl(c)}";
            string before = Chips();
            bool undoBefore = vm.CanUndo;
            tried++;
            switch (c)
            {
                case ComboBox box:
                    var picked = box.SelectedItem;
                    ClickOn(box);
                    Pump(ms: 150);
                    bool opened = box.IsDropDownOpen;
                    Press(Key.Escape);
                    Pump(ms: 150);
                    if (box.IsDropDownOpen) { box.IsDropDownOpen = false; Pump(ms: 100); }
                    if (!opened) problems.Add(what + ": didn't open");
                    if (!Equals(box.SelectedItem, picked)) problems.Add(what + ": choice changed without picking");
                    break;
                case Avalonia.Controls.Primitives.ToggleButton tick:   // CheckBox, ToggleSwitch
                    var was = tick.IsChecked;
                    var tickChip = tick.DataContext as FilterChip;   // read before: a redrawn box loses it
                    ClickOn(tick);
                    Pump(vm.RefreshNowAsync(), 150);
                    if (tick.IsChecked == was) problems.Add(what + ": one click didn't change it (toggled twice?)");
                    bool chipTick = tickChip is not null;
                    string mid1 = Chips();
                    if (!chipTick && mid1 != before) problems.Add($"{what}: filters changed: {before} -> {mid1}");
                    if (chipTick)
                    {
                        // A filter's own on/off box: that filter, and nothing else, turns on or off.
                        if (mid1 == before || mid1.Replace("off:", "") != before.Replace("off:", ""))
                            problems.Add($"{what}: expected just that filter on/off: {before} -> {mid1}");
                        var f0 = tickChip!.Filter;
                        foreach (var chip in vm.Filters.Where(x => x.Filter.ToString() == f0.ToString())) chip.Enabled = was == true;
                        Pump(vm.RefreshNowAsync(), 150);
                        break;
                    }
                    if (TopLevel.GetTopLevel(tick) != win)
                    {
                        // Its row was redrawn by the change: put it back through its binding.
                        Console.WriteLine("  sweep note: " + what + " was redrawn by its own click; clicking its new copy");
                        var again = win.GetVisualDescendants().OfType<Avalonia.Controls.Primitives.ToggleButton>()
                            .FirstOrDefault(t => t.GetType() == tick.GetType() && Equals(t.DataContext, tick.DataContext) && t.IsEffectivelyVisible);
                        if (again is not null && again.IsChecked != was) ClickOn(again);
                        Pump(vm.RefreshNowAsync(), 150);
                        if (again is null || again.IsChecked != was) problems.Add(what + ": redrawn by its click and couldn't be put back");
                        break;
                    }
                    ClickOn(tick);   // back as it was
                    Pump(vm.RefreshNowAsync(), 150);
                    if (tick.IsChecked != was) problems.Add(what + ": second click didn't put it back");
                    break;
                case TextBox text:
                    ClickOn(text);
                    Pump(ms: 100);
                    if (!text.IsFocused) problems.Add(what + ": a click didn't focus it");
                    break;
            }
            CloseMenus();
            string after = Chips();
            if (after != before) problems.Add($"{what}: filters changed: {before} -> {after}");
            if (vm.CanUndo && !undoBefore) problems.Add(what + ": the click cleared the filters (empty space)");
            if (after != before || vm.CanUndo != undoBefore)
            {
                // Put things back so one fault doesn't cascade.
                vm.ClearAllFilters();
                vm.AddFilter(NetLogEyes.Core.Filtering.FilterField.Page, "/sweep-check/", NetLogEyes.Core.Filtering.FilterAction.Hide);
                Pump(vm.RefreshNowAsync(), 200);
            }
        }
    }
    foreach (var p in problems) Console.WriteLine("  sweep: " + p);
    Check(problems.Count == 0 && tried >= 15,
        $"every drop-down, tick box, switch and text box on every screen does only its own job ({tried} clicked, {skipped} not on screen, {problems.Count} problem(s))");
    vm.ClearAllFilters();
    vm.Group = VisitorGroup.People;
    Pump(vm.RefreshNowAsync(), 300);
}

string DescribeControl(Control c) =>
    c.Name ?? (ToolTip.GetTip(c) as string)?.Split('.')[0]
    ?? (c as ContentControl)?.Content?.ToString()
    ?? (c as TextBox)?.Watermark
    ?? c.DataContext?.GetType().Name ?? "";

// Pages & referrers: the panels fill, a click on a page shows it close up,
// a right-click goes to its lines, and the PDF offers the screen's lists.
void PagesChecks()
{
    vm.ClearAllFilters();
    Pump(vm.RefreshNowAsync(), 300);
    var pagesNav = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.Content as string == "Pages & referrers");
    if (pagesNav is not null) ClickOn(pagesNav);
    Pump(vm.RefreshNowAsync(), 500);
    var pg = vm.Pages;
    Check(vm.IsPages && pg.TopPages.Rows.Count > 0 && pg.ExitPages.Rows.Count > 0 && pg.LandingPages.Rows.Count > 0
          && pg.ReferringSites.Rows.Count > 0 && pg.ReferrerUrls.Rows.Count > 0 && !pg.HasDetail,
        $"Pages & referrers fills its panels (pages {pg.TopPages.Rows.Count}, exits {pg.ExitPages.Rows.Count}, sites {pg.ReferringSites.Rows.Count}, referring pages {pg.ReferrerUrls.Rows.Count})");
    Check(pg.SearchTerms.Rows.Count > 0 || pg.SearchTerms.EmptyText.Contains("no longer pass on"),
        $"search terms: {pg.SearchTerms.Rows.Count} (\"{pg.SearchTerms.Rows.FirstOrDefault()?.Name}\") or the friendly note");
    Shot("42-pages-referrers");

    // A real click on a top page: Show only, and the close-up appears.
    var topRow = pg.TopPages.Rows.FirstOrDefault(r => r.Name.StartsWith("/projects")) ?? pg.TopPages.Rows.FirstOrDefault();
    var topBorder = win.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.DataContext == topRow && b.Classes.Contains("row"));
    if (topBorder is not null) ClickOn(topBorder);
    WaitFor(() => pg.HasDetail && !pg.DetailLoading, 5000);
    Pump(ms: 300);
    Check(topRow is not null && pg.DetailPage == topRow.Name && pg.DetailViews != "" && pg.DetailViews != "0"
          && pg.DetailStatuses.Rows.Count > 0 && pg.DetailReferrers.Rows.Count > 0,
        $"a click on a page shows it close up: {pg.DetailPage}, {pg.DetailViews} views, {pg.DetailVisitors} visitors, statuses {string.Join(",", pg.DetailStatuses.Rows.Select(r => r.Name))}");
    Shot("43-pages-close-up");

    // Right-click a referring site, See its lines: the raw log, only that site.
    var site = pg.ReferringSites.Rows.FirstOrDefault();
    var siteBorder = win.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.DataContext == site && b.Classes.Contains("row"));
    if (siteBorder is not null) ClickOn(siteBorder, MouseButton.Right);
    var see = InPopup<MenuItem>(m => m.Header is string h && h.StartsWith("See its lines"));
    if (see is not null) ClickOn(see);
    Pump(vm.RefreshNowAsync(), 300);
    Check(see is not null && vm.IsRawLog && vm.Filters.Any(c => c.Filter.Field == FilterField.ReferrerHost && c.Filter.Value == site?.Name),
        $"right-click a referring site, See its lines: the raw log shows only it: {Chips()}");
    CloseMenus();

    // The PDF dialog on this screen ticks its lists, and they export.
    vm.ClearAllFilters();
    Page(() => vm.ShowPagesCommand.Execute(null));
    Pump(vm.RefreshNowAsync(), 300);
    vm.OpenPdfCommand.Execute(null);
    var ticked = vm.Pdf.AllPanels.Where(p => p.Selected).Select(p => p.Title).ToList();
    Check(vm.Pdf.IsOpen && ticked.Contains("Exit pages") && ticked.Contains("Search terms") && ticked.Contains("Top pages")
          && !ticked.Contains("Browsers"),
        $"Export PDF on Pages & referrers ticks its lists: {string.Join(", ", ticked)}");
    var oldSave = vm.PickSavePath;
    var pdfDir = Path.Combine(Path.GetTempPath(), "nle-shots-pages-" + Guid.NewGuid().ToString("N")[..8]);
    Directory.CreateDirectory(pdfDir);
    vm.PickSavePath = (_, _, _) => Task.FromResult<string?>(Path.Combine(pdfDir, "pages.pdf"));
    Pump(vm.Pdf.SaveCommand.ExecuteAsync(null), 300);
    var rep = vm.Pdf.LastReport;
    Check(rep is not null && rep.Panels.Any(p => p.Title.StartsWith("Exit pages") && p.TableRows?.Count > 0),
        $"the Pages & referrers PDF has its panels: {string.Join(", ", rep?.Panels.Select(p => p.Title) ?? Array.Empty<string>())}");
    vm.PickSavePath = oldSave;
    try { Directory.Delete(pdfDir, true); } catch (IOException) { }
    vm.Pdf.IsOpen = false;
    vm.DismissJobCommand.Execute(null);   // the "Saved ..." note, out of the next screenshot
    ErrorsChecks();
}

// The user's flags (7.8): the Whole IP tick, the list, import with a
// conflict, export, and a file that can't be read; then the three-way
// visitor choice in the top bar, by real clicks.
void FlagChecks()
{
    var path = NetLogEyes.Core.AppPaths.FlagFile;
    IReadOnlyList<VisitorFlag> Saved() => FlagFile.Read(path);
    void Settle() { Pump(ms: 500); Pump(vm.RefreshNowAsync(), 400); }
    Page(() => vm.ShowBotsCommand.Execute(null));
    vm.Bots.ListFilter = vm.Bots.ListOptions[1];   // Everyone: the visitor is labelled Person on the way
    Pump(ms: 400);
    var first = vm.Bots.Visitors.First(v => v.IsKnown);
    var (ip, agent) = (first.Row.Ip, first.Row.Agent);
    VisitorItem Now() => vm.Bots.Visitors.First(v => v.Row.Ip == ip && v.Row.Agent == agent);
    first.Override = first.Options.First(o => o.Label == VisitorLabel.LikelyBot);
    Settle();
    Check(Saved().SequenceEqual(new[] { new VisitorFlag(ip, agent, VisitorLabel.LikelyBot) }) && Now().LabelText == "Likely bot (yours)"
          && !Now().WholeIp && vm.Flags.Items.Count == 1, "an override is one flag in the file, and listed: " + vm.Flags.CountText);
    var tick = win.GetVisualDescendants().OfType<CheckBox>().FirstOrDefault(c => c.DataContext == (object)Now() && c.Content as string == "Whole IP");
    if (tick is not null) ClickOn(tick);
    Settle();
    Check(tick is not null && Saved().SequenceEqual(new[] { new VisitorFlag(ip, null, VisitorLabel.LikelyBot) }) && Now().WholeIp
          && Now().LabelText == "Likely bot (yours, IP)", "Whole IP turns it into a flag on the address: " + Now().LabelText);

    // A file with one disagreement and one new flag: nothing changes until Import.
    var incoming = Path.Combine(args[1], "incoming-flags.csv");
    File.WriteAllText(incoming, $"ip,covers,user_agent,label\n{ip},ip,,Person\n198.51.100.240,ip,,Known bot\n");
    var openWas = vm.PickOpenPath;
    var saveWas = vm.PickSavePath;
    vm.PickOpenPath = (_, _) => Task.FromResult<string?>(incoming);
    Pump(vm.Flags.ImportCommand.ExecuteAsync(null), 400);
    Check(vm.Flags.Conflicts.Count == 1 && vm.Flags.Conflicts[0].UseMine && Saved().Count == 1, "an import that disagrees asks first: " + vm.Flags.ConflictsText);
    var panel = win.GetVisualDescendants().OfType<Border>().First(b => b.Name == "FlagsPanel");
    panel.BringIntoView();
    Shot("07b-bots-flags-conflict");
    Pump(vm.Flags.ApplyImportCommand.ExecuteAsync(null), 400);
    Settle();
    Check(Saved().Count == 2 && Saved()[0].Label == VisitorLabel.LikelyBot && !vm.Flags.HasConflicts, "mine is kept, the new one added: " + vm.Flags.Message);
    Pump(vm.Flags.ImportCommand.ExecuteAsync(null), 400);
    vm.Flags.UseAllImportedCommand.Execute(null);
    vm.MaskIps = true;
    Pump(ms: 300);
    Check(vm.Flags.Conflicts.Count == 1 && vm.Flags.Conflicts[0] is { UseImported: true } masked && masked.Ip.EndsWith("x"),
        "masking in the middle of an import keeps the choices made");
    vm.MaskIps = false;
    Pump(ms: 300);
    Pump(vm.Flags.ApplyImportCommand.ExecuteAsync(null), 400);
    Settle();
    Check(Saved()[0].Label == VisitorLabel.Person, "the file's label is used when chosen: " + vm.Flags.Message);

    vm.MaskIps = true;
    Pump(ms: 300);
    Check(vm.Flags.Items.All(i => i.Ip.EndsWith("x")), "the flags list is masked too");
    vm.MaskIps = false;

    var outgoing = Path.Combine(args[1], "outgoing-flags.csv");
    vm.PickSavePath = (_, _, _) => Task.FromResult<string?>(outgoing);
    Pump(vm.Flags.ExportCommand.ExecuteAsync(null), 300);
    Check(File.ReadAllBytes(outgoing).SequenceEqual(File.ReadAllBytes(path)), "export writes the same file: " + vm.Flags.Message);
    panel = win.GetVisualDescendants().OfType<Border>().First(b => b.Name == "FlagsPanel");
    panel.BringIntoView();
    Shot("07c-bots-flags");

    // The file goes missing while the app runs: the other flags aren't lost.
    var two = Saved();
    File.Delete(path);
    Pump(vm.Flags.ExportCommand.ExecuteAsync(null), 300);
    Check(FlagFile.Read(outgoing).SequenceEqual(two), "with the file missing, export still has every flag: " + vm.Flags.Message);
    var third = new VisitorFlag("198.51.100.241", null, VisitorLabel.KnownBot);
    Pump(vm.Flags.ChangeAsync(l => VisitorFlags.Set(l, third)), 400);
    Settle();
    Check(Saved().Count == 3 && two.All(Saved().Contains) && vm.Flags.Items.Count == 3, $"and a change keeps the others: {Saved().Count} flags");
    Pump(vm.Flags.ChangeAsync(l => VisitorFlags.Remove(l, third)), 400);
    Settle();

    // A file broken by hand is reported and left alone.
    File.WriteAllText(path, "ip,covers,user_agent,label\nnot-an-address,ip,,Person\n");
    var before = File.ReadAllText(path);
    Now().Override = Now().Options[0];
    Settle();
    Check(vm.Flags.Problem?.Contains("Line 2") == true && File.ReadAllText(path) == before, "a broken file is reported and not overwritten: " + vm.Flags.Problem);
    Check(win.GetVisualDescendants().OfType<Border>().Any(b => b.Name == "FlagsBanner" && b.IsEffectivelyVisible), "the problem is at the top of the screen too");
    File.Copy(outgoing, path, overwrite: true);
    foreach (var _ in Enumerable.Range(0, 2))
    {
        vm.Flags.Items[0].RemoveCommand.Execute(null);
        Settle();
    }
    Check(Saved().Count == 0 && vm.Flags.IsEmpty && vm.Flags.Problem is null && Now().LabelText == "Known bot", "Remove brings the automatic label back");
    vm.PickOpenPath = openWas;
    vm.PickSavePath = saveWas;

    vm.Bots.ListFilter = vm.Bots.ListOptions[0];
    win.GetVisualDescendants().OfType<BotsView>().First().GetVisualDescendants().OfType<ScrollViewer>().First().Offset = default;

    // All / People only / Bots only, by clicks; the two groups add up.
    Page(() => vm.ShowOverviewCommand.Execute(null));
    long Visits(string button, VisitorGroup expect)
    {
        var radio = win.GetVisualDescendants().OfType<RadioButton>().First(r => r.Content as string == button && r.IsEffectivelyVisible);
        ClickOn(radio);
        Settle();
        Check(vm.Group == expect && radio.IsChecked == true, $"\"{button}\" is chosen by a click");
        return long.Parse(vm.Kpis[0].Value, System.Globalization.NumberStyles.AllowThousands, System.Globalization.CultureInfo.CurrentCulture);
    }
    long all = Visits("All", VisitorGroup.All), bots = Visits("Bots only", VisitorGroup.Bots);
    Shot("02b-overview-bots-only");
    long people = Visits("People only", VisitorGroup.People);
    Check(all > 0 && people > 0 && bots > 0 && all == people + bots, $"people and bots add up to all visits: {people:N0} + {bots:N0} = {all:N0}");
    Visits("Bots only", VisitorGroup.Bots);
    Page(() => vm.ShowRawLogCommand.Execute(null));
    Check(vm.RawLog.HiddenText?.EndsWith("hidden by Bots only") == true && vm.RawLog.Rows.All(r => r.Row.Label != VisitorLabel.Person),
        "the raw log says how many lines Bots only hides: " + vm.RawLog.HiddenText);
    vm.Group = VisitorGroup.People;
    Page(() => vm.ShowBotsCommand.Execute(null));
}

// Errors: status codes, errors per day, broken links, server errors and
// missing pages fill; a click on a status filters; See its lines works;
// the PDF offers the screen's panels.
void ErrorsChecks()
{
    vm.ClearAllFilters();
    var errorsNav = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.Content as string == "Errors" && b.Classes.Contains("nav"));
    if (errorsNav is not null) ClickOn(errorsNav);
    Pump(vm.RefreshNowAsync(), 500);
    var er = vm.Errors;
    Check(vm.IsErrors && er.Statuses.Items.Count > 1 && er.Days is { Count: > 20 } && er.Days.Sum(d => d.People + d.Bots) > 0
          && er.BrokenLinks.Items.Count > 0 && er.ServerErrors.Items.Count > 0 && er.NotFound.Items.Count > 0,
        $"Errors fills its panels: statuses {er.Statuses.Items.Count}, days {er.Days?.Count}, broken links {er.BrokenLinks.Items.Count}, server errors {er.ServerErrors.Items.Count}, missing {er.NotFound.Items.Count} ({er.DaysNote})");
    Check(er.ServerErrors.Items.OfType<ServerErrorItem>().Any(s => s.Page.StartsWith("/projects")),
        "server errors include the generator's /projects/ 5xx");
    Shot("44-errors");

    // A real click on 404 in the status list: only 404s.
    var s404 = er.Statuses.Items.OfType<StatusItem>().FirstOrDefault(s => s.Status == "404");
    var s404Border = win.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.DataContext == (object?)s404 && b.Classes.Contains("row"));
    if (s404Border is not null) ClickOn(s404Border);
    Pump(vm.RefreshNowAsync(), 300);
    Check(s404 is not null && vm.Filters.Any(c => c.Filter.Field == FilterField.Status && c.Filter.Value == "404" && c.Filter.Action == FilterAction.ShowOnly)
          && er.Statuses.Items.OfType<StatusItem>().Single(s => s.Filter.IsSelected).Status == "404" && er.ServerErrors.Items.Count == 0,
        $"a click on 404 shows only 404s: {Chips()}");
    vm.ClearAllFilters();
    Pump(vm.RefreshNowAsync(), 300);

    // Broken links leave out one-off 404s; the toggle brings them back, marked.
    int plainLinks = er.BrokenLinks.Items.Count;
    bool noneFlaky = er.BrokenLinks.Items.OfType<BrokenLinkItem>().All(b => !b.Flaky);
    var oneOff = win.GetVisualDescendants().OfType<CheckBox>().FirstOrDefault(c => c.Content as string == "Show one-off 404s");
    if (oneOff is not null) ClickOn(oneOff);
    Pump(vm.RefreshNowAsync(), 400);
    var flakyRows = er.BrokenLinks.Items.OfType<BrokenLinkItem>().Count(b => b.Flaky);
    Check(noneFlaky && oneOff is not null && er.ShowOneOff && flakyRows > 0 && er.BrokenLinks.Items.Count > plainLinks,
        $"broken links: {plainLinks} that never worked; Show one-off 404s adds {flakyRows} marked one-off");
    Shot("46-errors-one-off");
    if (oneOff is not null) ClickOn(oneOff);
    Pump(vm.RefreshNowAsync(), 300);

    // The recheck banner's longest step fits (wraps, nothing cut off).
    vm.RecheckText = "Updating bot detection for existing data (a-rather-long-site-name.example.org)... Rebuilding the request indexes: 2 of 3";
    Pump(ms: 300);
    var bannerText = win.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => t.Name == "RecheckBannerText");
    var bannerRight = bannerText?.TranslatePoint(new Point(bannerText.Bounds.Width, 0), win)?.X ?? 9999;
    Check(bannerText is not null && bannerRight <= win.Bounds.Width && bannerText.Bounds.Height > 0,
        $"the recheck banner fits its longest step (right edge {bannerRight:0} of {win.Bounds.Width:0})");
    Shot("47-recheck-banner");
    vm.RecheckText = null;
    // A recheck warning: the banner offers Recheck now, which runs it again.
    vm.RecheckWarning = "Not enough free disk space to rebuild the request table; run Recheck again when there is.";
    Pump(ms: 300);
    var recheckNow = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.IsEffectivelyVisible && b.Content as string == "Recheck now");
    if (recheckNow is not null) ClickOn(recheckNow);
    WaitFor(() => !vm.Busy, 60000);
    Pump(ms: 300);
    Check(recheckNow is not null && vm.RecheckWarning is null && vm.ImportText.StartsWith("Bot detection updated"),
        "the warning's Recheck now runs the recheck again: " + vm.ImportText);
    Pump(vm.RefreshNowAsync(), 300);

    // Right-click a broken link, See its lines.
    var link = er.BrokenLinks.Items.OfType<BrokenLinkItem>().FirstOrDefault();
    var linkBorder = win.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.DataContext == (object?)link && b.Classes.Contains("row"));
    if (linkBorder is not null) ClickOn(linkBorder, MouseButton.Right);
    var see = InPopup<MenuItem>(m => m.Header is string h && h.StartsWith("See its lines"));
    if (see is not null) ClickOn(see);
    Pump(vm.RefreshNowAsync(), 300);
    Check(see is not null && vm.IsRawLog && vm.RawLog.Rows.Count > 0 && vm.RawLog.Rows.All(r => r.Row.Status == 404),
        $"right-click a broken link, See its lines: the raw log shows its 404s: {Chips()}");
    CloseMenus();

    // The PDF on this screen.
    vm.ClearAllFilters();
    Page(() => vm.ShowErrorsCommand.Execute(null));
    Pump(vm.RefreshNowAsync(), 300);
    vm.OpenPdfCommand.Execute(null);
    var ticked = vm.Pdf.AllPanels.Where(p => p.Selected).Select(p => p.Title).ToList();
    var oldSave = vm.PickSavePath;
    var pdfDir = Path.Combine(Path.GetTempPath(), "nle-shots-errors-" + Guid.NewGuid().ToString("N")[..8]);
    Directory.CreateDirectory(pdfDir);
    vm.PickSavePath = (_, _, _) => Task.FromResult<string?>(Path.Combine(pdfDir, "errors.pdf"));
    Pump(vm.Pdf.SaveCommand.ExecuteAsync(null), 300);
    var rep = vm.Pdf.LastReport;
    Check(ticked.Count == 5 && ticked.Contains("Errors per day") && rep is not null && rep.Panels.Count == 5
          && rep.Panels.Any(p => p.Title.StartsWith("Broken links") && p.TableRows?.Count > 0),
        $"Export PDF on Errors: ticked {string.Join(", ", ticked)}; report {string.Join(", ", rep?.Panels.Select(p => p.Title) ?? Array.Empty<string>())}");
    vm.PickSavePath = oldSave;
    try { Directory.Delete(pdfDir, true); } catch (IOException) { }
    vm.Pdf.IsOpen = false;
    vm.DismissJobCommand.Execute(null);   // the "Saved ..." note, out of the next screenshot
    ProfilesChecks();
}

// Filter profiles with real clicks: the picker in the filter bar, Manage
// profiles..., and the Filters screen's buttons and menus.
void ProfilesChecks()
{
    vm.ClearAllFilters();
    var work = vm.ProfileNames.Contains("Work") ? "Work" : vm.CreateProfile("Work");
    Page(() => vm.ShowOverviewCommand.Execute(null));
    Pump(ms: 300);
    var picker = win.GetVisualDescendants().OfType<ComboBox>().FirstOrDefault(c => c.Name == "ProfilePicker");
    if (picker is not null) ClickOn(picker);
    WaitFor(() => InPopup<ComboBoxItem>(i => i.DataContext is ProfileChoice { Name: "Work" }) is not null);
    var workItem = InPopup<ComboBoxItem>(i => i.DataContext is ProfileChoice { Name: "Work" });
    if (workItem is not null) ClickOn(workItem);
    Pump(vm.RefreshNowAsync(), 300);
    Check(picker is not null && workItem is not null && vm.ActiveProfile == "Work" && (picker.SelectedItem as ProfileChoice)?.Name == "Work",
        $"the profile picker switches with two clicks: active {vm.ActiveProfile}");
    CloseMenus();

    if (picker is not null) ClickOn(picker);
    WaitFor(() => InPopup<ComboBoxItem>(i => i.DataContext is ProfileChoice { IsManage: true }) is not null);
    var manage = InPopup<ComboBoxItem>(i => i.DataContext is ProfileChoice { IsManage: true });
    if (manage is not null) ClickOn(manage);
    Pump(ms: 400);
    Check(manage is not null && vm.IsFilters && vm.ActiveProfile == "Work" && (picker?.SelectedItem as ProfileChoice)?.Name == "Work"
          && vm.FiltersScreen.SelectedProfile == "Work",
        $"Manage profiles... opens the Filters screen; the picker still shows the active profile: manage {manage is not null}, page {vm.Page}, active {vm.ActiveProfile}, picker {(picker?.SelectedItem as ProfileChoice)?.Text}, selected {vm.FiltersScreen.SelectedProfile}");
    CloseMenus();

    // A session filter, saved to All profiles with its button.
    vm.AddFilter(FilterField.Page, "/contact/", FilterAction.Hide);
    Pump(ms: 300);
    var contact = vm.Filters.First(c => c.Filter.Value == "/contact/");
    var saveAll = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.DataContext == contact && b.Content as string == "Save to All profiles");
    if (saveAll is not null) ClickOn(saveAll);
    Pump(ms: 300);
    var contactSaved = vm.Filters.FirstOrDefault(c => c.Filter.Value == "/contact/");
    Check(saveAll is not null && contactSaved?.InAllProfiles == true && contactSaved.Filter.Lifetime == FilterLifetime.AlwaysOn
          && File.ReadAllText(vm.ProfileStore.AllProfilesPath).Contains("/contact/") && vm.FiltersScreen.AllFilters.Contains(contactSaved),
        "Save to All profiles on a session row saves it there as Always On");
    Shot("45-filters-screen");

    // Its ... menu: Move to profile "Work".
    var more = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.DataContext == contactSaved && b.Content as string == "···");
    if (more is not null) ClickOn(more);
    WaitFor(() => InPopup<MenuItem>(m => m.Header as string == "Move to profile \"Work\"") is not null);
    var move = InPopup<MenuItem>(m => m.Header as string == "Move to profile \"Work\"");
    if (move is not null) ClickOn(move);
    Pump(ms: 300);
    var moved = vm.Filters.FirstOrDefault(c => c.Filter.Value == "/contact/");
    Check(move is not null && moved?.InProfile == true && !File.ReadAllText(vm.ProfileStore.AllProfilesPath).Contains("/contact/")
          && File.ReadAllText(vm.ProfileStore.List().First(p => p.Name == "Work").Path).Contains("/contact/"),
        "the ... menu moves a filter from All profiles to the active profile");
    CloseMenus();

    // Delete it from its menu, confirmed with the dialog's button.
    var more2 = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.DataContext == moved && b.Content as string == "···");
    if (more2 is not null) ClickOn(more2);
    WaitFor(() => InPopup<MenuItem>(m => m.Header as string == "Delete...") is not null);
    var del = InPopup<MenuItem>(m => m.Header as string == "Delete...");
    if (del is not null) ClickOn(del);
    Pump(ms: 300);
    var yes = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.IsEffectivelyVisible && b.Content as string == "Delete");
    if (yes is not null) ClickOn(yes);
    Pump(ms: 300);
    Check(del is not null && yes is not null && !vm.Filters.Any(c => c.Filter.Value == "/contact/"),
        "Delete... asks, and the dialog's Delete removes the saved filter");
    CloseMenus();

    // Pick Default in the list, then Make active.
    var defaultItem = win.GetVisualDescendants().OfType<ListBoxItem>().FirstOrDefault(i => i.DataContext as string == "Default");
    if (defaultItem is not null) ClickOn(defaultItem);
    var makeActive = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.IsEffectivelyVisible && b.Content as string == "Make active");
    if (makeActive is not null) ClickOn(makeActive);
    Pump(ms: 300);
    Check(defaultItem is not null && makeActive is not null && vm.ActiveProfile == "Default",
        "click a profile in the list, then Make active");
    vm.DeleteProfile(work);
    CloseMenus();

    // A session filter survives a profile that has the same one saved
    // (9.5; Peggy, CHECK 4): set aside while that profile is active, back after.
    vm.ClearAllFilters();
    vm.AddFilter(FilterField.Page, "/session-hide-example/", FilterAction.Hide);
    var coverName = vm.CreateProfile("Covers it");
    FilterFile.Save(vm.ProfileStore.List().First(p => p.Name == coverName).Path, new[]
    {
        new FilterDefinition { Field = FilterField.Page, Value = "/session-hide-example/", Action = FilterAction.Hide, Lifetime = FilterLifetime.AlwaysOn },
    });
    int Hides() => vm.Filters.Count(c => c.Filter.Value == "/session-hide-example/");
    vm.SwitchProfile(coverName);
    Pump(ms: 200);
    bool coveredOnce = Hides() == 1 && vm.Filters.Any(c => c.Filter.Value == "/session-hide-example/" && !c.IsSession);
    vm.SwitchProfile("Default");
    Pump(ms: 200);
    Check(coveredOnce && Hides() == 1 && vm.Filters.Any(c => c.Filter.Value == "/session-hide-example/" && c.IsSession),
        $"a session Hide survives switching to a profile with the same filter saved and back: {Chips()}");
    // Deleting the saved one that covers it brings it straight back (Peggy's round 4).
    vm.SwitchProfile(coverName);
    Pump(ms: 200);
    if (vm.Filters.FirstOrDefault(c => c.Filter.Value == "/session-hide-example/" && !c.IsSession) is { } covering)
    {
        vm.RemoveFilter(covering);
        if (vm.Confirm is not null) vm.ConfirmYesCommand.Execute(null);
        Pump(ms: 200);
    }
    Check(Hides() == 1 && vm.Filters.Any(c => c.Filter.Value == "/session-hide-example/" && c.IsSession),
        $"deleting the saved filter that covered a session one brings that back at once: {Chips()}");
    // Clear all forgets set-aside ones too: nothing comes back on the next switch.
    FilterFile.Save(vm.ProfileStore.List().First(p => p.Name == coverName).Path, new[]
    {
        new FilterDefinition { Field = FilterField.Page, Value = "/session-hide-example/", Action = FilterAction.Hide, Lifetime = FilterLifetime.AlwaysOn },
    });
    vm.SwitchProfile("Default");
    vm.SwitchProfile(coverName);   // sets the session one aside again
    Pump(ms: 200);
    vm.ClearAllFilters();
    vm.SwitchProfile("Default");
    Pump(ms: 200);
    Check(Hides() == 0, $"Clear all forgets set-aside session filters too: {Chips()}");
    vm.DeleteProfile(coverName);
    vm.ClearAllFilters();
    IpChecks();
}

// IP Addresses (REQUIREMENTS 14) with real clicks. Core's calls are stubs
// until Dale's land: first the screen must say "not available yet", then a
// stand-in (FakeIpBackend) drives it so every button can be clicked.
void IpChecks()
{
    vm.ClearAllFilters();
    vm.MaskIps = false;
    var ips = vm.IpAddresses;
    var listFile = ips.ListPath;
    if (File.Exists(listFile)) File.Delete(listFile);
    Control? Named(string name) => win.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == name && c.IsEffectivelyVisible);
    Button? ButtonText(string text) => win.GetVisualDescendants().OfType<Button>()
        .FirstOrDefault(b => b.IsEffectivelyVisible && b.Content as string == text);
    void RefreshIps() { Pump(vm.RefreshNowAsync(), 300); Pump(ms: 600); }

    // A list file of three entries, then the sidebar.
    var info = vm.CaptureInfoAsync() is { } capture ? capture.GetAwaiter().GetResult() : null;
    Pump(ms: 100);
    var person = info is null ? null : data.RunAsync(d => d.RawLog.DistinctValues(new QueryScope
    {
        SiteId = info.Scope.SiteId, FromUtc = info.Scope.FromUtc, ToUtc = info.Scope.ToUtc, Group = VisitorGroup.People,
        Filters = new[] { new FilterDefinition { Field = FilterField.Ip, Value = "192.0.2.0/24", Action = FilterAction.ShowOnly } },
    }, RawColumn.Ip).OrderByDescending(v => v.Count).FirstOrDefault()?.Value).GetAwaiter().GetResult();
    Check(person is not null, "a person's address in the generated data: " + person);
    person ??= "192.0.2.10";
    // The busiest other address outside the scanner range, bots included.
    var busy = info is null ? null : data.RunAsync(d => d.RawLog.DistinctValues(new QueryScope
    {
        SiteId = info.Scope.SiteId, FromUtc = info.Scope.FromUtc, ToUtc = info.Scope.ToUtc,
    }, RawColumn.Ip).OrderByDescending(v => v.Count).Select(v => v.Value)
        .FirstOrDefault(ip => ip != person && !ip.StartsWith("203.0.113."))).GetAwaiter().GetResult();
    busy ??= "198.51.100.4";
    vm.DismissJobCommand.Execute(null);
    IpList.Save(listFile, new[]
    {
        // A group that holds an address: masked like names and notes.
        new IpEntry(busy) { Name = "Busy neighbour", Group = "203.0.113.0/24 scanners", AddedUtc = DateTime.UtcNow },
        new IpEntry("203.0.113.0/24") { Name = "Scanner range", Group = "Watch", Notes = "Probes for admin pages", AddedUtc = DateTime.UtcNow },
        new IpEntry(person) { Name = "Regular reader", Group = "Watch", AddedUtc = DateTime.UtcNow },
    });
    ips.Reload();
    var nav = ButtonText("IP Addresses");
    if (nav is not null) ClickOn(nav);
    RefreshIps();
    Check(vm.IsIpAddresses && ips.ListError is null && ips.Rows.Count == 3 && ips.Rows.All(r => r.Summary is not null && r.RequestsText.Length > 0),
        $"the list reads the file and fills its columns: {string.Join("; ", ips.Rows.Select(r => $"{r.NameShown} {r.RequestsText} {r.LastSeenText} {r.LabelText}"))}");

    // Sort by requests (busiest first), then again (quietest first).
    if (Named("SortRequests") is Button byRequests) ClickOn(byRequests);
    var down = ips.Rows.Select(r => r.Summary?.Requests ?? 0).ToList();
    Check(ips.SortBy == IpSort.Requests && down.SequenceEqual(down.OrderByDescending(x => x)),
        "a click on Requests sorts busiest first: " + string.Join(",", down));
    if (Named("SortRequests") is Button again) ClickOn(again);
    var up = ips.Rows.Select(r => r.Summary?.Requests ?? 0).ToList();
    Check(!ips.SortDescending && up.SequenceEqual(up.OrderBy(x => x)), "a second click turns it round: " + string.Join(",", up));
    if (Named("SortLastSeen") is Button bySeen) ClickOn(bySeen);
    var seen = ips.Rows.Select(r => r.Summary?.LastSeenUtc ?? DateTime.MinValue).ToList();
    Check(ips.SortBy == IpSort.LastSeen && seen.SequenceEqual(seen.OrderByDescending(x => x)), "Last seen sorts newest first");

    // The group filter.
    if (Named("GroupPicker") is ComboBox groups)
    {
        ClickOn(groups);
        WaitFor(() => InPopup<ComboBoxItem>(i => (i.DataContext as GroupChoice)?.Value == "Watch") is not null);
        if (InPopup<ComboBoxItem>(i => (i.DataContext as GroupChoice)?.Value == "Watch") is { } watch) ClickOn(watch);
    }
    Check(ips.SelectedGroup == "Watch" && ips.Rows.Count == 2 && ips.Rows.All(r => r.Group == "Watch"),
        $"picking the group Watch lists its two entries: {ips.Rows.Count}");
    CloseMenus();
    ips.SelectedGroup = IpAddressesViewModel.AllGroups;
    Pump(ms: 200);

    // Open one: its overview, on its own scope; "last opened" is kept.
    ListBoxItem? Item(string address) => win.GetVisualDescendants().OfType<ListBoxItem>()
        .FirstOrDefault(i => i.DataContext is IpEntryRow r && r.Entry.Address == address);
    if (Item(person) is { } personItem) ClickOn(personItem);
    WaitFor(() => ips.Detail is { } d && d.TopPages.Rows.Count > 0 && d.Kpis.Count > 0 && !d.Statuses.Loading);
    var detail = ips.Detail;
    Check(detail is not null && detail.Entry.Address == person && detail.TopPages.Rows.Count > 0 && detail.Kpis.Count > 0
          && detail.FirstSeen.Length > 0 && settings.IpLastOpened?.ContainsKey(person) == true,
        $"a click on an entry opens its overview ({detail?.Kpis.FirstOrDefault()?.Value} visits, first seen {detail?.FirstSeen}) and remembers when");
    Shot("48-ip-addresses");

    // Apply my filters: a session Show only 404 counts here only when ticked.
    vm.AddFilter(FilterField.Status, "404", FilterAction.ShowOnly);
    RefreshIps();
    WaitFor(() => detail is { Statuses.Loading: false });
    int statusesOff = detail?.Statuses.Rows.Count ?? 0;
    bool otherStatuses = detail?.Statuses.Rows.Any(r => r.Name != "404") == true;
    if (Named("ApplyFilters") is CheckBox apply) ClickOn(apply);
    WaitFor(() => detail is { ApplyFilters: true } && detail.Statuses.Rows.All(r => r.Name == "404"));
    Check(otherStatuses && detail?.ApplyFilters == true && detail.Statuses.Rows.All(r => r.Name == "404"),
        $"my filters are ignored ({statusesOff} status codes) until Apply my filters is ticked ({detail?.Statuses.Rows.Count})");
    if (Named("ApplyFilters") is CheckBox unapply) ClickOn(unapply);
    vm.ClearAllFilters();
    RefreshIps();

    // Its raw lines: only this address's.
    if (Named("LinesTab") is Button linesTab) ClickOn(linesTab);
    WaitFor(() => detail?.RawLog is { Rows.Count: > 0 });
    Check(detail?.ShowLines == true && detail.RawLog is { Rows.Count: > 0 } raw && raw.Rows.All(r => r.Row.Ip == person)
          && Named("EntryRawLog") is not null,
        $"Raw lines shows the entry's lines only: {detail?.RawLog?.PageText}");
    Shot("49-ip-address-lines");
    // Its cells offer the address to the list too (listed already: Open).
    var ipCell = win.GetVisualDescendants().OfType<TextBlock>()
        .FirstOrDefault(t => t.IsEffectivelyVisible && t.DataContext is RawCellVM c && c.Column.Column == RawColumn.Ip);
    if (ipCell is not null) ClickOn(ipCell, MouseButton.Right);
    Pump(ms: 300);
    Check(InPopup<MenuItem>(m => m.Header is string h && h.StartsWith("Open ") && h.EndsWith("in IP Addresses")) is not null,
        "right-click an address cell: Open it in IP Addresses");
    CloseMenus();
    if (Named("OverviewTab") is Button overviewTab) ClickOn(overviewTab);

    // A range: the addresses in it, and Add one as an entry of its own.
    if (Item("203.0.113.0/24") is { } rangeItem) ClickOn(rangeItem);
    WaitFor(() => ips.Detail is { IsRange: true } d2 && d2.MembersText.Contains("addresses seen"));
    Check(ips.Detail?.MembersText.Contains("addresses seen") == true && ips.Detail.Members.Count == 0,
        "a range says how many addresses it saw, and lists them only on request: " + ips.Detail?.MembersText);
    if (Named("ListMembersButton") is Button listThem)
    {
        // Well into view and clear of the job toast: at the window's bottom edge a click can miss.
        vm.DismissJobCommand.Execute(null);
        listThem.BringIntoView(new Rect(0, -60, listThem.Bounds.Width, listThem.Bounds.Height + 180));
        Pump(ms: 300);
        ClickOn(listThem);
    }
    WaitFor(() => ips.Detail is { IsRange: true, Members.Count: > 0 });
    var members = ips.Detail?.Members ?? Array.Empty<IpMemberItem>();
    Check(members.Count > 0 && members.All(m => m.Member.Ip.StartsWith("203.0.113.")),
        $"a range lists the addresses in it: {members.Count}, {ips.Detail?.MembersText}");
    Shot("50-ip-address-range");
    var addMember = win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.IsEffectivelyVisible && b.Classes.Contains("memberadd"));
    var memberIp = (addMember?.DataContext as IpMemberItem)?.Member.Ip;
    // Well into view: at the very bottom edge a click can miss it.
    addMember?.BringIntoView(new Rect(0, 0, addMember.Bounds.Width, addMember.Bounds.Height + 120));
    vm.DismissJobCommand.Execute(null);   // the job toast can sit over a button at the bottom
    Pump(ms: 300);
    if (addMember is not null) ClickOn(addMember);
    Check(ips.Editing && memberIp is not null && ips.DraftAddress == memberIp, "Add on a member starts a new entry with its address: " + memberIp);
    if (Named("DraftName") is TextBox nameBox) nameBox.Text = "One scanner";
    if (Named("SaveEditButton") is Button save1) ClickOn(save1);
    Pump(ms: 300);
    Check(!ips.Editing && ips.Rows.Count == 4 && File.ReadAllText(listFile).Contains(memberIp ?? "?") && File.ReadAllText(listFile).Contains("One scanner")
          && ips.Selected?.Entry.Address == memberIp,
        "Save adds it to the list file and opens it");

    // Add: a bad address and a listed one are refused; nothing is saved.
    var before = File.ReadAllText(listFile);
    if (Named("AddButton") is Button add) ClickOn(add);
    if (Named("DraftAddress") is TextBox addr) addr.Text = "not an address";
    if (Named("SaveEditButton") is Button save2) ClickOn(save2);
    Check(ips.Editing && ips.DraftError is not null && File.ReadAllText(listFile) == before, "a bad address is refused: " + ips.DraftError);
    if (Named("DraftAddress") is TextBox addr2) addr2.Text = person;
    Pump(ms: 200);
    Check(ips.DraftError?.Contains("already") == true, "one already listed is refused: " + ips.DraftError);
    Shot("51-ip-address-add");
    ips.CancelEditCommand.Execute(null);

    // Edit: rename and regroup the member entry.
    if (Item(memberIp ?? "?") is { } memberItem) ClickOn(memberItem);
    if (Named("EditButton") is Button edit) ClickOn(edit);
    if (Named("DraftName") is TextBox name2) name2.Text = "Scanner 1";
    if (Named("SaveEditButton") is Button save3) ClickOn(save3);
    Pump(ms: 300);
    Check(File.ReadAllText(listFile).Contains("Scanner 1") && !File.ReadAllText(listFile).Contains("One scanner")
          && ips.Rows.Any(r => r.NameShown == "Scanner 1"), "Edit renames the entry in the file");

    // Delete asks first; Cancel keeps it, Delete removes it.
    if (Named("DeleteButton") is Button del) ClickOn(del);
    Check(vm.Confirm is not null && ips.Rows.Count == 4, "Delete asks first: " + vm.Confirm?.Text);
    if (ButtonText("Cancel") is Button cancel) ClickOn(cancel);
    Check(vm.Confirm is null && ips.Rows.Count == 4, "Cancel keeps it");
    if (Named("DeleteButton") is Button del2) ClickOn(del2);
    if (ButtonText("Delete") is Button yes) ClickOn(yes);
    Check(vm.Confirm is null && ips.Rows.Count == 3 && !File.ReadAllText(listFile).Contains("Scanner 1") && ips.Detail is null,
        "Delete removes it from the list and the file");

    // Export, then import a file with one new entry and one listed already.
    var exported = Path.Combine(args[1], "ip-export.json");
    var oldSave = vm.PickSavePath;
    var oldOpen = vm.PickOpenPath;
    vm.PickSavePath = (_, _, _) => Task.FromResult<string?>(exported);
    if (Named("ExportButton") is Button export) ClickOn(export);
    Pump(ms: 300);
    Check(File.Exists(exported) && File.ReadAllText(exported) == File.ReadAllText(listFile), "Export copies the list file: " + ips.Message);
    var incoming = Path.Combine(args[1], "ip-import.json");
    IpList.Save(incoming, new[] { new IpEntry(busy) { Name = "Other name" }, new IpEntry("192.0.2.200") { Name = "Imported one" } });
    vm.PickOpenPath = (_, _) => Task.FromResult<string?>(incoming);
    if (Named("ImportButton") is Button import) ClickOn(import);
    Pump(ms: 300);
    Check(ips.Rows.Count == 4 && ips.Message?.Contains("1 new") == true && ips.Message.Contains("1 already") == true
          && ips.Rows.Any(r => r.NameShown == "Busy neighbour") && ips.Message.Contains("backed up")
          && Directory.GetFiles(Path.GetDirectoryName(listFile)!, IpList.FileName + ".*.bak").Length == 1,
        "Import adds the new one, leaves the listed one as it is and backs up first: " + ips.Message);
    // A list with problems: Import says so and changes nothing.
    var good = File.ReadAllText(listFile);
    File.WriteAllText(listFile, "{ not json");
    if (Named("ImportButton") is Button import2) ClickOn(import2);
    Pump(ms: 300);
    Check(ips.Message?.Contains("problems") == true && File.ReadAllText(listFile) == "{ not json",
        "Import into a broken list file refuses with Core's message: " + ips.Message);
    File.WriteAllText(listFile, good);
    vm.PickSavePath = oldSave;
    vm.PickOpenPath = oldOpen;
    File.Delete(exported);
    File.Delete(incoming);
    foreach (var bak in Directory.GetFiles(Path.GetDirectoryName(listFile)!, IpList.FileName + ".*.bak")) File.Delete(bak);

    // New activity since last opened: the marker shows, and opening clears it.
    // It was opened above; a line just after its watermark is imported.
    WaitFor(() => ips.SeenUpTo(person) is { } w && w > IpAddressesViewModel.NeverSeen);
    var personSeen = ips.SeenUpTo(person) ?? DateTime.UtcNow;
    var personLog = GrowLog(new[] { (person, personSeen.AddSeconds(1)) });
    Pump(vm.ImportAllCommand.ExecuteAsync(null), 300);
    File.Delete(personLog);
    vm.IpAddresses.DismissAlertsCommand.Execute(null);
    personSeen = personSeen.AddSeconds(1);
    RefreshIps();
    var personRow = ips.Rows.FirstOrDefault(r => r.Entry.Address == person);
    bool pill = Item(person)?.GetVisualDescendants().OfType<Border>().Any(b => b.Classes.Contains("pill") && b.IsEffectivelyVisible) == true;
    Check(personRow?.IsNew == true && pill && ips.Rows.Count(r => r.IsNew) == 1, "an entry active since it was last opened is marked new");
    ips.Message = null;   // the broken-list import above
    Shot("52-ip-addresses-new");
    if (Item(person) is { } personAgain) ClickOn(personAgain);
    Check(ips.Rows.First(r => r.Entry.Address == person).IsNew == false && settings.IpLastOpened![person] >= personSeen,
        "opening it clears the marker");

    // Compare: tick two, Compare. Ticking must not filter or open anything.
    var chipsBefore = Chips();
    var openBefore = ips.Selected?.Entry.Address;
    foreach (var address in new[] { person, busy })
        if (Item(address)?.GetVisualDescendants().OfType<CheckBox>().FirstOrDefault() is { } tick) ClickOn(tick);
    Check(ips.CanCompare && Named("CompareButton") is Button { IsEnabled: true }, "ticking two entries enables Compare: " + ips.CompareText);
    Check(Chips() == chipsBefore && ips.Selected?.Entry.Address == openBefore,
        $"ticking Compare doesn't filter or open the row: filters [{Chips()}], open {ips.Selected?.Entry.Address}");
    if (Named("CompareButton") is Button compare) ClickOn(compare);
    WaitFor(() => ips.CompareLeft is { Kpis.Count: > 0 } && ips.CompareRight is { Kpis.Count: > 0 });
    Check(ips.Comparing && Named("ComparePane") is not null && ips.CompareLeft?.Kpis.Count > 0 && ips.CompareRight?.Kpis.Count > 0
          && ips.CompareLeft.Entry.Address != ips.CompareRight.Entry.Address,
        "Compare shows the two overviews side by side");
    Shot("53-ip-compare");

    // Masking: no full address on screen, the file keeps them.
    vm.MaskIps = true;
    Pump(ms: 800);
    // The same finder as the mask walk: hidden controls and tooltips too,
    // only the fixed help texts allowed (Peggy's round 4, CHECK 10).
    // The group picker's choices too: open it, so they are on screen.
    var groupTexts = new List<string>();
    if (Named("GroupPicker") is ComboBox picker)
    {
        ClickOn(picker);
        WaitFor(() => InPopup<ComboBoxItem>(i => (i.DataContext as GroupChoice)?.Value.StartsWith("203.") == true) is not null);
        groupTexts = Avalonia.Controls.Primitives.OverlayLayer.GetOverlayLayer(win)?.GetVisualDescendants().OfType<ComboBoxItem>()
            .SelectMany(i => i.GetVisualDescendants().OfType<TextBlock>()).Select(t => t.Text ?? "").ToList() ?? new();
    }
    var leaks = OnScreen(win).OfType<string>().Where(t => t.Length > 0 && !helpText.Contains(t) && fullIp.IsMatch(t)).ToList();
    // The group shows masked in the list row, the header pill and the
    // picker (Peggy, post-push e401254): each is looked for, so a group
    // left out of the scan can't pass by not being there.
    var groupMasked = vm.Display("203.0.113.0/24 scanners");
    var shownTexts = OnScreen(win).OfType<string>().ToList();
    Check(groupMasked != "203.0.113.0/24 scanners" && groupTexts.Contains(groupMasked)
          && shownTexts.Count(t => t == groupMasked) >= 3,
        $"masked: the group \"{groupMasked}\" shows masked in the picker ({groupTexts.Count} choices), the row and the header ({shownTexts.Count(t => t == groupMasked)} places)");
    CloseMenus();
    if (Named("GroupPicker") is ComboBox open) open.IsDropDownOpen = false;
    Pump(ms: 200);
    Check(leaks.Count == 0 && File.ReadAllText(listFile).Contains(person), "masked: no full address on the screen (" + string.Join(" | ", leaks) + "); the file keeps them");
    vm.MaskIps = false;
    if (ButtonText("Close") is Button closeCompare) ClickOn(closeCompare);
    foreach (var r in ips.Rows) r.IsChecked = false;

    // The edit form's address box with Mask on (David, 2026-12-11): masked
    // until clicked into, the real address while it has the focus, masked
    // again after; Save stores the real address.
    vm.MaskIps = true;
    Pump(ms: 300);
    if (Item(person) is { } maskedItem) ClickOn(maskedItem);
    if (Named("EditButton") is Button editMasked) ClickOn(editMasked);
    var addrBox = Named("DraftAddress") as TextBox;
    var personMasked = vm.Display(FilterField.Ip, person);
    Check(ips.Editing && addrBox is not null && addrBox.Text == personMasked && personMasked != person && ips.DraftAddress == person,
        $"masked: Edit shows the address masked ({addrBox?.Text}) and keeps the real one to save");
    if (addrBox is not null)
    {
        ClickOn(addrBox);
        Check(addrBox.IsFocused && addrBox.Text == person && addrBox.CaretIndex == person.Length,
            $"masked: clicked into, the box shows the real address, caret at the end ({addrBox.Text}, {addrBox.CaretIndex})");
        if (Named("DraftName") is TextBox nameMasked) ClickOn(nameMasked);
        Check(!addrBox.IsFocused && addrBox.Text == personMasked && ips.DraftAddress == person,
            $"masked: leaving the box masks it again ({addrBox.Text}); the real address is kept");
        // A key pressed straight after the focus arrives goes into the real address.
        addrBox.Focus();
        win.KeyTextInput("9");
        Pump(ms: 200);
        Check(addrBox.Text == person + "9" && ips.DraftAddress == person + "9",
            $"masked: typing at the focus switch loses nothing ({addrBox.Text})");
        Press(Key.Back);
        Pump(ms: 100);
        Check(ips.DraftAddress == person, "masked: and Backspace takes it off again: " + ips.DraftAddress);
    }
    ips.CancelEditCommand.Execute(null);
    Pump(ms: 200);

    // Add a new address with Mask on: Save writes the real one.
    const string maskedNew = "198.51.100.199";
    if (Named("AddButton") is Button addMasked) ClickOn(addMasked);
    addrBox = Named("DraftAddress") as TextBox;
    if (addrBox is not null)
    {
        ClickOn(addrBox);
        win.KeyTextInput(maskedNew);
        Pump(ms: 200);
    }
    if (Named("DraftName") is TextBox nameNew) { ClickOn(nameNew); win.KeyTextInput("Masked add"); Pump(ms: 150); }
    Check(addrBox?.Text == vm.Display(FilterField.Ip, maskedNew) && ips.DraftAddress == maskedNew,
        $"masked: a typed address shows masked once the box is left ({addrBox?.Text}); the form keeps {ips.DraftAddress}");
    Shot("67-ip-address-edit-masked");
    if (Named("SaveEditButton") is Button saveMasked) ClickOn(saveMasked);
    Pump(ms: 300);
    var savedList = File.ReadAllText(listFile);
    Check(!ips.Editing && savedList.Contains("\"" + maskedNew + "\"") && !savedList.Contains("198.51.100.x")
          && ips.Selected?.Entry.Address == maskedNew,
        "masked: Save stores the real address, never the masked text");
    if (Named("DeleteButton") is Button delMasked) ClickOn(delMasked);
    if (ButtonText("Delete") is Button yesMasked) ClickOn(yesMasked);
    Pump(ms: 200);
    Check(!File.ReadAllText(listFile).Contains(maskedNew), "masked: the added entry is deleted again");
    vm.MaskIps = false;
    Pump(ms: 200);

    // Add to IP Addresses from the Bots screen's right-click menu.
    Page(() => vm.ShowBotsCommand.Execute(null));
    Pump(ms: 300);
    var visitor = win.GetVisualDescendants().OfType<Border>()
        .FirstOrDefault(b => b.DataContext is VisitorItem v && !ips.IsListed(v.Row.Ip) && NetLogEyes.App.Controls.RowClick.GetEnabled(b));
    var visitorIp = (visitor?.DataContext as VisitorItem)?.Row.Ip;
    if (visitor is not null) ClickOn(visitor, MouseButton.Right);
    Pump(ms: 300);
    var addItem = InPopup<MenuItem>(m => m.Header is string h && h.StartsWith("Add ") && h.Contains("to IP Addresses"));
    if (addItem is not null) ClickOn(addItem);
    Pump(ms: 300);
    Check(addItem is not null && vm.IsIpAddresses && ips.Editing && ips.DraftAddress == visitorIp,
        $"right-click a visitor on Bots, Add to IP Addresses: the form opens with {visitorIp}");
    ips.CancelEditCommand.Execute(null);
    CloseMenus();
    File.Delete(listFile);
    ips.Reload();
    QueryChecks();
}

// The raw log's query box (REQUIREMENTS 10.10), typed and clicked like a
// person: an error while typing, suggestions, Enter, the chip, history,
// help; and a bad query saved in a profile is skipped.
void QueryChecks()
{
    Control? Shown(string name) => win.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == name && c.IsEffectivelyVisible);
    void Type(string text) { win.KeyTextInput(text); Pump(ms: 150); }

    // First: Add to IP Addresses from the recent-visitors flyout closes the flyout.
    Page(() => vm.ShowSourcesCommand.Execute(null));
    var recentButton = Shown("RecentButton") as Button;
    if (recentButton is not null) ClickOn(recentButton);
    WaitFor(() => InPopup<Button>(b => b.DataContext is RecentAddressItem) is not null);
    var recent = InPopup<Button>(b => b.DataContext is RecentAddressItem);
    if (recent is not null) ClickOn(recent, MouseButton.Right);
    Pump(ms: 300);
    var addRecent = InPopup<MenuItem>(m => m.Header as string == "Add to IP Addresses...");
    if (addRecent is not null) ClickOn(addRecent);
    Pump(ms: 300);
    Check(addRecent is not null && vm.IsIpAddresses && recentButton?.Flyout?.IsOpen == false && vm.IpAddresses.Editing,
        "recent visitors, right-click, Add to IP Addresses: the page changes and the flyout closes");
    vm.IpAddresses.CancelEditCommand.Execute(null);
    CloseMenus();

    vm.ClearAllFilters();
    vm.Group = VisitorGroup.All;
    Page(() => vm.ShowRawLogCommand.Execute(null));
    vm.DismissJobCommand.Execute(null);
    var q = vm.RawLog.QueryBox;
    var box = Shown("QueryText") as TextBox;
    Check(box is not null, "the raw log has a query box");
    if (box is null) return;
    ClickOn(box);

    // A typo: where and why, while typing; Enter doesn't apply it.
    Type("stats >= 400");
    WaitFor(() => q.HasError, 2000);
    Check(q.HasError && q.Error!.StartsWith("Column 1") && (q.Error + q.Suggestion).Contains("Did you mean status")
          && Shown("QueryUnderline") is not null && Shown("QueryError") is not null && q.ErrorSpan.Trim() == "stats",
        $"a typo is underlined and explained while typing: {q.Error} {q.Suggestion} [{q.ErrorSpan}]");
    Press(Key.Escape);
    Shot("54-query-error");
    int chipsBefore = vm.Filters.Count;
    Press(Key.Enter);
    Check(vm.Filters.Count == chipsBefore && q.HasError && q.Text == "stats >= 400", "Enter on a bad query applies nothing");

    // Start again with suggestions: Tab takes a column, then a value.
    box.Text = "";
    Pump(ms: 100);
    box.CaretIndex = 0;
    Type("sta");
    WaitFor(() => q.SuggestionsOpen);
    Check(q.SuggestionsOpen && q.Suggestions.Any(s => s.Text == "status")
          && InPopup<ListBoxItem>(i => i.DataContext is QuerySuggestion { Text: "status" }) is not null,
        "typing sta suggests status: " + string.Join(",", q.Suggestions.Select(s => s.Text)));
    Press(Key.Tab);
    Check(q.Text == "status " && q.Suggestions.Any(s => s.Text == ">="), $"Tab takes it and operators follow: [{q.Text}] {string.Join(",", q.Suggestions.Select(s => s.Text))}");
    Type(">= 4");
    WaitFor(() => q.Suggestions.Any(s => s.Text == "4xx"));
    Check(q.Suggestions.Any(s => s.Text == "400") && q.Suggestions.Any(s => s.Text == "4xx"),
        "after status >= the column's example values are offered: " + string.Join(",", q.Suggestions.Select(s => s.Text)));
    Shot("55-query-suggestions");
    Press(Key.Down);
    Press(Key.Up);
    Press(Key.Enter);   // after moving through the list, Enter takes the choice
    Check(q.Text == "status >= 400 ", $"Up and Down move in the list and Enter takes it: [{q.Text}]");
    Type("and method = GET");
    Press(Key.Escape);
    Check(!q.SuggestionsOpen, "Esc closes the suggestions");
    Pump(ms: 400);
    Press(Key.Enter);
    Pump(vm.RefreshNowAsync(), 300);
    WaitFor(() => vm.RawLog.Rows.Count > 0);
    var query = vm.Filters.FirstOrDefault(c => c.Filter.Field == FilterField.RawQuery);
    var chipText = win.GetVisualDescendants().OfType<TextBlock>().Any(t => t.IsEffectivelyVisible && t.Text == "Where status >= 400 and method = GET");
    Check(query is { IsSession: true, Filter.Action: FilterAction.ShowOnly } && query.Filter.Value == "status >= 400 and method = GET"
          && chipText && q.Text.Length == 0 && !q.HasError,
        $"Enter applies it: a session chip reading Where ... ({Chips()}), and the box empties");
    Check(vm.RawLog.Rows.Count > 0 && vm.RawLog.Rows.All(r => r.Row.Status >= 400 && r.Row.Method == "GET"),
        $"the raw log shows only matching lines: {vm.RawLog.PageText}");
    Shot("56-query-applied");

    // History: Up recalls it, Down goes back to an empty box; it is saved.
    ClickOn(box);
    Press(Key.Up);
    Check(q.Text == "status >= 400 and method = GET" && settings.RawQueryHistory?.FirstOrDefault() == q.Text, "Up recalls the last query: " + q.Text);
    Press(Key.Down);
    Check(q.Text.Length == 0, "Down goes back to an empty box");

    // A click on a suggestion takes it too.
    Type("pag");
    WaitFor(() => InPopup<ListBoxItem>(i => i.DataContext is QuerySuggestion { Text: "page" }) is not null);
    if (InPopup<ListBoxItem>(i => i.DataContext is QuerySuggestion { Text: "page" }) is { } pageItem) ClickOn(pageItem);
    Check(q.Text == "page ", $"a click on a suggestion takes it: [{q.Text}]");
    box.Text = "";
    Press(Key.Escape);

    // Help.
    if (Shown("QueryHelp") is Button help) ClickOn(help);
    WaitFor(() => InPopup<TextBlock>(t => t.Text == "server ip") is not null);
    Check(InPopup<TextBlock>(t => t.Text == "server ip") is not null && InPopup<TextBlock>(t => t.Text?.Contains("status = 4xx") == true) is not null,
        "? shows the grammar and every column with examples");
    Shot("57-query-help");
    CloseMenus();
    vm.ClearAllFilters();

    // A bad query saved in a profile is skipped; a good one loads.
    var qName = vm.CreateProfile("Queries");
    var qFile = vm.ProfileStore.List().First(p => p.Name == qName).Path;
    FilterFile.Save(qFile, new[]
    {
        new FilterDefinition { Field = FilterField.RawQuery, Value = "status = 404", Action = FilterAction.ShowOnly, Lifetime = FilterLifetime.OnDemand },
        new FilterDefinition { Field = FilterField.RawQuery, Value = "statsu = 404", Action = FilterAction.ShowOnly, Lifetime = FilterLifetime.OnDemand },
    });
    vm.SwitchProfile(qName);
    Pump(ms: 300);
    Check(vm.Filters.Any(c => c.Filter.Value == "status = 404") && !vm.Filters.Any(c => c.Filter.Value == "statsu = 404")
          && vm.ProfileError?.Contains("query that can't be used") == true,
        "a bad saved query is skipped and named; the good one loads: " + vm.ProfileError);
    vm.SwitchProfile("Default");
    vm.DeleteProfile(qName);
    vm.Group = VisitorGroup.People;
    Pump(vm.RefreshNowAsync(), 300);
    TrapChecks();
}

// Trap paths on Log sources (REQUIREMENTS 7.7), typed like a person: a bad
// line is named by number and Save is off; fixed and saved, a generated
// person who asked for the trapped page is Likely bot with the trap reason
// (and the Bots reasons list it); removed, the visitor goes back.
void TrapChecks()
{
    Control? Shown(string name) => win.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == name && c.IsEffectivelyVisible);
    void Type(string text) { win.KeyTextInput(text); Pump(ms: 150); }
    var traps = vm.Traps;
    vm.ClearAllFilters();
    vm.Group = VisitorGroup.All;
    Page(() => vm.ShowSourcesCommand.Execute(null));
    Pump(ms: 300);

    // A generated person and the page of theirs that the fewest asked for.
    var info = vm.CaptureInfoAsync() is { } capture ? capture.GetAwaiter().GetResult() : null;
    Pump(ms: 100);
    if (info is null) { Check(false, "trap paths: a site to check with"); return; }
    QueryScope Whole(params FilterDefinition[] f) => new()
    {
        SiteId = info.Scope.SiteId, FromUtc = info.Scope.FromUtc, ToUtc = info.Scope.ToUtc, Filters = f,
    };
    // One alone at their address, so the address's pages are theirs.
    FilterDefinition ByIp(string ip) => new() { Field = FilterField.Ip, Value = ip, Action = FilterAction.ShowOnly };
    var (visitor, trap) = data.RunAsync(d => d.Analytics.Visitors(Whole(), VisitorLabel.Person, 0, 50)
            .Where(v => !v.Overridden && v.Pages >= 2 && d.Analytics.Visitors(Whole(ByIp(v.Ip)), null, 0, 5).Count == 1)
            .SelectMany(v => d.RawLog.DistinctValues(Whole(ByIp(v.Ip)), RawColumn.Page)
                .Select(p => p.Value).Where(p => p.Length > 1 && TrapPaths.Problem(p) is null)
                .Select(p => (Visitor: v, Page: p,
                    Count: d.RawLog.Search(Whole(), RawColumn.Page, p).FirstOrDefault(s => s.Value == p)?.Count ?? long.MaxValue)))
            .OrderBy(x => x.Count).Select(x => ((VisitorRow?)x.Visitor, (string?)x.Page)).FirstOrDefault())
        .GetAwaiter().GetResult();
    Check(visitor is not null && trap is not null, $"trap paths: a generated person and a page of theirs to trap: {visitor?.Ip} {trap}");
    if (visitor is null || trap is null) return;
    var byIp = ByIp(visitor.Ip);
    VisitorRow? Now() => data.RunAsync(d => d.Analytics.Visitors(Whole(byIp), null, 0, 50))
        .GetAwaiter().GetResult().FirstOrDefault(v => v.VisitorId == visitor.VisitorId);

    // Status messages seen while saving.
    var jobs = new List<string>();
    vm.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(MainViewModel.JobStatus) && vm.JobStatus is { } j) jobs.Add(j); };

    var box = Shown("TrapText") as TextBox;
    var save = Shown("TrapSave") as Button;
    Check(box is not null && save is not null && traps.Text.Length == 0 && save.IsEffectivelyEnabled == false,
        "trap paths: the box shows on Log sources, empty, Save off");
    if (box is null || save is null) return;
    box.BringIntoView();
    Pump(ms: 200);
    ClickOn(box);
    Type("/example-trap/");
    Press(Key.Enter);
    Type("/private area/");
    Pump(ms: 500);
    Check(traps.Problems.Count == 1 && traps.Problems[0].StartsWith("Line 2: ") && !save.IsEffectivelyEnabled
          && Shown("TrapProblems") is not null,
        "trap paths: a bad line is named by number and Save is off: " + string.Join(" | ", traps.Problems));
    Shot("58-trap-paths-problem");

    // Fixed: the example trap and the person's page.
    Press(Key.A, RawInputModifiers.Control);
    Type("/example-trap/");
    Press(Key.Enter);
    // Seen as it happens: the moment typing starts a check, Save is off. (A
    // look afterwards flaked under load: the check could finish first.)
    bool? saveOffWhileChecking = traps.Checking ? !traps.SaveCommand.CanExecute(null) : null;
    void Watching(object? _, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(TrapPathsViewModel.Checking) && traps.Checking)
            saveOffWhileChecking = (saveOffWhileChecking ?? true) && !traps.SaveCommand.CanExecute(null);
    }
    traps.PropertyChanged += Watching;
    win.KeyTextInput("Disallow: " + trap);
    Dispatcher.UIThread.RunJobs();
    traps.PropertyChanged -= Watching;
    // The button follows the command: off for as long as the check runs.
    bool saveButtonOff = !traps.Checking || !save.IsEffectivelyEnabled;
    Check(saveOffWhileChecking == true && saveButtonOff,
        $"trap paths: Save waits for the check while typing (check started: {saveOffWhileChecking is not null}, command off: {saveOffWhileChecking}, button off: {saveButtonOff})");
    Pump(ms: 500);
    Check(traps.Problems.Count == 0 && save.IsEffectivelyEnabled, "trap paths: fixed, no problems, Save on");
    jobs.Clear();
    ClickOn(save);
    WaitFor(() => !traps.Saving && !vm.Busy, 30000);
    Pump(ms: 500);
    var caught = Now();
    Check(jobs.Contains("Relabelling visitors...") && jobs.Any(j => j.EndsWith("relabelled") && !j.StartsWith("0 ")),
        "trap paths: saving shows the job, then how many were relabelled: " + string.Join(" | ", jobs));
    Check(caught is { Label: VisitorLabel.LikelyBot } && caught.Reason == TrapPaths.Reason(trap),
        $"trap paths: the person who asked for {trap} is now {caught?.Label}: {caught?.Reason}");
    Check(data.Store.TrapPaths(info.Scope.SiteId).SequenceEqual(new[] { "/example-trap/", trap })
          && traps.Text == "/example-trap/\n" + trap + "\n" && !save.IsEffectivelyEnabled,
        "trap paths: saved normalized, shown again, Save off until the next change");
    Shot("59-trap-paths-saved");

    // The Bots screen lists the reason like the others.
    Page(() => vm.ShowBotsCommand.Execute(null));
    Pump(ms: 500);
    Check(vm.Bots.Reasons.Rows.Any(r => r.Name == TrapPaths.Reason(trap)),
        "trap paths: the Bots reasons list " + TrapPaths.Reason(trap) + ": "
        + string.Join(" | ", vm.Bots.Reasons.Rows.Select(r => r.Name)));
    Shot("60-trap-paths-bots");

    // Removed: the visitor goes back.
    Page(() => vm.ShowSourcesCommand.Execute(null));
    Pump(ms: 300);
    box = Shown("TrapText") as TextBox;
    save = Shown("TrapSave") as Button;
    if (box is null || save is null) { Check(false, "trap paths: the box after Bots"); return; }
    box.BringIntoView();
    ClickOn(box);
    Press(Key.A, RawInputModifiers.Control);
    Press(Key.Delete);
    Pump(ms: 500);
    jobs.Clear();
    if (save.IsEffectivelyEnabled) ClickOn(save);
    WaitFor(() => !traps.Saving && !vm.Busy, 30000);
    Pump(ms: 500);
    var back = Now();
    Check(back is not null && back.Label == visitor.Label && back.Reason == visitor.Reason
          && data.Store.TrapPaths(info.Scope.SiteId).Count == 0 && jobs.Any(j => j.EndsWith("relabelled")),
        $"trap paths: removed, the visitor is back to {back?.Label} ({back?.Reason}): " + string.Join(" | ", jobs));
    vm.DismissJobCommand.Execute(null);
    vm.Group = VisitorGroup.People;
    Pump(vm.RefreshNowAsync(), 300);
    AlertChecks();
}

// Watch alerts (REQUIREMENTS 14.17), clicked like a person: an import names
// the listed entries that are back; a click opens IP Addresses with them
// first and marked new; opening one quiets it; one with alerts off never
// shows, and its "Alert me" box turns it off and on.
void AlertChecks()
{
    Control? Shown(string name) => win.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == name && c.IsEffectivelyVisible);
    Button? ButtonText(string text) => win.GetVisualDescendants().OfType<Button>()
        .FirstOrDefault(b => b.IsEffectivelyVisible && b.Content as string == text);
    var ips = vm.IpAddresses;
    vm.ClearAllFilters();
    vm.MaskIps = false;
    vm.DismissJobCommand.Execute(null);

    // Six busy addresses in the generated data whose last line is well
    // before the wall clock, so new lines can be stamped between the two.
    var info = vm.CaptureInfoAsync() is { } capture ? capture.GetAwaiter().GetResult() : null;
    Pump(ms: 100);
    if (info is null) { Check(false, "watch alerts: a site to check with"); return; }
    var allTime = new QueryScope { SiteId = info.Scope.SiteId, FromUtc = DateTime.MinValue, ToUtc = DateTime.MaxValue };
    DateTime LastLine(string ip) => data.RunAsync(d => d.Analytics.IpSummaries(allTime, new[] { new IpEntry(ip) })[0].LastSeenUtc)
        .GetAwaiter().GetResult() ?? DateTime.MinValue;
    var six = data.RunAsync(d => d.RawLog.DistinctValues(new QueryScope
    {
        SiteId = info.Scope.SiteId, FromUtc = info.Scope.FromUtc, ToUtc = info.Scope.ToUtc,
    }, RawColumn.Ip).OrderByDescending(v => v.Count).Select(v => v.Value).Take(40).ToList()).GetAwaiter().GetResult()
        .Where(ip => LastLine(ip) < DateTime.UtcNow.AddHours(-3)).Take(6).ToList();
    Check(six.Count == 6, "watch alerts: six addresses in the generated data last seen hours ago: " + string.Join(", ", six));
    if (six.Count < 6) return;
    // The two busiest are the ones that never alert, so sorted by requests
    // they would come first: the banner's click must put the four above them.
    six = new List<string> { six[2], six[3], six[4], six[5], six[0], six[1] };

    // All six opened (their watermark: their last line), then new lines
    // for five of them, stamped before the wall clock: four are back, one
    // has alerts off, and the sixth has nothing new.
    // The fourth has no name: the banner shows its address, masked when masking.
    string?[] names = { "Watch A", "Watch B", "Watch C", null, "Quiet one", "Seen one" };
    var listFile = ips.ListPath;
    IpList.Save(listFile, six.Select((ip, i) => new IpEntry(ip) { Name = names[i], Group = "Alerts", AddedUtc = DateTime.UtcNow }).ToList());
    settings.IpLastOpened = null;
    settings.IpAlerts = new Dictionary<string, bool> { [six[4]] = false };
    ips.Reload();
    Page(() => vm.ShowIpAddressesCommand.Execute(null));
    foreach (var ip in six)
    {
        ips.Select(ip);
        var last = LastLine(ip);
        WaitFor(() => ips.SeenUpTo(ip) == last);
    }
    Check(six.All(ip => ips.SeenUpTo(ip) == LastLine(ip)),
        "watch alerts: opening an entry keeps its last line's time (log time, not the clock) as its watermark");
    var grown = new List<string>();
    void Grow(params string[] who) => grown.Add(GrowLog(who.Select(ip => (ip, LastLine(ip).AddMinutes(1)))));
    Grow(six.Take(5).ToArray());

    void ImportNow()
    {
        Page(() => vm.ShowSourcesCommand.Execute(null));
        var import = ButtonText("Import new lines");
        if (import is null) { Check(false, "watch alerts: the Import new lines button"); return; }
        import.BringIntoView();
        Pump(ms: 150);
        var lastBefore = vm.SourceRows.FirstOrDefault()?.Info.LastImport?.Utc;
        ClickOn(import);
        bool ran = WaitFor(() => vm.SourceRows.FirstOrDefault()?.Info.LastImport?.Utc is { } t && t != lastBefore, 30000);
        WaitFor(() => !vm.Busy, 30000);
        Pump(ms: 600);
        if (!ran) Check(false, $"watch alerts: Import new lines ran (last import still {lastBefore})");
        Page(() => vm.ShowOverviewCommand.Execute(null));
    }
    ImportNow();
    var banner = Shown("AlertOpen") as Button;
    string want = "4 watched addresses are back: Watch A, Watch B, Watch C +1 more";
    Check(banner is not null && ips.AlertText == want && ips.AlertAddresses.SequenceEqual(six.Take(4)),
        $"watch alerts: after an import the banner names who is back, three then +N more: \"{ips.AlertText}\"");
    Shot("61-watch-alert");

    // The banner opens IP Addresses with them first, marked new.
    ips.SortOnCommand.Execute(IpSort.Requests);   // an order the alert must override
    Pump(ms: 200);
    if (banner is not null) ClickOn(banner);
    Pump(vm.RefreshNowAsync(), 300);
    Pump(ms: 400);
    var top = ips.Rows.Take(4).Select(r => r.Entry.Address).ToHashSet();
    Check(vm.IsIpAddresses && top.SetEquals(six.Take(4)) && ips.Rows.Take(4).All(r => r.IsNew)
          && !ips.HasAlerts && Shown("AlertBanner") is null,
        "watch alerts: a click opens IP Addresses with the four first and marked new, and the banner goes: "
        + string.Join(", ", ips.Rows.Select(r => r.NameShown + (r.IsNew ? "*" : ""))));
    // Peggy's CHECK 3: lines imported after opening, stamped before the
    // wall clock, still make an entry New (alerts off or not).
    var quiet = ips.Rows.FirstOrDefault(r => r.Entry.Address == six[4]);
    var seen = ips.Rows.FirstOrDefault(r => r.Entry.Address == six[5]);
    Check(quiet?.IsNew == true && seen?.IsNew == false && LastLine(six[4]) < DateTime.UtcNow.AddHours(-2),
        $"lines imported after opening but stamped hours before now mark the entry new (last line {LastLine(six[4]):u}); one with none isn't");
    Shot("62-watch-alert-list");

    // Opening one (a real click on its row) quiets it.
    var firstRow = win.GetVisualDescendants().OfType<ListBoxItem>()
        .FirstOrDefault(i => i.DataContext is IpEntryRow r && r.Entry.Address == ips.Rows[0].Entry.Address);
    var opened = ips.Rows[0];
    if (firstRow is not null) ClickOn(firstRow);
    Pump(ms: 400);
    Check(ips.Selected == opened && !opened.IsNew, "watch alerts: opening an entry clears its new mark: " + opened.NameShown);
    ImportNow();
    Check(ips.HasAlerts && !ips.AlertAddresses.Contains(opened.Entry.Address) && ips.AlertAddresses.Count == 3
          && !ips.AlertAddresses.Contains(six[4]) && !ips.AlertAddresses.Contains(six[5]),
        $"watch alerts: after the next import the opened one stays quiet, alerts-off and seen ones never show: \"{ips.AlertText}\"");

    // "Alert me" off for another, by a real click: it never shows again,
    // even with activity since it was last opened.
    ips.DismissAlertsCommand.Execute(null);
    Page(() => vm.ShowIpAddressesCommand.Execute(null));
    ips.Select(six[1]);
    Pump(ms: 400);
    var toggle = Shown("AlertToggle") as CheckBox;
    Check(toggle?.IsChecked == true, "watch alerts: Alert me is on by default");
    if (toggle is not null) { toggle.BringIntoView(); Pump(ms: 100); ClickOn(toggle); }
    Pump(ms: 200);
    Check(toggle?.IsChecked == false && settings.IpAlerts?.GetValueOrDefault(six[1], true) == false,
        "watch alerts: one click turns Alert me off, kept in the settings by address");
    Grow(six[1], six[2], six[3]);   // dismissed above: only lines after that count
    ImportNow();
    Check(!ips.AlertAddresses.Contains(six[1]) && ips.AlertAddresses.Contains(six[2]),
        $"watch alerts: an entry with Alert me off never alerts: \"{ips.AlertText}\"");
    // On again: it comes back with the next import.
    Page(() => vm.ShowIpAddressesCommand.Execute(null));
    toggle = Shown("AlertToggle") as CheckBox;
    if (toggle is not null) ClickOn(toggle);
    Pump(ms: 200);
    ImportNow();
    Check(toggle?.IsChecked == true && ips.AlertAddresses.Contains(six[1]),
        $"watch alerts: turned back on, it alerts again: \"{ips.AlertText}\"");

    // Masked like everything else.
    vm.MaskIps = true;
    Pump(ms: 200);
    var maskedD = vm.Display(FilterField.Ip, six[3]);
    Check(ips.AlertText.Contains("Watch C") && maskedD != six[3] && ips.AlertText.Contains(maskedD) && !ips.AlertText.Contains(six[3]),
        "watch alerts: masking masks an unnamed entry's address in the banner: " + ips.AlertText);
    vm.MaskIps = false;

    // Lines imported after the banner showed (no alert check since) are
    // not swallowed by Dismiss: the mark is the latest line the alert saw,
    // and the next import names the entry again (Peggy's round 4 follow-up).
    var seenByAlert = LastLine(six[2]);
    Grow(six[2]);
    foreach (var s in vm.SourceRows.ToList()) data.RunAsync(d => d.Store.Import(s.Id)).GetAwaiter().GetResult();
    var swallowed = LastLine(six[2]);
    if (Shown("AlertDismiss") is Button dismissNow) ClickOn(dismissNow);
    Pump(ms: 200);
    var markNow = ips.DismissedUpTo(six[2]);
    Check(swallowed > seenByAlert && markNow is { } mk && Math.Abs((mk - seenByAlert).TotalSeconds) < 1 && !ips.HasAlerts,
        $"watch alerts: Dismiss marks the last line the alert saw ({seenByAlert:u}), not one imported after it showed ({swallowed:u}): {markNow:u}");
    ImportNow();
    Check(ips.AlertAddresses.Contains(six[2]),
        $"watch alerts: so that later line still brings the banner with the next import: \"{ips.AlertText}\"");

    // Dismissal marks and Alert me choices go with an address that leaves the list.
    ips.DismissAlertsCommand.Execute(null);
    ips.SetAlertsOn(six[3], false);
    bool hadBoth = ips.DismissedUpTo(six[2]) is not null && settings.IpAlerts?.ContainsKey(six[3]) == true;
    IpList.Save(listFile, IpList.Load(listFile).Entries.Where(e => e.Address != six[2] && e.Address != six[3]).ToList());
    ips.Reload();
    Pump(ms: 200);
    Check(hadBoth && ips.DismissedUpTo(six[2]) is null && settings.IpAlerts?.ContainsKey(six[3]) != true && ips.DismissedUpTo(six[1]) is not null,
        $"watch alerts: addresses no longer listed lose their dismissal mark and Alert me choice (others keep theirs): {string.Join(",", settings.IpAlertsDismissed?.Keys ?? Enumerable.Empty<string>())}");

    // A missing list file (moved away, a share not there yet) isn't an
    // emptied list: the start with no file keeps every mark and choice
    // (Peggy, post-push e401254).
    settings.IpAlerts = new Dictionary<string, bool>(settings.IpAlerts ?? new()) { [six[4]] = false };
    var keptMarks = settings.IpAlertsDismissed?.Count ?? 0;
    File.Move(listFile, listFile + ".away");
    ips.Reload();
    Pump(ms: 200);
    Check(ips.Rows.Count == 0 && keptMarks > 0 && settings.IpAlertsDismissed?.Count == keptMarks && ips.DismissedUpTo(six[1]) is not null
          && settings.IpAlerts?.GetValueOrDefault(six[4], true) == false,
        $"watch alerts: a start with the list file missing keeps the dismissal marks ({settings.IpAlertsDismissed?.Count ?? 0} of {keptMarks}) and Alert me choices");
    File.Move(listFile + ".away", listFile);

    // A hand-edited settings.json may hold one address twice, in two cases:
    // the prune keeps one (the last), instead of throwing.
    var v6 = "2001:db8::a";
    IpList.Save(listFile, IpList.Load(listFile).Entries.Append(new IpEntry(v6) { Name = "Case test", AddedUtc = DateTime.UtcNow }).ToList());
    settings.IpAlerts = new Dictionary<string, bool>(settings.IpAlerts ?? new()) { [v6] = true, ["2001:DB8::A"] = false, ["2001:db8::dead"] = false };
    string? caseProblem = null;
    try { ips.Reload(); Pump(ms: 200); }
    catch (Exception e) { caseProblem = e.GetType().Name + ": " + e.Message; }
    Check(caseProblem is null && ips.AlertsOn(v6) == false && settings.IpAlerts?.ContainsKey("2001:db8::dead") != true
          && settings.IpAlerts?.Keys.Count(k => string.Equals(k, v6, StringComparison.OrdinalIgnoreCase)) == 1,
        $"watch alerts: settings with an address twice in two cases load (last one wins) and still prune: {caseProblem}");
    IpList.Save(listFile, IpList.Load(listFile).Entries.Where(e => e.Address != v6).ToList());
    ips.Reload();
    Pump(ms: 200);

    ips.DismissAlertsCommand.Execute(null);
    File.Delete(listFile);
    foreach (var f in grown) File.Delete(f);   // their lines stay imported
    settings.IpLastOpened = null;
    settings.IpAlerts = null;
    settings.IpAlertsDismissed = null;
    ips.Reload();
    ips.SortOnCommand.Execute(IpSort.Name);
    vm.DismissJobCommand.Execute(null);
    Pump(vm.RefreshNowAsync(), 300);
    AutoImportChecks();
    NarrowChecks();
    SavedQueryChecks();
}

// New log lines for the given addresses, in a new log file in the site's
// first folder: each a copy of that address's latest line in the folder,
// restamped. Returns the file (delete it when done; the lines stay).
string GrowLog(IEnumerable<(string Ip, DateTime Utc)> lines, string? appendTo = null)
{
    var folder = vm.LogSources.First().Path;
    var files = Directory.GetFiles(folder, "u_ex*.log").OrderByDescending(f => f, StringComparer.Ordinal).ToList();
    var header = File.ReadLines(files[0]).TakeWhile(l => l.StartsWith('#')).ToList();
    var fields = header.Last(l => l.StartsWith("#Fields:")).Split(' ').Skip(1).ToList();
    int di = fields.IndexOf("date"), ti = fields.IndexOf("time"), ci = fields.IndexOf("c-ip");
    var text = new System.Text.StringBuilder();
    if (appendTo is null) foreach (var h in header) text.Append(h).Append("\r\n");
    foreach (var (ip, utc) in lines)
    {
        var template = files.SelectMany(File.ReadLines)
            .Select(l => l.Split(' ')).First(p => p.Length == fields.Count && p[ci] == ip);
        template[di] = utc.ToString("yyyy-MM-dd");
        template[ti] = utc.ToString("HH:mm:ss");
        text.Append(string.Join(' ', template)).Append("\r\n");
    }
    // A new file, or the same one growing as a web server writes it.
    var path = appendTo ?? Path.Combine(folder, $"u_ex{DateTime.UtcNow:yyMMdd}_shots{Guid.NewGuid():N}.log");
    if (appendTo is null) File.WriteAllText(path, text.ToString()); else File.AppendAllText(path, text.ToString());
    return path;
}

// Saved queries (10.10), by real clicks: Save... keeps the box's query under
// a name (Enter saves; a bad query says why and saves nothing), Saved lists
// them, a pick fills the box, Rename and Delete work from the same list.
void SavedQueryChecks()
{
    Control? Shown(string name) => win.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == name && c.IsEffectivelyVisible);
    Button? RowButton(string name, string query) => InPopup<Button>(b => b.Name == name && b.DataContext is SavedQueryItem s && s.Name == query);
    var store = vm.SavedQueryStore;
    if (File.Exists(store.Path)) File.Delete(store.Path);
    vm.ClearAllFilters();
    vm.DismissJobCommand.Execute(null);
    Page(() => vm.ShowRawLogCommand.Execute(null));
    Pump(ms: 300);
    var q = vm.RawLog.QueryBox!;
    var box = Shown("QueryText") as TextBox;
    if (box is null) { Check(false, "saved queries: the query box is on screen"); return; }

    void TypeInBox(string text)
    {
        ClickOn(box);
        Press(Key.A, RawInputModifiers.Control);
        Press(Key.Back);
        if (text.Length > 0) win.KeyTextInput(text);
        Pump(ms: 400);
        q.CloseSuggestions();
        Pump(ms: 100);
    }
    bool SaveAs(string name)
    {
        if (Shown("QuerySave") is not Button save) return false;
        ClickOn(save);
        var nameBox = InPopup<TextBox>(t => t.Name == "QuerySaveName");
        if (nameBox is null) return false;
        ClickOn(nameBox);
        win.KeyTextInput(name);
        Pump(ms: 100);
        Press(Key.Enter);
        Pump(ms: 300);
        return true;
    }
    IReadOnlyList<SavedQuery> Kept() => store.Load().Queries;
    string KeptText() => string.Join(" | ", Kept().Select(k => k.Name + " = " + k.Query));

    TypeInBox("status >= 400");
    bool opened = SaveAs("Errors");
    Check(opened && Kept().Any(k => k.Name == "Errors" && k.Query == "status >= 400") && InPopup<TextBox>(t => t.Name == "QuerySaveName") is null,
        "saved queries: Save... and a name keep the box's query (Enter saves and closes): " + KeptText());
    TypeInBox("page like '/blog/%'");
    SaveAs("Blog");
    Check(Kept().Count == 2, "saved queries: a second one: " + KeptText());

    // A name already used: the first Save asks, the second replaces.
    TypeInBox("page like '/blog/%' and status = 200");
    SaveAs("Blog");
    var asked = InPopup<TextBlock>(t => t.Name == "QuerySaveHint")?.Text;
    Check(asked?.Contains("Save again to replace it") == true && Kept().Any(k => k.Name == "Blog" && k.Query == "page like '/blog/%'"),
        "saved queries: saving under a used name asks first, nothing replaced yet: " + asked);
    Press(Key.Enter);
    Pump(ms: 300);
    Check(Kept().Count == 2 && Kept().Any(k => k.Name == "Blog" && k.Query == "page like '/blog/%' and status = 200")
          && InPopup<TextBox>(t => t.Name == "QuerySaveName") is null,
        "saved queries: Save again replaces it: " + KeptText());

    // A broken query is not saved, and the pop-up says why.
    TypeInBox("status >>");
    SaveAs("Broken");
    var hint = InPopup<TextBlock>(t => t.Name == "QuerySaveHint");
    Check(hint?.Text?.Contains("can't be saved") == true && Kept().Count == 2,
        "saved queries: a broken query is refused, saying why: " + hint?.Text);
    CloseMenus();

    // The list: a pick fills the box.
    TypeInBox("");
    if (Shown("QuerySaved") is Button saved) ClickOn(saved);
    var picks = Avalonia.Controls.Primitives.OverlayLayer.GetOverlayLayer(win)?.GetVisualDescendants().OfType<Button>()
        .Where(b => b.Name == "SavedPick" && b.IsEffectivelyVisible).ToList() ?? new();
    Check(picks.Count == 2, $"saved queries: Saved lists them ({picks.Count})");
    Shot("65-saved-queries");
    string chipsBefore = Chips();
    if (RowButton("SavedPick", "Errors") is { } pick) ClickOn(pick);
    Check(q.Text == "status >= 400" && InPopup<Button>(b => b.Name == "SavedPick") is null && Chips() == chipsBefore,
        $"saved queries: a pick fills the box (not applied yet) and the list closes: \"{q.Text}\" [{chipsBefore}] -> [{Chips()}]");

    // Rename, from the same list; a taken name is refused.
    void RenameTo(string name)
    {
        if (InPopup<TextBox>(t => t.Name == "SavedRenameBox") is not { } renameBox) return;
        ClickOn(renameBox);
        Press(Key.A, RawInputModifiers.Control);
        win.KeyTextInput(name);
        Pump(ms: 100);
        if (InPopup<Button>(b => b.Name == "SavedRenameOk") is { } ok) ClickOn(ok);
    }
    if (Shown("QuerySaved") is Button saved2) ClickOn(saved2);
    if (RowButton("SavedRename", "Errors") is { } rename) ClickOn(rename);
    RenameTo("Blog");
    var problem = InPopup<TextBlock>(t => t.DataContext is SavedQueryItem { HasProblem: true } && t.Text?.Contains("already") == true);
    Check(problem is not null && Kept().Any(k => k.Name == "Errors"), "saved queries: renaming to a taken name is refused: " + problem?.Text);
    RenameTo("Errors, all of them");
    Check(Kept().Any(k => k.Name == "Errors, all of them" && k.Query == "status >= 400") && !Kept().Any(k => k.Name == "Errors")
          && RowButton("SavedPick", "Errors, all of them") is not null,
        "saved queries: Rename renames it, in the list too: " + KeptText());

    // Delete.
    // (A press used to scroll the list sideways under the pointer, losing the click: the list was wider than the flyout allows.)
    var listScroll = InPopup<ScrollViewer>(s => s.Content is Control c && c.GetVisualDescendants().Any(d => d.Name == "SavedList"));
    if (RowButton("SavedDelete", "Blog") is { } delete) ClickOn(delete);
    Check(Kept().Count == 1 && RowButton("SavedPick", "Blog") is null && listScroll?.Offset.X == 0,
        $"saved queries: Delete forgets it, the list never scrolling sideways: {KeptText()} ({vm.JobStatus}, {listScroll?.Offset})");

    // Export... and Import... from the same list.
    var exportTo = Path.Combine(args[1], "saved-queries-export.json");
    if (File.Exists(exportTo)) File.Delete(exportTo);
    var (oldSave, oldOpen) = (vm.PickSavePath, vm.PickOpenPath);
    vm.PickSavePath = (_, _, _) => Task.FromResult<string?>(exportTo);
    if (InPopup<Button>(b => b.Name == "SavedExport") is { } export) ClickOn(export);
    WaitFor(() => File.Exists(exportTo), 3000);
    Check(File.Exists(exportTo) && File.ReadAllText(exportTo).Contains("Errors, all of them")
          && InPopup<TextBlock>(t => t.Name == "SavedNoteText")?.Text?.StartsWith("Exported 1 query") == true,
        "saved queries: Export... writes them to a file: " + InPopup<TextBlock>(t => t.Name == "SavedNoteText")?.Text);
    var importFrom = Path.Combine(args[1], "saved-queries-import.json");
    File.WriteAllText(importFrom, """
        { "netlogeyesSavedQueries": 1,
          "queries": [ { "name": "Errors, all of them", "query": "status >= 500" },
                       { "name": "Search engines", "query": "agent contains 'bot'" },
                       { "name": "Broken", "query": "status >>" } ] }
        """);
    vm.PickOpenPath = (_, _) => Task.FromResult<string?>(importFrom);
    if (InPopup<Button>(b => b.Name == "SavedImport") is { } import) ClickOn(import);
    WaitFor(() => Kept().Count == 3, 3000);
    var note = InPopup<TextBlock>(t => t.Name == "SavedNoteText")?.Text;
    Check(Kept().Any(k => k.Name == "Errors, all of them (2)" && k.Query == "status >= 500") && Kept().Any(k => k.Name == "Search engines")
          && RowButton("SavedPick", "Search engines") is not null && note?.StartsWith("Imported 2 queries; 1 couldn't be used") == true,
        $"saved queries: Import... adds a file's queries (a used name gets (2)) and says what it skipped: {KeptText()} ({note})");
    (vm.PickSavePath, vm.PickOpenPath) = (oldSave, oldOpen);
    File.Delete(exportTo);
    File.Delete(importFrom);
    CloseMenus();

    // Back as it was.
    if (File.Exists(store.Path)) File.Delete(store.Path);
    q.Text = "";
    vm.DismissJobCommand.Execute(null);
    vm.ClearAllFilters();
    Pump(vm.RefreshNowAsync(), 300);
}

// An IP entry's overview narrows its own Raw lines, by real clicks: a page,
// status or referring-site row puts a chip in the entry (not a session
// filter), the Raw lines show only those, a second click or the chip's ✕
// takes it away.
void NarrowChecks()
{
    Control? Shown(string name) => win.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == name && c.IsEffectivelyVisible);
    Border? RowOf(RankedPanel panel, int n) => panel.Rows.Count > n
        ? win.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.DataContext == panel.Rows[n] && NetLogEyes.App.Controls.RowClick.GetEnabled(b) && b.IsEffectivelyVisible)
        : null;
    // Well into view and clear of the job toast: at the window's bottom edge a click can miss.
    void ClickRow(Border row)
    {
        vm.DismissJobCommand.Execute(null);
        row.BringIntoView(new Rect(0, -60, row.Bounds.Width, row.Bounds.Height + 180));
        Pump(ms: 300);
        ClickOn(row);
    }
    var ips = vm.IpAddresses;
    vm.ClearAllFilters();
    vm.Group = VisitorGroup.All;
    vm.MaskIps = false;
    // An address with errors as well as pages: several statuses to click.
    var scopeNow = vm.CaptureInfoAsync()!.GetAwaiter().GetResult()!.RawLog;
    QueryScope Only(FilterField f, string v) => new()
    {
        SiteId = scopeNow.SiteId, FromUtc = scopeNow.FromUtc, ToUtc = scopeNow.ToUtc, ForRawLog = true, TimeZone = scopeNow.TimeZone,
        Filters = new[] { new FilterDefinition { Field = f, Value = v, Action = FilterAction.ShowOnly } },
    };
    var busiest = data.RunAsync(d => d.RawLog.DistinctValues(Only(FilterField.Status, "404"), RawColumn.Ip)
        .OrderByDescending(v => v.Count).Take(40).Select(v => v.Value)
        .OrderByDescending(ip => Math.Min(d.Analytics.TopPages(Only(FilterField.Ip, ip), 12).Count,
                                          d.Analytics.StatusBreakdown(Only(FilterField.Ip, ip)).Count))
        .First()).GetAwaiter().GetResult();
    var listFile = ips.ListPath;
    IpList.Save(listFile, new[] { new IpEntry(busiest!) { Name = "Narrowing example", AddedUtc = DateTime.UtcNow } });
    ips.Reload();
    Page(() => vm.ShowIpAddressesCommand.Execute(null));
    Pump(ms: 300);
    var item = win.GetVisualDescendants().OfType<ListBoxItem>().FirstOrDefault(i => i.DataContext is IpEntryRow r && r.Entry.Address == busiest);
    if (item is not null) ClickOn(item);
    WaitFor(() => ips.Detail is { } d && d.RawLog?.Total is > 0 && d.TopPages.Rows.Count > 1 && d.Statuses.Rows.Count > 1);
    var detail = ips.Detail;
    if (detail is null) { Check(false, "narrow: the entry opened"); return; }
    if (Shown("OverviewTab") is Button overview) ClickOn(overview);
    Pump(ms: 300);
    long all = detail.RawLog!.Total ?? 0;
    string chipsBefore = Chips();

    // A page row.
    var pageRow = RowOf(detail.TopPages, 1);
    var page = detail.TopPages.Rows.Count > 1 ? detail.TopPages.Rows[1].Name : "";
    if (pageRow is not null) ClickRow(pageRow);
    WaitFor(() => detail.RawLog.Total < all);
    Pump(ms: 300);
    Check(detail.Narrow == (FilterField.Page, page) && detail.ShowLines && Shown("NarrowChip") is not null
          && detail.RawLog.Rows.Count > 0 && detail.RawLog.Rows.All(r => r.Row.Page == page) && Chips() == chipsBefore,
        $"narrow: a page row narrows the entry's Raw lines to {page} ({all:N0} -> {detail.RawLog.Total:N0}), a chip in the entry, no session filter: " + detail.NarrowText);
    Shot("64-ip-entry-narrowed");

    // A status row replaces it; the same row again takes it away.
    if (Shown("OverviewTab") is Button o2) ClickOn(o2);
    Pump(ms: 300);
    var statusRow = RowOf(detail.Statuses, 1);
    var status = detail.Statuses.Rows.Count > 1 ? detail.Statuses.Rows[1].Name : "";
    if (statusRow is not null) ClickRow(statusRow);
    WaitFor(() => detail.RawLog.Rows.Count > 0 && detail.RawLog.Rows.All(r => r.Row.Status.ToString() == status), 5000);
    Pump(ms: 300);
    Check(detail.Narrow == (FilterField.Status, status) && detail.RawLog.Rows.All(r => r.Row.Status.ToString() == status) && detail.NarrowText == "Status: " + status,
        $"narrow: a status row replaces it ({detail.NarrowText}, {detail.RawLog.Total:N0} lines)");
    if (Shown("OverviewTab") is Button o3) ClickOn(o3);
    Pump(ms: 300);
    statusRow = RowOf(detail.Statuses, 1);
    Check(statusRow?.Classes.Contains("selected") == true, "narrow: the narrowed row is marked in the overview");
    if (statusRow is not null) ClickRow(statusRow);
    WaitFor(() => detail.RawLog.Total == all, 5000);
    Check(detail.Narrow is null && Shown("NarrowChip") is null && detail.RawLog.Total == all,
        "narrow: clicking the same row again shows all the entry's lines again");

    // The chip's ✕.
    if (RowOf(detail.TopPages, 0) is { } first) ClickRow(first);
    WaitFor(() => detail.RawLog.Total < all, 5000);
    if (Shown("NarrowClear") is Button clear) ClickOn(clear);
    WaitFor(() => detail.RawLog.Total == all, 5000);
    Check(detail.Narrow is null && Shown("NarrowChip") is null && detail.RawLog.Total == all && Chips() == chipsBefore,
        "narrow: the chip's ✕ takes it away");

    File.Delete(listFile);
    ips.Reload();
    vm.Group = VisitorGroup.People;
    Pump(vm.RefreshNowAsync(), 300);
}

// Automatic import (REQUIREMENTS 5.8), by real clicks: ticking "Import
// automatically" on Log sources, log files appearing and growing while the
// app is open come in without a click; the raw log keeps its page, scroll
// and open line, and an open IP Addresses entry stays open on its lines.
// Cleared, nothing more comes in.
void AutoImportChecks()
{
    Control? Shown(string name) => win.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == name && c.IsEffectivelyVisible);
    var ips = vm.IpAddresses;
    vm.ClearAllFilters();
    vm.Group = VisitorGroup.All;
    vm.MaskIps = false;
    // Quicker than a real server's timings, so the run stays short; the
    // folder events still do the work (the poll is the backstop).
    vm.WatcherOptions = new SourceWatcherOptions { Debounce = TimeSpan.FromMilliseconds(400), MaxDelay = TimeSpan.FromSeconds(3), Poll = TimeSpan.FromSeconds(3) };
    var grown = new List<string>();
    long Lines() => data.RunAsync(d => d.Store.Sources(vm.SelectedSite!.Id).Sum(s => s.Lines)).GetAwaiter().GetResult();
    bool WaitImport(int before, long linesBefore, int ms = 30000) =>
        WaitFor(() => vm.AutoImports > before && Lines() > linesBefore, ms);

    // Tick the box (a real click).
    Page(() => vm.ShowSourcesCommand.Execute(null));
    var box = Shown("AutoImportBox") as CheckBox;
    Check(box is not null && box.IsChecked == false && vm.SourceRows.Count > 0, "auto import: each folder has an Import automatically box, off at first");
    if (box is null) return;
    box.BringIntoView();
    Pump(ms: 100);
    int pokes = vm.AutoImports;
    ClickOn(box);
    WaitFor(() => vm.AutoImports > pokes, 15000);   // turned on: one look at once
    var row = vm.SourceRows[0];
    Check(box.IsChecked == true && row.AutoImport && data.Store.GetAutoImport(row.Id) && vm.AutoImports > pokes
          && row.StatusText.StartsWith("Last import"),
        $"auto import: one click turns it on, saved, and it looks at once: \"{row.StatusText}\"");

    // The raw log: page, scroll and an open line stay while lines come in.
    Page(() => vm.ShowRawLogCommand.Execute(null));
    Pump(ms: 300);
    var raw = vm.RawLog;
    var scroller = win.GetVisualDescendants().OfType<ScrollViewer>().FirstOrDefault(s => s.Name == "LinesScroller" && s.IsEffectivelyVisible);
    var lineList = scroller?.GetVisualDescendants().OfType<ItemsControl>().FirstOrDefault(i => i.Name == "LinesItems");
    // The line at the top of the view (newest first, as the user sees it) and how far down it sits.
    (long Id, double Top)? FirstShown()
    {
        if (scroller is null || lineList is null) return null;
        double y = scroller.Offset.Y;
        return lineList.GetRealizedContainers()
            .Select(c => (Row: c.DataContext as RawRowVM, Top: c.TranslatePoint(default, lineList)?.Y ?? double.NaN, H: c.Bounds.Height))
            .Where(t => t.Row is not null && t.Top + t.H > y).OrderBy(t => t.Top)
            .Select(t => ((long Id, double Top)?)(t.Row!.Row.Id, t.Top - y)).FirstOrDefault();
    }
    // New lines that go in at the top (newer than everything shown), pushing the user's line down.
    var newest = raw.Rows.Count > 0 && raw.Offset == 0 ? raw.Rows[0].Row.TimestampUtc : DateTime.UtcNow;
    (string, DateTime)[] Newest(string ip, int n)
    {
        if (DateTime.UtcNow > newest) newest = DateTime.UtcNow;
        var start = newest;
        newest = newest.AddSeconds(n + 1);
        return Enumerable.Range(1, n).Select(i => (ip, start.AddSeconds(i))).ToArray();
    }
    if (raw.Rows.Count > 25) Pump(raw.ToggleAsync(raw.Rows[25]), 300);
    var openId = raw.Rows.Count > 25 ? raw.Rows[25].Row.Id : -1;
    if (scroller is not null) { scroller.Offset = new Vector(0, 700); Pump(ms: 300); }
    var anchor = FirstShown();
    long total0 = raw.Total ?? 0;
    int offset0 = raw.Offset;
    var someone = raw.Rows.FirstOrDefault()?.Row.Ip ?? "198.51.100.19";
    int before = vm.AutoImports;
    long lines0 = Lines();
    var file = GrowLog(Newest(someone, 2));
    grown.Add(file);
    bool came = WaitImport(before, lines0);
    WaitFor(() => raw.Total > total0, 5000);
    Pump(ms: 500);
    Check(came && raw.Total == total0 + 2,
        $"auto import: a new log file comes in without a click ({total0:N0} -> {raw.Total:N0} lines in the raw log)");
    var now = FirstShown();
    Check(anchor is { } a0 && now is { } n0 && a0.Id == n0.Id && Math.Abs(a0.Top - n0.Top) < 2 && raw.Offset == offset0 + 2
          && raw.Rows.Any(r => r.Row.Id == openId && r.IsExpanded),
        $"auto import: the raw log keeps the same line at the top of the view, newest first ({anchor} -> {now}, {raw.PageText}) and the open line");
    // Enough new lines to push the user's line onto the next page: the page follows it.
    before = vm.AutoImports;
    lines0 = Lines();
    long total1 = raw.Total ?? 0;
    anchor = FirstShown();
    GrowLog(Newest(someone, RawLogViewModel.PageSize + 50), appendTo: file);
    came = WaitImport(before, lines0);
    WaitFor(() => raw.Total > total1, 5000);
    Pump(ms: 500);
    now = FirstShown();
    Check(came && raw.Total == total1 + RawLogViewModel.PageSize + 50 && raw.Offset >= RawLogViewModel.PageSize
          && anchor is { } a1 && now is { } n1 && a1.Id == n1.Id && Math.Abs(a1.Top - n1.Top) < 2 && raw.CanNewer,
        $"auto import: a growing file's {RawLogViewModel.PageSize + 50} new lines push past a page and the same line stays in view ({anchor} -> {now}, {raw.PageText})");
    if (raw.Rows.FirstOrDefault(r => r.IsExpanded) is { } exp) Pump(raw.ToggleAsync(exp), 200);
    Pump(vm.RefreshNowAsync(), 200);   // back to the first page

    // An open IP Addresses entry, on its raw lines, stays open.
    var listFile = ips.ListPath;
    IpList.Save(listFile, new[] { new IpEntry(someone) { Name = "Watched while importing", AddedUtc = DateTime.UtcNow } });
    ips.Reload();
    Page(() => vm.ShowIpAddressesCommand.Execute(null));
    Pump(ms: 300);
    var item = win.GetVisualDescendants().OfType<ListBoxItem>().FirstOrDefault(i => i.DataContext is IpEntryRow r && r.Entry.Address == someone);
    if (item is not null) ClickOn(item);
    WaitFor(() => ips.Detail?.RawLog?.Total is > 0);
    if (Shown("LinesTab") is Button linesTab) ClickOn(linesTab);
    Pump(ms: 400);
    var detail = ips.Detail;
    long entryLines = detail?.RawLog?.Total ?? 0;
    before = vm.AutoImports;
    lines0 = Lines();
    // After its watermark (generated lines can be stamped a little ahead of the clock).
    WaitFor(() => ips.SeenUpTo(someone) is not null);
    var stamp = ips.SeenUpTo(someone) is { } mark && mark >= DateTime.UtcNow ? mark.AddSeconds(2) : DateTime.UtcNow;
    GrowLog(new[] { (someone, stamp) }, appendTo: file);
    came = WaitImport(before, lines0);
    WaitFor(() => ips.Detail?.RawLog?.Total > entryLines, 5000);
    Check(came && ips.Detail == detail && detail is { ShowLines: true } && ips.Selected?.Entry.Address == someone
          && detail.RawLog?.Total == entryLines + 1 && vm.IsIpAddresses,
        $"auto import: an open entry stays open on its raw lines, and its new line shows ({entryLines} -> {detail?.RawLog?.Total})");
    WaitFor(() => ips.HasAlerts, 3000);
    Check(ips.AlertAddresses.Contains(someone), "auto import: an automatic import runs the watch alerts too: " + ips.AlertText);

    // Dismissed (a real click), a busy address stays quiet through more
    // automatic imports; another watched address that comes back still alerts.
    var allLines = vm.CaptureInfoAsync()!.GetAwaiter().GetResult()!.RawLog;
    var other = data.RunAsync(d => d.RawLog.DistinctValues(allLines, RawColumn.Ip)
        .Select(v => v.Value).First(v => v != someone)).GetAwaiter().GetResult();
    if (Shown("AlertDismiss") is Button dismiss) ClickOn(dismiss);
    bool marked = WaitFor(() => ips.DismissedUpTo(someone) is not null, 5000);
    Check(!ips.HasAlerts && marked, "auto import: Dismiss hides the banner and notes how far it was seen");
    before = vm.AutoImports;
    lines0 = Lines();
    var after = (ips.DismissedUpTo(someone) ?? DateTime.UtcNow).AddSeconds(3);
    GrowLog(new[] { (someone, after), (someone, after.AddSeconds(1)) }, appendTo: file);
    came = WaitImport(before, lines0);
    Pump(ms: 1500);   // the alert check runs after the import
    Check(came && !ips.HasAlerts, $"auto import: after Dismiss, more lines from the same address bring no banner ({ips.AlertText})");
    // The other address: watched (opened once, so it has a watermark), then back.
    IpList.Save(listFile, new[]
    {
        new IpEntry(someone) { Name = "Watched while importing", AddedUtc = DateTime.UtcNow },
        new IpEntry(other) { Name = "Another watched one", AddedUtc = DateTime.UtcNow },
    });
    ips.Reload();
    Pump(ms: 300);
    var otherItem = win.GetVisualDescendants().OfType<ListBoxItem>().FirstOrDefault(i => i.DataContext is IpEntryRow r && r.Entry.Address == other);
    if (otherItem is not null) ClickOn(otherItem);
    WaitFor(() => ips.SeenUpTo(other) is not null);
    var otherMark = ips.SeenUpTo(other) ?? DateTime.UtcNow;
    before = vm.AutoImports;
    lines0 = Lines();
    var otherStamp = (otherMark > DateTime.UtcNow ? otherMark : DateTime.UtcNow).AddSeconds(2);
    GrowLog(new[] { (other, otherStamp) }, appendTo: file);
    came = WaitImport(before, lines0);
    WaitFor(() => ips.HasAlerts, 5000);
    Check(came && ips.AlertAddresses.Contains(other) && !ips.AlertAddresses.Contains(someone),
        "auto import: another watched address coming back still alerts: " + ips.AlertText);
    vm.IpAddresses.DismissAlertsCommand.Execute(null);

    // Log sources says how it went.
    Page(() => vm.ShowSourcesCommand.Execute(null));
    Pump(ms: 300);
    Check(row.StatusText.Contains("1 new line") && !row.HasError, "auto import: Log sources shows the last import: " + row.StatusText);
    Shot("63-auto-import");

    // Cleared (a real click): nothing more comes in.
    box = Shown("AutoImportBox") as CheckBox;
    if (box is not null) ClickOn(box);
    Pump(ms: 500);
    before = vm.AutoImports;
    lines0 = Lines();
    GrowLog(new[] { (someone, DateTime.UtcNow) }, appendTo: file);
    bool cameAnyway = WaitFor(() => vm.AutoImports > before, 5000);
    Check(box?.IsChecked == false && !data.Store.GetAutoImport(row.Id) && !cameAnyway && Lines() == lines0,
        "auto import: cleared, a new line waits for Import (nothing in 5 s)");

    // Quick on-off-on-off (no pause between clicks): the box follows each
    // click and never flicks back as the saves come in (Peggy's round 4, CHECK 7).
    if (box is not null)
    {
        var seen = new List<bool?>();
        void Flip(object? _, AvaloniaPropertyChangedEventArgs e) { if (e.Property == Avalonia.Controls.Primitives.ToggleButton.IsCheckedProperty) seen.Add(box.IsChecked); }
        box.PropertyChanged += Flip;
        var at = box.TranslatePoint(new Point(box.Bounds.Width / 2, box.Bounds.Height / 2), win)!.Value;
        win.MouseMove(at);
        for (int i = 0; i < 4; i++)
        {
            win.MouseDown(at, MouseButton.Left);
            win.MouseUp(at, MouseButton.Left);
            Dispatcher.UIThread.RunJobs();
        }
        WaitFor(() => row.Saving == 0, 5000);
        Pump(ms: 500);
        box.PropertyChanged -= Flip;
        Check(string.Join(",", seen) == "True,False,True,False" && box.IsChecked == false && !data.Store.GetAutoImport(row.Id) && vm.WatcherCount == 0,
            $"auto import: quick on-off clicks: the box follows each and stays off, saved off, no watcher ({string.Join(",", seen)}; watchers {vm.WatcherCount})");

        // A reload that read the database before the last click, or while it
        // was being saved, answers after it.
        var began = row.Settled;
        for (int i = 0; i < 2; i++) { win.MouseDown(at, MouseButton.Left); win.MouseUp(at, MouseButton.Left); Dispatcher.UIThread.RunJobs(); }
        WaitFor(() => row.Saving == 0, 5000);
        Pump(ms: 200);
        row.Update(row.Info with { AutoImport = true }, began);
        row.Update(row.Info with { AutoImport = true }, null);
        Check(box.IsChecked == false && !data.Store.GetAutoImport(row.Id), "auto import: a reload older than the last click doesn't change the box");
        row.Update(row.Info with { AutoImport = false }, row.Settled);

        // Another program holds the database, so both saves fail (after 30 s
        // each): the box goes back to what is stored, not to the click before.
        using (var holder = new Microsoft.Data.Sqlite.SqliteConnection("Data Source=" + args[0]))
        {
            holder.Open();
            using var hold = holder.CreateCommand();
            hold.CommandText = "BEGIN IMMEDIATE";
            hold.ExecuteNonQuery();
            for (int i = 0; i < 2; i++) { win.MouseDown(at, MouseButton.Left); win.MouseUp(at, MouseButton.Left); Dispatcher.UIThread.RunJobs(); }
            WaitFor(() => row.Saving == 0, 120_000);
            hold.CommandText = "ROLLBACK";
            hold.ExecuteNonQuery();
        }
        Pump(ms: 300);
        Check(row.Saving == 0 && vm.ImportText?.StartsWith("Couldn't change automatic import") == true && box.IsChecked == false
              && !data.Store.GetAutoImport(row.Id) && vm.WatcherCount == 0,
            $"auto import: saves that fail leave the box as stored (box {box.IsChecked}, watchers {vm.WatcherCount}): {vm.ImportText}");
    }

    // Back as it was: that line imported by hand, the files gone (their lines stay).
    Pump(vm.ImportAllCommand.ExecuteAsync(null), 300);
    foreach (var f in grown) File.Delete(f);
    File.Delete(listFile);
    ips.Reload();
    vm.IpAddresses.DismissAlertsCommand.Execute(null);
    vm.DismissJobCommand.Execute(null);
    vm.Group = VisitorGroup.People;
    Pump(vm.RefreshNowAsync(), 300);
}

RemoveSiteChecks();
SitesChecks();
CountryChecks();
ScrollBarChecks();
LoadMoreChecks();
CountryFlagChecks();

// ------------------------------------------------------- raw log scroll bar
// The raw log's up-and-down bar (David, 2026-12-16) is always shown at the
// right of the view, even when the table is wider than the window and it is
// scrolled sideways. The headings stay on top, over their columns, and move
// sideways with the lines. A resized column, the place kept through new
// lines, a heading tabbed to and the bottom Older lines still work. A narrow
// window, then a wide one.
void ScrollBarChecks()
{
    Page(() => vm.ShowRawLogCommand.Execute(null));
    var raw = vm.RawLog;
    ScrollViewer? Scroller(string name) => win.GetVisualDescendants().OfType<ScrollViewer>().FirstOrDefault(s => s.Name == name && s.IsEffectivelyVisible);
    ItemsControl? Items(string name) => win.GetVisualDescendants().OfType<ItemsControl>().FirstOrDefault(i => i.Name == name && i.IsEffectivelyVisible);
    double oldWidth = win.Width;
    win.Width = 1000;
    Pump(ms: 500);
    var lines = Scroller("LinesScroller");
    var heads = Scroller("HeadScroller");
    var headItems = Items("HeadItems");
    var lineItems = Items("LinesItems");
    if (lines is null || heads is null || headItems is null || lineItems is null || raw.Rows.Count < 60)
    {
        Check(false, $"scroll bar: the raw log's headings and lines are on screen ({raw.Rows.Count} lines)");
        win.Width = oldWidth;
        return;
    }
    var top = TopLevel.GetTopLevel(lines)!;
    Rect InWindow(Visual v) => v.TranslatePoint(default, top) is { } p ? new Rect(p, v.Bounds.Size) : default;
    var vbar = lines.GetVisualDescendants().OfType<Avalonia.Controls.Primitives.ScrollBar>()
        .First(b => b.Orientation == Avalonia.Layout.Orientation.Vertical);
    var hbar = lines.GetVisualDescendants().OfType<Avalonia.Controls.Primitives.ScrollBar>()
        .First(b => b.Orientation == Avalonia.Layout.Orientation.Horizontal);
    // Where each heading and each cell of the first line on screen start.
    double[] Gaps()
    {
        var heading = headItems.GetVisualDescendants().OfType<Button>().Where(b => b.Classes.Contains("colhead")).Select(b => InWindow(b).X).ToArray();
        var view = InWindow(lines);
        var row = lineItems.GetRealizedContainers().Select(c => (C: c, R: InWindow(c))).Where(t => t.R.Bottom > view.Y + 1)
            .OrderBy(t => t.R.Y).Select(t => t.C).FirstOrDefault();
        var cells = row?.GetVisualDescendants().OfType<TextBlock>().Where(t => t.DataContext is RawCellVM && t.Classes.Contains("cell"))
            .Select(t => InWindow(t).X).ToArray() ?? Array.Empty<double>();
        return heading.Length > 0 && heading.Length == cells.Length ? heading.Zip(cells, (h, c) => h - c).ToArray() : Array.Empty<double>();
    }
    bool Lined(double[] was) => Gaps() is { Length: > 0 } now && now.Length == was.Length && now.Zip(was).All(p => Math.Abs(p.First - p.Second) < 1);
    bool InStep() => Math.Abs(heads.Offset.X - lines.Offset.X) < 0.5;
    (long Id, double Top)? FirstShown()
    {
        double y = lines.Offset.Y;
        return lineItems.GetRealizedContainers()
            .Select(c => (Row: c.DataContext as RawRowVM, Top: c.TranslatePoint(default, lineItems)?.Y ?? double.NaN, H: c.Bounds.Height))
            .Where(t => t.Row is not null && t.Top + t.H > y).OrderBy(t => t.Top)
            .Select(t => ((long Id, double Top)?)(t.Row!.Row.Id, t.Top - y)).FirstOrDefault();
    }

    // Narrow: wider than the view. The bar is at the view's right edge, full width (no auto-hide).
    lines.Offset = default;
    Pump(ms: 300);
    var gaps = Gaps();
    var view0 = InWindow(lines);
    var bar0 = InWindow(vbar);
    Check(lines.Extent.Width > lines.Viewport.Width + 1 && !lines.AllowAutoHide && vbar.IsEffectivelyVisible && bar0.Width >= 8
          && Math.Abs(bar0.Right - view0.Right) < 1 && bar0.Right <= top.ClientSize.Width && hbar.IsEffectivelyVisible
          && gaps.Length > 0 && gaps.All(g => Math.Abs(g - gaps[0]) < 1),
        $"scroll bar: a narrow window, the table wider than the view ({lines.Extent.Width:N0} > {lines.Viewport.Width:N0}): "
        + $"the up-and-down bar is at the view's right edge, {bar0.Width:N0} px wide and not hiding ({bar0.Right:N0} of {top.ClientSize.Width:N0}); "
        + "each heading is over its column");

    // Sideways to the far end: the bar stays put, the headings come along.
    double end = lines.Extent.Width - lines.Viewport.Width;
    lines.Offset = new Vector(end, 0);
    Pump(ms: 300);
    var bar1 = InWindow(vbar);
    Check(Math.Abs(lines.Offset.X - end) < 1 && InStep() && Math.Abs(bar1.X - bar0.X) < 0.5 && vbar.IsEffectivelyVisible && Lined(gaps),
        $"scroll bar: scrolled sideways to the end ({lines.Offset.X:N0}), the bar is where it was ({bar1.X:N0}) "
        + $"and the headings moved with the lines ({heads.Offset.X:N0})");

    // Down as well: the headings stay on top.
    double headTop = InWindow(heads).Y;
    lines.Offset = new Vector(end, 900);
    Pump(ms: 300);
    Check(lines.Offset.Y > 0 && Math.Abs(InWindow(heads).Y - headTop) < 0.5 && InStep() && Lined(gaps),
        $"scroll bar: scrolled down too ({lines.Offset.Y:N0}), the headings stay on top, over their columns");
    Shot("74-raw-log-narrow-scrolled");

    // The wheel over the headings scrolls the lines.
    double y0 = lines.Offset.Y;
    var spot = InWindow(heads).Center;
    top.MouseMove(spot);
    top.MouseWheel(spot, new Vector(0, -1));
    Pump(ms: 200);
    Check(lines.Offset.Y > y0 + 10 && InStep(), $"scroll bar: the wheel over the headings scrolls the lines ({y0:N0} -> {lines.Offset.Y:N0})");

    // A column at the right end made wider, and back: still lined up.
    var last = raw.Columns[^1];
    bool custom = last.HasCustomWidth;
    double w0 = last.Width;
    last.SetWidth(w0 + 80);
    Pump(ms: 300);
    lines.Offset = new Vector(lines.Extent.Width - lines.Viewport.Width, lines.Offset.Y);
    Pump(ms: 300);
    bool wider = InStep() && Lined(gaps) && Math.Abs(InWindow(vbar).X - bar0.X) < 0.5;
    last.SetWidth(w0);
    if (!custom)
    {
        typeof(RawColumnVM).GetMethod("LoadWidth", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .Invoke(last, new object?[] { null });
        last.WidthChanged();
        raw.WidthsChanged();
    }
    Pump(ms: 300);
    Check(wider && InStep() && Lined(gaps) && last.Width == w0,
        $"scroll bar: the last column resized and back ({w0:N0} px): the headings and lines still line up, the bar where it was");

    // New lines (keeping the place): the same line at the same height, and sideways where it was.
    lines.Offset = new Vector(end / 2, 700);
    Pump(ms: 300);
    var anchor = FirstShown();
    double x0 = lines.Offset.X;
    Pump(raw.RefreshAsync(raw.Info!, resetPage: false, keepPlace: true), 500);
    var now = FirstShown();
    Check(anchor is { } a && now is { } n && a.Id == n.Id && Math.Abs(a.Top - n.Top) < 2 && Math.Abs(lines.Offset.X - x0) < 1 && InStep(),
        $"scroll bar: keeping the place through a refresh, the same line stays at the same height ({anchor} -> {now}) and sideways ({x0:N0} -> {lines.Offset.X:N0})");

    // A heading tabbed to (brought into view) moves the lines to it.
    lines.Offset = new Vector(0, lines.Offset.Y);
    Pump(ms: 200);
    var lastHead = headItems.GetVisualDescendants().OfType<Button>().Last(b => b.Classes.Contains("colhead"));
    lastHead.BringIntoView();
    Pump(ms: 300);
    Check(lines.Offset.X > 0 && InStep() && Lined(gaps) && InWindow(lastHead).Right <= InWindow(lines).X + lines.Viewport.Width + 1,
        $"scroll bar: a heading brought into view (a Tab to it) moves the lines to it ({lines.Offset.X:N0})");

    // The bottom Older lines, below the lines and on screen, still pages.
    // (The job note at the bottom right sits over it while it shows.)
    vm.DismissJobCommand.Execute(null);
    Pump(ms: 200);
    var older = win.GetVisualDescendants().OfType<Button>().Where(b => b.Content as string == "Older lines" && b.IsEffectivelyVisible)
        .OrderByDescending(b => InWindow(b).Y).FirstOrDefault();
    int offset0 = raw.Offset;
    if (older is { IsEffectivelyEnabled: true })
    {
        ClickOn(older);
        WaitFor(() => raw.Offset > offset0);
        Pump(ms: 300);
    }
    Check(older is not null && InWindow(older).Y >= InWindow(lines).Bottom - 1 && InWindow(older).Bottom <= top.ClientSize.Height
          && raw.Offset == offset0 + RawLogViewModel.PageSize,
        $"scroll bar: the bottom Older lines is below the lines, on screen, and pages ({raw.PageText})");
    raw.NewerCommand.Execute(null);
    Pump(vm.RefreshNowAsync(), 300);

    // Wide: the table fits. No sideways bar; the up-and-down bar is still at the view's right edge.
    win.Width = Math.Max(1900, raw.TableWidth + 500);
    Pump(ms: 500);
    lines.Offset = default;
    Pump(ms: 300);
    var view2 = InWindow(lines);
    var bar2 = InWindow(vbar);
    Check(lines.Extent.Width <= lines.Viewport.Width + 1 && !hbar.IsEffectivelyVisible && vbar.IsEffectivelyVisible
          && Math.Abs(bar2.Right - view2.Right) < 1 && bar2.X > InWindow(lineItems).Right && Lined(gaps),
        $"scroll bar: a wide window ({win.Width:N0}), the table fits: no sideways bar, and the up-and-down bar is at the view's right edge "
        + $"({bar2.Right:N0}), past the table ({InWindow(lineItems).Right:N0})");
    Shot("75-raw-log-wide");
    win.Width = oldWidth;
    Pump(ms: 500);
}

// ------------------------------------------------------- load more (10.15)
// Load more (David, 2026-12-16), by real clicks: next to Older lines, at the
// top and the bottom, a menu adds the next 1,000, 10,000, 100,000 or 500,000
// lines below the ones shown, with no "are you sure". While it works, a bar
// (moving, then filling) says how far it has got, with Stop; finished, the
// bar goes and a tick says how many came, until the view changes. Stop keeps
// what came. New lines don't replace a block; a sort, a filter, Older and
// Newer start again from one page. The database queue is held here and
// there (a job that waits until let go), so each stage stays to be seen.
void LoadMoreChecks()
{
    Control? Shown(string name) => win.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == name && c.IsEffectivelyVisible);
    Rect InWindow(Visual v) => v.TranslatePoint(default, win) is { } p ? new Rect(p, v.Bounds.Size) : default;
    ProgressBar? Bar(string name) => Shown(name)?.GetVisualDescendants().OfType<ProgressBar>().FirstOrDefault();
    var holds = new List<ManualResetEventSlim>();
    ManualResetEventSlim Hold()
    {
        var e = new ManualResetEventSlim(false);
        holds.Add(e);
        _ = data.RunAsync(d => e.Wait(TimeSpan.FromSeconds(60)));
        return e;
    }
    string[] sizes = { "Next 1,000 lines", "Next 10,000 lines", "Next 100,000 lines", "Next 500,000 lines" };
    // Opens a Load more menu by a click: its choices (the menu stays open).
    List<string?> MenuOf(string button)
    {
        CloseMenus();
        if (Shown(button) is not Button b) return new();
        ClickOn(b);
        bool open = WaitFor(() => InPopup<MenuItem>(m => m.Header as string == sizes[0]) is not null, 3000);
        if (!open) Console.WriteLine($"  ({button}: no menu after a click)");
        return Avalonia.Controls.Primitives.OverlayLayer.GetOverlayLayer(win)?.GetVisualDescendants().OfType<MenuItem>()
            .Where(m => m.IsEffectivelyVisible).Select(m => m.Header as string).ToList() ?? new();
    }
    // Picks a size from the bottom Load more's menu, by clicks.
    bool Pick(int size)
    {
        MenuOf("LoadMoreBottom");
        var item = InPopup<MenuItem>(m => m.Header as string == sizes[size]);
        if (item is null) return false;
        ClickOn(item);
        return true;
    }
    void Wait(Func<bool> ok) { WaitFor(ok, 15000); Pump(ms: 300); }
    var raw = vm.RawLog;
    vm.ClearAllFilters();
    vm.DismissJobCommand.Execute(null);
    var groupWas = vm.Group;
    var rangeWas = vm.SelectedRange;
    vm.Group = VisitorGroup.All;
    vm.SelectedRange = vm.Ranges.First(r => r.Days == 0);   // all time
    Page(() => vm.ShowRawLogCommand.Execute(null));
    if (raw.IsSorted) raw.Sort(RawColumn.Time, true);
    Pump(vm.RefreshNowAsync(), 300);
    var scroller = win.GetVisualDescendants().OfType<ScrollViewer>().FirstOrDefault(s => s.Name == "LinesScroller" && s.IsEffectivelyVisible);
    var lineItems = scroller?.GetVisualDescendants().OfType<ItemsControl>().FirstOrDefault(i => i.Name == "LinesItems");
    // Every line of this view, in order: what each load should add.
    List<long> All() => data.RunAsync(d => d.RawLog.Ids(raw.Query(raw.Info!.RawLog, 0, 1_000_000))).GetAwaiter().GetResult();
    var all = All();
    bool Shows(int from, int count) => raw.Rows.Count == count && raw.Rows.Select(r => r.Row.Id).SequenceEqual(all.Skip(from).Take(count));
    int total = (int)(raw.Total ?? 0);
    const int page = RawLogViewModel.PageSize;
    Check(total > 7 * page && all.Count == total && Shows(0, page) && raw.CanLoadMore && scroller is not null && lineItems is not null,
        $"load more: one page of {total:N0} lines, and Load more is on ({raw.PageText})");
    if (total <= 7 * page || scroller is null || lineItems is null) return;

    // The menu, at the top and next to the bottom Older lines.
    var topMenu = MenuOf("LoadMoreTop");
    var bottomMenu = MenuOf("LoadMoreBottom");
    var olderBottom = win.GetVisualDescendants().OfType<Button>().Where(b => b.Content as string == "Older lines" && b.IsEffectivelyVisible)
        .OrderByDescending(b => InWindow(b).Y).FirstOrDefault();
    var loadBottom = Shown("LoadMoreBottom");
    Check(topMenu.SequenceEqual(sizes) && bottomMenu.SequenceEqual(sizes) && olderBottom is not null && loadBottom is not null
          && Math.Abs(InWindow(loadBottom).Y - InWindow(olderBottom).Y) < 2 && InWindow(loadBottom).Right <= InWindow(olderBottom).X,
        $"load more: Load more, at the top and just left of the bottom Older lines, offers {string.Join(", ", bottomMenu)} "
        + $"(top: {topMenu.Count} choices; bottom at {(loadBottom is null ? "-" : InWindow(loadBottom).ToString())}, Older lines at {(olderBottom is null ? "-" : InWindow(olderBottom).ToString())})");
    Shot("82-raw-log-load-more-menu");

    // Next 1,000: below the page, at once, with no question; the view stays put.
    var rows0 = raw.Rows;
    var firstPage = raw.Rows.ToList();
    scroller.Offset = new Vector(0, 300);
    Pump(ms: 200);
    double y0 = scroller.Offset.Y;
    bool picked = Pick(0);
    Wait(() => !raw.IsLoadingMore && raw.LoadedText is not null);
    bool asked = win.OwnedWindows.Count > 0 || InPopup<TextBlock>(t => t.Text?.Contains("sure", StringComparison.OrdinalIgnoreCase) == true) is not null;
    Check(picked && !asked && ReferenceEquals(raw.Rows, rows0) && raw.Rows.Take(page).SequenceEqual(firstPage) && Shows(0, 2 * page)
          && raw.Offset == 0 && raw.PageText == $"Lines 1-2,000 of {total:N0}" && Math.Abs(scroller.Offset.Y - y0) < 1,
        $"load more: Next 1,000 lines adds the next 1,000 below the page at once, with no question, and the view stays put ({raw.PageText})");
    Check(raw.LoadedText?.StartsWith("✓ 1,000 more lines loaded in ") == true && !raw.LoadedWarn
          && (Shown("LoadedTop") as TextBlock)?.Text == raw.LoadedText && (Shown("LoadedBottom") as TextBlock)?.Text == raw.LoadedText
          && Shown("LoadedBanner") is Border { } done && !done.Classes.Contains("warn")
          && Shown("LoadingBanner") is null && Shown("LoadingBottom") is null && Shown("LoadMoreBottom") is Button { IsEffectivelyEnabled: true },
        $"load more: finished, no bar: a tick says how many came, above the lines and at the bottom (\"{raw.LoadedText}\")");
    scroller.Offset = default;
    Shot("83-raw-log-load-more-done");

    // While it finds which lines come next: a moving bar, with Stop; the
    // buttons wait. New lines meanwhile (Refresh keeping the place) wait too.
    var h1 = Hold();
    picked = Pick(2);   // the next 100,000: more than are left
    Pump(ms: 300);
    var bar = Bar("LoadingBanner");
    var barBottom = Bar("LoadingBottom");
    Check(picked && raw.IsLoadingMore && raw.LoadMoreFinding && bar is { IsIndeterminate: true } && barBottom is { IsIndeterminate: true }
          && raw.LoadMoreText == "Finding the next lines..." && Shown("StopTop") is Button && Shown("StopBottom") is Button
          && Shown("LoadedBanner") is null && Shown("LoadMoreBottom") is null
          && Shown("LoadMoreTop") is Button { IsEffectivelyEnabled: false } && !raw.CanOlder && !raw.CanNewer && raw.Rows.Count == 2 * page,
        $"load more: while it finds the next lines, a moving bar says so, with Stop, above the lines and at the bottom; the buttons wait (\"{raw.LoadMoreText}\")");
    vm.RefreshKeepingPlace();   // as when an automatic import brings new lines
    var h2 = Hold();            // after the ids and the refresh's own query
    h1.Set();
    Wait(() => !raw.LoadMoreFinding);
    var h3 = Hold();            // after the first part
    h2.Set();
    Wait(() => raw.LoadMoreDone >= 5000);
    int left = total - 2 * page;
    Check(raw.IsLoadingMore && bar is { IsIndeterminate: false, Value: 5000 } && bar.Maximum == left && barBottom?.Value == 5000
          && raw.LoadMoreText == $"Loading 5,000 of {left:N0} more lines..." && Shows(0, 2 * page + 5000)
          && raw.PageText == $"Lines 1-7,000 of {total:N0}",
        $"load more: as lines come, the bar fills and says how many of how many, and they're in the list at once ({raw.LoadMoreText} {raw.PageText})");
    // The window still answers: the lines scroll to the last one so far.
    scroller.Offset = new Vector(0, scroller.Extent.Height);
    Pump(ms: 400);
    int lastIndex = lineItems.GetRealizedContainers().Select(c => lineItems.IndexFromContainer(c)).DefaultIfEmpty(-1).Max();
    Check(raw.IsLoadingMore && lastIndex == raw.Rows.Count - 1,
        $"load more: while it works, the lines still scroll, to the last one come so far (line {lastIndex + 1:N0})");
    Shot("84-raw-log-load-more-loading");
    // Stop: what came stays.
    var stop = Shown("StopBottom") as Button;
    if (stop is not null) ClickOn(stop);
    bool stopping = raw.IsLoadingMore && raw.LoadMoreText == "Stopping...";
    h3.Set();
    Wait(() => !raw.IsLoadingMore);
    Check(stop is not null && stopping && ReferenceEquals(raw.Rows, rows0) && Shows(0, 2 * page + 5000)
          && raw.LoadedText == "Stopped: 5,000 more lines loaded." && raw.LoadedWarn
          && Shown("LoadedBanner") is Border { } warned && warned.Classes.Contains("warn")
          && raw.CanLoadMore && raw.PageText == $"Lines 1-7,000 of {total:N0}",
        $"load more: Stop says Stopping..., then keeps the 5,000 that came, says so in the warning colour, and Load more can go on (\"{raw.LoadedText}\")");
    Check(ReferenceEquals(raw.Rows, rows0) && raw.Rows.Count == 2 * page + 5000 && raw.Offset == 0 && raw.Total == total,
        $"load more: the refresh for new lines waited for it, and kept the block ({raw.PageText})");

    // The rest: all of them, and nothing more to load.
    picked = Pick(1);
    Wait(() => !raw.IsLoadingMore && raw.LoadedText?.StartsWith("✓") == true);
    Check(picked && Shows(0, total) && raw.LoadedText?.StartsWith($"✓ {left - 5000:N0} more lines loaded in ") == true
          && raw.LoadedText.EndsWith("That's all of them.") && !raw.CanLoadMore && !raw.CanOlder
          && Shown("LoadMoreBottom") is Button { IsEffectivelyEnabled: false } && raw.PageText == $"Lines 1-{total:N0} of {total:N0}",
        $"load more: the last {left - 5000:N0} come, it says that's all, and Load more and Older lines are off (\"{raw.LoadedText}\")");
    scroller.Offset = new Vector(0, scroller.Extent.Height);
    Pump(ms: 400);
    lastIndex = lineItems.GetRealizedContainers().Select(c => lineItems.IndexFromContainer(c)).DefaultIfEmpty(-1).Max();
    Check(lastIndex == total - 1, $"load more: the lines scroll to the very last of all {total:N0} (line {lastIndex + 1:N0})");
    scroller.Offset = default;
    Pump(ms: 200);

    // New lines imported while the block is shown don't replace it: it
    // stays, under them (newest first).
    var newest = new[] { raw.Rows[0].Row.TimestampUtc, DateTime.UtcNow }.Max();
    var someone = raw.Rows[0].Row.Ip;
    var file = GrowLog(Enumerable.Range(1, 3).Select(i => (someone, newest.AddSeconds(i))));
    foreach (var s in vm.LogSources.ToList()) Pump(data.ImportAsync(s.Id, null, CancellationToken.None), 100);
    vm.RefreshKeepingPlace();
    Wait(() => raw.Total == total + 3);
    Check(ReferenceEquals(raw.Rows, rows0) && raw.Rows.Count == total && raw.Offset == 3 && raw.CanNewer && raw.LoadedText is not null
          && raw.PageText == $"Lines 4-{total + 3:N0} of {total + 3:N0}",
        $"load more: 3 new lines imported while the block is shown don't replace it; it stays, below them ({raw.PageText})");
    File.Delete(file);   // its lines stay imported
    total += 3;
    all = All();

    // Newer, Older: one page again.
    if (win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.Content as string == "Newer lines" && b.IsEffectivelyVisible) is { } newer) ClickOn(newer);
    Wait(() => raw.Rows.Count == page);
    Check(raw.Offset == 0 && Shows(0, page) && raw.LoadedText is null && Shown("LoadedBanner") is null,
        $"load more: Newer lines goes back to one page, the newest ({raw.PageText})");
    Pump(raw.LoadMoreCommand.ExecuteAsync("1000"), 300);
    var older = win.GetVisualDescendants().OfType<Button>().Where(b => b.Content as string == "Older lines" && b.IsEffectivelyVisible)
        .OrderBy(b => InWindow(b).Y).FirstOrDefault();
    if (older is not null) ClickOn(older);
    Wait(() => raw.Offset == 2 * page);
    Check(older is not null && raw.Offset == 2 * page && Shows(2 * page, page) && raw.LoadedText is null
          && raw.PageText == $"Lines 2,001-3,000 of {total:N0}",
        $"load more: after a block of 2,000, Older lines shows the page after it ({raw.PageText})");

    // A sort while it works ends it and starts again from one page.
    Pump(vm.RefreshNowAsync(), 300);
    var h4 = Hold();
    Pick(1);
    Pump(ms: 200);
    bool wasLoading = raw.IsLoadingMore;
    raw.Sort(RawColumn.Status, true);
    bool endedAtOnce = !raw.IsLoadingMore;
    h4.Set();
    Wait(() => raw.SortBy == RawColumn.Status && raw.Rows.Count == page && !raw.IsLoadingMore);
    Pump(ms: 500);
    Check(wasLoading && endedAtOnce && raw.Rows.Count == page && raw.Offset == 0 && raw.LoadedText is null
          && Shown("LoadingBanner") is null && Shown("LoadedBanner") is null && raw.Rows.Zip(raw.Rows.Skip(1)).All(p => p.First.Row.Status >= p.Second.Row.Status),
        $"load more: a sort while it works ends it at once and starts again from one page, sorted, with no message left ({raw.PageText})");
    raw.Sort(RawColumn.Time, true);
    Wait(() => !raw.IsSorted && raw.Rows.Count == page);

    // A filter on a block starts again from one page.
    Pump(raw.LoadMoreCommand.ExecuteAsync("1000"), 300);
    int blockCount = raw.Rows.Count;
    vm.AddFilter(FilterField.Status, "200", FilterAction.ShowOnly);
    Wait(() => raw.Rows.Count <= page && vm.Filters.Count > 0);
    Pump(vm.RefreshNowAsync(), 300);
    Check(blockCount == 2 * page && raw.Rows.Count == page && raw.Offset == 0 && raw.Rows.All(r => r.Row.Status == 200) && raw.LoadedText is null,
        $"load more: a filter on a block of {blockCount:N0} starts again from one page ({raw.PageText})");

    foreach (var h in holds) h.Set();
    vm.ClearAllFilters();
    vm.Group = groupWas;
    vm.SelectedRange = rangeWas;
    Pump(vm.RefreshNowAsync(), 300);
}

// ------------------------------------------------------- remove site
// Remove site (REQUIREMENTS 5.9), by real clicks on Log sources. A second
// site with a folder of its own is asked about, then removed while another
// program holds the database for a moment, so the busy state can be seen.
// The app says when it is done, shows the other site, and keeps nothing of
// the removed one: no watcher, profile, or view in Back and Forward. Its log
// files stay, and it comes back whole from them. A folder's Remove says the
// same, an empty site goes at once, and the last site can go too (it then
// comes back from its folders, for the checks after these).
// ------------------------------------------------------- sites
// The Sites screen (REQUIREMENTS 16; David, 2026-12-16): each site with
// its folders, lines, dates and last import. The ones ticked are shown
// together, the raw log says which site a line is from, and picking a site
// in the site box shows it alone again.
// ------------------------------------------------------- countries (6.7)
// The made-up country file (FakeCountryFile: the documentation ranges, with
// gaps) was found in the data folder's geo folder at start, and each address
// got its country. The raw log has a Country column after the address, with
// the name as a tooltip, a value list, a cell menu and a query; the
// visitors, flags and IP lists show it; Settings shows the file and the
// attribution, as About does; Choose file... takes a newer month, and turns
// down a file named otherwise or one that can't be read.
void CountryChecks()
{
    var table = NetLogEyes.Core.Geo.CountryTable.Load(countryFile);
    string Label(string code) => NetLogEyes.Core.Geo.CountryTable.Label(code);
    Control? Shown(string name) => win.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == name && c.IsEffectivelyVisible);
    bool HeadingShown(string text) => win.GetVisualDescendants().OfType<TextBlock>().Any(t => t.Text == text && t.IsEffectivelyVisible);
    long RawTotal()
    {
        Page(() => vm.ShowRawLogCommand.Execute(null));
        Pump(vm.RefreshNowAsync(), 300);
        return vm.RawLog.Total ?? -1;
    }
    vm.ClearAllFilters();
    vm.DismissJobCommand.Execute(null);
    var groupWas = vm.Group;
    var rangeWas = vm.SelectedRange;
    bool maskWas = vm.MaskIps;
    vm.Group = VisitorGroup.All;
    vm.SelectedRange = vm.Ranges.First(r => r.Days == 0);   // all time
    vm.MaskIps = false;
    long all = RawTotal();

    // Each line's country, kept with its address, in a column after it.
    var col = vm.RawLog.AllColumns.FirstOrDefault(c => !c.IsExtra && c.Column == RawColumn.Country);
    var keys = vm.RawLog.Columns.Select(c => c.Key).ToList();
    var cells = vm.RawLog.Rows.Select(r => r.Cells.FirstOrDefault(c => c.Column == col)).ToList();
    Check(col is { IsVisible: true } && keys.IndexOf("Country") == keys.IndexOf("Ip") + 1 && cells.Count > 0
          && cells.All(c => c is not null && c.Text == table.Lookup(c.Row.Row.Ip)) && cells.Any(c => c!.Text.Length == 2)
          && HeadingShown("COUNTRY"),
        $"countries: the raw log has a Country column after the address, each line's from the file: {string.Join(",", cells.Take(8).Select(c => c?.Text))} ({string.Join(",", keys)})");
    var named = cells.FirstOrDefault(c => c is { Text.Length: 2 });
    Check(named is not null && named.ToolTip == NetLogEyes.Core.Geo.CountryTable.NameOf(named.Text) && named.ToolTip != named.Text
          && col!.HeaderTip.Contains("not where the person is"),
        $"countries: a code's tooltip is its country's name ({named?.Text}: {named?.ToolTip}); the heading says what the column means");

    // The heading's menu: the countries, named, with how many lines each.
    var head = Heading(RawColumn.Country);
    if (head is not null) ClickOn(head);
    WaitFor(() => col?.Menu is { Loading: false, IsList: true });
    var values = col?.Menu?.Values.ToList() ?? new();
    Check(head is not null && values.Count > 1 && values.Sum(v => v.Count) == all
          && values.All(v => v.Value.Length == 0 ? v.Text == "(empty)" : v.Text == Label(v.Value))
          && values.Any(v => v.Text == "DE (Germany)") && values.Any(v => v.Value.Length == 0),
        "countries: the heading's menu lists the countries, named, with counts: " + string.Join(", ", values.Select(v => $"{v.Text} {v.Count}")));
    if (head?.Flyout is Flyout countryFlyout && countryFlyout.Content is Control cc && TopLevel.GetTopLevel(cc) is { } countryPopup)
        Shot("79-country-raw-log", countryPopup);
    else Shot("79-country-raw-log");
    CloseMenus();

    // A cell's menu: Show only that country, on every screen.
    var deCell = vm.RawLog.Rows.SelectMany(r => r.Cells).FirstOrDefault(c => c.Column == col && c.Text == "DE");
    var showDe = deCell is null ? null : vm.RawLog.CellMenu(deCell).FirstOrDefault(m => m.Header == "Show only country \"DE (Germany)\"");
    showDe?.Command?.Execute(null);
    long de = RawTotal();
    Check(showDe is not null && vm.IsShownOnly(FilterField.Country, "DE") && de > 0 && de < all
          && vm.RawLog.Rows.All(r => r.Row.Country == "DE") && vm.Filters.Any(c => c.Text == "Only country: DE (Germany)"),
        $"countries: right-click a country, Show only: only its lines ({de:N0} of {all:N0}): " + Chips());
    Page(() => vm.ShowBotsCommand.Execute(null));
    Pump(ms: 300);
    var deVisitors = vm.Bots.Visitors.ToList();
    Check(deVisitors.Count > 0 && deVisitors.All(v => v.Country == "DE"),
        $"countries: the filter narrows the visitors too ({deVisitors.Count} visitors, all DE)");
    vm.ClearAllFilters();

    // The query language.
    RawTotal();
    var q = vm.RawLog.QueryBox;
    q.Text = "country = 'de'";
    q.Apply();
    long asked = RawTotal();
    vm.ClearAllFilters();   // a second query would narrow the first
    q.Text = "country = ''";
    q.Apply();
    long blank = RawTotal();
    Check(asked == de && vm.RawLog.Rows.Count > 0 && blank == values.FirstOrDefault(v => v.Value.Length == 0)?.Count
          && vm.RawLog.Rows.All(r => r.Row.Country.Length == 0) && q.HelpColumns.Any(c => c.Name == "country"),
        $"countries: the query country = 'de' finds the same lines ({asked:N0}), and country = '' those with none ({blank:N0})");
    q.Text = "";
    vm.ClearAllFilters();

    // The visitors, flags and IP lists show it too.
    Page(() => vm.ShowBotsCommand.Execute(null));
    Pump(ms: 300);
    var visitors = vm.Bots.Visitors.ToList();
    var flags = vm.Flags.Items.ToList();
    Check(visitors.Count > 0 && visitors.All(v => v.Country == table.Lookup(v.Row.Ip) && v.CountryTip == NetLogEyes.Core.Geo.CountryTable.NameOf(v.Country))
          && visitors.Any(v => v.Country.Length == 2) && flags.All(f => f.Country == table.Lookup(f.Flag.Ip)) && HeadingShown("Country"),
        $"countries: the visitors list has a Country column ({string.Join(",", visitors.Take(8).Select(v => v.Country))}), and the flags ({flags.Count})");
    var coded = visitors.FirstOrDefault(v => v.Country.Length == 2);
    var hideCountry = coded?.Filter.Menu.FirstOrDefault(m => m.Header == $"Hide country \"{Label(coded.Country)}\"");
    Check(hideCountry?.Command is not null && coded!.Filter.Menu.Any(m => m.Header == $"Show only country \"{Label(coded.Country)}\""),
        $"countries: a visitor's right-click menu offers Show only and Hide for its country ({coded?.Country})");
    Shot("80-country-bots");
    // IP Addresses: a single address's country by its name in the list
    // (the list is narrow: no column of its own) and in its header; none
    // for a range, whose addresses each show theirs in a column. (The
    // user's list is put back afterwards.)
    var ips = vm.IpAddresses;
    var listWas = File.Exists(ips.ListPath) ? File.ReadAllBytes(ips.ListPath) : null;
    var one = visitors.FirstOrDefault(v => v.Country == "DE")?.Row.Ip ?? "198.51.100.4";
    IpList.Save(ips.ListPath, new[]
    {
        new IpEntry(one) { Name = "Someone in Germany", AddedUtc = DateTime.UtcNow },
        new IpEntry("198.51.100.0/24") { Name = "A documentation range", AddedUtc = DateTime.UtcNow },
    });
    ips.Reload();
    Page(() => vm.ShowIpAddressesCommand.Execute(null));
    Pump(ms: 300);
    var entries = ips.Rows.ToList();
    var single = entries.FirstOrDefault(e => e.Entry.Address == one);
    var range = entries.FirstOrDefault(e => e.Entry.Address.Contains('/'));
    ips.Select(one);
    WaitFor(() => ips.Detail?.Entry.Address == one);
    var header = ips.Detail?.CountryText;
    Pump(ms: 300);
    var codes = win.GetVisualDescendants().OfType<TextBlock>().Where(t => t.Name == "EntryCountry" && t.IsEffectivelyVisible).ToList();
    Check(entries.Count == 2 && single?.Country == "DE" && single.CountryTip == "Germany" && range?.Country == ""
          && header == "DE (Germany)" && codes.Count == 1 && codes[0].Text == "DE" && codes[0].DataContext == single
          && ToolTip.GetTip(codes[0]) as string == "Germany",
        $"countries: IP Addresses shows a single address's country by its name in the list and in its header ({single?.Country}, "
        + $"\"{header}\"; {codes.Count} shown), none for a range");
    ips.Select("198.51.100.0/24");
    WaitFor(() => ips.Detail?.Entry.Address == "198.51.100.0/24");
    ips.Detail?.ListMembersCommand.Execute(null);
    WaitFor(() => ips.Detail?.Members.Count > 0);
    var members = ips.Detail?.Members.ToList() ?? new();
    Pump(ms: 300);
    Check(members.Count > 0 && members.All(m => m.Country == table.Lookup(m.Member.Ip)) && members.Any(m => m.Country == "FR")
          && ips.Detail!.CountryText.Length == 0 && HeadingShown("Country"),
        $"countries: the addresses in a range each show theirs ({string.Join(",", members.Take(8).Select(m => m.Country))}); the range's header none");
    if (listWas is null) File.Delete(ips.ListPath); else File.WriteAllBytes(ips.ListPath, listWas);
    ips.Reload();

    // The recent visitors picker (Settings, Exclude).
    Pump(vm.LoadRecentAsync(), 100);
    var recent = vm.RecentAddresses.ToList();
    Check(recent.Count > 0 && recent.All(r => r.Country == table.Lookup(r.Ip) && r.CountryTip == NetLogEyes.Core.Geo.CountryTable.NameOf(r.Country)),
        $"countries: the recent visitors picker shows each address's country ({string.Join(",", recent.Take(8).Select(r => r.Country))})");

    // Settings: the file in use and the attribution; About credits it.
    Page(() => vm.ShowSettingsCommand.Execute(null));
    Pump(ms: 300);
    Shown("CountriesPanel")?.BringIntoView();
    Pump(ms: 300);
    var fileText = Shown("CountryFileText") as TextBlock;
    var link = Shown("DbIpLink") as Button;
    Check(Shown("CountriesPanel") is not null && fileText?.Text == $"{table.FileName} (November 2026), {table.Ranges:N0} address ranges."
          && link?.Content as string == "IP Geolocation by DB-IP" && Shown("ChooseCountryFileButton") is not null,
        $"countries: Settings shows the file in use, its month and the attribution: {fileText?.Text}");
    Shot("81-country-settings");
    Page(() => vm.ShowAboutCommand.Execute(null));
    Pump(ms: 300);
    Check(Shown("DbIpLink") is Button { Content: "IP Geolocation by DB-IP" }
          && vm.About.Credits.Any(c => c.Name == "DB-IP IP to Country Lite" && c.Licence == "CC BY 4.0"),
        "countries: About credits DB-IP (CC BY 4.0) with the attribution's link");

    // Choose file...: one named otherwise, and one that can't be read, are turned down.
    var files = Path.Combine(args[1], "country-files");
    Directory.CreateDirectory(files);
    var odd = NetLogEyes.Core.Testing.FakeCountryFile.Write(files, "countries.csv.gz");
    Pump(vm.UseCountryFileAsync(odd), 100);
    Check(vm.CountryStatus?.Contains("isn't named the way DB-IP names its files") == true && vm.Countries?.FileName == table.FileName,
        "countries: Choose file turns down a file not named as DB-IP names them: " + vm.CountryStatus);
    var newerName = NetLogEyes.Core.Testing.FakeCountryFile.Name("2026-12");
    var newer = Path.Combine(files, newerName);
    var copied = Path.Combine(config, "geo", newerName);
    File.WriteAllBytes(newer, new byte[] { 0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 });
    Pump(vm.UseCountryFileAsync(newer), 100);
    Check(vm.CountryStatus?.StartsWith("Couldn't use " + newerName) == true && !File.Exists(copied) && vm.Countries?.FileName == table.FileName,
        "countries: Choose file turns down a file that can't be read, and copies nothing: " + vm.CountryStatus);

    // A newer month: copied in, used, and every address gets its country
    // again, under the banner. (DE becomes GB in it.)
    NetLogEyes.Core.Testing.FakeCountryFile.Write(files, newerName, NetLogEyes.Core.Testing.FakeCountryFile.Csv.Replace(",DE", ",GB"));
    var choose = vm.UseCountryFileAsync(newer);
    string? banner = null;
    while (!choose.IsCompleted)
    {
        Dispatcher.UIThread.RunJobs();
        AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        if (banner is null && vm.RecheckText is { } b && b.Contains("country of each address")) banner = b;
        Thread.Sleep(5);
    }
    Pump(ms: 300);
    var after = data.RunAsync(d => (d.Store.CountryFile, d.Store.CountriesToDo)).GetAwaiter().GetResult();
    Check(File.Exists(copied) && vm.Countries?.FileName == newerName && after.CountryFile == newerName && after.CountriesToDo == 0
          && banner is not null && vm.CountryStatus?.StartsWith("Every address has its country from this file") == true
          && vm.CountryFileText.StartsWith(newerName + " (December 2026)"),
        $"countries: Choose file takes a newer month: copied into the data folder, every address worked out again under the banner (\"{banner}\"): {vm.CountryStatus}");
    RawTotal();
    var moved = vm.RawLog.Rows.Where(r => table.Lookup(r.Row.Ip) == "DE").ToList();
    Check(moved.Count > 0 && moved.All(r => r.Row.Country == "GB") && !vm.RawLog.Rows.Any(r => r.Row.Country == "DE"),
        $"countries: the lines show the newer file's countries ({moved.Count} lines from DE to GB)");
    Pump(vm.UseCountryFileAsync(countryFile), 100);
    Check(vm.CountryStatus == $"It's in the data folder now, but a newer file is in use: {newerName}." && vm.Countries?.FileName == newerName,
        "countries: the older month chosen again leaves the newer one in use: " + vm.CountryStatus);

    // No file at all: nothing is looked up, the stored countries stay, and
    // Settings says how to get one. Then the files come back.
    var geoFolder = Path.Combine(config, "geo");
    foreach (var f in Directory.GetFiles(geoFolder)) File.Move(f, f + ".off");
    Pump(vm.LoadCountriesAsync(), 100);
    bool storeHasNone = data.RunAsync(d => d.Store.Countries is null && !d.Store.NeedsCountries && d.Store.CountryFile == newerName)
        .GetAwaiter().GetResult();
    var noFile = (vm.Countries, vm.CountryFileText, Lookup: vm.CountryOf(one));
    RawTotal();
    bool kept = vm.RawLog.Rows.Any(r => r.Row.Country == "GB");
    foreach (var f in Directory.GetFiles(geoFolder, "*.off")) File.Move(f, f[..^4]);
    Pump(vm.LoadCountriesAsync(), 100);
    Check(noFile.Countries is null && noFile.CountryFileText == MainViewModel.NoCountryFile && noFile.Lookup == "" && storeHasNone && kept
          && vm.Countries?.FileName == newerName,
        $"countries: with no file nothing is looked up and Settings says so (\"{noFile.CountryFileText}\"); the stored ones stay; the file back, it's used again");

    vm.Group = groupWas;
    vm.SelectedRange = rangeWas;
    vm.MaskIps = maskWas;
    vm.DismissJobCommand.Execute(null);
    Pump(vm.RefreshNowAsync(), 300);
}

// ------------------------------------------------------- country flags
// Flags in the raw log only (6.7.14, David). The Country column's cells
// have a template of their own (FlagTextBlock: the flag, then the code), and
// an opened line's Country has the flag before the name. A flag is decoded
// the first time it is drawn, then kept. LAN, empty and unknown codes get
// none, and their text lines up with the codes'. On screen a flag is its
// file's pixels scaled 2 to 1 on whole pixels, with a thin line over its
// edge in either theme; at 200% it is the file's pixels one for one. A click
// on the flag still opens the line, a right-click still offers Show only and
// Hide, and its tooltip still names the country. No other screen has flags,
// but an address's lines on IP Addresses (the raw log again) do.
// Shots 85 to 89: dark and light, closed and opened, and 200%.
void CountryFlagChecks()
{
    var raw = vm.RawLog;
    string Label(string code) => NetLogEyes.Core.Geo.CountryTable.Label(code);
    Rect InWindow(Visual v) => v.TranslatePoint(default, win) is { } p ? new Rect(p, v.Bounds.Size) : default;
    Avalonia.Media.Color Res(Control c, string key) =>
        c.TryFindResource(key, c.ActualThemeVariant, out var v) && v is Avalonia.Media.ISolidColorBrush b ? b.Color : default;
    vm.ClearAllFilters();
    vm.DismissJobCommand.Execute(null);
    var groupWas = vm.Group;
    var rangeWas = vm.SelectedRange;
    bool maskWas = vm.MaskIps;
    vm.Group = VisitorGroup.All;
    vm.SelectedRange = vm.Ranges.First(r => r.Days == 0);   // all time
    vm.MaskIps = false;
    vm.IsLight = false;
    int decodedBefore = NetLogEyes.App.Controls.CountryFlags.Decoded;

    // The newest lines, so they are on top: one from this machine (::1, a
    // LAN address), then one from each country in the made-up file and one
    // from its gap (no country).
    Page(() => vm.ShowRawLogCommand.Execute(null));
    if (raw.IsSorted) raw.Sort(RawColumn.Time, true);
    Pump(vm.RefreshNowAsync(), 300);
    var inv = System.Globalization.CultureInfo.InvariantCulture;
    var newest = new[] { raw.Rows.Count > 0 ? raw.Rows[0].Row.TimestampUtc : DateTime.UtcNow, DateTime.UtcNow }.Max().AddSeconds(20);
    var folder = vm.LogSources.First().Path;
    var lastLog = Directory.GetFiles(folder, "u_ex*.log").OrderByDescending(f => f, StringComparer.Ordinal).First();
    var header = File.ReadLines(lastLog).TakeWhile(l => l.StartsWith('#')).ToList();
    var fields = header.Last(l => l.StartsWith("#Fields:")).Split(' ').Skip(1).ToList();
    var template = File.ReadLines(lastLog).First(l => !l.StartsWith('#'));
    string[] newcomers = { "::1", "192.0.2.201", "192.0.2.150", "203.0.113.20", "203.0.113.200", "2001:db8::5", "203.0.113.60" };
    var added = newcomers.Select((ip, i) =>
    {
        var line = template.Split(' ');
        var t = newest.AddSeconds(-i);
        line[fields.IndexOf("date")] = t.ToString("yyyy-MM-dd", inv);
        line[fields.IndexOf("time")] = t.ToString("HH:mm:ss", inv);
        line[fields.IndexOf("c-ip")] = ip;
        return string.Join(' ', line);
    });
    var lanFile = Path.Combine(folder, $"u_ex{newest.ToString("yyMMdd", inv)}_flags.log");
    File.WriteAllLines(lanFile, header.Concat(added));
    foreach (var s in vm.LogSources.ToList()) Pump(data.ImportAsync(s.Id, null, CancellationToken.None), 100);
    Pump(vm.RefreshNowAsync(), 300);
    win.MouseMove(new Point(1, 1));   // no line under the pointer
    var scroller = win.GetVisualDescendants().OfType<ScrollViewer>().FirstOrDefault(s => s.Name == "LinesScroller" && s.IsEffectivelyVisible);
    var lines = scroller?.GetVisualDescendants().OfType<ItemsControl>().FirstOrDefault(i => i.Name == "LinesItems");
    if (scroller is not null) scroller.Offset = default;
    Pump(ms: 600);

    // The cells on screen: each line's Country cell is a FlagTextBlock, every other cell a plain TextBlock.
    List<TextBlock> CellsShown() => lines is null || scroller is null ? new()
        : lines.GetVisualDescendants().OfType<TextBlock>()
            .Where(t => t.DataContext is RawCellVM && t.IsEffectivelyVisible && InWindow(t).Intersects(InWindow(scroller))).ToList();
    var cells = CellsShown();
    var country = cells.OfType<NetLogEyes.App.Controls.FlagTextBlock>().ToList();
    int linesShown = cells.Select(t => ((RawCellVM)t.DataContext!).Row).Distinct().Count();
    var topCodes = raw.Rows.Take(newcomers.Length).Select(r => r.Row.Country).ToList();
    Check(topCodes.SequenceEqual(newcomers.Select(vm.CountryOf)) && topCodes[0] == "LAN" && topCodes[^1] == ""
          && country.Count == linesShown && linesShown > 10
          && country.All(t => t.DataContext is RawCellVM { IsCountry: true } c && t.Code == c.Text && t.Text == c.Text)
          && cells.Where(t => t is not NetLogEyes.App.Controls.FlagTextBlock).All(t => t.DataContext is RawCellVM { IsCountry: false }),
        $"flags: each line's Country cell has a template of its own ({country.Count} for {linesShown} lines on screen); the other cells are text "
        + $"(the newest lines: {string.Join(",", topCodes.Select(c => c.Length == 0 ? "(none)" : c))})");

    // Where the flags are drawn: before the code, where the other cells'
    // text starts, centred on the line; none for LAN and empty, whose text
    // starts where the codes' does.
    double textLeft = cells.First(t => t is not NetLogEyes.App.Controls.FlagTextBlock).Padding.Left;
    var flagged = country.Where(t => NetLogEyes.App.Controls.CountryFlags.For(t.Code) is not null).ToList();
    var lan = country.FirstOrDefault(t => t.Text == "LAN");
    var empty = country.FirstOrDefault(t => string.IsNullOrEmpty(t.Text));
    bool Centred(NetLogEyes.App.Controls.FlagTextBlock t) =>
        Math.Abs(t.FlagBounds.Center.Y - (t.Padding.Top + t.TextLayout.Height / 2)) <= 0.5;
    var codesShown = flagged.Select(t => t.Code).Distinct().ToList();
    Check(flagged.Count > 0 && codesShown.Count >= 5 && codesShown.Contains("JP")
          && flagged.All(t => t.FlagBounds is { Width: 16, Height: 12 } fb && fb.X == textLeft && Centred(t))
          && lan is { FlagBounds.Width: 0 } && empty is { FlagBounds.Width: 0 }
          && country.All(t => t.Padding.Left == textLeft + 16 + 5)
          && cells.Where(t => t is not NetLogEyes.App.Controls.FlagTextBlock).All(t => t.Padding.Left == textLeft),
        $"flags: a 16 x 12 flag before each code that has one ({string.Join(" ", codesShown)}), where the other cells' text starts ({textLeft}), centred on the line "
        + $"(at {flagged.FirstOrDefault()?.FlagBounds}); none for LAN ({lan is not null}) or empty ({empty is not null}); every code's text starts at {textLeft + 21}");

    // The column keeps its width (76), and a double-click fit keeps the
    // flag's room: no code is cut short either way.
    var countryCol = raw.Columns.First(c => c.Column == RawColumn.Country && !c.IsExtra);
    bool Whole(NetLogEyes.App.Controls.FlagTextBlock t) => t.Padding.Left + t.TextLayout.WidthIncludingTrailingWhitespace + t.Padding.Right <= t.Bounds.Width + 0.01;
    double widthWas = countryCol.Width;
    bool wholeBefore = country.All(Whole);
    win.GetVisualDescendants().OfType<RawLogView>().FirstOrDefault(v => v.IsEffectivelyVisible)?.AutoFit(countryCol);
    Pump(ms: 300);
    var fitted = CellsShown().OfType<NetLogEyes.App.Controls.FlagTextBlock>().ToList();
    double fitWidth = countryCol.Width;
    bool wholeFitted = fitted.Count > 0 && fitted.All(Whole) && fitted.All(t => Math.Abs(t.Bounds.Width - fitWidth) <= 0.5);
    countryCol.SetWidth(widthWas);
    Pump(ms: 300);
    Check(RawColumns.Width(RawColumn.Country, false) == 76 && wholeBefore && wholeFitted && fitWidth >= textLeft + 16 + 5,
        $"flags: the Country column is still 76 wide at first ({widthWas} now) with every code whole, and a double-click fit keeps the flag's room ({fitWidth} wide, codes whole: {wholeFitted})");
    int decodedShown = NetLogEyes.App.Controls.CountryFlags.Decoded;
    Check(decodedShown >= codesShown.Count && decodedShown <= 20 && decodedBefore <= decodedShown,
        $"flags: decoded as drawn, one per code ({decodedShown} so far, {decodedBefore} before these checks), not all 251 at once");

    // The pixels, dark then light: the file's 32 x 24 scaled 2 to 1 (each
    // pixel the average of 2 x 2) on whole pixels, and the theme's edge line
    // blended over the outer ring; nothing drawn outside it.
    Avalonia.Media.Color Px(Avalonia.Platform.ILockedFramebuffer fb, int x, int y)
    {
        int v = System.Runtime.InteropServices.Marshal.ReadInt32(fb.Address, y * fb.RowBytes + x * 4);
        byte b0 = (byte)v, b1 = (byte)(v >> 8), b2 = (byte)(v >> 16), a = (byte)(v >> 24);
        return fb.Format == Avalonia.Platform.PixelFormat.Rgba8888
            ? Avalonia.Media.Color.FromArgb(a, b0, b1, b2) : Avalonia.Media.Color.FromArgb(a, b2, b1, b0);
    }
    Avalonia.Media.Color[,] Pixels(Avalonia.Media.Imaging.Bitmap b)
    {
        var copy = new Avalonia.Media.Imaging.WriteableBitmap(b.PixelSize, new Vector(96, 96),
            Avalonia.Platform.PixelFormat.Bgra8888, Avalonia.Platform.AlphaFormat.Premul);
        using var fb = copy.Lock();
        b.CopyPixels(fb, Avalonia.Platform.AlphaFormat.Premul);
        var px = new Avalonia.Media.Color[b.PixelSize.Width, b.PixelSize.Height];
        for (int y = 0; y < b.PixelSize.Height; y++)
            for (int x = 0; x < b.PixelSize.Width; x++) px[x, y] = Px(fb, x, y);
        return px;
    }
    int Diff(Avalonia.Media.Color a, Avalonia.Media.Color b) => Math.Max(Math.Abs(a.R - b.R), Math.Max(Math.Abs(a.G - b.G), Math.Abs(a.B - b.B)));
    Avalonia.Media.Color Over(Avalonia.Media.Color under, Avalonia.Media.Color top)
    {
        double a = top.A / 255.0;
        byte Mix(byte u, byte t) => (byte)Math.Round(u * (1 - a) + t * a);
        return Avalonia.Media.Color.FromRgb(Mix(under.R, top.R), Mix(under.G, top.G), Mix(under.B, top.B));
    }
    // The largest difference from what it should be, inside the flag and
    // on its edge, and between the pixels just left and right of it and
    // the background beyond them.
    (int Inside, int Edge, int Outside, bool Whole) Compare(NetLogEyes.App.Controls.FlagTextBlock t, Avalonia.Platform.ILockedFramebuffer frame)
    {
        var src = Pixels(NetLogEyes.App.Controls.CountryFlags.For(t.Code)!);
        var edge = Res(t, "FlagEdgeBrush");
        var at = t.TranslatePoint(t.FlagBounds.TopLeft, win)!.Value;
        bool whole = Math.Abs(at.X - Math.Round(at.X)) < 0.01 && Math.Abs(at.Y - Math.Round(at.Y)) < 0.01;
        int fx = (int)Math.Round(at.X), fy = (int)Math.Round(at.Y), inside = 0, onEdge = 0, outside = 0;
        for (int j = 0; j < 12; j++)
        {
            for (int i = 0; i < 16; i++)
            {
                Avalonia.Media.Color s0 = src[2 * i, 2 * j], s1 = src[2 * i + 1, 2 * j], s2 = src[2 * i, 2 * j + 1], s3 = src[2 * i + 1, 2 * j + 1];
                var want = Avalonia.Media.Color.FromRgb((byte)Math.Round((s0.R + s1.R + s2.R + s3.R) / 4.0),
                    (byte)Math.Round((s0.G + s1.G + s2.G + s3.G) / 4.0), (byte)Math.Round((s0.B + s1.B + s2.B + s3.B) / 4.0));
                bool ring = i == 0 || i == 15 || j == 0 || j == 11;
                int d = Diff(Px(frame, fx + i, fy + j), ring ? Over(want, edge) : want);
                if (ring) onEdge = Math.Max(onEdge, d); else inside = Math.Max(inside, d);
            }
            outside = Math.Max(outside, Math.Max(Diff(Px(frame, fx - 1, fy + j), Px(frame, fx - 2, fy + j)),
                Diff(Px(frame, fx + 16, fy + j), Px(frame, fx + 17, fy + j))));
        }
        return (inside, onEdge, outside, whole);
    }
    var tested = flagged.Where(t => t.Code != "NP").GroupBy(t => t.Code).Select(g => g.First()).ToList();
    foreach (var light in new[] { false, true })
    {
        vm.IsLight = light;
        win.MouseMove(new Point(1, 1));
        Pump(ms: 600);
        string theme = light ? "light" : "dark";
        var frame = win.CaptureRenderedFrame()!;
        var results = new List<string>();
        bool ok = tested.Count > 0;
        using (var fb = frame.Lock())
            foreach (var t in tested)
            {
                var (inside, onEdge, outside, whole) = Compare(t, fb);
                results.Add($"{t.Code} {inside}/{onEdge}/{outside}");
                ok &= whole && inside <= 3 && onEdge <= 3 && outside == 0;
            }
        Check(ok, $"flags ({theme}): on screen each is its file scaled 2 to 1 on whole pixels, with the {Res(tested[0], "FlagEdgeBrush")} edge line over its outer pixels "
            + $"and nothing outside (largest differences inside/edge/outside: {string.Join(", ", results)})");
        Shot(light ? "87-raw-log-flags-light" : "85-raw-log-flags-dark");
    }
    vm.IsLight = false;
    Pump(ms: 400);

    // 200%: the window drawn at twice the pixels; a flag is its file's
    // pixels one for one there (inside the edge line, which is two pixels).
    var big = new Avalonia.Media.Imaging.RenderTargetBitmap(new PixelSize(w * 2, h * 2), new Vector(192, 192));
    big.Render(win);
    var big2 = new Avalonia.Media.Imaging.WriteableBitmap(big.PixelSize, new Vector(192, 192),
        Avalonia.Platform.PixelFormat.Bgra8888, Avalonia.Platform.AlphaFormat.Premul);
    int worst2x = 0;
    using (var fb = big2.Lock())
    {
        big.CopyPixels(fb, Avalonia.Platform.AlphaFormat.Premul);
        foreach (var t in tested)
        {
            var src = Pixels(NetLogEyes.App.Controls.CountryFlags.For(t.Code)!);
            var at = t.TranslatePoint(t.FlagBounds.TopLeft, win)!.Value;
            int fx = (int)Math.Round(at.X * 2), fy = (int)Math.Round(at.Y * 2);
            for (int j = 2; j < 22; j++)
                for (int i = 2; i < 30; i++)
                    worst2x = Math.Max(worst2x, Diff(Px(fb, fx + i, fy + j), src[i, j]));
        }
    }
    big.Save(Path.Combine(args[1], "89-raw-log-flags-200.png"));
    Console.WriteLine(Path.Combine(args[1], "89-raw-log-flags-200.png"));
    Check(tested.Count > 0 && worst2x <= 3,
        $"flags at 200%: each is its file's 32 x 24 pixels one for one (largest difference {worst2x}, {tested.Count} flags)");

    // Every flag there is: 32 x 24, one per code; none for LAN, empty,
    // unknown codes or lower case (CountryTable gives capitals).
    var all = new List<string>();
    for (char a = 'A'; a <= 'Z'; a++)
        for (char b = 'A'; b <= 'Z'; b++)
            if (NetLogEyes.App.Controls.CountryFlags.For($"{a}{b}") is { } f)
            {
                if (f.PixelSize != new PixelSize(32, 24)) all.Add($"{a}{b}:{f.PixelSize}");
                else all.Add($"{a}{b}");
            }
    Check(all.Count == 251 && all.All(c => c.Length == 2) && all.Contains("XK") && all.Contains("EU") && !all.Contains("AP")
          && new[] { "LAN", "", null, "ZZ", "AP", "QQ", "us", "U", "USA" }.All(c => NetLogEyes.App.Controls.CountryFlags.For(c) is null)
          && NetLogEyes.App.Controls.CountryFlags.Decoded == 251,
        $"flags: {all.Count} codes have one, each 32 x 24 (with XK and EU, not AP); none for LAN, empty, ZZ, AP, unknown or lower case; "
        + $"{NetLogEyes.App.Controls.CountryFlags.Decoded} decoded once all are asked for {string.Join(" ", all.Where(c => c.Length > 2))}");
    var credit = vm.About.Credits.FirstOrDefault(c => c.Name == "flag-icons");
    Check(credit is { Licence: "MIT" } && credit.Use.Contains("Panayiotis Lipiridis"),
        $"flags: About credits them: {credit?.Name} - {credit?.Use} ({credit?.Licence})");

    // On the flag itself: the tooltip names the country, a right-click
    // offers Show only and Hide for it, and a click opens the line.
    void ClosePopups()
    {
        foreach (var c in win.GetVisualDescendants().OfType<Control>().Where(ToolTip.GetIsOpen).ToList()) ToolTip.SetIsOpen(c, false);
        Dispatcher.UIThread.RunJobs();
    }
    void PressAt(Point p, MouseButton button)
    {
        ClosePopups();
        win.MouseMove(p);
        ClosePopups();   // a tooltip that opens on the move could take the press
        win.MouseDown(p, button);
        win.MouseUp(p, button);
        Pump(ms: 400);
    }
    // The white one (JP), whose edge needs the line most.
    var target = flagged.FirstOrDefault(t => t.Code == "JP") ?? flagged.FirstOrDefault();
    var targetCell = target?.DataContext as RawCellVM;
    var code = target?.Code ?? "";
    Point? OnFlag() => target?.TranslatePoint(target.FlagBounds.Center, win);
    var countryName = NetLogEyes.Core.Geo.CountryTable.NameOf(code);
    List<string?> Tips() => Avalonia.Controls.Primitives.OverlayLayer.GetOverlayLayer(win)?.GetVisualDescendants().OfType<ToolTip>()
        .Where(t => t.IsEffectivelyVisible).Select(t => t.Content as string).ToList() ?? new();
    if (target is not null && OnFlag() is { } hover)
    {
        // The tooltip's show delay is a DispatcherTimer, and timers don't
        // tick in this loop (a 200 ms one didn't in 2 s, 2026-12-17), so
        // here it opens at once: the pointer finds the cell and its tip.
        ToolTip.SetShowDelay(target, 0);
        ClosePopups();
        win.MouseMove(hover);
        WaitFor(() => ToolTip.GetIsOpen(target) && Tips().Contains(countryName), 3000);
    }
    var tips = Tips();
    Check(target is not null && win.InputHitTest(OnFlag() ?? default) == target && ToolTip.GetIsOpen(target)
          && ToolTip.GetTip(target) as string == countryName && tips.Contains(countryName) && countryName != code,
        $"flags: pointing at the flag shows the country's name ({code}: tooltips shown: {string.Join(", ", tips.Select(t => $"\"{t}\""))})");
    target?.ClearValue(ToolTip.ShowDelayProperty);
    if (OnFlag() is { } right) PressAt(right, MouseButton.Right);
    var showOnly = InPopup<MenuItem>(m => m.Header as string == $"Show only country \"{Label(code)}\"");
    var hide = InPopup<MenuItem>(m => m.Header as string == $"Hide country \"{Label(code)}\"");
    Check(showOnly is not null && hide is not null,
        $"flags: right-click on the flag: Show only and Hide for {Label(code)} ({showOnly?.Header}; {hide?.Header})");
    CloseMenus();

    // Opened: the LAN line's Country has no flag (then it's closed again);
    // a country's has it before the code and name.
    StackPanel? DetailCountry() => win.GetVisualDescendants().OfType<StackPanel>()
        .FirstOrDefault(s => s.Name == "DetailCountry" && s.IsEffectivelyVisible);
    Point? Middle(Control? c) => c?.TranslatePoint(new Point(c.Bounds.Width / 2, c.Bounds.Height / 2), win);
    var lanRow = (lan?.DataContext as RawCellVM)?.Row;
    if (Middle(lan) is { } lanAt) PressAt(lanAt, MouseButton.Left);
    WaitFor(() => lanRow is { IsExpanded: true, Detail: not null });
    Pump(ms: 300);
    var lanDetail = DetailCountry();
    var lanTexts = lanDetail?.Children.OfType<TextBlock>().ToList();
    Check(lanRow is { IsExpanded: true } && lanDetail is not null
          && lanDetail.GetVisualDescendants().OfType<NetLogEyes.App.Controls.FlagIcon>().All(f => !f.IsVisible)
          && lanTexts?.Select(t => t.Text).SequenceEqual(new[] { "Country", Label("LAN") }) == true,
        $"flags: the opened LAN line says \"{string.Join(" ", lanTexts?.Select(t => t.Text) ?? Array.Empty<string>())}\", with no flag");
    if (Middle(lan) is { } lanAgain) PressAt(lanAgain, MouseButton.Left);
    WaitFor(() => lanRow is { IsExpanded: false });
    Pump(ms: 300);
    if (OnFlag() is { } left) PressAt(left, MouseButton.Left);
    WaitFor(() => targetCell?.Row is { IsExpanded: true, Detail: not null });
    win.MouseMove(new Point(1, 1));
    Pump(ms: 400);
    var open = DetailCountry();
    var icon = open?.Children.OfType<NetLogEyes.App.Controls.FlagIcon>().FirstOrDefault();
    var openTexts = open?.Children.OfType<TextBlock>().ToList();
    Check(targetCell?.Row is { IsExpanded: true } && lanRow?.IsExpanded == false && icon is { IsEffectivelyVisible: true } && icon.Code == code
          && icon.Bounds.Size == new Size(16, 12) && openTexts?.Count == 2 && openTexts[1].Text == Label(code)
          && Math.Abs(icon.Bounds.Center.Y - openTexts[1].Bounds.Center.Y) <= 0.5
          && Math.Abs(icon.Bounds.Left - openTexts[0].Bounds.Right - 5) <= 0.5 && Math.Abs(openTexts[1].Bounds.Left - icon.Bounds.Right - 5) <= 0.5
          && ToolTip.GetTip(open!) as string == RawColumns.CountryExplanation,
        $"flags: a click on the flag opens the line; its Country: \"Country\", the flag ({icon?.Code}, {icon?.Bounds.Size}), \"{openTexts?.ElementAtOrDefault(1)?.Text}\", centred on the line");
    Shot("86-raw-log-flags-dark-open");
    vm.IsLight = true;
    Pump(ms: 400);
    Check(open?.IsEffectivelyVisible == true && icon?.IsEffectivelyVisible == true && icon.EdgeBrush is Avalonia.Media.ISolidColorBrush eb
          && eb.Color == Res(icon, "FlagEdgeBrush") && target?.EdgeBrush is Avalonia.Media.ISolidColorBrush cb && cb.Color == eb.Color,
        $"flags (light): the edge line follows the theme ({(icon?.EdgeBrush as Avalonia.Media.ISolidColorBrush)?.Color})");
    Shot("88-raw-log-flags-light-open");
    vm.IsLight = false;
    if (targetCell?.Row is { IsExpanded: true } openRow) Pump(raw.ToggleAsync(openRow), 300);

    // Lines that scroll into view get theirs (rows are reused as they scroll).
    if (scroller is not null)
    {
        scroller.Offset = new Vector(0, scroller.Extent.Height / 2);
        Pump(ms: 600);
    }
    var later = CellsShown().OfType<NetLogEyes.App.Controls.FlagTextBlock>().ToList();
    Check(later.Count > 10 && later.All(t => t.DataContext is RawCellVM c && t.Code == c.Text
              && (NetLogEyes.App.Controls.CountryFlags.For(t.Code) is null ? t.FlagBounds.Width == 0 : t.FlagBounds.Width == 16)),
        $"flags: lines scrolled to halfway down have theirs ({later.Count} on screen: {string.Join(" ", later.Select(t => t.Code).Distinct())})");
    if (scroller is not null) scroller.Offset = default;
    Pump(ms: 300);

    // The other screens stay text: no flags there.
    var withFlags = new List<string>();
    foreach (var (name, show) in new (string, Action)[]
             {
                 ("Overview", () => vm.ShowOverviewCommand.Execute(null)), ("Audience", () => vm.ShowAudienceCommand.Execute(null)),
                 ("Bots", () => vm.ShowBotsCommand.Execute(null)), ("IP Addresses", () => vm.ShowIpAddressesCommand.Execute(null)),
                 ("Attacks", () => vm.ShowAttacksCommand.Execute(null)), ("Sites", () => vm.ShowSitesCommand.Execute(null)),
             })
    {
        Page(show);
        Pump(ms: 300);
        if (win.GetVisualDescendants().Any(v => v is NetLogEyes.App.Controls.FlagTextBlock or NetLogEyes.App.Controls.FlagIcon
                && ((Control)v).IsEffectivelyVisible))
            withFlags.Add(name);
    }
    Check(withFlags.Count == 0, "flags: the other screens have none" + (withFlags.Count > 0 ? ": " + string.Join(", ", withFlags) : ""));

    // An address's lines on IP Addresses are the raw log too: they have theirs.
    var ips = vm.IpAddresses;
    var listFile = ips.ListPath;
    var listWas = File.Exists(listFile) ? File.ReadAllBytes(listFile) : null;
    var someone = raw.Rows.Select(r => r.Row).FirstOrDefault(r => !newcomers.Contains(r.Ip)
        && NetLogEyes.App.Controls.CountryFlags.For(r.Country) is not null);
    if (someone is not null)
    {
        IpList.Save(listFile, new[] { new IpEntry(someone.Ip) { Name = "Flag check", AddedUtc = DateTime.UtcNow } });
        ips.Reload();
        Page(() => vm.ShowIpAddressesCommand.Execute(null));
        Pump(vm.RefreshNowAsync(), 300);
        Pump(ms: 600);
        if (win.GetVisualDescendants().OfType<ListBoxItem>().FirstOrDefault(i => i.DataContext is IpEntryRow r && r.Entry.Address == someone.Ip) is { } item)
            ClickOn(item);
        WaitFor(() => ips.Detail is { } d && d.Entry.Address == someone.Ip);
        ips.Detail?.ShowRawLinesCommand.Execute(null);
        WaitFor(() => ips.Detail?.RawLog is { Rows.Count: > 0 });
        Pump(ms: 600);
    }
    var entryLines = win.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == "EntryRawLog" && c.IsEffectivelyVisible);
    var entryFlags = entryLines?.GetVisualDescendants().OfType<NetLogEyes.App.Controls.FlagTextBlock>().Where(t => t.IsEffectivelyVisible).ToList();
    Check(someone is not null && entryFlags is { Count: > 0 } && entryFlags.All(t => t.Code == someone.Country && t.FlagBounds.Width == 16),
        $"flags: an address's lines on IP Addresses have them too ({someone?.Country}: {entryFlags?.Count} on screen)");
    if (listWas is not null) File.WriteAllBytes(listFile, listWas);
    else if (File.Exists(listFile)) File.Delete(listFile);
    ips.Reload();

    File.Delete(lanFile);   // its line stays imported
    vm.Group = groupWas;
    vm.SelectedRange = rangeWas;
    vm.MaskIps = maskWas;
    Page(() => vm.ShowRawLogCommand.Execute(null));
    Pump(vm.RefreshNowAsync(), 300);
}

void SitesChecks()
{
    Control? Shown(string name) => win.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == name && c.IsEffectivelyVisible);
    Button? Saying(string text) => win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.Content as string == text && b.IsEffectivelyVisible);
    SiteRow? RowOf(string name) => vm.SitesScreen.Rows.FirstOrDefault(r => r.Name == name);
    // A control in a site's row on the screen.
    T? InRow<T>(string name, Func<T, bool>? which = null) where T : Control =>
        Shown("SitesPage")?.GetVisualDescendants().OfType<T>()
            .FirstOrDefault(c => c.DataContext is SiteRow r && r.Name == name && c.IsEffectivelyVisible && (which?.Invoke(c) ?? true));
    void Click(Control? c)
    {
        if (c is null) return;
        c.BringIntoView();
        Pump(ms: 100);
        ClickOn(c);
        Pump(ms: 300);
    }
    long Lines(string name) => data.RunAsync(d => d.Store.Sites().Where(s => s.Name == name).SelectMany(s => d.Store.Sources(s.Id)).Sum(s => s.Lines))
        .GetAwaiter().GetResult();
    string Dates(SiteInfo s)
    {
        var r = data.RunAsync(d => d.Analytics.DataRange(s.Id)).GetAwaiter().GetResult();
        string Day(DateTime utc) => TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), vm.Zone)
            .ToString("MMM d, yyyy", System.Globalization.CultureInfo.CurrentCulture);
        return r is { } x ? $"{Day(x.First)} to {Day(x.Last)}" : "No lines yet";
    }
    long RawTotal()
    {
        Page(() => vm.ShowRawLogCommand.Execute(null));
        Pump(vm.RefreshNowAsync(), 300);
        return vm.RawLog.Total ?? -1;
    }
    bool SiteColumn() => vm.RawLog.Columns.Any(c => !c.IsExtra && c.Column == RawColumn.Site);
    string Names() => string.Join(" + ", vm.ShownSites.Select(s => s.Name));

    vm.ClearAllFilters();
    vm.DismissJobCommand.Execute(null);
    var rangeWas = vm.SelectedRange;
    var groupWas = vm.Group;
    vm.SelectedRange = vm.Ranges.First(r => r.Days == 0);   // all time: every line of each site
    vm.Group = VisitorGroup.All;
    var home = vm.SelectedSite!;
    int folders = data.RunAsync(d => d.Store.Sources(home.Id).Count).GetAwaiter().GetResult();

    // The screen: one row per site, with what it holds.
    Page(() => vm.ShowSitesCommand.Execute(null));
    WaitFor(() => RowOf(home.Name) is not null);
    var homeRow = RowOf(home.Name);
    string oneSummary = vm.Sites.Count == 1 ? "1 site." : $"{vm.Sites.Count:N0} sites, 1 shown.";
    Check(vm.IsSites && Shown("SitesPage") is not null && vm.SitesScreen.Rows.Count == vm.Sites.Count && homeRow is not null
          && homeRow.FoldersText == folders.ToString("N0") && homeRow.LinesText == Lines(home.Name).ToString("N0")
          && homeRow.DatesText == Dates(home) && homeRow.LastImportText != "Not yet" && !homeRow.HasProblem
          && homeRow.Shown && !homeRow.CanChange && vm.SitesScreen.SummaryText == oneSummary,
        $"sites: a row per site with its folders, lines, dates and last import: {homeRow?.Name} | {homeRow?.FoldersText} | "
        + $"{homeRow?.LinesText} | {homeRow?.DatesText} | {homeRow?.LastImportText} ({vm.SitesScreen.SummaryText})");
    Check(InRow<CheckBox>(home.Name) is { IsChecked: true, IsEffectivelyEnabled: false },
        "sites: the one site shown is ticked, and can't be unticked: one is always shown");
    Shot("74-sites");

    // A second site, added here as a person would: its name, then its folder.
    var scratch = Path.Combine(Path.GetTempPath(), "nle-sites-" + Guid.NewGuid().ToString("N")[..8]);
    var logs = Path.Combine(scratch, "second");
    NetLogEyes.Core.Testing.FakeLogGenerator.Generate(logs, DateOnly.FromDateTime(DateTime.Today).AddDays(-3), 3, seed: 9,
        siteHost: "second.example");
    vm.NewSiteName = "";
    Pump(ms: 100);
    bool offWithoutName = Shown("AddSiteButton")?.IsEffectivelyEnabled == false;
    vm.NewSiteName = "second.example";
    Pump(ms: 100);
    bool onWithName = Shown("AddSiteButton")?.IsEffectivelyEnabled == true;
    Pump(vm.AddFolderAsync(logs), 300);
    WaitFor(() => RowOf("second.example") is { } r && r.LinesText != "0", 15000);
    var second = vm.Sites.FirstOrDefault(s => s.Name == "second.example");
    var secondRow = RowOf("second.example");
    long secondLines = Lines("second.example");
    Check(offWithoutName && onWithName && second is not null && secondLines > 0 && vm.SelectedSite?.Name == "second.example"
          && !vm.SeveralSites && vm.IsSites && secondRow is { Shown: true, CanChange: false } && RowOf(home.Name) is { Shown: false, CanChange: true }
          && secondRow.LinesText == secondLines.ToString("N0") && secondRow.FoldersText == "1" && secondRow.FoldersTip.Contains(logs)
          && secondRow.DatesText == Dates(second) && secondRow.LastImportText == "just now",
        $"sites: a site added here is shown alone, as from Log sources ({secondRow?.LinesText} lines, {secondRow?.DatesText}, "
        + $"{secondRow?.LastImportText}); Add needs a name first (off {offWithoutName}, on {onWithName})");
    if (second is null || secondRow is null) { Directory.Delete(scratch, recursive: true); return; }

    // Ticked, the first site is shown with it (a real click on its box).
    Click(InRow<CheckBox>(home.Name));
    WaitFor(() => vm.SeveralSites);
    Check(vm.SeveralSites && Names() == $"second.example + {home.Name}" && vm.SelectedSite?.Id == second.Id
          && settings.SitesAlso?.SequenceEqual(new[] { home.Name }) == true
          && RowOf(home.Name) is { Shown: true, CanChange: true } && RowOf("second.example") is { Shown: true, CanChange: true }
          && vm.SitesScreen.SummaryText == $"2 of {vm.Sites.Count:N0} sites shown, together.",
        $"sites: ticking another shows both, the picked one still first ({Names()}; {vm.SitesScreen.SummaryText}; "
        + $"kept for next time: {string.Join(", ", settings.SitesAlso ?? new())})");
    Shot("75-sites-two-shown");

    // The top bar's box says how many, and its tip names them (16.6).
    Page(() => vm.ShowOverviewCommand.Execute(null));
    var topBox = win.GetVisualDescendants().OfType<ComboBox>().FirstOrDefault(c => c.Name == "TopSiteBox");
    string? tip = topBox is null ? null : ToolTip.GetTip(topBox) as string;
    Check(topBox is { SelectedItem: null, PlaceholderText: "2 sites" } && tip?.Contains(home.Name) == true && tip.Contains("second.example")
          && vm.HasData,
        $"sites: the top bar's site box says \"{topBox?.PlaceholderText}\" and its tip names them: {tip}");
    Shot("76-sites-overview-together");

    // The raw log: both sites' lines, with the Site column (16.7).
    long together = RawTotal();
    var siteCol = vm.RawLog.AllColumns.FirstOrDefault(c => !c.IsExtra && c.Column == RawColumn.Site);
    var keys = vm.RawLog.Columns.Select(c => c.Key).ToList();
    var first = vm.RawLog.Rows.FirstOrDefault();
    var cell = first?.Cells.FirstOrDefault(c => !c.Column.IsExtra && c.Column.Column == RawColumn.Site);
    Check(SiteColumn() && keys.IndexOf("Site") == keys.IndexOf("Time") + 1 && cell is not null && cell.Text == first!.Row.Site
          && first.Row.Site is { Length: > 0 } && win.GetVisualDescendants().OfType<TextBlock>().Any(t => t.Text == "SITE" && t.IsEffectivelyVisible),
        $"sites: with both shown, the raw log has a Site column after the time ({string.Join(",", keys)}), first line {cell?.Text}");
    var names = new[] { home.Name, "second.example" }.OrderBy(n => n, StringComparer.Ordinal).ToArray();
    vm.RawLog.Sort(RawColumn.Site, false);
    bool upFirst = WaitFor(() => vm.RawLog.Rows.FirstOrDefault()?.Row.Site == names[0]);
    vm.RawLog.Sort(RawColumn.Site, true);
    bool downFirst = WaitFor(() => vm.RawLog.Rows.FirstOrDefault()?.Row.Site == names[1]);
    Pump(ms: 300);
    Check(upFirst && downFirst && vm.RawLog.Total == together && vm.RawLog.SortText == "Sorted by site, descending (raw log only)",
        $"sites: the Site column sorts both ways ({names[0]} first, then {names[1]}): {vm.RawLog.SortText}");
    Shot("77-sites-raw-log-together");
    // Its heading's menu sorts; for fewer sites it points to the ticks.
    var siteHead = Heading(RawColumn.Site);
    if (siteHead is not null) ClickOn(siteHead);
    WaitFor(() => siteCol?.Menu is not null);
    Check(siteHead is not null && siteCol?.Menu?.Message?.Contains("untick them on the Sites screen") == true
          && ToolTip.GetTip(siteHead) as string == siteCol.HeaderTip,
        "sites: the Site heading's menu says how to see fewer sites: " + siteCol?.Menu?.Message);
    CloseMenus();

    // Picked in the top bar's box, a site is shown alone again (16.5): the
    // Site column goes, still ticked in the chooser for next time.
    int Index(SiteInfo s) => vm.Sites.ToList().FindIndex(x => x.Id == s.Id);
    if (topBox is not null) topBox.SelectedIndex = Index(home);
    Pump(ms: 300);
    long homeAlone = RawTotal();
    Check(!vm.SeveralSites && vm.SelectedSite?.Id == home.Id && topBox?.SelectedItem is SiteInfo picked && picked.Id == home.Id
          && settings.SitesAlso is null && !SiteColumn() && siteCol?.IsVisible == true && vm.RawLog.SortBy == RawColumn.Time
          && homeAlone > 0 && homeAlone < together,
        $"sites: picked in the site box, {home.Name} is shown alone ({homeAlone:N0} of {together:N0} lines), without the Site column "
        + $"(ticked {siteCol?.IsVisible}) or its sort ({vm.RawLog.SortBy})");

    // Back shows both again; Forward the one (16.8).
    vm.GoBack();
    Pump(vm.RefreshNowAsync(), 300);
    bool backBoth = vm.SeveralSites && Names() == $"second.example + {home.Name}" && SiteColumn() && vm.RawLog.Total == together;
    string backWas = Names();
    vm.GoForward();
    Pump(vm.RefreshNowAsync(), 300);
    Check(backBoth && !vm.SeveralSites && vm.SelectedSite?.Id == home.Id && vm.RawLog.Total == homeAlone,
        $"sites: Back shows both again ({backWas}), Forward the one ({Names()})");

    // Each alone adds up to both together.
    if (topBox is not null) topBox.SelectedIndex = Index(second);
    Pump(ms: 300);
    long secondAlone = RawTotal();
    Check(vm.SelectedSite?.Id == second.Id && !vm.SeveralSites && secondAlone > 0 && homeAlone + secondAlone == together,
        $"sites: shown together, the lines add up: {homeAlone:N0} + {secondAlone:N0} = {together:N0}");

    // Unticking the current site: the next one shown becomes current (16.4).
    Page(() => vm.ShowSitesCommand.Execute(null));
    Click(InRow<CheckBox>(home.Name));
    WaitFor(() => vm.SeveralSites);
    Click(InRow<CheckBox>("second.example"));
    WaitFor(() => !vm.SeveralSites);
    Check(!vm.SeveralSites && vm.SelectedSite?.Id == home.Id && RowOf(home.Name) is { Shown: true, CanChange: false }
          && RowOf("second.example") is { Shown: false, CanChange: true } && settings.SitesAlso is null,
        $"sites: unticking the current site leaves the other shown, now current ({Names()})");
    // The last one shown stays: its box is off, and a click does nothing.
    var last = InRow<CheckBox>(home.Name);
    Click(last);
    Check(last is { IsChecked: true, IsEffectivelyEnabled: false } && vm.SelectedSite?.Id == home.Id && !vm.SeveralSites,
        "sites: the last site shown can't be unticked");

    // Import new lines covers every site shown (16.11): a new line in the
    // second site's folder comes in while the first is the current one.
    Click(InRow<CheckBox>("second.example"));
    WaitFor(() => vm.SeveralSites);
    var newest = Directory.GetFiles(logs, "u_ex*.log").OrderBy(f => f, StringComparer.Ordinal).Last();
    var header = File.ReadLines(newest).TakeWhile(l => l.StartsWith('#')).ToList();
    var lastLine = File.ReadLines(newest).Last(l => !l.StartsWith('#') && l.Length > 0);
    var grownFile = Path.Combine(logs, $"u_ex{DateTime.UtcNow:yyMMdd}_sites.log");
    File.WriteAllText(grownFile, string.Join("\r\n", header.Append(lastLine)) + "\r\n");
    Pump(vm.ImportAllCommand.ExecuteAsync(null), 300);
    WaitFor(() => RowOf("second.example")?.LinesText == (secondLines + 1).ToString("N0"));
    Check(vm.SelectedSite?.Id == home.Id && vm.SeveralSites && Lines("second.example") == secondLines + 1
          && RowOf("second.example")?.LinesText == (secondLines + 1).ToString("N0"),
        $"sites: Import new lines reads the other site shown too ({Lines("second.example"):N0} lines, was {secondLines:N0})");
    vm.IsLight = true;
    win.MouseMove(new Point(w - 5, h - 5));   // no tooltip over the screen
    Shot("78-sites-light");
    vm.IsLight = false;

    // Remove... on its row asks first, as on Log sources, and removes it.
    Click(InRow<Button>("second.example", b => b.Content as string == "Remove..."));
    WaitFor(() => vm.Confirm is not null);
    var question = vm.Confirm?.Text ?? "";
    Check(question.StartsWith("Remove second.example from NetLogEyes?") && Saying("Remove second.example") is not null,
        "sites: Remove... on a row asks first: " + question);
    if (Saying("Remove second.example") is { } yes) ClickOn(yes);
    WaitFor(() => !vm.Busy && vm.ImportText.StartsWith("Removed second.example"), 60000);
    WaitFor(() => RowOf("second.example") is null);
    Check(vm.Sites.All(s => s.Name != "second.example") && vm.SelectedSite?.Id == home.Id && !vm.SeveralSites
          && settings.SitesAlso is null && RowOf("second.example") is null && RowOf(home.Name) is { Shown: true }
          && vm.HistoryViewsOf("second.example") == 0 && File.Exists(grownFile),
        $"sites: removed from its row, it goes from the list, from what is shown and from Back ({Names()}): {vm.ImportText}");

    vm.DismissJobCommand.Execute(null);
    vm.SelectedRange = rangeWas;
    vm.Group = groupWas;
    Directory.Delete(scratch, recursive: true);
    Page(() => vm.ShowOverviewCommand.Execute(null));
}

void RemoveSiteChecks()
{
    Control? Shown(string name) => win.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == name && c.IsEffectivelyVisible);
    Button? Saying(string text) => win.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.Content as string == text && b.IsEffectivelyVisible);
    Button? FolderRemove() => Shown("SourceList")?.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.Content as string == "Remove");
    long Lines(string site) => data.RunAsync(d => d.Store.Sites().Where(s => s.Name == site).SelectMany(s => d.Store.Sources(s.Id)).Sum(s => s.Lines))
        .GetAwaiter().GetResult();
    void Ask()
    {
        if (Shown("RemoveSiteButton") is not { } button) return;
        button.BringIntoView();
        Pump(ms: 100);
        ClickOn(button);
        WaitFor(() => vm.Confirm is not null);
    }
    void Yes(string site)
    {
        if (Saying("Remove " + site) is { } yes) ClickOn(yes);
    }

    vm.ClearAllFilters();
    vm.DismissJobCommand.Execute(null);
    var sample = vm.SelectedSite!;
    var sampleFolders = data.RunAsync(d => d.Store.Sources(sample.Id).Select(s => s.Path).ToList()).GetAwaiter().GetResult();
    long sampleLines = Lines(sample.Name);
    int watchers = vm.WatcherCount;

    // The second site, added as a person would: its name, then its folder.
    var scratch = Path.Combine(Path.GetTempPath(), "nle-remove-" + Guid.NewGuid().ToString("N")[..8]);
    var logs = Path.Combine(scratch, "two");
    var files = NetLogEyes.Core.Testing.FakeLogGenerator.Generate(logs, DateOnly.FromDateTime(DateTime.Today).AddDays(-3), 3, seed: 7,
        siteHost: "two.example");
    Page(() => vm.ShowSourcesCommand.Execute(null));
    vm.NewSiteName = "two.example";
    Pump(vm.AddFolderAsync(logs), 300);
    long lines = Lines("two.example");
    Check(vm.SelectedSite?.Name == "two.example" && lines > 0 && !vm.Busy, $"remove site: a second site, {lines:N0} lines");
    if (vm.SelectedSite?.Name != "two.example") return;
    // Its folder imports automatically, it has a profile of its own, and
    // Back and Forward have its views.
    if (Shown("AutoImportBox") is CheckBox box) { ClickOn(box); WaitFor(() => vm.WatcherCount == watchers + 1, 15000); }
    var profile = vm.ProfileNames.Contains("Two's") ? "Two's" : vm.CreateProfile("Two's");
    vm.SwitchProfile(profile);
    Page(() => vm.ShowRawLogCommand.Execute(null));
    Page(() => vm.ShowAudienceCommand.Execute(null));
    Page(() => vm.ShowSourcesCommand.Execute(null));
    Check(vm.WatcherCount == watchers + 1 && settings.Profiles?.GetValueOrDefault("two.example") == profile && vm.HistoryViewsOf("two.example") >= 2,
        $"remove site: before, it has a watcher ({vm.WatcherCount}), a profile ({settings.Profiles?.GetValueOrDefault("two.example")}) "
        + $"and {vm.HistoryViewsOf("two.example")} views in Back and Forward");

    // Asked first: what goes and what stays.
    Ask();
    var question = vm.Confirm?.Text ?? "";
    Check(question.StartsWith("Remove two.example from NetLogEyes?") && question.Contains($"its folder, the {lines:N0} lines")
          && question.Contains("log files themselves are not touched") && question.Contains("add the site again")
          && Saying("Remove two.example") is not null,
        "remove site: it asks first, with its folder and lines: " + question);
    Shot("70-remove-site-ask");

    // Yes, while another program holds the database for a moment: busy, and it says so.
    using (var holder = new Microsoft.Data.Sqlite.SqliteConnection("Data Source=" + args[0]))
    {
        holder.Open();
        using var hold = holder.CreateCommand();
        hold.CommandText = "BEGIN IMMEDIATE";
        hold.ExecuteNonQuery();
        Yes("two.example");
        WaitFor(() => vm.Busy, 5000);
        Pump(ms: 500);
        Check(vm.Busy && vm.ImportText.StartsWith("Removing two.example") && vm.JobStatus == vm.ImportText
              && Shown("RemoveSiteButton")?.IsEffectivelyEnabled == false && FolderRemove()?.IsEffectivelyEnabled == false,
            $"remove site: busy while it works, with Remove site and the folder's Remove off: {vm.ImportText}");
        Shot("71-remove-site-busy");
        hold.CommandText = "ROLLBACK";
        hold.ExecuteNonQuery();
    }
    WaitFor(() => !vm.Busy, 60000);
    Pump(ms: 500);
    Check(vm.Sites.All(s => s.Name != "two.example") && vm.SelectedSite?.Name == sample.Name
          && vm.ImportText.StartsWith($"Removed two.example: its folder and {lines:N0} lines")
          && vm.ImportText.EndsWith(". The log files are where they were.") && vm.JobStatus == vm.ImportText,
        $"remove site: done, it says so, and {vm.SelectedSite?.Name} is shown: {vm.ImportText}");
    Check(files.All(File.Exists) && Lines(sample.Name) == sampleLines,
        "remove site: its log files are still there, and the other site is as it was");
    Check(vm.WatcherCount == watchers && settings.Profiles?.ContainsKey("two.example") != true && vm.HistoryViewsOf("two.example") == 0,
        $"remove site: no watcher ({vm.WatcherCount}), profile or view in Back and Forward is left of it ({vm.HistoryViewsOf("two.example")})");
    Shot("72-remove-site-done");
    vm.GoBack();
    Pump(ms: 300);
    Check(vm.SelectedSite?.Name == sample.Name, $"remove site: Back goes on from there ({vm.Page}, {vm.SelectedSite?.Name})");
    Page(() => vm.ShowSourcesCommand.Execute(null));

    // Added again from its folder: all of it is back, with automatic import off.
    vm.NewSiteName = "two.example";
    Pump(vm.AddFolderAsync(logs), 300);
    Check(vm.SelectedSite?.Name == "two.example" && Lines("two.example") == lines && vm.WatcherCount == watchers,
        $"remove site: added again, it has its {Lines("two.example"):N0} lines back");

    // A folder's Remove says the same; the site is then empty, and goes at once.
    if (FolderRemove() is { } remove)
    {
        ClickOn(remove);
        WaitFor(() => !vm.Busy && vm.ImportText.StartsWith("Removed "), 30000);
    }
    Check(vm.ImportText.StartsWith("Removed ") && vm.ImportText.EndsWith($" and its {lines:N0} lines. The log files are where they were.")
          && Lines("two.example") == 0 && files.All(File.Exists),
        "remove folder: busy, then it says what went: " + vm.ImportText);
    Ask();
    Check(vm.Confirm?.Text.Contains("It has no folders, so only the site and its settings go.") == true,
        "remove site: an empty site: " + vm.Confirm?.Text);
    Yes("two.example");
    WaitFor(() => !vm.Busy && vm.ImportText == "Removed two.example.", 10000);
    Check(vm.ImportText == "Removed two.example." && vm.Sites.All(s => s.Name != "two.example") && vm.SelectedSite?.Name == sample.Name,
        "remove site: an empty site goes at once: " + vm.ImportText);

    // The last site: Log sources is all there is to show. Then they come
    // back from their folders. (Other checks may have added sites: those
    // go first.)
    List<string> FoldersOf(SiteInfo s) => data.RunAsync(d => d.Store.Sources(s.Id).Select(f => f.Path).ToList()).GetAwaiter().GetResult();
    var others = vm.Sites.Where(s => s.Name != sample.Name).Select(s => (s.Name, Folders: FoldersOf(s))).ToList();
    foreach (var (other, _) in others)
    {
        vm.SelectedSite = vm.Sites.First(s => s.Name == other);
        Pump(ms: 300);
        Ask();
        Yes(other);
        WaitFor(() => !vm.Busy && vm.ImportText.StartsWith("Removed " + other), 60000);
    }
    if (vm.Sites.FirstOrDefault(s => s.Name == sample.Name) is { } again && vm.SelectedSite != again)
    {
        vm.SelectedSite = again;
        Pump(ms: 300);
    }
    Ask();
    Yes(sample.Name);
    WaitFor(() => !vm.Busy && vm.ImportText.StartsWith("Removed " + sample.Name), 120000);
    Pump(ms: 500);
    Check(vm.Sites.Count == 0 && vm.SelectedSite is null && vm.IsSources && vm.SiteHint.StartsWith("Type your site's name"),
        $"remove site: the last site can go too ({vm.Sites.Count} sites, page {vm.Page}): {vm.ImportText}");
    Shot("73-remove-site-last");
    Page(() => vm.ShowOverviewCommand.Execute(null));
    Check(!vm.HasData, "remove site: with no site, the screens have nothing to show");
    Page(() => vm.ShowSourcesCommand.Execute(null));
    foreach (var (other, folders) in others)
    {
        vm.NewSiteName = other;
        foreach (var f in folders.Where(Directory.Exists)) Pump(vm.AddFolderAsync(f), 300);
    }
    vm.NewSiteName = sample.Name;
    foreach (var f in sampleFolders.Where(Directory.Exists)) Pump(vm.AddFolderAsync(f), 300);
    Check(vm.SelectedSite?.Name == sample.Name && Lines(sample.Name) > 0 && !vm.Busy,
        $"remove site: and it comes back from its folders, {Lines(sample.Name):N0} lines ({vm.Sites.Count} sites)");
    vm.SwitchProfile("Default");
    vm.DismissJobCommand.Execute(null);
    Directory.Delete(scratch, recursive: true);
    Pump(vm.RefreshNowAsync(), 300);
}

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
    // A refresh keeps the line open if it is still listed; a second click would close it.
    if (!vm.RawLog.Rows[1].IsExpanded) Pump(vm.RawLog.ToggleAsync(vm.RawLog.Rows[1]), 300);
    Check(vm.RawLog.Rows[1] is { IsExpanded: true, Detail: not null }, "the expanded line stays open through a refresh");
}
Shot("09-raw-log-filter-chip");
foreach (var (column, name, search) in new[] { (RawColumn.Status, "10-raw-log-autofilter-list", ""),
                                               (RawColumn.Ip, "11-raw-log-autofilter-search", "100.1") })
{
    var heading = win.GetVisualDescendants().OfType<Button>()
        .FirstOrDefault(b => b.DataContext is RawColumnVM c && c.Column == column);
    if (heading?.DataContext is not RawColumnVM col || heading.Flyout is not Flyout flyout) { Console.WriteLine($"SKIP {name}: heading {heading is not null}; site {vm.SelectedSite?.Name}"); continue; }
    col.OpenCommand.Execute(null);
    flyout.ShowAt(heading);
    Pump(ms: 800);
    if (search.Length > 0 && col.Menu is { IsSearch: true } menu) menu.SearchText = search;
    Pump(ms: 800);
    // The menu is a popup: capture its own top level.
    if (flyout.Content is ContentControl content && TopLevel.GetTopLevel(content) is { } popup) Shot(name, popup); else Console.WriteLine($"SKIP {name}: open {flyout.IsOpen} content {flyout.Content?.GetType().Name}");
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

sealed class NoNetwork : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
        throw new HttpRequestException("No connection.");
}
