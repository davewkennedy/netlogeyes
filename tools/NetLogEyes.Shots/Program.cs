using Avalonia;
using Avalonia.Headless;
using Avalonia.Controls;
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
vm.ClearSessionFiltersCommand.Execute(null);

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

vm.ClearSessionFiltersCommand.Execute(null);
vm.IsLight = true;
Page(() => vm.ShowAudienceCommand.Execute(null));
Shot("12-audience-light");
Page(() => vm.ShowBotsCommand.Execute(null));
Shot("13-bots-light");
Page(() => vm.ShowRawLogCommand.Execute(null));
Shot("14-raw-log-light");
return 0;
