using Avalonia;
using Avalonia.Headless;
using Avalonia.Threading;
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

void Shot(string name)
{
    Pump(ms: 1500);
    var frame = win.CaptureRenderedFrame();
    var path = Path.Combine(args[1], name + ".png");
    frame!.Save(path);
    Console.WriteLine(path);
}

Pump(vm.StartAsync(), 500);
Shot("01-overview-dark");
vm.PeopleOnly = false;
Shot("02-overview-with-bots");
vm.PeopleOnly = true;
vm.AddFilter(NetLogEyes.Core.Filtering.FilterField.ReferrerGroup, "LinkedIn", NetLogEyes.Core.Filtering.FilterAction.ShowOnly);
Shot("03-overview-filtered");
vm.IsLight = true;
Shot("04-overview-light");
vm.IsLight = false;
vm.ShowSourcesCommand.Execute(null);
Shot("05-sources");
return 0;
