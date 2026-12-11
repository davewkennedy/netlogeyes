using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Services;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>
/// The "Trap paths" box on Log sources (REQUIREMENTS 7.7): one path per
/// line for the selected site. Each line is checked with Core's
/// TrapPaths.Problem while it is typed; Save is off while any line has a
/// problem (or the check hasn't caught up). Saving relabels the visitors
/// the change affects, then the label screens refresh.
/// </summary>
public sealed partial class TrapPathsViewModel : ObservableObject
{
    private const int DebounceMs = 250;
    private readonly MainViewModel _main;
    private readonly DataService _data;
    private long? _siteId;
    private string _saved = "";
    private int _typed;
    private bool _loading;

    public TrapPathsViewModel(MainViewModel main, DataService data)
    {
        _main = main;
        _data = data;
        _main.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainViewModel.Busy)) SaveCommand.NotifyCanExecuteChanged();
        };
    }

    /// <summary>The box: one trap path per line.</summary>
    [ObservableProperty] private string _text = "";
    /// <summary>"Line 3: ..." for each line with a problem; empty when all are fine.</summary>
    [ObservableProperty] private IReadOnlyList<string> _problems = Array.Empty<string>();
    /// <summary>Typed but not checked yet (the debounce): Save waits for the check.</summary>
    [ObservableProperty] private bool _checking;
    [ObservableProperty] private bool _saving;
    /// <summary>What the last save did, or why it failed.</summary>
    [ObservableProperty] private string? _message;

    public bool HasProblems => Problems.Count > 0;
    public bool HasSite => _siteId is not null;
    public bool Changed => Text.Replace("\r\n", "\n").TrimEnd() != _saved;

    partial void OnProblemsChanged(IReadOnlyList<string> value)
    {
        OnPropertyChanged(nameof(HasProblems));
        SaveCommand.NotifyCanExecuteChanged();
    }

    partial void OnCheckingChanged(bool value) => SaveCommand.NotifyCanExecuteChanged();
    partial void OnSavingChanged(bool value) => SaveCommand.NotifyCanExecuteChanged();

    partial void OnTextChanged(string value)
    {
        OnPropertyChanged(nameof(Changed));
        SaveCommand.NotifyCanExecuteChanged();
        if (_loading) return;
        Message = null;
        Checking = true;
        int typed = ++_typed;
        _ = CheckLaterAsync(typed);
    }

    private async Task CheckLaterAsync(int typed)
    {
        await Task.Delay(DebounceMs);
        await Dispatcher.UIThread.InvokeAsync(() => { if (typed == _typed) Check(); });
    }

    /// <summary>Checks every line now. True when none has a problem.</summary>
    public bool Check()
    {
        Checking = false;
        var list = new List<string>();
        var lines = Lines();
        for (int i = 0; i < lines.Length; i++)
            if (TrapPaths.Problem(lines[i]) is { } p) list.Add($"Line {i + 1}: {p}");
        Problems = list;
        return list.Count == 0;
    }

    private string[] Lines() => Text.Replace("\r\n", "\n").Split('\n');

    /// <summary>Shows the selected site's saved list (the site changed, or after a save).</summary>
    public async Task LoadAsync(SiteInfo? site)
    {
        _siteId = site?.Id;
        OnPropertyChanged(nameof(HasSite));
        var list = site is null ? Array.Empty<string>()
            : await _data.RunAsync(d => d.Store.TrapPaths(site.Id));
        if (_siteId != site?.Id) return;   // the site changed again meanwhile
        Show(list);
    }

    private void Show(IReadOnlyList<string> list)
    {
        _saved = string.Join("\n", list);
        _loading = true;
        ++_typed;   // a pending check of the old text is moot
        try { Text = _saved.Length == 0 ? "" : _saved + "\n"; }
        finally { _loading = false; }
        Checking = false;
        Problems = Array.Empty<string>();
        OnPropertyChanged(nameof(Changed));
        SaveCommand.NotifyCanExecuteChanged();
    }

    private bool CanSave() => _siteId is not null && !Checking && !Saving && !_main.Busy
                              && Problems.Count == 0 && Changed;

    /// <summary>
    /// Saves the list and relabels who it affects (Core, off the UI thread),
    /// with the job status while it runs, then refreshes the screens.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanSave))]
    private async Task Save()
    {
        if (_siteId is not { } siteId || !Check()) return;
        var lines = Lines();
        Saving = true;
        _main.Busy = true;   // no import or recheck meanwhile
        _main.Job("Relabelling visitors...");
        try
        {
            var (count, list) = await _data.RunAsync(d =>
                (d.Store.SetTrapPaths(siteId, lines), d.Store.TrapPaths(siteId)));
            var done = count == 1 ? "1 visitor relabelled" : $"{count:N0} visitors relabelled";
            _main.JobDone(done);
            Message = $"Saved. {done}.";
            if (_siteId == siteId) Show(list);
            _main.Refresh();
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or IOException
                                       or Microsoft.Data.Sqlite.SqliteException)
        {
            Message = "Not saved: " + e.Message;
            _main.JobDone("Trap paths not saved");
        }
        finally
        {
            Saving = false;
            _main.Busy = false;
        }
    }
}
