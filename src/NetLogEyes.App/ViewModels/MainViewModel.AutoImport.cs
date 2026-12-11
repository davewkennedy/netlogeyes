using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

/// <summary>
/// One folder on Log sources: its numbers, "Import automatically" (5.8.1)
/// and how its last import went (5.8.6).
/// </summary>
public sealed partial class SourceRow : ObservableObject
{
    private readonly MainViewModel _main;

    public SourceRow(MainViewModel main, SourceInfo info)
    {
        _main = main;
        _info = info;
        _autoImport = info.AutoImport;
    }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(StatusText), nameof(HasError), nameof(ErrorText))]
    private SourceInfo _info;

    public long Id => Info.Id;
    public string Path => Info.Path;

    [ObservableProperty] private bool _autoImport;
    private bool _setting;

    partial void OnAutoImportChanged(bool value)
    {
        if (!_setting) _ = _main.SetAutoImportAsync(this, value);
    }

    /// <summary>The box follows the database (a reload), without turning a watcher on or off.</summary>
    public void Update(SourceInfo info)
    {
        Info = info;
        _setting = true;
        try { AutoImport = info.AutoImport; }
        finally { _setting = false; }
    }

    /// <summary>"Last import 3 min ago: 120 new lines" (5.8.6); empty before the first.</summary>
    public string StatusText => Info.LastImport is not { } last ? "Not imported yet"
        : $"Last import {MainViewModel.Ago(last.Utc, DateTime.UtcNow)}: "
          + (last.NewLines == 1 ? "1 new line" : $"{last.NewLines:N0} new lines")
          + (last.Error is null ? "" : ", with a problem");
    public bool HasError => Info.LastImport?.Error is not null;
    public string? ErrorText => Info.LastImport?.Error;

    /// <summary>Ages in the status move on (the screen is shown again).</summary>
    public void Tick() => OnPropertyChanged(nameof(StatusText));
}

/// <summary>Automatic import (REQUIREMENTS 5.8): one watcher per source with it on.</summary>
public sealed partial class MainViewModel
{
    private readonly Dictionary<long, SourceWatcher> _watchers = new();

    /// <summary>Timings for the watchers; the Shots tool shortens them.</summary>
    public SourceWatcherOptions WatcherOptions { get; set; } = new();

    /// <summary>Automatic imports finished, with or without new lines (the Shots tool counts them).</summary>
    public int AutoImports { get; private set; }

    /// <summary>Start-up: a watcher for every source (any site) with automatic import on, each nudged once.</summary>
    private async Task StartWatchersAsync()
    {
        var sources = await _data.RunAsync(d => d.Store.AutoImportSources());
        foreach (var s in sources) Watch(s).Poke();
    }

    private SourceWatcher Watch(SourceInfo source)
    {
        if (_watchers.TryGetValue(source.Id, out var running)) return running;
        var w = new SourceWatcher(source, ct => AutoImportAsync(source, ct), WatcherOptions);
        _watchers[source.Id] = w;
        return w;
    }

    private void Unwatch(long sourceId)
    {
        if (_watchers.Remove(sourceId, out var w)) w.Dispose();
    }

    /// <summary>The box was ticked or cleared: saved, and the watcher made or stopped.</summary>
    public async Task SetAutoImportAsync(SourceRow row, bool on)
    {
        var id = row.Id;
        try
        {
            var info = await _data.RunAsync(d =>
            {
                d.Store.SetAutoImport(id, on);
                return d.Store.Sources(row.Info.SiteId).FirstOrDefault(s => s.Id == id);
            });
            if (info is null) return;   // removed meanwhile
            row.Update(info);
            if (on) Watch(info).Poke(); else Unwatch(id);
        }
        catch (Exception e) when (e is IOException or InvalidOperationException or Microsoft.Data.Sqlite.SqliteException)
        {
            ImportText = "Couldn't change automatic import: " + e.Message;
        }
    }

    // A watcher's import, on a pool thread. Import has stored the outcome
    // (LastImport); the screens catch up without losing the user's place.
    private async Task AutoImportAsync(SourceInfo source, CancellationToken ct)
    {
        if (_shutdown.IsCancellationRequested) return;
        ImportResult? r = null;
        try
        {
            r = await _data.RunAsync(d => d.Store.Import(source.Id, null, ct));
        }
        finally
        {
            // Failed or not, the status line shows how it went (5.8.6).
            if (!_shutdown.IsCancellationRequested)
                await Dispatcher.UIThread.InvokeAsync(async () =>
                {
                    AutoImports++;
                    await LoadSourcesAsync();
                    if (r is { NewLines: > 0 } && SelectedSite?.Id == source.SiteId)
                    {
                        RefreshKeepingPlace();
                        await CheckWatchAlertsAsync();
                    }
                });
        }
    }

    /// <summary>The app is closing, or the Shots tool is done: every watcher stops.</summary>
    public void StopWatchers()
    {
        foreach (var w in _watchers.Values) w.Dispose();
        _watchers.Clear();
    }
}
