using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using NetLogEyes.Core.Storage;
using NetLogEyes.Service;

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
        _autoImport = Stored = info.AutoImport;
    }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(StatusText), nameof(HasError), nameof(ErrorText))]
    private SourceInfo _info;

    public long Id => Info.Id;
    public string Path => Info.Path;

    [ObservableProperty] private bool _autoImport;
    private bool _setting;

    /// <summary>Clicks on the box so far; a reply for an older one is stale.</summary>
    public int Clicks { get; private set; }
    /// <summary>Box changes not yet saved: a reload doesn't flick the box back meanwhile.</summary>
    public int Saving { get; set; }

    partial void OnAutoImportChanged(bool value)
    {
        if (_setting) return;
        // The box shows the choice at once; the database follows (Peggy's round 4, CHECK 7).
        _ = _main.SetAutoImportAsync(this, value, ++Clicks);
    }

    /// <summary>Sets the box without saving or turning a watcher on or off.</summary>
    public void SetBox(bool on)
    {
        _setting = true;
        try { AutoImport = on; }
        finally { _setting = false; }
    }

    /// <summary>The choice last known to be saved, for when a save fails.</summary>
    public bool Stored { get; set; }

    /// <summary>Where the box stands, to take before reading the database; null while a change is being saved.</summary>
    public int? Settled => Saving == 0 ? Clicks : null;

    /// <summary>
    /// The numbers follow the database; the box too, unless it was clicked
    /// after the read began (<paramref name="asOf"/> is Settled from then):
    /// that answer is older than the click, and would leave the box showing
    /// what isn't saved.
    /// </summary>
    public void Update(SourceInfo info, int? asOf)
    {
        Info = info;
        if (asOf is null || asOf != Settled) return;
        Stored = info.AutoImport;
        SetBox(info.AutoImport);
    }

    /// <summary>An automatic import that failed outright (it couldn't store its own outcome); cleared by the next.</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(StatusText), nameof(HasError), nameof(ErrorText))]
    private string? _failure;

    /// <summary>"Last import 3 min ago: 120 new lines" (5.8.6); empty before the first.</summary>
    public string StatusText => Info.LastImport is not { } last ? (Failure is null ? "Not imported yet" : "Automatic import failed")
        : $"Last import {MainViewModel.Ago(last.Utc, DateTime.UtcNow)}: "
          + (last.NewLines == 1 ? "1 new line" : $"{last.NewLines:N0} new lines")
          + (last.Error is null && Failure is null ? "" : ", with a problem");
    public bool HasError => Failure is not null || Info.LastImport?.Error is not null;
    public string? ErrorText => Failure ?? Info.LastImport?.Error;

    /// <summary>Ages in the status move on (the screen is shown again).</summary>
    public void Tick() => OnPropertyChanged(nameof(StatusText));
}

/// <summary>
/// Automatic import (REQUIREMENTS 5.8): the watchers live in the Service
/// (<see cref="AutoImportService"/>); here the folder rows and screens
/// follow them.
/// </summary>
public sealed partial class MainViewModel
{
    private AutoImportService? _autoImportService;

    /// <summary>The watchers (Service), made on first use.</summary>
    private AutoImportService Watchers => _autoImportService ??= CreateWatchers();

    private AutoImportService CreateWatchers()
    {
        var w = new AutoImportService(_data, _shutdown.Token);
        // An import that threw: said on the folder's status line (5.8.6).
        w.ImportFailed += (id, e) => Dispatcher.UIThread.Post(() =>
        {
            if (SourceRows.FirstOrDefault(r => r.Id == id) is { } row)
                row.Failure = "Automatic import failed: " + e.Message;
        });
        // Import has stored the outcome (LastImport); the screens catch up
        // without losing the user's place.
        w.Imported += (source, r) => Dispatcher.UIThread.InvokeAsync(async () =>
        {
            if (_shutdown.IsCancellationRequested) return;
            AutoImports++;
            if (r is not null && SourceRows.FirstOrDefault(x => x.Id == source.Id) is { } done) done.Failure = null;
            await LoadSourcesAsync();
            if (r is { NewLines: > 0 } && SelectedSite?.Id == source.SiteId)
            {
                RefreshKeepingPlace();
                await CheckWatchAlertsAsync(automatic: true);
            }
        });
        return w;
    }

    /// <summary>Watchers running (the Shots tool checks it).</summary>
    public int WatcherCount => _autoImportService?.Count ?? 0;

    /// <summary>Timings for the watchers; the Shots tool shortens them.</summary>
    public SourceWatcherOptions WatcherOptions
    {
        get => Watchers.Options;
        set => Watchers.Options = value;
    }

    /// <summary>Automatic imports finished, with or without new lines (the Shots tool counts them).</summary>
    public int AutoImports { get; private set; }

    /// <summary>Start-up: a watcher for every source (any site) with automatic import on, each nudged once.</summary>
    private Task StartWatchersAsync() => Watchers.StartAsync();

    private void Unwatch(long sourceId) => _autoImportService?.Unwatch(sourceId);

    /// <summary>The box was ticked or cleared: saved, and the watcher made or stopped.</summary>
    /// <remarks>
    /// The box and the watcher follow the click at once; the saves run in
    /// order, and a reply for an older click is ignored, so quick on-off
    /// never flicks the box (Peggy's round 4, CHECK 7).
    /// </remarks>
    public async Task SetAutoImportAsync(SourceRow row, bool on, int click)
    {
        var id = row.Id;
        if (on) Watchers.Watch(row.Info).Poke(); else Unwatch(id);
        row.Saving++;
        try
        {
            var info = await Watchers.SaveChoiceAsync(row.Info, on);
            row.Saving--;
            if (info is null) { Unwatch(id); return; }   // removed meanwhile
            row.Stored = info.AutoImport;
            if (click != row.Clicks) return;              // a later click is on its way
            row.Update(info, click);
        }
        catch (Exception e) when (e is IOException or InvalidOperationException or Microsoft.Data.Sqlite.SqliteException)
        {
            row.Saving--;
            ImportText = "Couldn't change automatic import: " + e.Message;
            if (click != row.Clicks) return;
            // Not saved: the box and the watcher go back to what is stored.
            row.SetBox(row.Stored);
            if (row.Stored) Watchers.Watch(row.Info); else Unwatch(id);
        }
    }

    /// <summary>The app is closing, or the Shots tool is done: every watcher stops.</summary>
    public void StopWatchers() => _autoImportService?.Stop();
}
