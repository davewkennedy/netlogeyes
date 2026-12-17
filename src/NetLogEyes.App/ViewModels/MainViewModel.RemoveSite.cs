using CommunityToolkit.Mvvm.Input;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

// Remove site (REQUIREMENTS 5.9), on Log sources. It asks first, stops the
// site's automatic imports, removes it with its progress showing, then shows
// another site. Its remembered profile and its Back and Forward views go
// too. The log files are never touched.
public sealed partial class MainViewModel
{
    /// <summary>
    /// Remove site...: says what goes and what stays, and removes it on Yes.
    /// The site on Log sources, or a row's on the Sites screen (16.2).
    /// </summary>
    [RelayCommand]
    private async Task AskRemoveSiteAsync(SiteInfo? which)
    {
        if ((which ?? SelectedSite) is not { } site || Busy) return;
        var folders = await _data.RunAsync(d => d.Store.Sources(site.Id));
        Ask(RemoveSiteQuestion(site.Name, folders.Count, folders.Sum(f => f.Lines)),
            "Remove " + site.Name, () => _ = RemoveSiteAsync(site));
    }

    internal static string RemoveSiteQuestion(string name, int folders, long lines)
    {
        string its = folders == 1 ? "its folder" : $"its {folders:N0} folders", them = folders == 1 ? "it" : "them";
        string what = folders == 0 ? "It has no folders, so only the site and its settings go."
            : lines == 0 ? $"This takes away {its} and its trap paths; no lines were imported from {them} yet."
            : $"This takes away {its}, the {lines:N0} lines imported from {them}, its visitors and its trap paths.";
        string files = folders == 0 ? ""
            : " The log files themselves are not touched: you can add the site again as long as they are still there.";
        string slow = lines >= 1_000_000 ? " With this many lines it can take a minute or so." : "";
        return $"Remove {name} from NetLogEyes? {what}{files}{slow} Flags, filters and the IP Addresses list stay: they are for every site.";
    }

    /// <summary>Removes the site (Yes to the question): busy with its progress, then another site is shown.</summary>
    private async Task RemoveSiteAsync(SiteInfo site)
    {
        if (Busy) return;
        Busy = true;
        string head = $"Removing {site.Name}";
        ImportText = head + "...";
        Job(ImportText);
        IReadOnlyList<SourceInfo> folders = Array.Empty<SourceInfo>();
        RemoveSiteResult r;
        try
        {
            folders = await _data.RunAsync(d => d.Store.Sources(site.Id));
            // Its automatic imports stop first. One already waiting for the
            // database stores nothing once the site is gone (Core).
            foreach (var f in folders) Unwatch(f.Id);
            var progress = new Progress<RecheckProgress>(p =>
            {
                if (!Busy) return;   // a report that arrives after the end
                ImportText = $"{head}... {(p.Total > 1 ? $"{p.Step}: {p.Done:N0} of {p.Total:N0}" : p.Step)}";
                Job(ImportText);
            });
            r = await _data.RunAsync(d => d.Store.RemoveSite(site.Id, progress, _shutdown.Token));
        }
        catch (OperationCanceledException)
        {
            return;   // the app is closing; nothing was removed
        }
        catch (Exception e) when (e is IOException or ArgumentException or InvalidOperationException
                                       or Microsoft.Data.Sqlite.SqliteException)
        {
            ImportText = $"Couldn't remove {site.Name}: {e.Message} Nothing was removed.";
            JobDone($"Couldn't remove {site.Name} (see Log sources)");
            foreach (var f in folders.Where(f => f.AutoImport)) Watch(f).Poke();
            return;
        }
        finally
        {
            Busy = false;
        }
        ForgetSite(site.Name);
        // The current site stays, unless it went: then the next one shown,
        // with the others still shown, or the first site there is.
        var next = SelectedSite is { } current && current.Id != site.Id ? current
            : ShownSites.FirstOrDefault(s => s.Id != site.Id) ?? Sites.FirstOrDefault(s => s.Id != site.Id);
        _alsoShown.Remove(site.Name);
        await ReloadSitesAsync(next?.Name);
        if (SelectedSite is null) Page = SourcesPage;
        // The time only when it was long enough to notice.
        string took = r.Elapsed.TotalSeconds >= 1 ? $", in {r.Elapsed.TotalSeconds:N1} s" : "";
        string done = r.Folders == 0 ? $"Removed {r.Name}."
            : $"Removed {r.Name}: {(r.Folders == 1 ? "its folder" : $"{r.Folders:N0} folders")} and {r.Lines:N0} lines"
              + $"{took}. The log files are where they were.";
        ImportText = done;
        JobDone(done);
    }

    // What the app keeps about a site by its name: its profile (9.7) and
    // its views in Back and Forward (11.10), those that showed it with
    // others too (16.8). A site added again under the name starts afresh.
    private void ForgetSite(string name)
    {
        if (_settings.Profiles is { } map && map.ContainsKey(name))
            _settings.Profiles = map.Where(p => p.Key != name).ToDictionary(p => p.Key, p => p.Value);
        _back.RemoveAll(v => v.Shows(name));
        _forward.RemoveAll(v => v.Shows(name));
        _view = null;   // the view on screen was of it too: not a step back
    }

    /// <summary>For the screenshot tool: Back and Forward views that show the site.</summary>
    public int HistoryViewsOf(string site) => _back.Concat(_forward).Count(v => v.Shows(site));
}
