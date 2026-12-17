using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

// The sites the screens show (REQUIREMENTS 16). The site picked in a site
// box is shown, alone, as it always was; ticking others on the Sites screen
// shows them with it, and every screen counts their lines together. The
// picked site stays the current one: its profile, trap paths and folders
// are the ones in use (16.10).
public sealed partial class MainViewModel
{
    /// <summary>Names of the other sites shown with SelectedSite (16.3).</summary>
    private readonly List<string> _alsoShown = new();

    /// <summary>SelectedSite is changing by a tick, a removal or Back, not a pick: the others stay shown.</summary>
    private bool _keepShown;

    /// <summary>The sites the screens show: the current one first, then the others ticked, in the list's order.</summary>
    public IReadOnlyList<SiteInfo> ShownSites => SelectedSite is not { } current ? Array.Empty<SiteInfo>()
        : new[] { current }.Concat(Sites.Where(s => s.Id != current.Id && _alsoShown.Contains(s.Name))).ToList();

    /// <summary>Their ids, the current site's first.</summary>
    public IReadOnlyList<long> ShownSiteIds => ShownSites.Select(s => s.Id).ToList();

    /// <summary>More than one site is shown (16.3).</summary>
    public bool SeveralSites => ShownSites.Count > 1;

    /// <summary>
    /// The top bar's site box: the site shown, or none while several are,
    /// when the box says how many instead (16.6). Picking a site in it shows
    /// that site alone (16.5), the current one too.
    /// </summary>
    public SiteInfo? TopSite
    {
        get => SeveralSites ? null : SelectedSite;
        set { if (value is not null) ShowAlone(value); }
    }

    /// <summary>"2 sites" in the top bar's site box while several are shown.</summary>
    public string SitesShownText => SeveralSites ? $"{ShownSites.Count} sites" : "";

    public string SitesShownTip => SeveralSites
        ? $"Shown together: {string.Join(", ", ShownSites.Select(s => s.Name))}. Pick one to show it alone, or tick and untick them on Sites."
        : "The site shown. Tick more on Sites to see them together.";

    /// <summary>Whether the site is one of those shown.</summary>
    public bool IsShown(SiteInfo site) => ShownSites.Any(s => s.Id == site.Id);

    /// <summary>The site alone, as picking it in a site box shows it (16.5).</summary>
    public void ShowAlone(SiteInfo site)
    {
        if (SelectedSite?.Id != site.Id)
        {
            SelectedSite = Sites.FirstOrDefault(s => s.Id == site.Id) ?? site;   // the others go (OnSelectedSiteChanged)
            return;
        }
        if (_alsoShown.Count == 0) return;
        _alsoShown.Clear();
        NoteShown();
        Refresh();
    }

    /// <summary>
    /// A site ticked or unticked on the Sites screen (16.3). The last one
    /// shown stays (16.4). Unticking the current site makes the next one
    /// shown the current one, with its profile.
    /// </summary>
    public void SetShown(SiteInfo site, bool shown)
    {
        if (shown == IsShown(site) || SelectedSite is not { } current) return;
        if (shown) _alsoShown.Add(site.Name);
        else if (!SeveralSites) return;
        else if (current.Id != site.Id) _alsoShown.Remove(site.Name);
        else
        {
            _keepShown = true;
            try { SelectedSite = ShownSites[1]; }   // refreshes
            finally { _keepShown = false; }
            return;
        }
        NoteShown();
        Refresh();
    }

    /// <summary>What is shown changed: the setting, the top bar and the Sites screen's ticks follow.</summary>
    private void NoteShown()
    {
        _settings.SitesAlso = _alsoShown.Count == 0 ? null : ShownSites.Skip(1).Select(s => s.Name).ToList();
        OnPropertyChanged(nameof(ShownSites));
        OnPropertyChanged(nameof(ShownSiteIds));
        OnPropertyChanged(nameof(SeveralSites));
        OnPropertyChanged(nameof(TopSite));
        OnPropertyChanged(nameof(SitesShownText));
        OnPropertyChanged(nameof(SitesShownTip));
        SitesScreen?.ShownChanged();
    }

    /// <summary>The sites shown, as words: "example.com", or "example.com + two.example".</summary>
    public string ShownSitesName => string.Join(" + ", ShownSites.Select(s => s.Name));
}
