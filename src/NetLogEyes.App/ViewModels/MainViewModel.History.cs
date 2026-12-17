using Avalonia.Threading;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

// Back and Forward, on the mouse's back and forward buttons (REQUIREMENTS
// 11.10): the screens and views this session went through. A view is the
// screen, the site and any shown with it (16.8), the profile, the date
// range, the raw log's time range, who is counted, and which filters are on. Going back never edits,
// deletes or brings back a saved filter: it only turns them on or off.
public sealed partial class MainViewModel
{
    private const int MaxHistory = 100;

    /// <summary>A view. Session filters are held whole; saved ones by id, with their on/off state.</summary>
    private sealed record View(string Page, string? Site, IReadOnlyList<string> Also, string Profile, RangeOption Range, VisitorGroup Group,
        DateTime? FromUtc, DateTime? ToUtc,
        IReadOnlyList<(FilterDefinition Filter, bool On)> Session, IReadOnlyList<FilterDefinition> Covered,
        IReadOnlyDictionary<string, bool> Saved, string Effect)
    {
        /// <summary>Whether the two show the same thing, however their filters are kept.</summary>
        public bool Same(View o) => Page == o.Page && Site == o.Site && Also.SequenceEqual(o.Also) && Profile == o.Profile
            && Range == o.Range && Group == o.Group && FromUtc == o.FromUtc && ToUtc == o.ToUtc && Effect == o.Effect;

        /// <summary>The view shows the site, picked or ticked.</summary>
        public bool Shows(string site) => Site == site || Also.Contains(site);
    }

    private readonly List<View> _back = new(), _forward = new();
    private View? _view;
    private bool _viewNoted;

    public bool CanGoBack => _back.Count > 0;
    public bool CanGoForward => _forward.Count > 0;

    private View CaptureView() => new(Page, SelectedSite?.Name, ShownSites.Skip(1).Select(s => s.Name).ToList(),
        ActiveProfile, SelectedRange, Group, RawLog.FromUtc, RawLog.ToUtc,
        Filters.Where(c => c.IsSession).Select(c => (c.Filter.Clone(), c.Enabled)).ToList(),
        _coveredSessions.Select(f => f.Clone()).ToList(),
        Filters.Where(c => c.IsSaved).GroupBy(c => c.Filter.Id).ToDictionary(g => g.Key, g => g.First().Enabled),
        // What is filtered, in any order: saving a filter or naming it isn't a new view.
        string.Join("\n", Filters.Where(c => c.Enabled)
            .Select(c => $"{c.Filter.Field} {c.Filter.Action} {c.Filter.Scope} {c.Filter.Value.ToLowerInvariant()}").Distinct().Order(StringComparer.Ordinal)));

    /// <summary>
    /// Something about the view may have changed. Looked at once the click is
    /// dealt with, so one that filters and changes screen is one step back.
    /// </summary>
    private void NoteView()
    {
        if (_starting || _viewNoted) return;
        _viewNoted = true;
        Dispatcher.UIThread.Post(RecordView);
    }

    private void RecordView()
    {
        _viewNoted = false;
        var now = CaptureView();
        if (_view is { } was && !was.Same(now))
        {
            _back.Add(was);
            if (_back.Count > MaxHistory) _back.RemoveAt(0);
            _forward.Clear();
        }
        _view = now;
    }

    public void GoBack() => Step(_back, _forward);
    public void GoForward() => Step(_forward, _back);

    private void Step(List<View> from, List<View> to)
    {
        if (_starting) return;
        RecordView();   // a change not yet looked at is a step of its own
        var start = _view!;
        while (from.Count > 0)
        {
            var target = from[^1];
            from.RemoveAt(from.Count - 1);
            ShowView(target);
            _view = CaptureView();
            // Nothing to see (its site or saved filter is gone, say): on to the next.
            if (_view.Same(start)) continue;
            to.Add(start);
            return;
        }
    }

    private void ShowView(View v)
    {
        BeginBatch();
        try
        {
            // The sites it showed (16.8): its current one, and any ticked with it that are still there.
            if (Sites.FirstOrDefault(s => s.Name == v.Site) is { } site
                && (v.Site != SelectedSite?.Name || !v.Also.SequenceEqual(ShownSites.Skip(1).Select(s => s.Name))))
            {
                _keepShown = true;
                try
                {
                    _alsoShown.Clear();
                    _alsoShown.AddRange(v.Also.Where(n => n != v.Site && Sites.Any(s => s.Name == n)));
                    if (v.Site != SelectedSite?.Name) SelectedSite = site;
                }
                finally
                {
                    _keepShown = false;
                }
                NoteShown();
            }
            if (v.Profile != ActiveProfile && ProfileNames.Contains(v.Profile)) SwitchProfile(v.Profile);
            SelectedRange = v.Range;
            Group = v.Group;
            if (v.FromUtc != RawLog.FromUtc || v.ToUtc != RawLog.ToUtc) RawLog.SetTimeRange(v.FromUtc, v.ToUtc);

            // One that was saved then and is only this session's now stays too.
            foreach (var c in Filters.Where(c => c.IsSession && !v.Saved.ContainsKey(c.Filter.Id)).ToList()) Filters.Remove(c);
            foreach (var c in Filters)
                if (v.Saved.TryGetValue(c.Filter.Id, out bool on)) c.Enabled = on;
                // Saved since then: an On Demand one goes off, as it was not there; Always On means always.
                else if (c.Filter.Lifetime == FilterLifetime.OnDemand) c.Enabled = false;
            _coveredSessions.Clear();
            _coveredSessions.AddRange(v.Covered.Select(f => f.Clone()));
            foreach (var (f, on) in v.Session)
            {
                // Saved since then: the saved one does the work, not a second chip.
                if (Filters.FirstOrDefault(c => c.IsSaved && c.Filter.SameTarget(f) && c.Filter.Action == f.Action && c.Filter.Scope == f.Scope) is { } saved)
                {
                    saved.Enabled = on;
                    continue;
                }
                var copy = f.Clone();
                copy.Enabled = on;
                Filters.Add(new FilterChip(copy, this));
            }
            FiltersChanged(saveFile: false);
            Page = v.Page;
        }
        finally
        {
            EndBatch();
        }
    }
}
