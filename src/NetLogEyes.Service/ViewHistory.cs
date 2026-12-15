namespace NetLogEyes.Service;

/// <summary>
/// Back and Forward (REQUIREMENTS 11.10) without the screens: a list of
/// views a client went through. The client says how to take a view of what
/// it shows (<c>capture</c>), how to show one (<c>show</c>), and when two
/// views show the same thing (<c>same</c>). Not thread-safe: use it from
/// the one thread that changes the view.
/// </summary>
public sealed class ViewHistory<TView> where TView : class
{
    private readonly List<TView> _back = new(), _forward = new();
    private readonly Func<TView> _capture;
    private readonly Action<TView> _show;
    private readonly Func<TView, TView, bool> _same;
    private TView? _view;

    public ViewHistory(Func<TView> capture, Action<TView> show, Func<TView, TView, bool> same, int max = 100)
    {
        _capture = capture;
        _show = show;
        _same = same;
        Max = max;
    }

    /// <summary>The most views kept behind; the oldest goes first.</summary>
    public int Max { get; }

    public bool CanGoBack => _back.Count > 0;
    public bool CanGoForward => _forward.Count > 0;
    public int BackCount => _back.Count;
    public int ForwardCount => _forward.Count;

    /// <summary>
    /// Looks at the view now. If it differs from the last one seen, the last
    /// one becomes a step back and Forward is cleared.
    /// </summary>
    public void Record()
    {
        var now = _capture();
        if (_view is { } was && !_same(was, now))
        {
            _back.Add(was);
            if (_back.Count > Max) _back.RemoveAt(0);
            _forward.Clear();
        }
        _view = now;
    }

    public void GoBack() => Step(_back, _forward);
    public void GoForward() => Step(_forward, _back);

    private void Step(List<TView> from, List<TView> to)
    {
        Record();   // a change not yet looked at is a step of its own
        var start = _view!;
        while (from.Count > 0)
        {
            var target = from[^1];
            from.RemoveAt(from.Count - 1);
            _show(target);
            _view = _capture();
            // Nothing to see (its site or saved filter is gone, say): on to the next.
            if (_same(_view, start)) continue;
            to.Add(start);
            return;
        }
    }
}
