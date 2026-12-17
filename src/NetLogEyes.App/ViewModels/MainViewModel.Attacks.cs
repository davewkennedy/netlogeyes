using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.App.ViewModels;

// The Attacks screen's part of the main view model (REQUIREMENTS 15): its
// rows' clicks, and the index it needs on a database an older version filled.
public sealed partial class MainViewModel
{
    /// <summary>
    /// Left-click on a row that stands for several values of one field (a
    /// CVE is in more than one CVE cell): Show only all of them, which OR.
    /// As with one value, it replaces the field's other session Show only
    /// unless <paramref name="add"/> (Ctrl), and a row already shown turns off.
    /// </summary>
    public void ClickFilters(FilterField field, IReadOnlyList<string> values, bool add)
    {
        if (values.Count == 0) return;
        BeginBatch();
        try
        {
            if (values.All(v => IsShownOnly(field, v)))
            {
                foreach (var v in values) ClickFilter(field, v, add: true);   // each turns off
                return;
            }
            if (!add)
                foreach (var c in Filters.Where(c => c.Enabled && c.IsSession && c.Filter.Field == field
                             && c.Filter.Action == FilterAction.ShowOnly && !values.Any(v => Same(c.Filter.Value, v))).ToList())
                    Filters.Remove(c);
            foreach (var v in values.Where(v => !IsShownOnly(field, v)))
                ClickFilter(field, v, add: true);
        }
        finally
        {
            EndBatch();
        }
    }

    /// <summary>Right-click Show only or Hide for several values of one field, as one change.</summary>
    public void AddFilters(FilterField field, IReadOnlyList<string> values, FilterAction action)
    {
        BeginBatch();
        try
        {
            foreach (var v in values) AddFilter(field, v, action);
        }
        finally
        {
            EndBatch();
        }
    }

    /// <summary>Right-click "Clear the filter on ..." for several values of one field.</summary>
    public void ClearFilters(FilterField field, IReadOnlyList<string> values)
    {
        BeginBatch();
        try
        {
            foreach (var v in values) ClearFilter(field, v);
        }
        finally
        {
            EndBatch();
        }
    }

    /// <summary>
    /// Adds the attack index to a database an older version filled, with
    /// the recheck's banner, once: it reads every line, so it takes some
    /// seconds on a large database. Closing the app stops it; it is done
    /// again next start.
    /// </summary>
    private async Task AttackIndexAsync()
    {
        var ct = _shutdown.Token;
        if (ct.IsCancellationRequested || !await _data.RunAsync(d => d.Store.NeedsAttackIndex)) return;
        try
        {
            Busy = true;
            const string head = "Updating the database for the Attacks screen";
            RecheckText = head + "...";
            var progress = new Progress<RecheckProgress>(p =>
            {
                RecheckText = $"{head}... {p.Step}";
                ImportText = p.Step;
            });
            var time = System.Diagnostics.Stopwatch.StartNew();
            await _data.RunAsync(d => { d.Store.EnsureAttackIndex(progress, ct); return true; });
            ImportText = $"Database updated for the Attacks screen in {time.Elapsed.TotalSeconds:N1} s.";
        }
        catch (OperationCanceledException)
        {
            // Closing: nothing was kept, so it runs again next start.
        }
        catch (Exception e) when (e is IOException or InvalidOperationException
                                       or Microsoft.Data.Sqlite.SqliteException)
        {
            // The screens still work without it, more slowly.
            ImportText = "Updating the database for the Attacks screen stopped: " + e.Message;
            JobDone("Updating the database for the Attacks screen stopped (see Log sources)");
        }
        finally
        {
            Busy = false;
            RecheckText = null;
        }
    }
}
