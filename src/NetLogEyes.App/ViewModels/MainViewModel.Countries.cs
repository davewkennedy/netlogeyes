using CommunityToolkit.Mvvm.ComponentModel;
using NetLogEyes.Core;
using NetLogEyes.Core.Geo;

namespace NetLogEyes.App.ViewModels;

// Countries (REQUIREMENTS 6.7): the DB-IP file in use, each address's
// country worked out once and stored with it (Core's LogStore.Countries.cs),
// and the country of an address for the lists that show one. The app reads
// a file the user downloaded; it never downloads anything itself.
public sealed partial class MainViewModel
{
    private CountryTable? _countries;

    /// <summary>The country file in use, or null.</summary>
    public CountryTable? Countries => _countries;

    /// <summary>The country of an address: a two-letter code, "LAN", or "" (no file, no match, or a range).</summary>
    public string CountryOf(string? ip) => _countries?.Lookup(ip) ?? "";

    /// <summary>"dbip-country-lite-2026-12.csv.gz (December 2026)", or how to get one.</summary>
    [ObservableProperty] private string _countryFileText = NoCountryFile;

    /// <summary>The last load's or update's outcome, or a problem with the file; null when there's nothing to say.</summary>
    [ObservableProperty] private string? _countryStatus;

    public const string NoCountryFile = "No country file yet: the Country column stays empty.";

    /// <summary>
    /// Reads the newest DB-IP file in the geo folders (AppPaths.GeoFolders)
    /// and hands it to the database, which looks up each new address with
    /// it. One that can't be read is skipped for the next newest, and said.
    /// </summary>
    public async Task LoadCountriesAsync(CountryTable? ready = null)
    {
        CountryTable? table = null;
        var problems = new List<string>();
        foreach (var path in await Task.Run(() => CountryTable.FindAll(AppPaths.GeoFolders)))
        {
            try
            {
                // One just read (Choose file) isn't read again.
                table = ready is not null && string.Equals(ready.FileName, Path.GetFileName(path), StringComparison.OrdinalIgnoreCase)
                    ? ready : await Task.Run(() => CountryTable.Load(path));
                break;
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                problems.Add($"{Path.GetFileName(path)} couldn't be read: {e.Message}");
            }
        }
        _countries = table;
        await _data.RunAsync(d => { d.Store.Countries = table; return true; });
        CountryFileText = table is null ? NoCountryFile
            : $"{table.FileName} ({table.MonthText}), {table.Ranges:N0} address ranges.";
        CountryStatus = problems.Count > 0 ? string.Join(" ", problems) : null;
        OnPropertyChanged(nameof(Countries));
        Flags.CountriesChanged();
    }

    /// <summary>
    /// Gives every address that has no country yet its country, or all of
    /// them again when the file changed, with the recheck's banner, in
    /// batches: the screens keep working between them. Closing the app
    /// stops it; the rest is done next start.
    /// </summary>
    private async Task CountriesAsync()
    {
        var ct = _shutdown.Token;
        if (ct.IsCancellationRequested || _countries is null || !await _data.RunAsync(d => d.Store.NeedsCountries)) return;
        try
        {
            Busy = true;
            const string head = "Working out the country of each address";
            RecheckText = head + "...";
            long todo = await _data.RunAsync(d => d.Store.CountriesToDo), done = 0;
            var time = System.Diagnostics.Stopwatch.StartNew();
            for (int n; !ct.IsCancellationRequested && (n = await _data.RunAsync(d => d.Store.FillCountries())) > 0;)
            {
                done += n;
                RecheckText = $"{head}... {Math.Min(done, todo):N0} of {todo:N0}";
            }
            if (ct.IsCancellationRequested) return;
            var took = time.Elapsed.TotalSeconds < 1 ? "under a second" : $"{time.Elapsed.TotalSeconds:N1} s";
            ImportText = $"Countries worked out for {done:N0} addresses in {took}.";
            CountryStatus = $"Every address has its country from this file ({done:N0} worked out in {took}).";
        }
        catch (Exception e) when (e is IOException or InvalidOperationException
                                       or Microsoft.Data.Sqlite.SqliteException)
        {
            // The rest are done next start; the column shows what's done.
            ImportText = "Working out countries stopped: " + e.Message;
            CountryStatus = ImportText;
            JobDone("Working out countries stopped (see Log sources)");
        }
        finally
        {
            Busy = false;
            RecheckText = null;
        }
        Refresh();
    }

    /// <summary>
    /// Settings' "Choose file...": checks the file is a DB-IP lite CSV,
    /// copies it into the data folder's geo folder, and uses it if it is
    /// the newest there is. What went wrong goes in CountryStatus.
    /// </summary>
    public async Task UseCountryFileAsync(string path)
    {
        if (await CheckCountryFileAsync(path) is { } problem) CountryStatus = problem;
    }

    private async Task<string?> CheckCountryFileAsync(string path)
    {
        if (!CountryTable.IsDbIpFile(path))
            return $"\"{Path.GetFileName(path)}\" isn't named the way DB-IP names its files (dbip-country-lite-2026-12.csv.gz): "
                   + "the name gives the month, so keep it as downloaded.";
        if (Busy) return "Wait until the current update is done, then choose it again.";
        CountryStatus = "Reading " + Path.GetFileName(path) + "...";
        CountryTable chosen;
        try
        {
            chosen = await Task.Run(() => CountryTable.Load(path));   // a bad file is never copied
            var target = Path.Combine(AppPaths.GeoFolder, Path.GetFileName(path));
            if (!string.Equals(Path.GetFullPath(path), Path.GetFullPath(target), StringComparison.OrdinalIgnoreCase))
                await Task.Run(() =>
                {
                    Directory.CreateDirectory(AppPaths.GeoFolder);
                    File.Copy(path, target, overwrite: true);
                });
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return $"Couldn't use {Path.GetFileName(path)}: {e.Message}";
        }
        await LoadCountriesAsync(chosen);
        if (_countries is { } now && !string.Equals(now.FileName, chosen.FileName, StringComparison.OrdinalIgnoreCase))
            return $"It's in the data folder now, but a newer file is in use: {now.FileName}.";
        if (!await _data.RunAsync(d => d.Store.NeedsCountries))
            return "In use: every address already has its country from it.";
        await CountriesAsync();
        return null;
    }
}
