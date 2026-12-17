using System.Globalization;
using NetLogEyes.Core;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Geo;
using NetLogEyes.Core.Signatures;
using NetLogEyes.Core.Storage;
using NetLogEyes.Core.Testing;

// netlogeyes: command-line companion to the app. Same database, same filters.
return Cli.Run(args);

static class Cli
{
    const string Usage = """
        netlogeyes generate <folder> [--days 30] [--seed 1] [--start yyyy-mm-dd]
            Write invented IIS logs (reserved test addresses only).
        netlogeyes import <folder> [--site name] [--geo file] [--db path]
            Import new lines from a folder of IIS logs (with --geo, a DB-IP
            country file, each new address gets its country as it's added).
        netlogeyes stats [--site name] [--days 30] [--people | --bots] [--hide-ip x] [--mask] [--db path]
            Print headline numbers, top pages and sources.
        netlogeyes recheck [--force] [--db path]
            Re-apply the current bot and page rules to imported data.
        netlogeyes signatures <nuclei-templates.zip> <out.json.gz> [--date yyyy-mm-dd]
            Make the CVE signature file from a download of the Nuclei templates,
            or from an earlier signature file (.json.gz), by today's rules.
        netlogeyes countries <dbip-country-lite-yyyy-mm.csv.gz> [--db path]
            Give the addresses in the database their country from a DB-IP
            "IP to Country Lite" file (IP Geolocation by DB-IP, CC BY 4.0).
        """;

    public static int Run(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help") { Console.WriteLine(Usage); return 0; }
        var opts = Options(args.Skip(1).ToArray(), out var positional);
        try
        {
            return args[0] switch
            {
                "generate" => Generate(positional, opts),
                "import" => Import(positional, opts),
                "stats" => Stats(opts),
                "recheck" => Recheck(opts),
                "signatures" => Signatures(positional, opts),
                "countries" => Countries(positional, opts),
                _ => Fail($"Unknown command '{args[0]}'.\n{Usage}"),
            };
        }
        catch (Exception e) when (e is IOException or ArgumentException or UnauthorizedAccessException or InvalidDataException)
        {
            return Fail(e.Message);
        }
    }

    static int Generate(List<string> pos, Dictionary<string, List<string>> o)
    {
        if (pos.Count < 1) return Fail("generate needs a folder.");
        int days = int.Parse(Get(o, "days") ?? "30", CultureInfo.InvariantCulture);
        int seed = int.Parse(Get(o, "seed") ?? "1", CultureInfo.InvariantCulture);
        var start = Get(o, "start") is { } s
            ? DateOnly.ParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture)
            : DateOnly.FromDateTime(DateTime.UtcNow).AddDays(-days + 1);
        var files = FakeLogGenerator.Generate(pos[0], start, days, seed);
        Console.WriteLine($"Wrote {files.Count} files to {Path.GetFullPath(pos[0])}");
        return 0;
    }

    static int Signatures(List<string> pos, Dictionary<string, List<string>> o)
    {
        if (pos.Count < 2) return Fail("signatures needs the zip and the file to write.");
        var taken = Get(o, "date") is { } d
            ? DateOnly.ParseExact(d, "yyyy-MM-dd", CultureInfo.InvariantCulture) : DateOnly.FromDateTime(DateTime.UtcNow);
        if (pos[0].EndsWith(".json.gz", StringComparison.OrdinalIgnoreCase))
        {
            SignatureSet old;
            using (var f = File.OpenRead(pos[0])) old = CveSignatures.Read(f);
            var kept = NucleiDistiller.Sift(old);
            using (var f = File.Create(pos[1])) CveSignatures.Write(kept, f);
            Console.WriteLine($"Signatures: {old.Signatures.Count:N0}, kept: {kept.Signatures.Count:N0}, "
                + $"for {kept.Signatures.SelectMany(s => s.Cves).Distinct().Count():N0} CVEs");
            return 0;
        }
        using var zip = File.OpenRead(pos[0]);
        var (signatures, counts) = NucleiDistiller.Distill(zip);
        using (var f = File.Create(pos[1])) CveSignatures.Write(new SignatureSet(taken, signatures), f);
        Console.WriteLine($"CVE templates: {counts.CveTemplates:N0}, unreadable: {counts.Unreadable:N0}");
        Console.WriteLine($"Templates kept: {counts.Kept:N0}, signatures: {counts.Signatures:N0}");
        return 0;
    }

    static int Import(List<string> pos, Dictionary<string, List<string>> o)
    {
        if (pos.Count < 1) return Fail("import needs a folder.");
        using var store = new LogStore(Get(o, "db") ?? AppPaths.Database);
        if (Get(o, "geo") is { } geo) store.Countries = Load(geo);
        var site = store.GetOrCreateSite(Get(o, "site") ?? "default");
        var source = store.AddSource(site.Id, pos[0]);
        var progress = new Progress<ImportProgress>(p =>
            Console.Error.Write($"\r{p.FileIndex}/{p.FileCount} {p.File,-24} {p.NewLines,10:N0} lines"));
        var result = store.Import(source.Id, new SyncProgress<ImportProgress>(progress));
        Console.Error.WriteLine();
        Console.WriteLine($"Files read: {result.FilesRead}, unchanged: {result.FilesSkipped}");
        Console.WriteLine($"New lines: {result.NewLines:N0}, unreadable lines: {result.SkippedLines:N0}");
        Console.WriteLine($"Visitors updated: {result.VisitorsUpdated:N0}");
        Console.WriteLine($"Time: {result.Elapsed.TotalSeconds:N1} s");
        foreach (var w in result.Warnings.Take(10)) Console.WriteLine("  warning: " + w);
        if (result.Warnings.Count > 10) Console.WriteLine($"  ...and {result.Warnings.Count - 10} more warnings");
        return 0;
    }

    static CountryTable Load(string path)
    {
        var table = CountryTable.Load(path);
        Console.WriteLine($"Country file: {table.FileName} ({table.MonthText}), {table.Ranges:N0} ranges, "
            + $"read in {table.LoadTime.TotalSeconds:N2} s, about {table.Bytes / 1048576.0:N1} MB");
        return table;
    }

    static int Countries(List<string> pos, Dictionary<string, List<string>> o)
    {
        if (pos.Count < 1) return Fail("countries needs a DB-IP country file.");
        using var store = new LogStore(Get(o, "db") ?? AppPaths.Database);
        store.Countries = Load(pos[0]);
        long todo = store.CountriesToDo, done = 0;
        var time = System.Diagnostics.Stopwatch.StartNew();
        for (int n; (n = store.FillCountries()) > 0;)
            Console.Error.Write($"\r{done += n,12:N0} / {todo:N0} addresses");
        Console.Error.WriteLine();
        Console.WriteLine($"Addresses given their country: {done:N0} in {time.Elapsed.TotalSeconds:N1} s");
        return 0;
    }

    static int Recheck(Dictionary<string, List<string>> o)
    {
        using var store = new LogStore(Get(o, "db") ?? AppPaths.Database);
        bool force = o.ContainsKey("force");
        foreach (var site in store.Sites())
        {
            if (!force && !store.NeedsRecheck(site.Id))
            {
                Console.WriteLine($"{site.Name}: up to date (rules version {LogStore.RulesVersion})");
                continue;
            }
            var progress = new Progress<RecheckProgress>(p =>
                Console.Error.Write($"\r{p.Step,-36} {p.Done,10:N0} / {p.Total:N0}   "));
            var r = store.Recheck(site.Id, new SyncProgress<RecheckProgress>(progress));
            Console.Error.WriteLine();
            Console.WriteLine($"{site.Name}: {r.RequestsChanged:N0} requests and {r.AgentsChanged:N0} agents changed, " +
                              $"{r.VisitorsRechecked:N0} visitors rechecked in {r.Elapsed.TotalSeconds:N1} s");
        }
        return 0;
    }

    static int Stats(Dictionary<string, List<string>> o)
    {
        using var store = new LogStore(Get(o, "db") ?? AppPaths.Database);
        var site = store.Sites().FirstOrDefault(s => s.Name == (Get(o, "site") ?? "default")) ?? store.Sites().FirstOrDefault();
        if (site is null) return Fail("No data yet. Run import first.");
        var a = new Analytics(store);
        var range = a.DataRange(site.Id);
        if (range is null) return Fail("No data yet.");
        int days = int.Parse(Get(o, "days") ?? "30", CultureInfo.InvariantCulture);
        var to = range.Value.Last.AddSeconds(1);
        var from = days > 0 ? to.AddDays(-days) : range.Value.First;
        var filters = new List<FilterDefinition>();
        foreach (var ip in o.GetValueOrDefault("hide-ip") ?? new())
            filters.Add(new FilterDefinition { Field = FilterField.Ip, Value = ip, Action = FilterAction.Hide });
        var group = o.ContainsKey("people") ? VisitorGroup.People : o.ContainsKey("bots") ? VisitorGroup.Bots : VisitorGroup.All;
        var q = new QueryScope { SiteId = site.Id, FromUtc = from, ToUtc = to, Group = group, Filters = filters };

        var t = a.Totals(q);
        Console.WriteLine($"{site.Name}: {from:yyyy-MM-dd} to {to:yyyy-MM-dd} (UTC){(group switch { VisitorGroup.People => ", people only", VisitorGroup.Bots => ", bots only", _ => "" })}");
        Console.WriteLine($"  Requests     {t.Requests,10:N0}");
        Console.WriteLine($"  Page views   {t.PageViews,10:N0}");
        Console.WriteLine($"  Visits       {t.Visits,10:N0}   (people: {t.PeopleVisits:N0})");
        Console.WriteLine($"  Visitors     {t.Visitors,10:N0}   unique IPs: {t.UniqueIps:N0}");
        Console.WriteLine($"  Bot requests {t.BotRequests,10:N0}   ({t.BotShare:P0})");
        Console.WriteLine($"  Errors       {t.Errors,10:N0}   ({t.ErrorRate:P1}; from bots/probes: {t.ProbeErrors:N0})");
        Console.WriteLine("Top pages:");
        foreach (var p in a.TopPages(q, 10)) Console.WriteLine($"  {p.Count,8:N0}  {p.Name}");
        Console.WriteLine("Sources (visits):");
        foreach (var s in a.Sources(q, 10)) Console.WriteLine($"  {s.Count,8:N0}  {s.Name}");
        Console.WriteLine("Browsers (visits):");
        foreach (var b in a.AgentBreakdown(q, "browser", 8)) Console.WriteLine($"  {b.Count,8:N0}  {b.Name}");
        return 0;
    }

    static Dictionary<string, List<string>> Options(string[] args, out List<string> positional)
    {
        var d = new Dictionary<string, List<string>>();
        positional = new List<string>();
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i].StartsWith("--"))
            {
                var key = args[i][2..];
                var hasValue = i + 1 < args.Length && !args[i + 1].StartsWith("--") && key is not ("people" or "bots" or "mask" or "force");
                if (!d.TryGetValue(key, out var list)) d[key] = list = new List<string>();
                if (hasValue) list.Add(args[++i]);
            }
            else positional.Add(args[i]);
        }
        return d;
    }

    static string? Get(Dictionary<string, List<string>> o, string key) =>
        o.TryGetValue(key, out var l) && l.Count > 0 ? l[^1] : null;

    static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        return 1;
    }

    // Progress<T> posts to the thread pool; this reports inline instead.
    sealed class SyncProgress<T>(IProgress<T> inner) : IProgress<T>
    {
        public void Report(T value) => inner.Report(value);
    }
}
