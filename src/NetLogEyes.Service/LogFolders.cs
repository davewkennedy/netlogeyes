using NetLogEyes.Core.Parsing;
using NetLogEyes.Core.Storage;

namespace NetLogEyes.Service;

/// <summary>
/// Finding log folders and adding them as sources (REQUIREMENTS 5): no
/// screens here. A folder that can't be read counts as having no logs.
/// </summary>
public static class LogFolders
{
    private static readonly IisW3cReader Reader = new();

    /// <summary>True if the folder itself holds log files (u_ex*.log).</summary>
    public static bool HasLogFiles(string folder)
    {
        try { return Directory.EnumerateFiles(folder).Any(Reader.Matches); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    /// <summary>
    /// Sub-folders (two levels down at most) that hold log files, in name
    /// order: IIS keeps W3SVC1, W3SVC2 ... under LogFiles. A sub-folder
    /// with logs isn't looked inside.
    /// </summary>
    public static List<string> SubFoldersWithLogs(string folder)
    {
        var found = new List<string>();
        void Walk(string dir, int depth)
        {
            IEnumerable<string> subs;
            try { subs = Directory.EnumerateDirectories(dir).OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList(); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return; }
            foreach (var s in subs)
            {
                if (HasLogFiles(s)) found.Add(s);
                else if (depth < 2) Walk(s, depth + 1);
            }
        }
        Walk(folder, 1);
        return found;
    }

    /// <summary>
    /// Adds the folders as sources of the site, making the site if it is
    /// new. Returns the site and the sources' ids, in the folders' order;
    /// importing them is the caller's next step.
    /// </summary>
    public static async Task<(SiteInfo Site, IReadOnlyList<long> SourceIds)> AddAsync(DataService data, string siteName, IEnumerable<string> folders)
    {
        var site = await data.RunAsync(d => d.Store.GetOrCreateSite(siteName)).ConfigureAwait(false);
        var ids = new List<long>();
        foreach (var f in folders) ids.Add((await data.RunAsync(d => d.Store.AddSource(site.Id, f)).ConfigureAwait(false)).Id);
        return (site, ids);
    }
}
