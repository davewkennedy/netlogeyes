using NetLogEyes.Core.Filtering;

namespace NetLogEyes.Service;

/// <summary>
/// Visitor flags (REQUIREMENTS 12): the flags file is the record, and the
/// database follows it. Each call runs on the database queue. Errors are
/// thrown for the caller to put in words: InvalidDataException (the flags
/// file can't be read), IOException or UnauthorizedAccessException (it
/// couldn't be read or written), SqliteException (the database was busy;
/// the file may already hold the change).
/// </summary>
public sealed class FlagService
{
    private readonly DataService _data;
    private readonly FlagFile _file;

    public FlagService(DataService data, string path)
    {
        _data = data;
        _file = new FlagFile(path);
    }

    /// <summary>Where the flags file is.</summary>
    public string Path => _file.Path;

    /// <summary>
    /// At start: the file's flags go into the database. Labels set before
    /// there was a file are added to it first; with no file, it is written
    /// from what the database has, so deleting it by accident loses
    /// nothing. Dropped = older labels that disagreed with the file (the
    /// file's were kept).
    /// </summary>
    public Task<(IReadOnlyList<VisitorFlag> Flags, int Dropped)> StartAsync() =>
        _data.RunAsync(d =>
        {
            var flags = _file.Load();
            var old = _file.Exists ? d.Store.OverridesBeforeFlags()
                : d.Store.OverridesBeforeFlags() is { Count: > 0 } before ? before : d.Store.Flags();
            var compared = VisitorFlags.Compare(flags, old);
            var merged = VisitorFlags.Merge(flags, compared, Array.Empty<FlagConflict>());
            if (merged.Count != flags.Count) _file.Save(merged);
            d.Store.SetFlags(merged);
            return (merged, compared.Conflicts.Count);
        });

    /// <summary>
    /// Changes the list: the file is written first (if it can't be, nothing
    /// changes), then every site uses the new list. Returns the new list.
    /// </summary>
    public Task<IReadOnlyList<VisitorFlag>> ChangeAsync(Func<IReadOnlyList<VisitorFlag>, IReadOnlyList<VisitorFlag>> change) =>
        _data.RunAsync(d =>
        {
            var flags = change(_file.LoadOr(d.Store));
            _file.Save(flags);
            d.Store.SetFlags(flags);
            return flags;
        });

    /// <summary>Reads a flags file and compares it with yours; nothing is changed.</summary>
    public Task<FlagImport> CompareFileAsync(string path) =>
        _data.RunAsync(d =>
        {
            var theirs = FlagFile.Read(path);
            IReadOnlyList<VisitorFlag> mine;
            try { mine = _file.LoadOr(d.Store); }
            catch (InvalidDataException e) { throw new IOException("your own flags file can't be read. " + e.Message); }
            return VisitorFlags.Compare(mine, theirs);
        });

    /// <summary>Writes every flag to a file; how many.</summary>
    public Task<int> ExportAsync(string path) =>
        _data.RunAsync(d =>
        {
            var flags = _file.LoadOr(d.Store);
            FlagFile.Write(path, flags);
            return flags.Count;
        });
}
