using NetLogEyes.Core.Parsing;

namespace NetLogEyes.Core.Storage;

/// <summary>
/// What an import needs to know to look for new lines without the database
/// (<see cref="LogStore.PlanImport"/>): the folder, and how far each known
/// file has been read.
/// </summary>
/// <remarks>
/// Looking through a folder of thousands of logs on a network share takes
/// seconds, and the store serves one caller at a time. So an import is done
/// in three steps: the plan (quick, on the store), <see cref="ReadNew"/>
/// (slow, touches no database, so run it outside the store's queue), and
/// LogStore.Import(PreparedImport) (on the store, with the new bytes
/// already in memory).
/// </remarks>
public sealed class ImportPlan
{
    internal long SourceId { get; init; }
    internal string Folder { get; init; } = "";
    internal ILogReader Reader { get; init; } = LogStore.Readers[0];
    internal IReadOnlyDictionary<string, long> Offsets { get; init; } = new Dictionary<string, long>();

    /// <summary>The newest files are always opened: a folder listing can lag behind a file still being written.</summary>
    internal const int NewestOpened = 3;

    /// <summary>So is any file written this recently.</summary>
    internal static readonly TimeSpan Recent = TimeSpan.FromDays(2);

    /// <summary>The most held in memory; past it, files are read during the import itself (a first import, say).</summary>
    internal long MemoryLimit { get; set; } = 64L << 20;

    /// <summary>Files opened by the last ReadNew (for tests).</summary>
    internal int Opened { get; private set; }

    /// <summary>
    /// Finds the files with something new and reads it. Files whose listed
    /// length is what was already read are not opened. A failure is kept
    /// and thrown by the import, which records it for the source.
    /// </summary>
    public PreparedImport ReadNew(CancellationToken ct = default)
    {
        Opened = 0;
        try
        {
            if (!Directory.Exists(Folder)) return new PreparedImport(SourceId) { FolderMissing = true };
            var listed = new DirectoryInfo(Folder).EnumerateFiles().Where(f => Reader.Matches(f.Name))
                .OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase).ToList();
            var files = new List<PreparedFile>();
            int unchanged = 0;
            long held = 0;
            var recent = DateTime.UtcNow - Recent;
            for (int i = 0; i < listed.Count; i++)
            {
                ct.ThrowIfCancellationRequested();
                var f = listed[i];
                bool known = Offsets.TryGetValue(f.Name, out long offset);
                if (known && f.Length == offset && i < listed.Count - NewestOpened && f.LastWriteTimeUtc < recent)
                {
                    unchanged++;
                    continue;
                }
                var file = new PreparedFile(f.FullName) { KnownOffset = offset };
                try
                {
                    Opened++;
                    using var s = new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    long length = s.Length;
                    if (known && length == offset)
                    {
                        unchanged++;
                        continue;
                    }
                    long start = length < offset ? 0 : offset;   // got shorter: read again from the start
                    if (held + (length - start) <= MemoryLimit)
                    {
                        var bytes = new byte[length - start];
                        s.Seek(start, SeekOrigin.Begin);
                        if (s.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false) == bytes.Length)
                        {
                            file = file with { Start = start, Bytes = bytes };
                            held += bytes.Length;
                        }
                    }
                }
                catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
                {
                    continue; // gone since the folder was listed
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    file = file with { Locked = e.Message };
                }
                files.Add(file);
            }
            return new PreparedImport(SourceId) { Files = files, Unchanged = unchanged };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new PreparedImport(SourceId) { Failure = e };
        }
    }
}

/// <summary>The new lines of a source, read and ready to store (<see cref="ImportPlan.ReadNew"/>).</summary>
public sealed class PreparedImport
{
    internal PreparedImport(long sourceId) => SourceId = sourceId;
    internal long SourceId { get; }
    internal IReadOnlyList<PreparedFile> Files { get; init; } = Array.Empty<PreparedFile>();
    internal int Unchanged { get; init; }
    internal bool FolderMissing { get; init; }
    internal Exception? Failure { get; init; }
}

/// <summary>One log file with something new in it.</summary>
internal sealed record PreparedFile(string Path)
{
    /// <summary>How far it had been read when the plan was made.</summary>
    public long KnownOffset { get; init; }

    /// <summary>Where in the file Bytes begins.</summary>
    public long Start { get; init; }

    /// <summary>From Start to the end of the file; null = open the file instead.</summary>
    public byte[]? Bytes { get; init; }

    /// <summary>Why it couldn't be opened, or null.</summary>
    public string? Locked { get; init; }
}

public sealed partial class LogStore
{
    /// <summary>The first step of an import whose files are read outside the store's queue. Quick.</summary>
    public ImportPlan PlanImport(long sourceId)
    {
        var (_, folder, format) = SourceRow(sourceId);
        var offsets = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        using var cmd = Cmd("SELECT name, offset FROM files WHERE source_id = @s", ("@s", sourceId));
        using var r = cmd.ExecuteReader();
        while (r.Read()) offsets[r.GetString(0)] = r.GetInt64(1);
        return new ImportPlan
        {
            SourceId = sourceId, Folder = folder, Reader = Readers.First(x => x.Format == format), Offsets = offsets,
        };
    }

    /// <summary>Stores what <see cref="ImportPlan.ReadNew"/> found. Otherwise the same as the other Import.</summary>
    /// <remarks>
    /// If another import has read a file further since the plan was made,
    /// the bytes held for it are dropped and the file itself is read.
    /// </remarks>
    public ImportResult Import(PreparedImport prepared, IProgress<ImportProgress>? progress = null, CancellationToken ct = default) =>
        Import(prepared.SourceId, prepared, progress, ct);

    /// <summary>The end of a file, held in memory, at the file's own offsets.</summary>
    private sealed class TailStream : Stream
    {
        private readonly byte[] _bytes;
        private readonly long _start;
        private long _position;

        public TailStream(byte[] bytes, long start)
        {
            _bytes = bytes;
            _start = _position = start;
        }

        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => _start + _bytes.Length;
        public override long Position { get => _position; set => Seek(value, SeekOrigin.Begin); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = (int)Math.Min(count, Length - _position);
            Array.Copy(_bytes, _position - _start, buffer, offset, n);
            _position += n;
            return n;
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            long to = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _position + offset,
                _ => Length + offset,
            };
            if (to < _start || to > Length) throw new IOException("Outside the part of the file that was read.");
            return _position = to;
        }

        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
