using System.Text;

namespace NetLogEyes.Core.Parsing;

/// <summary>
/// Splits a stream into complete lines, keeping byte offsets. A trailing
/// fragment with no line ending is not returned.
/// </summary>
internal static class LineSplitter
{
    /// <param name="Offset">Byte offset where the line starts.</param>
    /// <param name="Length">Bytes of text, without \r or \n.</param>
    /// <param name="Next">Byte offset just after the line ending.</param>
    internal readonly record struct Line(long Offset, int Length, long Next, string Text);

    public static IEnumerable<Line> Read(Stream stream, long start)
    {
        stream.Seek(start, SeekOrigin.Begin);
        var buffer = new byte[1 << 20];
        var pending = new MemoryStream();
        long lineStart = start;
        long position = start;
        int read;
        bool first = start == 0;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            int segStart = 0;
            // A UTF-8 byte-order mark isn't part of the first line; left in,
            // it hides the '#' of the header and the line reads as garbage.
            if (first && read >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF)
            {
                segStart = 3;
                lineStart = 3;
            }
            first = false;
            for (int i = 0; i < read; i++)
            {
                if (buffer[i] != (byte)'\n') continue;
                pending.Write(buffer, segStart, i - segStart);
                var bytes = pending.GetBuffer();
                int len = (int)pending.Length;
                int textLen = len > 0 && bytes[len - 1] == (byte)'\r' ? len - 1 : len;
                long next = position + i + 1;
                yield return new Line(lineStart, textLen, next, Encoding.UTF8.GetString(bytes, 0, textLen));
                pending.SetLength(0);
                segStart = i + 1;
                lineStart = next;
            }
            pending.Write(buffer, segStart, read - segStart);
            position += read;
        }
    }
}
