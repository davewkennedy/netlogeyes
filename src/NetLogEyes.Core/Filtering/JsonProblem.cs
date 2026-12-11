using System.Text.Json;

namespace NetLogEyes.Core.Filtering;

/// <summary>
/// A JSON reading error in plain words, for a person who opened the wrong
/// file or edited one by hand: "line 3: unexpected text". System.Text.Json's
/// own message names .NET types and byte positions, which mean nothing to
/// them.
/// </summary>
internal static class JsonProblem
{
    public static string Describe(JsonException e)
    {
        var where = e.LineNumber is long n ? $"line {n + 1}: " : "";
        var m = e.Message;
        string what =
            m.Contains("does not contain any JSON tokens", StringComparison.OrdinalIgnoreCase) ? "the file is empty"
            : m.Contains("could not be converted", StringComparison.OrdinalIgnoreCase) ? "a value is not of the right kind"
            : m.Contains("end of data", StringComparison.OrdinalIgnoreCase)
              || m.Contains("depth to be zero", StringComparison.OrdinalIgnoreCase) ? "the text ends too soon"
            : m.Contains("maximum configured depth", StringComparison.OrdinalIgnoreCase) ? "it is nested too deeply"
            : "unexpected text";
        return where + what;
    }
}
