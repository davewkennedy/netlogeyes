using System.Globalization;
using System.Text;
using NetLogEyes.Core.Parsing;

namespace NetLogEyes.Core.Tests;

/// <summary>
/// Logs are read the same whatever the computer's language: Turkish (the
/// dotless i), German (comma decimals, dot thousands), and cultures with
/// other calendars and digits. Only the screens use the user's culture.
/// </summary>
public class CultureTests
{
    private const string Log =
        "#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n" +
        "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\r\n" +
        "2026-12-09 23:58:41 192.0.2.10 GET /INDEX.html q=1 443 - 198.51.100.23 Mozilla/5.0+(Windows+NT+10.0) https://example.com/ 200 0 0 1234\r\n" +
        "2026-02-28 01:02:03 192.0.2.10 POST /wp-login.php - 8443 - 203.0.113.120 - - 404 0 2 2\r\n";

    private static List<LogRecord> ReadIn(string culture)
    {
        var was = CultureInfo.CurrentCulture;
        var wasUi = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = new CultureInfo(culture);
            using var ms = new MemoryStream(Encoding.UTF8.GetBytes(Log));
            return new IisW3cReader().Read(ms, new ReadPosition()).ToList();
        }
        finally
        {
            CultureInfo.CurrentCulture = was;
            CultureInfo.CurrentUICulture = wasUi;
        }
    }

    [Theory]
    [InlineData("tr-TR")]
    [InlineData("de-DE")]
    [InlineData("th-TH")]   // Buddhist calendar
    [InlineData("fa-IR")]   // Persian calendar and digits
    [InlineData("ar-SA")]   // Hijri calendar
    public void Logs_read_the_same_in_any_culture(string culture)
    {
        var expected = ReadIn(CultureInfo.InvariantCulture.Name);
        var got = ReadIn(culture);
        Assert.Equal(2, got.Count);
        for (int i = 0; i < expected.Count; i++)
        {
            Assert.Equal(expected[i].TimestampUtc, got[i].TimestampUtc);
            Assert.Equal(expected[i].Status, got[i].Status);
            Assert.Equal(expected[i].ServerPort, got[i].ServerPort);
            Assert.Equal(expected[i].TimeTakenMs, got[i].TimeTakenMs);
            Assert.Equal(expected[i].UriStem, got[i].UriStem);
            Assert.Equal(expected[i].Method, got[i].Method);
        }
        Assert.Equal(new DateTime(2026, 12, 9, 23, 58, 41, DateTimeKind.Utc), got[0].TimestampUtc);
        Assert.Equal(1234, got[0].TimeTakenMs);
        Assert.Equal(404, got[1].Status);
        Assert.Equal(8443, got[1].ServerPort);
    }
}
