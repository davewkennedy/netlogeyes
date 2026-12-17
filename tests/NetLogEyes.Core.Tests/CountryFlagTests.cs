using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using NetLogEyes.Core.Geo;
using NetLogEyes.Core.Testing;

namespace NetLogEyes.Core.Tests;

// Country flags in the raw log (REQUIREMENTS 6.7.14-16): a 32 x 24 PNG per
// code in the app's Assets/flags folder, from flag-icons (MIT). The codes a
// country file gives are ISO 3166-1 two-letter codes and DB-IP's own few
// (CountryTable keeps them as they are, with ZZ as no country and LAN for
// a local address). Every one has a flag or sits on the no-flag list
// below; the app shows none for LAN, no country, or a code it doesn't
// know. The app reads the files; these tests read them from the source
// tree, as the app's build would take them.
public sealed class CountryFlagTests : IDisposable
{
    // ISO 3166-1 alpha-2, all 249 codes (flag-icons 7.9.0 has a flag for
    // each one).
    private static readonly string[] Iso = """
        AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ
        BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
        CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ
        DE DJ DK DM DO DZ
        EC EE EG EH ER ES ET
        FI FJ FK FM FO FR
        GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY
        HK HM HN HR HT HU
        ID IE IL IM IN IO IQ IR IS IT
        JE JM JO JP
        KE KG KH KI KM KN KP KR KW KY KZ
        LA LB LC LI LK LR LS LT LU LV LY
        MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ
        NA NC NE NF NG NI NL NO NP NR NU NZ
        OM
        PA PE PF PG PH PK PL PM PN PR PS PT PW PY
        QA
        RE RO RS RU RW
        SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ
        TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ
        UA UG UM US UY UZ
        VA VC VE VG VI VN VU
        WF WS
        YE YT
        ZA ZM ZW
        """.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    // DB-IP's codes that aren't ISO's: Kosovo, the European Union and
    // Asia/Pacific. CountryTable names them itself (its OtherNames).
    private static readonly string[] DbIpExtras = { "XK", "EU", "AP" };

    // Codes with no flag; the raw log shows the code alone.
    private static readonly Dictionary<string, string> NoFlag = new()
    {
        // A registry's region for addresses given out across Asia and the
        // Pacific, not a country: there is no flag to show.
        ["AP"] = "Asia/Pacific",
    };

    private static IEnumerable<string> Codes => Iso.Concat(DbIpExtras);

    private readonly string _folder = Path.Combine(Path.GetTempPath(), "nle-flags-" + Guid.NewGuid().ToString("N")[..8]);

    public void Dispose()
    {
        if (Directory.Exists(_folder)) Directory.Delete(_folder, recursive: true);
    }

    // The checkout's root: up from the test's build output, or (when that
    // is built elsewhere) from this source file.
    private static string Root([CallerFilePath] string source = "")
    {
        foreach (var start in new[] { AppContext.BaseDirectory, Path.GetDirectoryName(source) })
            for (var dir = start; dir is not null; dir = Path.GetDirectoryName(dir))
                if (File.Exists(Path.Combine(dir, "REQUIREMENTS.txt"))) return dir;
        throw new DirectoryNotFoundException("The checkout's root (REQUIREMENTS.txt) wasn't found.");
    }

    private static string Flags => Path.Combine(Root(), "src", "NetLogEyes.App", "Assets", "flags");

    private static string FileFor(string code) => Path.Combine(Flags, code.ToLowerInvariant() + ".png");

    [Fact]
    public void The_code_lists_are_what_they_say()
    {
        Assert.Equal(249, Iso.Length);
        Assert.Equal(Iso.Length, Iso.Distinct().Count());
        Assert.Equal(Iso.Order(StringComparer.Ordinal), Iso);
        Assert.All(Codes, c => Assert.Matches("^[A-Z]{2}$", c));
        Assert.Empty(DbIpExtras.Intersect(Iso));
        // DB-IP's extras are the ones CountryTable names itself.
        Assert.All(DbIpExtras, c => Assert.NotEqual(c, CountryTable.NameOf(c)));
        Assert.All(NoFlag.Keys, c => Assert.Contains(c, Codes));
        Assert.All(NoFlag, p => Assert.Equal(p.Value, CountryTable.NameOf(p.Key)));
    }

    [Fact]
    public void Every_code_has_a_flag_or_is_on_the_no_flag_list()
    {
        var missing = Codes.Where(c => !NoFlag.ContainsKey(c) && !File.Exists(FileFor(c))).ToList();
        Assert.True(missing.Count == 0, "No flag for: " + string.Join(" ", missing));
        Assert.All(NoFlag.Keys, c => Assert.False(File.Exists(FileFor(c)), $"{c} is on the no-flag list but has a flag"));
        Assert.Equal(251, Codes.Count(c => File.Exists(FileFor(c))));
    }

    [Fact]
    public void Local_and_unknown_addresses_have_no_flag()
    {
        Assert.False(File.Exists(FileFor(CountryTable.Lan)));
        Assert.False(File.Exists(FileFor("")));
        Assert.False(File.Exists(FileFor("ZZ")));
    }

    [Fact]
    public void The_flags_folder_has_a_32_by_24_png_per_code_and_the_licence()
    {
        var expected = Codes.Where(c => !NoFlag.ContainsKey(c)).Select(c => c.ToLowerInvariant() + ".png")
            .Append("LICENSE-flag-icons.txt").Order(StringComparer.Ordinal).ToList();
        var found = Directory.GetFiles(Flags).Select(f => Path.GetFileName(f)).Order(StringComparer.Ordinal).ToList();
        Assert.Equal(expected, found);
        long total = 0;
        foreach (var file in Directory.GetFiles(Flags, "*.png"))
        {
            var bytes = File.ReadAllBytes(file);
            total += bytes.Length;
            // The PNG signature, then the IHDR chunk: width and height.
            Assert.True(bytes.AsSpan(0, 8).SequenceEqual(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }), $"{file} isn't a PNG");
            Assert.Equal("IHDR", System.Text.Encoding.ASCII.GetString(bytes, 12, 4));
            Assert.Equal(32, BinaryPrimitives.ReadInt32BigEndian(bytes.AsSpan(16)));
            Assert.Equal(24, BinaryPrimitives.ReadInt32BigEndian(bytes.AsSpan(20)));
        }
        // Small: about 400 bytes a flag.
        Assert.True(total < 150_000, $"The flags take {total:N0} bytes");
    }

    [Fact]
    public void The_codes_a_country_file_gives_have_their_flags()
    {
        // A made-up DB-IP file with a range for every code (documentation
        // addresses, 2001:db8::/32), ZZ for no country, and a line in lower
        // case, which isn't taken.
        var codes = Codes.ToList();
        var lines = codes.Append("ZZ").Select((c, i) => $"2001:db8:{i + 1:x}::,2001:db8:{i + 1:x}:ffff:ffff:ffff:ffff:ffff,{c}")
            .Append($"2001:db8:{codes.Count + 2:x}::,2001:db8:{codes.Count + 2:x}::ff,us");
        var table = CountryTable.Load(FakeCountryFile.Write(_folder, csv: string.Join("\n", lines)));
        Assert.Equal(codes.Count + 1, table.Ranges);
        Assert.Equal(1, table.SkippedLines);
        var given = codes.Select((c, i) => table.Lookup($"2001:db8:{i + 1:x}::1")).ToList();
        Assert.Equal(codes, given);
        Assert.Equal("", table.Lookup($"2001:db8:{codes.Count + 1:x}::1"));
        Assert.Equal("", table.Lookup($"2001:db8:{codes.Count + 2:x}::1"));
        Assert.Equal(CountryTable.Lan, table.Lookup("::1"));
        var without = given.Where(c => !File.Exists(FileFor(c))).ToList();
        Assert.Equal(NoFlag.Keys, without);
    }

    [Fact]
    public void The_flags_are_credited()
    {
        var licence = File.ReadAllText(Path.Combine(Flags, "LICENSE-flag-icons.txt"));
        Assert.Contains("https://github.com/lipis/flag-icons", licence);
        Assert.Contains("The MIT License (MIT)", licence);
        Assert.Contains("Copyright (c) 2013 Panayiotis Lipiridis", licence);
        Assert.Contains("THE SOFTWARE IS PROVIDED \"AS IS\"", licence);
        foreach (var doc in new[] { "NOTICES.txt", "README.md" })
        {
            var text = File.ReadAllText(Path.Combine(Root(), doc));
            Assert.Contains("flag-icons", text);
            Assert.Contains("src/NetLogEyes.App/Assets/flags/LICENSE-flag-icons.txt", text);
        }
    }
}
