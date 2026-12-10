using System.Text.RegularExpressions;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Core.Testing;

namespace NetLogEyes.Core.Tests;

public class FilterFileTests
{
    [Fact]
    public void Round_trips_saved_filters_and_drops_session_ones()
    {
        var path = Path.Combine(Path.GetTempPath(), "nle-filters-" + Guid.NewGuid().ToString("N")[..8] + ".json");
        try
        {
            FilterFile.Save(path, new[]
            {
                new FilterDefinition { Field = FilterField.Ip, Value = "198.51.100.10", Action = FilterAction.Hide, Lifetime = FilterLifetime.AlwaysOn, Label = "Me (home)" },
                new FilterDefinition { Field = FilterField.ReferrerGroup, Value = "LinkedIn", Action = FilterAction.ShowOnly, Lifetime = FilterLifetime.OnDemand, Scope = FilterScope.RawLogOnly },
                new FilterDefinition { Field = FilterField.Page, Value = "/x/", Lifetime = FilterLifetime.Session },
            });
            var text = File.ReadAllText(path);
            Assert.Contains("\"alwaysOn\"", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("/x/", text);

            var load = FilterFile.Load(path);
            Assert.Null(load.Error);
            Assert.Equal(2, load.Filters.Count);
            Assert.True(load.Filters[0].Enabled);          // Always On starts on
            Assert.False(load.Filters[1].Enabled);         // On Demand starts off
            Assert.Equal(FilterScope.RawLogOnly, load.Filters[1].Scope);
            Assert.Equal("Me (home)", load.Filters[0].Label);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Broken_file_reports_its_line_and_is_not_changed()
    {
        var json = "{\n  \"netlogeyesFilters\": 1,\n  \"filters\": [\n    { \"field\": \"Ip\", \"value\": oops }\n  ]\n}";
        var load = FilterFile.Parse(json);
        Assert.Empty(load.Filters);
        Assert.Contains("line 4", load.Error);
    }

    [Fact]
    public void Accepts_comments_for_hand_editing()
    {
        var json = "{ // my filters\n \"filters\": [ { \"field\": \"Status\", \"value\": \"404\", \"action\": \"Hide\", \"lifetime\": \"AlwaysOn\" }, ] }";
        var load = FilterFile.Parse(json);
        Assert.Null(load.Error);
        Assert.Single(load.Filters);
    }
}

public class PrivacyTests
{
    private static readonly Regex Ipv4 = new(@"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b");

    internal static bool IsReserved(string ip) =>
        FakeLogGenerator.ReservedPrefixes.Any(ip.StartsWith) || ip.StartsWith("127.") || ip == "0.0.0.0";

    [Fact]
    public void Generated_logs_use_only_reserved_addresses_and_carry_the_marker()
    {
        var dir = Path.Combine(Path.GetTempPath(), "nle-priv-" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            foreach (var file in FakeLogGenerator.Generate(dir, new DateOnly(2026, 1, 1), 5, seed: 99))
            {
                var lines = File.ReadAllLines(file);
                Assert.Contains(FakeLogGenerator.Marker, lines);
                foreach (var line in lines.Where(l => !l.StartsWith('#')))
                    foreach (Match m in Ipv4.Matches(line))
                    {
                        // Version numbers like Chrome/131.0.0.0 aren't addresses.
                        if (line[..m.Index].EndsWith('/')) continue;
                        Assert.True(IsReserved(m.Value), $"{m.Value} in {Path.GetFileName(file)}");
                    }
            }
        }
        finally { Directory.Delete(dir, true); }
    }

    /// <summary>
    /// REQUIREMENTS 13.1/13.4: the repository never contains real logs. Any
    /// .log file in the source tree must be a generated sample.
    /// </summary>
    [Fact]
    public void Repository_contains_no_real_logs()
    {
        var root = AppContext.BaseDirectory;
        while (root is not null && !File.Exists(Path.Combine(root, "REQUIREMENTS.txt")))
            root = Path.GetDirectoryName(root);
        Assert.NotNull(root);
        var logs = Directory.EnumerateFiles(root!, "*.log", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}")
                     && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"));
        foreach (var f in logs)
            Assert.True(File.ReadLines(f).Take(10).Contains(FakeLogGenerator.Marker), $"{f} is not a generated sample");
    }
}
