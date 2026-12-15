using System.Reflection;
using NetLogEyes.Core.Filtering;
using NetLogEyes.Service;

namespace NetLogEyes.Service.Tests;

/// <summary>The Service stays free of any UI framework, so other clients can use it.</summary>
public class SeparationTests
{
    [Fact]
    public void Service_references_no_UI_framework()
    {
        var names = typeof(DataService).Assembly.GetReferencedAssemblies().Select(a => a.Name ?? "").ToList();
        Assert.DoesNotContain(names, n => n.StartsWith("Avalonia", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(names, n => n.StartsWith("CommunityToolkit", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("NetLogEyes.Core", names);
    }

    [Fact]
    public void Core_references_no_UI_framework_or_Service()
    {
        var names = typeof(FilterDefinition).Assembly.GetReferencedAssemblies().Select(a => a.Name ?? "").ToList();
        Assert.DoesNotContain(names, n => n.StartsWith("Avalonia", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain("NetLogEyes.Service", names);
    }
}

public class ViewHistoryTests
{
    // A stand-in for the screens: the view is just a string.
    private sealed class Screen
    {
        public string Now = "a";
        public readonly ViewHistory<string> History;
        public Screen(int max = 100) => History = new(() => Now, v => Now = v, (x, y) => x == y, max);
        public void Go(string v) { Now = v; History.Record(); }
    }

    [Fact]
    public void Back_and_forward_walk_the_views()
    {
        var s = new Screen();
        s.History.Record();
        s.Go("b");
        s.Go("c");
        Assert.True(s.History.CanGoBack);
        Assert.False(s.History.CanGoForward);
        s.History.GoBack();
        Assert.Equal("b", s.Now);
        s.History.GoBack();
        Assert.Equal("a", s.Now);
        Assert.False(s.History.CanGoBack);
        s.History.GoForward();
        s.History.GoForward();
        Assert.Equal("c", s.Now);
    }

    [Fact]
    public void An_unchanged_view_is_not_a_step()
    {
        var s = new Screen();
        s.History.Record();
        s.Go("a");
        s.Go("a");
        Assert.False(s.History.CanGoBack);
    }

    [Fact]
    public void A_new_view_clears_forward()
    {
        var s = new Screen();
        s.History.Record();
        s.Go("b");
        s.History.GoBack();
        Assert.True(s.History.CanGoForward);
        s.Go("x");
        Assert.False(s.History.CanGoForward);
    }

    [Fact]
    public void A_change_not_yet_recorded_is_a_step_of_its_own()
    {
        var s = new Screen();
        s.History.Record();
        s.Go("b");
        s.Now = "c";            // changed, not recorded yet
        s.History.GoBack();
        Assert.Equal("b", s.Now);
        s.History.GoForward();
        Assert.Equal("c", s.Now);
    }

    [Fact]
    public void A_view_that_cant_be_shown_is_skipped()
    {
        // "b" can't be shown any more (its site is gone, say): showing it shows "c".
        string now = "a";
        var h = new ViewHistory<string>(() => now, v => now = v == "b" ? "c" : v, (x, y) => x == y);
        h.Record();
        now = "b"; h.Record();
        now = "c"; h.Record();
        h.GoBack();
        Assert.Equal("a", now);
    }

    [Fact]
    public void Only_the_newest_views_are_kept()
    {
        var s = new Screen(max: 3);
        s.History.Record();
        foreach (var v in new[] { "b", "c", "d", "e" }) s.Go(v);
        Assert.Equal(3, s.History.BackCount);
        s.History.GoBack(); s.History.GoBack(); s.History.GoBack();
        Assert.Equal("b", s.Now);
        Assert.False(s.History.CanGoBack);
    }
}

public class ProfileRulesTests
{
    private static FilterDefinition F(string value, FilterAction action, FilterScope scope = FilterScope.Everywhere,
        FilterLifetime life = FilterLifetime.Session, bool on = true) =>
        new() { Field = FilterField.Ip, Value = value, Action = action, Scope = scope, Lifetime = life, Enabled = on };

    [Fact]
    public void Opposite_session_filter_turns_the_saved_one_off()
    {
        var session = F("198.51.100.7", FilterAction.ShowOnly);
        var saved = F("198.51.100.7", FilterAction.Hide, life: FilterLifetime.AlwaysOn);
        var r = ProfileRules.Merge(new[] { session }, new[] { saved });
        Assert.False(saved.Enabled);
        Assert.Empty(r.Covered);
        Assert.Same(session, Assert.Single(r.Kept));
    }

    [Fact]
    public void Saved_filter_that_is_on_covers_the_same_session_one()
    {
        var session = F("198.51.100.7", FilterAction.Hide);
        var other = F("203.0.113.9", FilterAction.Hide);
        var saved = F("198.51.100.7", FilterAction.Hide, life: FilterLifetime.AlwaysOn);
        var r = ProfileRules.Merge(new[] { session, other }, new[] { saved });
        Assert.True(saved.Enabled);
        Assert.Same(session, Assert.Single(r.Covered));
        Assert.Same(other, Assert.Single(r.Kept));
    }

    [Fact]
    public void Value_case_doesnt_matter_but_scope_does()
    {
        var session = new FilterDefinition { Field = FilterField.Page, Value = "/Admin", Action = FilterAction.Hide, Scope = FilterScope.RawLogOnly };
        var saved = new FilterDefinition { Field = FilterField.Page, Value = "/admin", Action = FilterAction.Hide, Lifetime = FilterLifetime.AlwaysOn };
        var r = ProfileRules.Merge(new[] { session }, new[] { saved });
        Assert.Empty(r.Covered);
        Assert.True(saved.Enabled);
    }

    [Fact]
    public void Saved_filter_that_is_off_covers_nothing()
    {
        var session = F("198.51.100.7", FilterAction.Hide);
        var saved = F("198.51.100.7", FilterAction.Hide, life: FilterLifetime.OnDemand, on: false);
        var r = ProfileRules.Merge(new[] { session }, new[] { saved });
        Assert.Empty(r.Covered);
        Assert.Single(r.Kept);
    }

    [Fact]
    public void A_covered_session_filter_isnt_seen_by_later_saved_ones()
    {
        // The first saved one covers the session filter; the second, with
        // the opposite action, no longer meets it, so it stays on.
        var session = F("198.51.100.7", FilterAction.Hide);
        var first = F("198.51.100.7", FilterAction.Hide, life: FilterLifetime.AlwaysOn);
        var second = F("198.51.100.7", FilterAction.ShowOnly, life: FilterLifetime.AlwaysOn);
        var r = ProfileRules.Merge(new[] { session }, new[] { first, second });
        Assert.Single(r.Covered);
        Assert.True(second.Enabled);
    }

    [Fact]
    public void Problem_is_null_for_a_whole_file_and_words_otherwise()
    {
        Assert.Null(ProfileRules.Problem(new FilterFileLoad(Array.Empty<FilterDefinition>(), null), "x"));
        var broken = ProfileRules.Problem(new FilterFileLoad(Array.Empty<FilterDefinition>(), "line 3: unexpected text."), ProfileRules.ProfileWhat("Work"));
        Assert.Equal("Profile \"Work\": line 3: unexpected text. Fix the file, then restart. Saving Profile \"Work\" is paused until then.", broken);
        var skipped = ProfileRules.Problem(new FilterFileLoad(Array.Empty<FilterDefinition>(), null)
            { Skipped = new[] { new FilterFileSkip(2, "has no value."), new FilterFileSkip(5, "has an unknown field.") } }, ProfileRules.AllProfilesWhat);
        Assert.StartsWith("All profiles: 2 saved filters were skipped: Filter 2 has no value; Filter 5 has an unknown field. ", skipped);
    }

    [Fact]
    public void Sites_remember_follow_renames_and_forget_deletes()
    {
        var s = new AppSettings();
        ProfileRules.Remember(s, "example.com", "Work");
        ProfileRules.Remember(s, "example.org", "Home");
        Assert.Equal("work", ProfileRules.Remembered(s, "example.com", new[] { "Home", "work" }));   // as the list spells it
        Assert.Null(ProfileRules.Remembered(s, "example.com", new[] { "Home" }));                     // gone
        Assert.Null(ProfileRules.Remembered(s, null, new[] { "Work" }));

        ProfileRules.Renamed(s, "WORK", "Office");
        Assert.Equal("Office", s.Profiles!["example.com"]);
        ProfileRules.Deleted(s, "home");
        Assert.False(s.Profiles!.ContainsKey("example.org"));
        Assert.True(s.Profiles!.ContainsKey("example.com"));
    }
}

public class AppSettingsTests
{
    [Fact]
    public void Settings_round_trip_and_old_files_upgrade()
    {
        var dir = Directory.CreateTempSubdirectory("nle-svc-").FullName;
        try
        {
            var path = Path.Combine(dir, "settings.json");
            File.WriteAllText(path, """{ "UseUtc": true, "PeopleOnly": false, "RangeDays": 7 }""");
            var s = AppSettings.Load(path);
            Assert.Equal(Zones.Utc, s.TimeZone);
            Assert.Equal(Core.Storage.VisitorGroup.All, s.StartGroup);
            Assert.Equal(7, s.RangeDays);
            s.MaskIps = true;
            Assert.True(s.SaveIfChanged(path));
            var again = AppSettings.Load(path);
            Assert.True(again.MaskIps);
            Assert.DoesNotContain("UseUtc", File.ReadAllText(path));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void A_broken_file_gives_the_defaults()
    {
        var dir = Directory.CreateTempSubdirectory("nle-svc-").FullName;
        try
        {
            var path = Path.Combine(dir, "settings.json");
            File.WriteAllText(path, "{ not json");
            var s = AppSettings.Load(path);
            Assert.Equal("Dark", s.Theme);
            Assert.Equal(Core.Storage.VisitorGroup.People, s.StartGroup);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Zones_resolve_known_ids_and_fall_back_to_local()
    {
        Assert.Same(TimeZoneInfo.Utc, Zones.Resolve(Zones.Utc));
        Assert.Equal(TimeZoneInfo.Local.Id, Zones.Resolve(null).Id);
        Assert.Equal(TimeZoneInfo.Local.Id, Zones.Resolve("Not/AZone").Id);
        Assert.False(Zones.Known("Not/AZone"));
        Assert.True(Zones.Known("America/Chicago"));
        Assert.Equal("America/Chicago", Zones.StoredId(Zones.Resolve("America/Chicago")));
    }
}
