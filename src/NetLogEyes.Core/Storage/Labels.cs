namespace NetLogEyes.Core.Storage;

/// <summary>Who we think a visitor is. Stored as an integer.</summary>
public enum VisitorLabel
{
    Person = 0,
    /// <summary>Counted with the bots (REQUIREMENTS 7.6).</summary>
    Unsure = 1,
    LikelyBot = 2,
    KnownBot = 3,
}

/// <summary>
/// Which visitors a screen counts (REQUIREMENTS 7.5). Every visitor is in
/// exactly one of People and Bots, so the two add up to All.
/// </summary>
public enum VisitorGroup
{
    All = 0,
    /// <summary>Visitors labelled Person.</summary>
    People = 1,
    /// <summary>Known bot, Likely bot and Unsure.</summary>
    Bots = 2,
}

public static class VisitorLabels
{
    public static string Display(VisitorLabel l) => l switch
    {
        VisitorLabel.Person => "Person",
        VisitorLabel.Unsure => "Unsure",
        VisitorLabel.LikelyBot => "Likely bot",
        VisitorLabel.KnownBot => "Known bot",
        _ => l.ToString(),
    };

    public static bool TryParse(string text, out VisitorLabel label)
    {
        foreach (VisitorLabel l in Enum.GetValues<VisitorLabel>())
        {
            if (string.Equals(Display(l), text, StringComparison.OrdinalIgnoreCase)
                || string.Equals(l.ToString(), text, StringComparison.OrdinalIgnoreCase))
            {
                label = l;
                return true;
            }
        }
        label = VisitorLabel.Unsure;
        return false;
    }

    /// <summary>Only Person counts as a person; every other label is with the bots (REQUIREMENTS 7.6).</summary>
    public static bool IsPeople(VisitorLabel l) => l == VisitorLabel.Person;
}
