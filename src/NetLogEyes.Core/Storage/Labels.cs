namespace NetLogEyes.Core.Storage;

/// <summary>Who we think a visitor is. Stored as an integer.</summary>
public enum VisitorLabel
{
    Person = 0,
    /// <summary>Counted as a person by default (REQUIREMENTS 7.6).</summary>
    Unsure = 1,
    LikelyBot = 2,
    KnownBot = 3,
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

    /// <summary>People and Unsure count as people (REQUIREMENTS 7.6).</summary>
    public static bool IsPeople(VisitorLabel l) => l <= VisitorLabel.Unsure;
}
