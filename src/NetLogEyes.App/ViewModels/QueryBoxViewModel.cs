using System.Text.RegularExpressions;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogEyes.App.Services;
using NetLogEyes.Core.Analysis;
using NetLogEyes.Core.Filtering;

namespace NetLogEyes.App.ViewModels;

/// <summary>One autocomplete choice: what is put in, and a hint beside it.</summary>
public sealed record QuerySuggestion(string Text, string Hint);

/// <summary>A column for the "?" help: its name, other names and examples.</summary>
public sealed record QueryHelpColumn(string Name, string Aliases, string Examples);

/// <summary>
/// The raw log's query box (REQUIREMENTS 10.10): checks the text while it
/// is typed (Core's RawQuery.Parse, never run as SQL), offers column names,
/// operators and example values, applies a good query as a "Where ..."
/// filter chip, and keeps the last 20 queries.
/// </summary>
public sealed partial class QueryBoxViewModel : ObservableObject
{
    public const int HistorySize = 20;
    private const int DebounceMs = 250;
    private readonly RawLogViewModel _owner;
    private readonly AppSettings _settings;
    private int _typed;

    public QueryBoxViewModel(RawLogViewModel owner, AppSettings settings)
    {
        _owner = owner;
        _settings = settings;
    }

    private MainViewModel Main => _owner.Main;

    // ------------------------------------------------------------- text

    [ObservableProperty] private string _text = "";
    [ObservableProperty] private int _caret;
    /// <summary>Set while the box changes its own text (a suggestion, history): no new suggestions for that.</summary>
    private bool _setting;

    partial void OnTextChanged(string value)
    {
        if (_setting) return;
        _historyAt = -1;
        int typed = ++_typed;
        _ = CheckLaterAsync(typed);
        _suggestPending = true;   // once the caret has followed the typing (CaretMoved)
    }

    private bool _suggestPending;

    /// <summary>The box's caret moved: after typing, suggestions for where it now is.</summary>
    public void CaretMoved(int caret)
    {
        Caret = caret;
        if (!_suggestPending) return;
        _suggestPending = false;
        Suggest();
    }

    private async Task CheckLaterAsync(int typed)
    {
        await Task.Delay(DebounceMs);
        await Dispatcher.UIThread.InvokeAsync(() => { if (typed == _typed) Check(); });
    }

    // ------------------------------------------------------ errors (10.10.4)

    [ObservableProperty] private string? _error;
    [ObservableProperty] private string? _suggestion;
    /// <summary>The text before the bad part, for the underline overlay (drawn clear).</summary>
    [ObservableProperty] private string _errorBefore = "";
    /// <summary>The bad part itself (two spaces when it is the missing end).</summary>
    [ObservableProperty] private string _errorSpan = "";
    public bool HasError => Error is not null;
    public bool HasSuggestion => Suggestion is not null;
    partial void OnErrorChanged(string? value) => OnPropertyChanged(nameof(HasError));
    partial void OnSuggestionChanged(string? value) => OnPropertyChanged(nameof(HasSuggestion));

    /// <summary>Parses now (the debounce elapsed, or Enter). True if the query can be applied.</summary>
    public bool Check()
    {
        var text = Text;
        if (string.IsNullOrWhiteSpace(text)) { ClearError(); return false; }
        var parse = RawQuery.Parse(text);
        if (parse.Error is not { } e) { ClearError(); return true; }
        int at = Math.Clamp(e.Position, 0, text.Length);
        int len = Math.Clamp(e.Length, 0, text.Length - at);
        var message = e.Message.Trim();
        Error = $"Column {at + 1}: {message}" + (message.EndsWith('.') || message.EndsWith('?') ? "" : ".");
        // Core's message may already offer the nearest name.
        Suggestion = e.Suggestion is { Length: > 0 } s && !message.Contains(s, StringComparison.OrdinalIgnoreCase)
            ? $"Did you mean {s}?" : null;
        ErrorBefore = text[..at];
        ErrorSpan = len > 0 ? text.Substring(at, len) : "  ";
        return false;
    }

    private void ClearError()
    {
        Error = null;
        Suggestion = null;
        ErrorBefore = "";
        ErrorSpan = "";
    }

    // ------------------------------------------------------ apply (10.10.6)

    /// <summary>Enter: a good query becomes a Show only "Where ..." chip; a bad one only shows why.</summary>
    [RelayCommand]
    public void Apply()
    {
        _typed++;   // a pending check is moot now
        CloseSuggestions();
        var text = Text.Trim();
        if (text.Length == 0) return;
        if (!Check()) return;
        Main.AddFilter(FilterField.RawQuery, text, FilterAction.ShowOnly);
        _owner.FilterUsed?.Invoke();
        Remember(text);
        _setting = true;
        Text = "";
        Caret = 0;
        _setting = false;
        ClearError();
    }

    // ---------------------------------------------------- history (10.10.7)

    public IReadOnlyList<string> History => _settings.RawQueryHistory ?? new List<string>();
    private int _historyAt = -1;

    private void Remember(string text)
    {
        var list = History.Where(h => h != text).Prepend(text).Take(HistorySize).ToList();
        _settings.RawQueryHistory = list;
        _historyAt = -1;
    }

    /// <summary>Up: an older query; Down: a newer one (past the newest, an empty box).</summary>
    public void Recall(bool older)
    {
        var list = History;
        if (list.Count == 0) return;
        int at = older ? Math.Min(_historyAt + 1, list.Count - 1) : _historyAt - 1;
        _setting = true;
        Text = at < 0 ? "" : list[at];
        Caret = Text.Length;
        _setting = false;
        _historyAt = Math.Max(at, -1);
        CloseSuggestions();
        Check();
    }

    // ---------------------------------------------------- autocomplete

    [ObservableProperty] private IReadOnlyList<QuerySuggestion> _suggestions = Array.Empty<QuerySuggestion>();
    [ObservableProperty] private QuerySuggestion? _selectedSuggestion;
    [ObservableProperty] private bool _suggestionsOpen;

    public void CloseSuggestions() => SuggestionsOpen = false;

    /// <summary>The user moved through the list with Up or Down: Enter takes the choice instead of applying.</summary>
    public bool Navigated { get; private set; }

    /// <summary>Up or Down while the list is open.</summary>
    public void MoveSelection(int by)
    {
        if (Suggestions.Count == 0) return;
        Navigated = true;
        int i = SelectedSuggestion is { } s ? Suggestions.ToList().IndexOf(s) : -1;
        SelectedSuggestion = Suggestions[Math.Clamp(i + by, 0, Suggestions.Count - 1)];
    }

    private static readonly string[] Operators = { "=", "!=", ">", ">=", "<", "<=", "like", "contains", "in" };
    private static readonly Regex Fragment = new(@"[\w.\-:/%']*$", RegexOptions.Compiled);
    private static readonly Regex OpAtEnd = new(@"(>=|<=|!=|=|<|>|\blike|\bcontains|\bin\s*\(|\bin)\s*$", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex ExampleOp = new(@"^\s*(>=|<=|!=|=|<|>|like\b|contains\b|in\b)\s*(.*)$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    /// <summary>The column named just before <paramref name="text"/>'s end (two words or one: "server ip").</summary>
    private static RawQueryColumn? ColumnAtEnd(string text)
    {
        var words = Regex.Matches(text, @"[\w\-()]+").Select(m => m.Value).ToList();
        if (words.Count >= 2 && RawQuery.FindColumn(words[^2] + " " + words[^1]) is { } two) return two;
        return words.Count >= 1 ? RawQuery.FindColumn(words[^1]) : null;
    }

    /// <summary>What fits at the caret: columns, operators, example values or and/or.</summary>
    public void Suggest()
    {
        var text = Text;
        int caret = Math.Clamp(Caret, 0, text.Length);
        var head = text[..caret];
        var fragment = Fragment.Match(head).Value;
        var before = head[..^fragment.Length].TrimEnd();
        var list = new List<QuerySuggestion>();
        bool Starts(string s) => fragment.Length == 0 || s.StartsWith(fragment, StringComparison.OrdinalIgnoreCase);

        if (OpAtEnd.Match(before) is { Success: true } op && ColumnAtEnd(before[..op.Index]) is { } col)
        {
            // Values: from the column's examples, the same operator first.
            var typedOp = op.Groups[1].Value.Trim().TrimEnd('(').Trim().ToLowerInvariant();
            var values = col.Examples
                .Select(e => e.StartsWith("not ", StringComparison.OrdinalIgnoreCase) ? e[4..] : e)
                .Where(e => e.StartsWith(col.Name, StringComparison.OrdinalIgnoreCase))
                .Select(e => ExampleOp.Match(e[col.Name.Length..]))
                .Where(m => m.Success)
                .OrderBy(m => m.Groups[1].Value.Trim().ToLowerInvariant() == typedOp ? 0 : 1)
                .Select(m => m.Groups[2].Value.Trim())
                .Select(v => typedOp == "in" && !before.EndsWith('(') && !v.StartsWith('(') ? "(" + v + ")" : v)
                .Select(v => before.EndsWith('(') && v.StartsWith('(') ? v[1..] : v);
            if (col.Type == RawQueryType.Label) values = new[] { "person", "unsure", "'likely bot'", "'known bot'" }.Concat(values);
            if (col.Column == RawColumn.Type && typedOp is "=" or "!=") values = UriTypes.All.Concat(values);
            foreach (var v in values.Distinct().Where(Starts)) list.Add(new(v, "example"));
        }
        else if (before.Length == 0 || before.EndsWith('(') || Regex.IsMatch(before, @"\b(and|or|not)$", RegexOptions.IgnoreCase))
        {
            foreach (var c in RawQuery.Columns.Where(c => Starts(c.Name) || c.Aliases.Any(Starts)))
                list.Add(new(c.Name, c.Examples.FirstOrDefault() ?? ""));
            if (Starts("not") && !before.EndsWith("not", StringComparison.OrdinalIgnoreCase)) list.Add(new("not", "keyword"));
        }
        else if (ColumnAtEnd(before) is not null && (fragment.Length == 0 || Operators.Any(Starts)))
        {
            foreach (var o in Operators.Where(Starts)) list.Add(new(o, "operator"));
        }
        else
        {
            foreach (var k in new[] { "and", "or" }.Where(Starts)) list.Add(new(k, "keyword"));
        }

        // Nothing to add when the one choice is what is already typed.
        if (list.Count == 1 && string.Equals(list[0].Text, fragment, StringComparison.OrdinalIgnoreCase)) list.Clear();
        Navigated = false;
        Suggestions = list.Take(10).ToList();
        SelectedSuggestion = Suggestions.FirstOrDefault();
        SuggestionsOpen = Suggestions.Count > 0 && text.Length > 0;
        _fragmentStart = caret - fragment.Length;
        _fragmentEnd = caret;
    }

    private int _fragmentStart, _fragmentEnd;

    /// <summary>Tab or Enter on a suggestion: it replaces the word being typed, then a space.</summary>
    public void Accept(QuerySuggestion? choice = null)
    {
        choice ??= SelectedSuggestion;
        if (choice is null) return;
        var text = Text;
        int start = Math.Clamp(_fragmentStart, 0, text.Length), end = Math.Clamp(_fragmentEnd, start, text.Length);
        var insert = choice.Text + " ";
        var after = text[end..].TrimStart();
        Text = text[..start] + insert + after;   // not _setting: the next suggestions follow
        Caret = start + insert.Length;
        Suggest();
    }

    // ------------------------------------------------------------- help

    public IReadOnlyList<QueryHelpColumn> HelpColumns { get; } = RawQuery.Columns
        .Select(c => new QueryHelpColumn(c.Name, c.Aliases.Count == 0 ? "" : "also " + string.Join(", ", c.Aliases),
            string.Join("\n", c.Note is null ? c.Examples : c.Examples.Append(c.Note)))).ToList();

    public string HelpGrammar =>
        "A condition on the columns, like SQL's WHERE.\n" +
        "Compare  =  !=  <  <=  >  >=\n" +
        "Text     like '%x%'  contains 'x'\n" +
        "List     in (a, b)\n" +
        "Combine  and  or  not  ( )\n" +
        "Quote text with spaces: 'known bot'.\n" +
        "IP: a prefix 198.51.100. or a range\n" +
        "198.51.100.0/24. Times: the app's zone.\n\n" +
        "Enter applies it as a filter chip.\n" +
        "Tab takes a suggestion (or Up/Down,\n" +
        "then Enter); Esc closes them. With no\n" +
        "suggestions, Up and Down recall the last\n" +
        "20 queries.";
}
