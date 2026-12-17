using NetLogEyes.Core.Analysis;

namespace NetLogEyes.Core.Tests;

/// <summary>
/// Load more (REQUIREMENTS 10.15): a block's ids in the raw log's order,
/// then its lines read by id, sharing their text through a RowPool.
/// </summary>
public class LoadMoreTests : IClassFixture<ImportedFixture>
{
    private readonly Fixture _fx;
    private readonly RawLog _raw;

    public LoadMoreTests(ImportedFixture f)
    {
        _fx = f.Fx;
        _raw = new RawLog(_fx.Store);
    }

    private RawLogQuery Q(RawColumn sort = RawColumn.Time, bool desc = true, int offset = 0, int limit = 1_000_000) =>
        new() { Scope = _fx.Scope(), SortBy = sort, Descending = desc, Offset = offset, Limit = limit };

    // Every field, the extra ones by value.
    private static object Fields(RawRow r) =>
        (r with { Extra = null }, string.Join("|", r.Extra?.OrderBy(e => e.Key).Select(e => e.Key + "=" + e.Value) ?? []));

    [Fact]
    public void Ids_are_the_rows_ids_for_every_sort_both_ways_and_any_page()
    {
        foreach (var column in Enum.GetValues<RawColumn>())
            foreach (bool desc in new[] { true, false })
                foreach (var (offset, limit) in new[] { (0, 200), (37, 150), (0, 1_000_000) })
                {
                    var q = Q(column, desc, offset, limit);
                    Assert.Equal(_raw.Rows(q).Select(r => r.Id), _raw.Ids(q));
                }
    }

    [Fact]
    public void RowsByIds_gives_the_lines_in_the_order_asked_with_every_field()
    {
        var rows = _raw.Rows(Q());
        Assert.True(rows.Count > 1000, $"the fixture has {rows.Count} lines");
        var byId = rows.ToDictionary(r => r.Id);
        // Out of order, past one part (2,000 ids), and some twice.
        var ids = rows.Select(r => r.Id).Reverse().Concat(rows.Take(1500).Select(r => r.Id)).ToList();
        foreach (var pool in new[] { null, new RowPool() })
        {
            var got = _raw.RowsByIds(ids, pool);
            Assert.Equal(ids, got.Select(r => r.Id));
            foreach (var r in got) Assert.Equal(Fields(byId[r.Id]), Fields(r));
        }
    }

    [Fact]
    public void An_id_no_longer_there_is_left_out()
    {
        var two = _raw.Rows(Q(limit: 2));
        var got = _raw.RowsByIds(new[] { two[0].Id, -5L, long.MaxValue, two[1].Id });
        Assert.Equal(two.Select(r => r.Id), got.Select(r => r.Id));
        Assert.Empty(_raw.RowsByIds(Array.Empty<long>()));
    }

    [Fact]
    public void A_pool_keeps_text_that_lines_share_once()
    {
        var pool = new RowPool();
        var ids = _raw.Ids(Q());
        // Two calls, as Load more reads a block in parts.
        var rows = _raw.RowsByIds(ids.Take(700).ToList(), pool).Concat(_raw.RowsByIds(ids.Skip(700).ToList(), pool)).ToList();
        void Once(Func<RawRow, string?> text, string what)
        {
            foreach (var g in rows.Where(r => text(r) is not null).GroupBy(text))
                Assert.True(g.All(r => ReferenceEquals(text(r), text(g.First()))), $"{what} \"{g.Key}\" is kept more than once");
        }
        Once(r => r.Agent, "agent");
        Once(r => r.Browser, "browser");
        Once(r => r.Page, "page");
        Once(r => r.Ip, "address");
        Once(r => r.Referrer, "referrer");
        Once(r => r.Query, "query");
        Once(r => r.Method, "method");
        Once(r => r.Reason, "reason");
        Once(r => r.Site, "site");
        Assert.True(rows.GroupBy(r => r.Agent).Count() < rows.Count / 10, "the fixture's lines share agents");

        // Without a pool, each line reads its own.
        var plain = _raw.RowsByIds(ids.Take(200).ToList());
        var same = plain.GroupBy(r => r.Agent).First(g => g.Count() > 1).ToList();
        Assert.False(ReferenceEquals(same[0].Agent, same[1].Agent));
    }
}
