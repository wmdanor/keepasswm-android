using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using KeePassLib.KeepasswmCore;
using Xunit;

namespace Kp2aModern.Tests
{
  [Collection("MergeShadowStats")]
  public class MergeShadowStatsTests
  {
    private sealed class ThrowingStatsStore : IMergeShadowStatsStore
    {
      public MergeShadowStats Load() => throw new InvalidOperationException("Simulated storage read error");
      public void Save(MergeShadowStats stats) => throw new InvalidOperationException("Simulated storage write error");
      public void Clear() => throw new InvalidOperationException("Simulated storage clear error");
    }

    [Fact]
    public void FormatLines_FollowSingularPluralAndHideZeroTrimmed()
    {
      Assert.Equal("Merge check: 0 syncs, 0 differences", MergeShadowStatsCodec.FormatMergeCheckLine(null));
      Assert.Equal("Merge check: 0 syncs, 0 differences", MergeShadowStatsCodec.FormatMergeCheckLine(new MergeShadowStats()));
      Assert.Equal(
          "Merge check: 1 sync, 0 differences",
          MergeShadowStatsCodec.FormatMergeCheckLine(new MergeShadowStats { SyncsChecked = 1, Differences = 0 }));
      Assert.Equal(
          "Merge check: 1 sync, 1 difference",
          MergeShadowStatsCodec.FormatMergeCheckLine(new MergeShadowStats { SyncsChecked = 1, Differences = 1 }));
      Assert.Equal(
          "Merge check: 14 syncs, 2 differences",
          MergeShadowStatsCodec.FormatMergeCheckLine(new MergeShadowStats { SyncsChecked = 14, Differences = 2 }));

      Assert.Equal(string.Empty, MergeShadowStatsCodec.FormatTrimmedEditsLine(0));
      Assert.Equal("Trimmed losing edits: 1", MergeShadowStatsCodec.FormatTrimmedEditsLine(1));
      Assert.Equal("Trimmed losing edits: 7", MergeShadowStatsCodec.FormatTrimmedEditsLine(7));
    }

    [Fact]
    public void Persistence_PrivacyAllowlistBoundingAndZeroSensitiveLeakage()
    {
      const string InjectedSecret = "SECRET_TITLE_OR_UUID_12345";
      const string InjectedDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

      var store = new InMemoryMergeShadowStatsStore();

      // 1. Matching sync with 2 trimmed losing edits.
      var okRes = new ShadowComparisonResult { Matched = true, LosingEditsTrimmed = 2 };
      store.Save(MergeShadowStatsCodec.ApplySyncResult(store.Load(), okRes));

      MergeShadowStats stats = store.Load();
      Assert.Equal(1UL, stats.SyncsChecked);
      Assert.Equal(0UL, stats.Differences);
      Assert.Equal(2UL, stats.LosingEditsTrimmed);
      Assert.Empty(stats.CategoryCounts);
      Assert.Empty(stats.RecentDiffs);

      // 2. Mismatch containing both allowlisted and injected non-allowlisted keys (must be stripped!).
      var diffRes = new ShadowComparisonResult { Matched = false, LosingEditsTrimmed = 1 };
      diffRes.CategoryCounts[MergeShadowStatsCodec.CategoryHistoryMismatch] = 1;
      diffRes.CategoryCounts[InjectedSecret] = 9;
      diffRes.CategoryCounts[InjectedDigest] = 3;
      store.Save(MergeShadowStatsCodec.ApplySyncResult(store.Load(), diffRes));

      stats = store.Load();
      Assert.Equal(2UL, stats.SyncsChecked);
      Assert.Equal(1UL, stats.Differences);
      Assert.Equal(3UL, stats.LosingEditsTrimmed);
      Assert.Equal(1UL, stats.CategoryCounts[MergeShadowStatsCodec.CategoryHistoryMismatch]);
      Assert.False(stats.CategoryCounts.ContainsKey(InjectedSecret));
      Assert.False(stats.CategoryCounts.ContainsKey(InjectedDigest));
      Assert.Single(stats.RecentDiffs);
      Assert.Equal(2UL, stats.RecentDiffs[0].Seq);

      // 3. Record 24 more mismatches to verify recentDiffs is strictly bounded to MaxRecentDiffs (20).
      for (int i = 0; i < 24; i++)
      {
        var extra = new ShadowComparisonResult { Matched = false };
        extra.CategoryCounts[MergeShadowStatsCodec.CategoryDeletionMismatch] = 1;
        store.Save(MergeShadowStatsCodec.ApplySyncResult(store.Load(), extra));
      }

      stats = store.Load();
      Assert.Equal(26UL, stats.SyncsChecked);
      Assert.Equal(25UL, stats.Differences);
      Assert.Equal(MergeShadowStatsCodec.MaxRecentDiffs, stats.RecentDiffs.Count);
      Assert.Equal(7UL, stats.RecentDiffs[0].Seq);
      Assert.Equal(26UL, stats.RecentDiffs[^1].Seq);

      // 4. Inspect raw serialized JSON: zero sensitive strings and strictly allowlisted keys only.
      Assert.NotNull(store.RawStatsJson);
      Assert.DoesNotContain(InjectedSecret, store.RawStatsJson!, StringComparison.Ordinal);
      Assert.DoesNotContain(InjectedDigest, store.RawStatsJson!, StringComparison.Ordinal);
      Assert.Equal(3L, store.RawLosingEditsTrimmed);

      using JsonDocument doc = JsonDocument.Parse(store.RawStatsJson!);
      var allowedTopKeys = new HashSet<string>(StringComparer.Ordinal) { "syncsChecked", "differences", "categories", "recentDiffs" };
      foreach (JsonProperty prop in doc.RootElement.EnumerateObject())
        Assert.Contains(prop.Name, allowedTopKeys);
      foreach (JsonProperty prop in doc.RootElement.GetProperty("categories").EnumerateObject())
        Assert.True(MergeShadowStatsCodec.IsAllowedCategory(prop.Name));
    }

    [Fact]
    public void ApplySyncResult_SkippedAndCoreErrorEdgeCases()
    {
      var initial = new MergeShadowStats { SyncsChecked = 5, Differences = 1, LosingEditsTrimmed = 2 };

      // Skipped comparison leaves all counters unchanged.
      MergeShadowStats afterSkip = MergeShadowStatsCodec.ApplySyncResult(initial, ShadowComparisonResult.CreateSkipped());
      Assert.Equal(5UL, afterSkip.SyncsChecked);
      Assert.Equal(1UL, afterSkip.Differences);
      Assert.Equal(2UL, afterSkip.LosingEditsTrimmed);

      // CoreError must increment syncsChecked and differences, record core_error, and NEVER add losingEditsTrimmed.
      var coreErr = ShadowComparisonResult.CreateCoreError();
      coreErr.LosingEditsTrimmed = 99;
      MergeShadowStats afterErr = MergeShadowStatsCodec.ApplySyncResult(initial, coreErr);
      Assert.Equal(6UL, afterErr.SyncsChecked);
      Assert.Equal(2UL, afterErr.Differences);
      Assert.Equal(2UL, afterErr.LosingEditsTrimmed);
      Assert.Equal(1UL, afterErr.CategoryCounts[MergeShadowStatsCodec.CategoryCoreError]);

      // Unmatched result with empty categories falls back to core_error.
      var emptyMismatch = new ShadowComparisonResult { Matched = false };
      MergeShadowStats afterEmpty = MergeShadowStatsCodec.ApplySyncResult(initial, emptyMismatch);
      Assert.Equal(1UL, afterEmpty.CategoryCounts[MergeShadowStatsCodec.CategoryCoreError]);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("{not valid json")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("{\"syncsChecked\":1.5}")]
    [InlineData("{\"syncsChecked\":-1}")]
    [InlineData("{\"syncsChecked\":9007199254740992}")]
    [InlineData("{\"syncsChecked\":9223372036854775808}")]
    [InlineData("{\"syncsChecked\":\"5\"}")]
    [InlineData("{\"syncsChecked\":true}")]
    public void DeserializeStats_HandlesCorruptedOrInvalidNumericJsonCleanly(string? badJson)
    {
      MergeShadowStats stats = MergeShadowStatsCodec.DeserializeStats(badJson, losingEditsTrimmedRaw: -5);
      Assert.Equal(0UL, stats.SyncsChecked);
      Assert.Equal(0UL, stats.Differences);
      Assert.Equal(0UL, stats.LosingEditsTrimmed);
      Assert.Empty(stats.CategoryCounts);
      Assert.Empty(stats.RecentDiffs);
    }

    [Fact]
    public void DeserializeStats_TruncatesOversizedRecentDiffsAndStripsUnknownCategories()
    {
      var recentItems = Enumerable.Range(1, 35)
          .Select(i => $"{{\"seq\":{i},\"categories\":{{\"winner_mismatch\":1,\"evil_uuid\":\"nope\",\"bogus\":2}}}}");
      string raw = $"{{\"syncsChecked\":42,\"differences\":35,\"categories\":{{\"winner_mismatch\":35,\"leak_title\":99}},\"recentDiffs\":[{string.Join(",", recentItems)}]}}";

      MergeShadowStats stats = MergeShadowStatsCodec.DeserializeStats(raw, losingEditsTrimmedRaw: 4);
      Assert.Equal(42UL, stats.SyncsChecked);
      Assert.Equal(35UL, stats.Differences);
      Assert.Equal(4UL, stats.LosingEditsTrimmed);
      Assert.Single(stats.CategoryCounts);
      Assert.Equal(35UL, stats.CategoryCounts[MergeShadowStatsCodec.CategoryWinnerMismatch]);
      Assert.Equal(MergeShadowStatsCodec.MaxRecentDiffs, stats.RecentDiffs.Count);
      Assert.Equal(16UL, stats.RecentDiffs[0].Seq);
      Assert.Equal(35UL, stats.RecentDiffs[^1].Seq);
      Assert.All(stats.RecentDiffs, r => Assert.Equal(new[] { MergeShadowStatsCodec.CategoryWinnerMismatch }, r.Categories.Keys.ToArray()));
    }

    [Fact]
    public async Task MergeShadowStatsService_IsThreadSafeAndSwallowsStorageExceptions()
    {
      try
      {
        // 1. Storage exceptions never throw out of Load / Record / Clear.
        MergeShadowStatsService.ConfigureStore(new ThrowingStatsStore());
        Assert.Equal(0UL, MergeShadowStatsService.Load().SyncsChecked);
        MergeShadowStatsService.Record(new ShadowComparisonResult { Matched = true, LosingEditsTrimmed = 1 });
        MergeShadowStatsService.Clear();

        // 2. Concurrent Record calls never lose increments.
        var store = new InMemoryMergeShadowStatsStore();
        MergeShadowStatsService.ConfigureStore(store);
        int notifications = 0;
        void OnChanged(object? s, EventArgs e) => System.Threading.Interlocked.Increment(ref notifications);
        MergeShadowStatsService.StatsChanged += OnChanged;
        try
        {
          Task[] tasks = Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
          {
            for (int i = 0; i < 15; i++)
              MergeShadowStatsService.Record(new ShadowComparisonResult { Matched = true, LosingEditsTrimmed = 1 });
          })).ToArray();
          await Task.WhenAll(tasks);
        }
        finally
        {
          MergeShadowStatsService.StatsChanged -= OnChanged;
        }

        MergeShadowStats finalStats = MergeShadowStatsService.Load();
        Assert.Equal(120UL, finalStats.SyncsChecked);
        Assert.Equal(0UL, finalStats.Differences);
        Assert.Equal(120UL, finalStats.LosingEditsTrimmed);
        Assert.Equal(120, notifications);
      }
      finally
      {
        MergeShadowStatsService.ConfigureStore(null);
      }
    }
  }
}
