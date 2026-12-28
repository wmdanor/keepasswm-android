// This file is part of KeePassWM Android, Copyright 2026 KeePassWM Contributors.
//
//   KeePassWM Android is free software: you can redistribute it and/or modify
//   it under the terms of the GNU General Public License as published by
//   the Free Software Foundation, either version 3 of the License, or
//   (at your option) any later version.
//
//   KeePassWM Android is distributed in the hope that it will be useful,
//   but WITHOUT ANY WARRANTY; without even the implied warranty of
//   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//   GNU General Public License for more details.
//
//   You should have received a copy of the GNU General Public License
//   along with KeePassWM Android.  If not, see <http://www.gnu.org/licenses/>.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;

namespace KeePassLib.KeepasswmCore
{
  /// <summary>
  /// Non-sensitive result of a single read-only shadow comparison between Android's C# sync merge
  /// and Rust <c>keepasswm_core</c> <c>merge.plan</c> (v1). Never carries entry titles, UUIDs,
  /// digests, file paths, or secret material.
  /// </summary>
  public sealed class ShadowComparisonResult
  {
    public bool Matched { get; set; }
    public bool CoreError { get; set; }
    public bool Skipped { get; set; }
    public ulong LosingEditsTrimmed { get; set; }
    public Dictionary<string, ulong> CategoryCounts { get; } = new Dictionary<string, ulong>(StringComparer.Ordinal);
    public long RustElapsedUs { get; set; }

    public static ShadowComparisonResult CreateSkipped()
    {
      return new ShadowComparisonResult { Skipped = true };
    }

    public static ShadowComparisonResult CreateCoreError(long rustElapsedUs = 0)
    {
      var result = new ShadowComparisonResult
      {
        Matched = false,
        CoreError = true,
        RustElapsedUs = rustElapsedUs,
      };
      result.CategoryCounts[MergeShadowStatsCodec.CategoryCoreError] = 1;
      return result;
    }
  }

  /// <summary>
  /// Bounded per-sync mismatch record storing only a monotonic sequence number and allowlisted
  /// mismatch category counts (never entry identifiers or digests).
  /// </summary>
  public sealed class RecentDiffRecord
  {
    public ulong Seq { get; }
    public IReadOnlyDictionary<string, ulong> Categories { get; }

    public RecentDiffRecord(ulong seq, IReadOnlyDictionary<string, ulong> categories)
    {
      Seq = seq;
      Categories = categories ?? throw new ArgumentNullException(nameof(categories));
    }
  }

  /// <summary>
  /// Device-local cumulative shadow-check diagnostics (persisted only in local preferences,
  /// never written into any <c>.kdbx</c> vault and never transmitted over the network).
  /// </summary>
  public sealed class MergeShadowStats
  {
    public ulong SyncsChecked { get; set; }
    public ulong Differences { get; set; }
    public ulong LosingEditsTrimmed { get; set; }
    public Dictionary<string, ulong> CategoryCounts { get; } = new Dictionary<string, ulong>(StringComparer.Ordinal);
    public List<RecentDiffRecord> RecentDiffs { get; } = new List<RecentDiffRecord>();
  }

  /// <summary>
  /// Platform persistence abstraction for local-only shadow-check statistics.
  /// </summary>
  public interface IMergeShadowStatsStore
  {
    MergeShadowStats Load();
    void Save(MergeShadowStats stats);
    void Clear();
  }

  /// <summary>
  /// In-memory <see cref="IMergeShadowStatsStore"/> backed by the exact serialized JSON and
  /// integer counter format used on Android <c>SharedPreferences</c>, enabling deterministic
  /// round-trip and privacy tests on the Linux host.
  /// </summary>
  public sealed class InMemoryMergeShadowStatsStore : IMergeShadowStatsStore
  {
    public string? RawStatsJson { get; set; }
    public long RawLosingEditsTrimmed { get; set; }

    public MergeShadowStats Load()
    {
      return MergeShadowStatsCodec.DeserializeStats(RawStatsJson, RawLosingEditsTrimmed);
    }

    public void Save(MergeShadowStats stats)
    {
      RawStatsJson = MergeShadowStatsCodec.SerializeStatsJson(stats);
      RawLosingEditsTrimmed = checked((long)Math.Min(stats.LosingEditsTrimmed, MergeShadowStatsCodec.MaxJsonSafeCount));
    }

    public void Clear()
    {
      RawStatsJson = null;
      RawLosingEditsTrimmed = 0;
    }
  }

  /// <summary>
  /// Pure codec, privacy allowlist filter, bounded retention logic, and UI line formatter
  /// for side-by-side merge shadow-check diagnostics.
  /// </summary>
  public static class MergeShadowStatsCodec
  {
    public const int MaxRecentDiffs = 20;
    // Clamp persisted JSON integer counts to IEEE-754 exact integer max (2^53 - 1) for parity with Desktop.
    public const ulong MaxJsonSafeCount = (1UL << 53) - 1;

    // Non-sensitive mismatch category keys (fixed allowlist persisted locally; never IDs, titles, or digests).
    public const string CategoryCoreError = "core_error";
    public const string CategoryLimitsMismatch = "limits_mismatch";
    public const string CategoryWinnerMismatch = "winner_mismatch";
    public const string CategoryHistoryMismatch = "history_mismatch";
    public const string CategoryDeletionMismatch = "deletion_mismatch";
    public const string CategoryChangesMismatch = "changes_mismatch";

    public static bool IsAllowedCategory(string? key)
    {
      return string.Equals(key, CategoryCoreError, StringComparison.Ordinal)
          || string.Equals(key, CategoryLimitsMismatch, StringComparison.Ordinal)
          || string.Equals(key, CategoryWinnerMismatch, StringComparison.Ordinal)
          || string.Equals(key, CategoryHistoryMismatch, StringComparison.Ordinal)
          || string.Equals(key, CategoryDeletionMismatch, StringComparison.Ordinal)
          || string.Equals(key, CategoryChangesMismatch, StringComparison.Ordinal);
    }

    public static ulong SaturatingAdd(ulong a, ulong b)
    {
      return a > ulong.MaxValue - b ? ulong.MaxValue : a + b;
    }

    public static ulong SaturatingAddJsonSafe(ulong a, ulong b)
    {
      if (a >= MaxJsonSafeCount || b > MaxJsonSafeCount - a)
        return MaxJsonSafeCount;
      return a + b;
    }

    public static void BumpCategory(Dictionary<string, ulong> counts, string category, ulong delta = 1)
    {
      if (counts == null || !IsAllowedCategory(category) || delta == 0)
        return;

      counts.TryGetValue(category, out ulong existing);
      counts[category] = SaturatingAdd(existing, delta);
    }

    /// <summary>
    /// Applies a single completed sync comparison result to <paramref name="current"/> and returns
    /// a freshly cloned updated snapshot. Skipped comparisons return a copy of <paramref name="current"/>
    /// unchanged. Non-allowlisted category keys are strictly stripped.
    /// </summary>
    public static MergeShadowStats ApplySyncResult(MergeShadowStats? current, ShadowComparisonResult? result)
    {
      MergeShadowStats next = CloneStats(current);
      if (result == null || result.Skipped)
        return next;

      next.SyncsChecked = SaturatingAddJsonSafe(next.SyncsChecked, 1);

      if (!result.Matched)
      {
        next.Differences = SaturatingAddJsonSafe(next.Differences, 1);
        var filteredCats = new SortedDictionary<string, ulong>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, ulong> kvp in result.CategoryCounts)
        {
          if (!IsAllowedCategory(kvp.Key) || kvp.Value == 0)
            continue;

          ulong clamped = SaturatingAddJsonSafe(0, kvp.Value);
          filteredCats[kvp.Key] = clamped;
          next.CategoryCounts.TryGetValue(kvp.Key, out ulong existing);
          next.CategoryCounts[kvp.Key] = SaturatingAddJsonSafe(existing, clamped);
        }

        if (filteredCats.Count == 0)
        {
          filteredCats[CategoryCoreError] = 1;
          next.CategoryCounts.TryGetValue(CategoryCoreError, out ulong existingErr);
          next.CategoryCounts[CategoryCoreError] = SaturatingAddJsonSafe(existingErr, 1);
        }

        next.RecentDiffs.Add(new RecentDiffRecord(next.SyncsChecked, filteredCats));
        while (next.RecentDiffs.Count > MaxRecentDiffs)
          next.RecentDiffs.RemoveAt(0);
      }

      if (!result.CoreError && result.LosingEditsTrimmed > 0)
        next.LosingEditsTrimmed = SaturatingAddJsonSafe(next.LosingEditsTrimmed, result.LosingEditsTrimmed);

      return next;
    }

    /// <summary>
    /// Serializes <paramref name="stats"/> into compact JSON using <see cref="Utf8JsonWriter"/>,
    /// writing strictly integer counters and allowlisted category keys.
    /// </summary>
    public static string SerializeStatsJson(MergeShadowStats stats)
    {
      if (stats == null)
        throw new ArgumentNullException(nameof(stats));

      using var ms = new MemoryStream();
      using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = false }))
      {
        writer.WriteStartObject();
        writer.WriteNumber("syncsChecked", Math.Min(stats.SyncsChecked, MaxJsonSafeCount));
        writer.WriteNumber("differences", Math.Min(stats.Differences, MaxJsonSafeCount));

        writer.WriteStartObject("categories");
        var sortedCategories = new SortedDictionary<string, ulong>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, ulong> kvp in stats.CategoryCounts)
        {
          if (IsAllowedCategory(kvp.Key) && kvp.Value > 0)
            sortedCategories[kvp.Key] = Math.Min(kvp.Value, MaxJsonSafeCount);
        }
        foreach (KeyValuePair<string, ulong> kvp in sortedCategories)
          writer.WriteNumber(kvp.Key, kvp.Value);
        writer.WriteEndObject();

        writer.WriteStartArray("recentDiffs");
        int startIdx = Math.Max(0, stats.RecentDiffs.Count - MaxRecentDiffs);
        for (int i = startIdx; i < stats.RecentDiffs.Count; i++)
        {
          RecentDiffRecord rec = stats.RecentDiffs[i];
          if (rec == null || rec.Categories == null)
            continue;

          var recSorted = new SortedDictionary<string, ulong>(StringComparer.Ordinal);
          foreach (KeyValuePair<string, ulong> kvp in rec.Categories)
          {
            if (IsAllowedCategory(kvp.Key) && kvp.Value > 0)
              recSorted[kvp.Key] = Math.Min(kvp.Value, MaxJsonSafeCount);
          }
          if (recSorted.Count == 0)
            continue;

          writer.WriteStartObject();
          writer.WriteNumber("seq", Math.Min(rec.Seq, MaxJsonSafeCount));
          writer.WriteStartObject("categories");
          foreach (KeyValuePair<string, ulong> kvp in recSorted)
            writer.WriteNumber(kvp.Key, kvp.Value);
          writer.WriteEndObject();
          writer.WriteEndObject();
        }
        writer.WriteEndArray();

        writer.WriteEndObject();
      }

      return Encoding.UTF8.GetString(ms.ToArray());
    }

    /// <summary>
    /// Deserializes local statistics from compact JSON + separate local <c>losingEditsTrimmed</c>
    /// integer counter. Resilient to null, empty, truncated, or corrupted JSON and strictly rejects
    /// non-integer, negative, or out-of-range numeric values as well as non-allowlisted category keys.
    /// </summary>
    public static MergeShadowStats DeserializeStats(string? statsJson, long losingEditsTrimmedRaw)
    {
      var stats = new MergeShadowStats();
      if (losingEditsTrimmedRaw > 0)
        stats.LosingEditsTrimmed = Math.Min((ulong)losingEditsTrimmedRaw, MaxJsonSafeCount);

      if (string.IsNullOrWhiteSpace(statsJson))
        return stats;

      try
      {
        using JsonDocument doc = JsonDocument.Parse(statsJson);
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
          return stats;

        JsonElement root = doc.RootElement;
        if (TryGetStrictCount(root, "syncsChecked", out ulong syncs))
          stats.SyncsChecked = syncs;
        if (TryGetStrictCount(root, "differences", out ulong diffs))
          stats.Differences = diffs;

        if (root.TryGetProperty("categories", out JsonElement catsEl) && catsEl.ValueKind == JsonValueKind.Object)
        {
          foreach (JsonProperty prop in catsEl.EnumerateObject())
          {
            if (!IsAllowedCategory(prop.Name))
              continue;
            if (TryReadStrictCount(prop.Value, out ulong count) && count > 0)
              stats.CategoryCounts[prop.Name] = count;
          }
        }

        if (root.TryGetProperty("recentDiffs", out JsonElement recentEl) && recentEl.ValueKind == JsonValueKind.Array)
        {
          int total = recentEl.GetArrayLength();
          int startIdx = Math.Max(0, total - MaxRecentDiffs);
          int idx = 0;
          foreach (JsonElement item in recentEl.EnumerateArray())
          {
            if (idx++ < startIdx)
              continue;
            if (item.ValueKind != JsonValueKind.Object)
              continue;
            if (!TryGetStrictCount(item, "seq", out ulong seq))
              continue;
            if (!item.TryGetProperty("categories", out JsonElement recCatsEl) || recCatsEl.ValueKind != JsonValueKind.Object)
              continue;

            var recCats = new Dictionary<string, ulong>(StringComparer.Ordinal);
            foreach (JsonProperty prop in recCatsEl.EnumerateObject())
            {
              if (!IsAllowedCategory(prop.Name))
                continue;
              if (TryReadStrictCount(prop.Value, out ulong count) && count > 0)
                recCats[prop.Name] = count;
            }
            if (recCats.Count > 0)
              stats.RecentDiffs.Add(new RecentDiffRecord(seq, recCats));
          }
        }
      }
      catch (JsonException)
      {
        // Corrupted local diagnostics JSON must never fail or crash; fall back to clean zeroes.
        return new MergeShadowStats { LosingEditsTrimmed = stats.LosingEditsTrimmed };
      }

      return stats;
    }

    public static string FormatMergeCheckLine(MergeShadowStats? stats)
    {
      ulong syncs = stats?.SyncsChecked ?? 0;
      ulong diffs = stats?.Differences ?? 0;
      string syncUnit = syncs == 1 ? "sync" : "syncs";
      string diffUnit = diffs == 1 ? "difference" : "differences";
      return string.Create(
          CultureInfo.InvariantCulture,
          $"Merge check: {syncs} {syncUnit}, {diffs} {diffUnit}");
    }

    public static string FormatTrimmedEditsLine(ulong losingEditsTrimmed)
    {
      if (losingEditsTrimmed == 0)
        return string.Empty;
      return string.Create(
          CultureInfo.InvariantCulture,
          $"Trimmed losing edits: {losingEditsTrimmed}");
    }

    private static bool TryGetStrictCount(JsonElement obj, string propertyName, out ulong value)
    {
      value = 0;
      return obj.TryGetProperty(propertyName, out JsonElement prop) && TryReadStrictCount(prop, out value);
    }

    private static bool TryReadStrictCount(JsonElement el, out ulong value)
    {
      value = 0;
      if (el.ValueKind != JsonValueKind.Number)
        return false;
      if (!el.TryGetInt64(out long signedVal) || signedVal < 0)
        return false;
      ulong unsignedVal = (ulong)signedVal;
      if (unsignedVal > MaxJsonSafeCount)
        return false;
      value = unsignedVal;
      return true;
    }

    private static MergeShadowStats CloneStats(MergeShadowStats? source)
    {
      var copy = new MergeShadowStats();
      if (source == null)
        return copy;

      copy.SyncsChecked = Math.Min(source.SyncsChecked, MaxJsonSafeCount);
      copy.Differences = Math.Min(source.Differences, MaxJsonSafeCount);
      copy.LosingEditsTrimmed = Math.Min(source.LosingEditsTrimmed, MaxJsonSafeCount);

      foreach (KeyValuePair<string, ulong> kvp in source.CategoryCounts)
      {
        if (IsAllowedCategory(kvp.Key) && kvp.Value > 0)
          copy.CategoryCounts[kvp.Key] = Math.Min(kvp.Value, MaxJsonSafeCount);
      }

      int startIdx = Math.Max(0, source.RecentDiffs.Count - MaxRecentDiffs);
      for (int i = startIdx; i < source.RecentDiffs.Count; i++)
      {
        RecentDiffRecord rec = source.RecentDiffs[i];
        if (rec == null || rec.Categories == null)
          continue;

        var cats = new Dictionary<string, ulong>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, ulong> kvp in rec.Categories)
        {
          if (IsAllowedCategory(kvp.Key) && kvp.Value > 0)
            cats[kvp.Key] = Math.Min(kvp.Value, MaxJsonSafeCount);
        }
        if (cats.Count > 0)
          copy.RecentDiffs.Add(new RecentDiffRecord(Math.Min(rec.Seq, MaxJsonSafeCount), cats));
      }

      return copy;
    }
  }

  /// <summary>
  /// Thread-safe singleton coordinator for local merge shadow-check persistence.
  /// Storage errors are strictly swallowed so shadow diagnostics can never disrupt sync or UI.
  /// </summary>
  public static class MergeShadowStatsService
  {
    private static readonly object s_lock = new object();
    private static IMergeShadowStatsStore? s_store;

    public static event EventHandler? StatsChanged;

    public static void ConfigureStore(IMergeShadowStatsStore? store)
    {
      lock (s_lock)
      {
        s_store = store;
      }
    }

    public static MergeShadowStats Load()
    {
      lock (s_lock)
      {
        if (s_store == null)
          return new MergeShadowStats();
        try
        {
          return s_store.Load();
        }
        catch (Exception)
        {
          return new MergeShadowStats();
        }
      }
    }

    public static void Record(ShadowComparisonResult? result)
    {
      if (result == null || result.Skipped)
        return;

      bool recorded = false;
      lock (s_lock)
      {
        if (s_store == null)
          return;
        try
        {
          MergeShadowStats current = s_store.Load();
          MergeShadowStats updated = MergeShadowStatsCodec.ApplySyncResult(current, result);
          s_store.Save(updated);
          recorded = true;
        }
        catch (Exception)
        {
          // Shadow diagnostics persistence must never fail or throw out of a real sync.
        }
      }

      if (recorded)
      {
        try
        {
          StatsChanged?.Invoke(null, EventArgs.Empty);
        }
        catch (Exception)
        {
          // Listener failure must never disrupt sync completion.
        }
      }
    }

    public static void Clear()
    {
      bool cleared = false;
      lock (s_lock)
      {
        if (s_store == null)
          return;
        try
        {
          s_store.Clear();
          cleared = true;
        }
        catch (Exception)
        {
          // Swallow storage exceptions.
        }
      }

      if (cleared)
      {
        try
        {
          StatsChanged?.Invoke(null, EventArgs.Empty);
        }
        catch (Exception)
        {
        }
      }
    }
  }
}
