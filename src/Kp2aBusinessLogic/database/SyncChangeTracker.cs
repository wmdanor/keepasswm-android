// This file is part of Keepass2Android, Copyright 2026 Keepass2Android Modern UI Contributors.
//
//   Keepass2Android is free software: you can redistribute it and/or modify
//   it under the terms of the GNU General Public License as published by
//   the Free Software Foundation, either version 3 of the License, or
//   (at your option) any later version.
//
//   Keepass2Android is distributed in the hope that it will be useful,
//   but WITHOUT ANY WARRANTY; without even the implied warranty of
//   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//   GNU General Public License for more details.
//
//   You should have received a copy of the GNU General Public License
//   along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;

namespace keepass2android
{
  public enum SyncChangeAction
  {
    Added = 0,
    Changed = 1,
    Deleted = 2
  }

  public enum SyncChangeDirection
  {
    Received = 0,
    Sent = 1,
    Both = 2
  }

  /// <summary>
  /// Safe, non-secret description of a single entry or group changed during a sync.
  /// Holds only a sanitized single-line title/group name and never passwords, usernames, notes, or URLs.
  /// </summary>
  public sealed class SyncChangeItem
  {
    public SyncChangeItem(
        string uuidHex,
        SyncChangeAction action,
        SyncChangeDirection direction,
        bool isGroup,
        string? safeLabel)
    {
      UuidHex = uuidHex ?? string.Empty;
      Action = action;
      Direction = direction;
      IsGroup = isGroup;
      SafeLabel = SyncChangeSummary.SanitizeLabel(safeLabel, isGroup);
    }

    public string UuidHex { get; }
    public SyncChangeAction Action { get; }
    public SyncChangeDirection Direction { get; }
    public bool IsGroup { get; }
    public string SafeLabel { get; }
  }

  /// <summary>
  /// Lightweight non-secret snapshot of one entry or group for computing last-sync change summaries.
  /// </summary>
  public sealed class SyncDiffItemSnapshot
  {
    public SyncDiffItemSnapshot(
        string uuidHex,
        bool isGroup,
        string? safeTitle,
        long lastModUtcSeconds,
        long locationChangedUtcSeconds,
        bool isRecycled,
        string? parentUuidHex)
    {
      UuidHex = uuidHex ?? string.Empty;
      IsGroup = isGroup;
      SafeTitle = SyncChangeSummary.SanitizeLabel(safeTitle, isGroup);
      LastModUtcSeconds = lastModUtcSeconds;
      LocationChangedUtcSeconds = locationChangedUtcSeconds;
      IsRecycled = isRecycled;
      ParentUuidHex = parentUuidHex ?? string.Empty;
    }

    public string UuidHex { get; }
    public bool IsGroup { get; }
    public string SafeTitle { get; }
    public long LastModUtcSeconds { get; }
    public long LocationChangedUtcSeconds { get; }
    public bool IsRecycled { get; }
    public string ParentUuidHex { get; }

    public bool IsDifferentFrom(SyncDiffItemSnapshot other)
    {
      if (other == null)
        return true;

      return LastModUtcSeconds != other.LastModUtcSeconds
          || LocationChangedUtcSeconds != other.LocationChangedUtcSeconds
          || IsRecycled != other.IsRecycled
          || !string.Equals(ParentUuidHex, other.ParentUuidHex, StringComparison.OrdinalIgnoreCase)
          || !string.Equals(SafeTitle, other.SafeTitle, StringComparison.Ordinal);
    }
  }

  /// <summary>
  /// Non-secret snapshot of entry titles and group names in a database version.
  /// </summary>
  public sealed class SyncDiffSnapshot
  {
    public static readonly SyncDiffSnapshot Empty =
        new SyncDiffSnapshot(new Dictionary<string, SyncDiffItemSnapshot>(StringComparer.OrdinalIgnoreCase));

    public SyncDiffSnapshot(IReadOnlyDictionary<string, SyncDiffItemSnapshot> items, bool protectTitle = false)
    {
      Items = items ?? new Dictionary<string, SyncDiffItemSnapshot>(StringComparer.OrdinalIgnoreCase);
      ProtectTitle = protectTitle;
    }

    public IReadOnlyDictionary<string, SyncDiffItemSnapshot> Items { get; }
    public bool ProtectTitle { get; }
  }

  /// <summary>
  /// In-memory only summary of what changed in the most recent sync (matching Desktop parity).
  /// Must be scrubbed whenever the vault is locked or closed.
  /// </summary>
  public sealed class SyncChangeSummary
  {
    public const int MaxDisplayedItems = 8;
    public const int MaxLabelChars = 60;

    public SyncChangeSummary(DateTimeOffset recordedAtUtc, IReadOnlyList<SyncChangeItem> items)
    {
      RecordedAtUtc = recordedAtUtc;
      Items = items ?? Array.Empty<SyncChangeItem>();

      int added = 0;
      int changed = 0;
      int deleted = 0;
      foreach (SyncChangeItem item in Items)
      {
        switch (item.Action)
        {
          case SyncChangeAction.Added:
            added++;
            break;
          case SyncChangeAction.Changed:
            changed++;
            break;
          case SyncChangeAction.Deleted:
            deleted++;
            break;
        }
      }

      AddedCount = added;
      ChangedCount = changed;
      DeletedCount = deleted;
    }

    public DateTimeOffset RecordedAtUtc { get; }
    public IReadOnlyList<SyncChangeItem> Items { get; }
    public int AddedCount { get; }
    public int ChangedCount { get; }
    public int DeletedCount { get; }
    public bool HasChanges => Items.Count > 0;

    /// <summary>
    /// Sanitizes an untrusted entry title or group name into a single-line plain-text label
    /// with control, bidi-format, and surrogate characters removed and capped at 60 Unicode scalar values.
    /// </summary>
    public static string SanitizeLabel(string? raw, bool isGroup)
    {
      string fallback = isGroup ? "(Untitled group)" : "(Untitled entry)";
      if (string.IsNullOrWhiteSpace(raw))
        return fallback;

      var sb = new StringBuilder(Math.Min(raw.Length, MaxLabelChars + 2));
      bool lastWasSpace = true;
      int codePoints = 0;

      foreach (Rune rune in raw.EnumerateRunes())
      {
        UnicodeCategory category = Rune.GetUnicodeCategory(rune);
        if (category == UnicodeCategory.Format || category == UnicodeCategory.Surrogate)
          continue;

        if (Rune.IsWhiteSpace(rune)
            || category == UnicodeCategory.Control
            || rune.Value == 0x2028
            || rune.Value == 0x2029)
        {
          if (!lastWasSpace)
          {
            if (codePoints >= MaxLabelChars)
            {
              return sb.ToString().TrimEnd() + "\u2026";
            }
            sb.Append(' ');
            lastWasSpace = true;
            codePoints++;
          }
          continue;
        }

        if (codePoints >= MaxLabelChars)
        {
          return sb.ToString().TrimEnd() + "\u2026";
        }

        sb.Append(rune.ToString());
        lastWasSpace = false;
        codePoints++;
      }

      string cleaned = sb.ToString().Trim();
      return string.IsNullOrEmpty(cleaned) ? fallback : cleaned;
    }

    public string FormatHeader()
    {
      if (!HasChanges)
        return string.Empty;

      var parts = new List<string>(3);
      if (AddedCount > 0)
        parts.Add($"{AddedCount} added");
      if (ChangedCount > 0)
        parts.Add($"{ChangedCount} changed");
      if (DeletedCount > 0)
        parts.Add($"{DeletedCount} deleted");

      return $"Last sync changes \u00B7 {string.Join(", ", parts)}";
    }

    public IReadOnlyList<string> FormatLines()
    {
      if (!HasChanges)
        return Array.Empty<string>();

      int displayed = Math.Min(Items.Count, MaxDisplayedItems);
      var lines = new List<string>(displayed + 1);
      for (int i = 0; i < displayed; i++)
      {
        SyncChangeItem item = Items[i];
        string label = item.IsGroup ? $"Group: {item.SafeLabel}" : item.SafeLabel;
        string direction = item.Direction switch
        {
          SyncChangeDirection.Received => "received",
          SyncChangeDirection.Sent => "sent",
          _ => "both"
        };
        string action = item.Action switch
        {
          SyncChangeAction.Added => "Added",
          SyncChangeAction.Deleted => "Deleted",
          _ => "Changed"
        };
        lines.Add($"{action} ({direction}): {label}");
      }

      if (Items.Count > MaxDisplayedItems)
      {
        lines.Add($"\u2026 and {Items.Count - MaxDisplayedItems} more");
      }

      return lines;
    }
  }

  /// <summary>
  /// Pure diff engine computing safe, deterministic, non-secret <see cref="SyncChangeSummary"/>
  /// from before/after lightweight snapshots across pull, push, and two-way merge sync paths.
  /// </summary>
  public static class SyncDiffEngine
  {
    public static SyncChangeSummary ComputeSingleDirection(
        SyncDiffSnapshot? before,
        SyncDiffSnapshot? after,
        SyncChangeDirection direction,
        DateTimeOffset recordedAtUtc)
    {
      SyncDiffSnapshot beforeSnap = before ?? SyncDiffSnapshot.Empty;
      SyncDiffSnapshot afterSnap = after ?? SyncDiffSnapshot.Empty;
      bool suppressEntryTitles = beforeSnap.ProtectTitle || afterSnap.ProtectTitle;
      var changes = DiffPair(beforeSnap, afterSnap, direction, suppressEntryTitles);
      return new SyncChangeSummary(recordedAtUtc, SortItems(changes.Values));
    }

    public static SyncChangeSummary ComputeMerged(
        SyncDiffSnapshot? beforeLocal,
        SyncDiffSnapshot? beforeRemote,
        SyncDiffSnapshot? afterMerged,
        DateTimeOffset recordedAtUtc)
    {
      SyncDiffSnapshot localSnap = beforeLocal ?? SyncDiffSnapshot.Empty;
      SyncDiffSnapshot remoteSnap = beforeRemote ?? SyncDiffSnapshot.Empty;
      SyncDiffSnapshot mergedSnap = afterMerged ?? SyncDiffSnapshot.Empty;
      bool suppressEntryTitles = localSnap.ProtectTitle || remoteSnap.ProtectTitle || mergedSnap.ProtectTitle;

      // Items that changed relative to beforeLocal were received from the server;
      // items that changed relative to beforeRemote were sent from this device.
      var received = DiffPair(localSnap, mergedSnap, SyncChangeDirection.Received, suppressEntryTitles);
      var sent = DiffPair(remoteSnap, mergedSnap, SyncChangeDirection.Sent, suppressEntryTitles);

      var combined = new Dictionary<string, SyncChangeItem>(StringComparer.OrdinalIgnoreCase);
      foreach (KeyValuePair<string, SyncChangeItem> kvp in received)
      {
        combined[kvp.Key] = kvp.Value;
      }

      foreach (KeyValuePair<string, SyncChangeItem> kvp in sent)
      {
        if (combined.TryGetValue(kvp.Key, out SyncChangeItem? existing))
        {
          // Present in both diffs -> both sides contributed to the merged result for this item.
          SyncChangeAction action = existing.Action == SyncChangeAction.Deleted || kvp.Value.Action == SyncChangeAction.Deleted
              ? SyncChangeAction.Deleted
              : (existing.Action == SyncChangeAction.Added && kvp.Value.Action == SyncChangeAction.Added
                  ? SyncChangeAction.Added
                  : SyncChangeAction.Changed);
          bool isGroup = existing.IsGroup || kvp.Value.IsGroup;
          string? label = (suppressEntryTitles && !isGroup)
              ? null
              : (!string.IsNullOrEmpty(existing.SafeLabel) ? existing.SafeLabel : kvp.Value.SafeLabel);
          combined[kvp.Key] = new SyncChangeItem(kvp.Key, action, SyncChangeDirection.Both, isGroup, label);
        }
        else
        {
          combined[kvp.Key] = kvp.Value;
        }
      }

      return new SyncChangeSummary(recordedAtUtc, SortItems(combined.Values));
    }

    private static Dictionary<string, SyncChangeItem> DiffPair(
        SyncDiffSnapshot before,
        SyncDiffSnapshot after,
        SyncChangeDirection direction,
        bool suppressEntryTitles)
    {
      var result = new Dictionary<string, SyncChangeItem>(StringComparer.OrdinalIgnoreCase);

      foreach (KeyValuePair<string, SyncDiffItemSnapshot> kvp in after.Items)
      {
        string uuid = kvp.Key;
        SyncDiffItemSnapshot afterItem = kvp.Value;
        string? safeTitle = (suppressEntryTitles && !afterItem.IsGroup) ? null : afterItem.SafeTitle;

        if (!before.Items.TryGetValue(uuid, out SyncDiffItemSnapshot? beforeItem))
        {
          SyncChangeAction action = afterItem.IsRecycled ? SyncChangeAction.Deleted : SyncChangeAction.Added;
          result[uuid] = new SyncChangeItem(uuid, action, direction, afterItem.IsGroup, safeTitle);
        }
        else if (!beforeItem.IsRecycled && afterItem.IsRecycled)
        {
          result[uuid] = new SyncChangeItem(uuid, SyncChangeAction.Deleted, direction, afterItem.IsGroup, safeTitle);
        }
        else if (beforeItem.IsDifferentFrom(afterItem))
        {
          result[uuid] = new SyncChangeItem(uuid, SyncChangeAction.Changed, direction, afterItem.IsGroup, safeTitle);
        }
      }

      foreach (KeyValuePair<string, SyncDiffItemSnapshot> kvp in before.Items)
      {
        string uuid = kvp.Key;
        if (!after.Items.ContainsKey(uuid))
        {
          SyncDiffItemSnapshot beforeItem = kvp.Value;
          string? safeTitle = (suppressEntryTitles && !beforeItem.IsGroup) ? null : beforeItem.SafeTitle;
          result[uuid] = new SyncChangeItem(uuid, SyncChangeAction.Deleted, direction, beforeItem.IsGroup, safeTitle);
        }
      }

      return result;
    }

    private static List<SyncChangeItem> SortItems(IEnumerable<SyncChangeItem> items)
    {
      return items
          .OrderBy(i => i.Action)
          .ThenBy(i => i.IsGroup ? 1 : 0)
          .ThenBy(i => i.SafeLabel, StringComparer.OrdinalIgnoreCase)
          .ThenBy(i => i.UuidHex, StringComparer.OrdinalIgnoreCase)
          .ToList();
    }
  }
}
