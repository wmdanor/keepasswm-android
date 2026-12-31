using System;
using System.Collections.Generic;
using System.Linq;
using KeePassLib;
using KeePassLib.Utility;

namespace keepass2android
{
  /// <summary>
  /// Finds out if one version of a database was made without knowing the changes in another one
  /// </summary>
  public static class DatabaseComparison
  {
    /// <summary>
    /// Returns false if merging <paramref name="own"/> into <paramref name="other"/> would bring back a change,
    /// including permanent deletions in <c>own.DeletedObjects</c> that <paramref name="other"/> has not yet
    /// observed or superseded with a newer/same-second edit.
    /// </summary>
    public static bool ContainsAllChanges(PwDatabase other, PwDatabase own)
    {
      if (IsNewer(own.NameChanged, other.NameChanged)
          || (InSeconds(own.NameChanged) == InSeconds(other.NameChanged)
              && CustomDataMergeUtil.ShouldSourceWinStringTie(other.Name, own.Name))
          || IsNewer(own.DescriptionChanged, other.DescriptionChanged)
          || (InSeconds(own.DescriptionChanged) == InSeconds(other.DescriptionChanged)
              && CustomDataMergeUtil.ShouldSourceWinStringTie(other.Description, own.Description))
          || IsNewer(own.DefaultUserNameChanged, other.DefaultUserNameChanged)
          || (InSeconds(own.DefaultUserNameChanged) == InSeconds(other.DefaultUserNameChanged)
              && CustomDataMergeUtil.ShouldSourceWinStringTie(other.DefaultUserName, own.DefaultUserName))
          || IsNewer(own.SettingsChanged, other.SettingsChanged)
          || (InSeconds(own.SettingsChanged) == InSeconds(other.SettingsChanged)
              && CustomDataMergeUtil.ShouldSourceWinSettingsTie(
                  other.Color, other.MemoryProtection, own.Color, own.MemoryProtection))
          || IsNewer(own.RecycleBinChanged, other.RecycleBinChanged)
          || IsNewer(own.EntryTemplatesGroupChanged, other.EntryTemplatesGroupChanged))
        return false;

      if (CustomDataMergeUtil.WouldMergeChangeTarget(other.CustomData, own.CustomData))
        return false;

      if (PwEntryMergeUtil.ResolveEffectiveHistoryLimit(other.HistoryMaxItems, own.HistoryMaxItems)
              != PwEntryMergeUtil.NormalizeHistoryLimit(other.HistoryMaxItems)
          || PwEntryMergeUtil.ResolveEffectiveHistoryLimit(other.HistoryMaxSize, own.HistoryMaxSize)
              != PwEntryMergeUtil.NormalizeHistoryLimit(other.HistoryMaxSize))
        return false;

      var deletions = new Dictionary<PwUuid, DateTime>();
      foreach (PwDeletedObject deleted in other.DeletedObjects)
      {
        if (!deletions.TryGetValue(deleted.Uuid, out DateTime known) || IsNewer(deleted.DeletionTime, known))
          deletions[deleted.Uuid] = deleted.DeletionTime;
      }
      // Matches PwDatabase.ApplyDeletions and rules/merge.md Section 5 Rule 7:
      // an item is deleted iff lastModification < deletion (UTC whole seconds);
      // same-second ties keep the live edit.
      bool WasDeleted(PwUuid uuid, DateTime lastModification) =>
        deletions.TryGetValue(uuid, out DateTime deletion)
        && PwEntryMergeUtil.CompareUtcSeconds(lastModification, deletion, true) < 0;

      var groups = other.RootGroup.GetGroups(true).Append(other.RootGroup).ToLookup(group => group.Uuid);
      foreach (PwGroup group in own.RootGroup.GetGroups(true).Append(own.RootGroup))
      {
        PwGroup otherGroup = groups[group.Uuid].FirstOrDefault();
        if (otherGroup == null
              ? !WasDeleted(group.Uuid, group.LastModificationTime)
              : IsNewer(group.LastModificationTime, otherGroup.LastModificationTime)
                || IsNewer(group.LocationChanged, otherGroup.LocationChanged))
          return false;
      }

      var entries = other.RootGroup.GetEntries(true).ToLookup(entry => entry.Uuid);
      foreach (PwEntry entry in own.RootGroup.GetEntries(true))
      {
        PwEntry otherEntry = entries[entry.Uuid].FirstOrDefault();
        if (otherEntry == null
              ? !WasDeleted(entry.Uuid, entry.LastModificationTime)
              : !HasVersion(otherEntry, entry)
                || IsNewer(entry.LocationChanged, otherEntry.LocationChanged))
          return false;
      }

      var customIcons = other.CustomIcons.ToLookup(icon => icon.Uuid);
      foreach (PwCustomIcon ownIcon in own.CustomIcons)
      {
        // Matches PwDatabase.MergeInCustomIcons: an icon survives deletion only when LastModificationTime > DeletionTime.
        bool IconSurvivesOtherDeletion(PwCustomIcon icon) =>
          !deletions.TryGetValue(icon.Uuid, out DateTime delTime)
          || (icon.LastModificationTime.HasValue
              && PwEntryMergeUtil.CompareUtcSeconds(icon.LastModificationTime.Value, delTime, false) > 0);

        PwCustomIcon otherIcon = customIcons[ownIcon.Uuid].FirstOrDefault();
        if (otherIcon == null)
        {
          if (IconSurvivesOtherDeletion(ownIcon))
            return false;
          continue;
        }

        bool ownWins;
        if (ownIcon.LastModificationTime.HasValue && otherIcon.LastModificationTime.HasValue)
        {
          int cmp = PwEntryMergeUtil.CompareUtcSeconds(ownIcon.LastModificationTime.Value, otherIcon.LastModificationTime.Value, false);
          if (cmp > 0)
            ownWins = true;
          else if (cmp == 0)
            ownWins = (!string.Equals(otherIcon.Name, ownIcon.Name, StringComparison.Ordinal)
                || !MemUtil.ArraysEqual(otherIcon.ImageDataPng, ownIcon.ImageDataPng))
                && CustomDataMergeUtil.ShouldSourceWinIconTie(otherIcon, ownIcon);
          else
            ownWins = false;
        }
        else if (ownIcon.LastModificationTime.HasValue)
        {
          ownWins = true;
        }
        else if (otherIcon.LastModificationTime.HasValue)
        {
          ownWins = false;
        }
        else
        {
          ownWins = (!string.Equals(otherIcon.Name, ownIcon.Name, StringComparison.Ordinal)
              || !MemUtil.ArraysEqual(otherIcon.ImageDataPng, ownIcon.ImageDataPng))
              && CustomDataMergeUtil.ShouldSourceWinIconTie(otherIcon, ownIcon);
        }

        if (ownWins && IconSurvivesOtherDeletion(ownIcon))
          return false;
      }

      var ownDeletions = new Dictionary<PwUuid, DateTime>();
      foreach (PwDeletedObject deleted in own.DeletedObjects)
      {
        if (!ownDeletions.TryGetValue(deleted.Uuid, out DateTime known) || IsNewer(deleted.DeletionTime, known))
          ownDeletions[deleted.Uuid] = deleted.DeletionTime;
      }

      if (ownDeletions.Count > 0)
      {
        foreach (KeyValuePair<PwUuid, DateTime> kvp in ownDeletions)
        {
          PwUuid uuid = kvp.Key;
          DateTime ownDeletion = kvp.Value;

          // RootGroup is never deleted by PwDatabase.ApplyDeletions; ignore any malformed tombstone for it.
          if (uuid.Equals(other.RootGroup.Uuid))
            continue;

          PwEntry otherEntry = entries[uuid].FirstOrDefault();
          if (otherEntry != null)
          {
            // Per rules/merge.md Section 5 Rule 7 and PwDatabase.ApplyDeletions:
            // edit_time < deletion_time -> deletion wins (must merge, not fast-forward);
            // edit_time >= deletion_time -> edit survives and tombstone is dropped (other already matches).
            if (PwEntryMergeUtil.CompareUtcSeconds(otherEntry.LastModificationTime, ownDeletion, true) < 0)
              return false;
            continue;
          }

          PwGroup otherGroup = groups[uuid].FirstOrDefault();
          if (otherGroup != null)
          {
            if (PwEntryMergeUtil.CompareUtcSeconds(otherGroup.LastModificationTime, ownDeletion, true) < 0)
              return false;
            continue;
          }

          PwCustomIcon otherIcon = customIcons[uuid].FirstOrDefault();
          if (otherIcon != null)
          {
            // Matches PwDatabase.MergeInCustomIcons: icon survives only when LastModificationTime > DeletionTime.
            bool iconNewer = otherIcon.LastModificationTime.HasValue
                && PwEntryMergeUtil.CompareUtcSeconds(otherIcon.LastModificationTime.Value, ownDeletion, false) > 0;
            if (!iconNewer)
              return false;
            continue;
          }

          // Item is absent from other: require other to hold the tombstone at >= ownDeletion
          // so tombstones are not silently lost across multi-device syncs (rules/merge.md Section 5 Rule 7).
          if (!deletions.TryGetValue(uuid, out DateTime otherDeletion)
              || PwEntryMergeUtil.CompareUtcSeconds(otherDeletion, ownDeletion, false) < 0)
            return false;
        }
      }

      return true;
    }

    private static bool HasVersion(PwEntry otherEntry, PwEntry ownEntry)
    {
      long ownSeconds = InSeconds(ownEntry.LastModificationTime);
      long otherSeconds = InSeconds(otherEntry.LastModificationTime);

      if (otherSeconds >= ownSeconds
          && PwEntryMergeUtil.EqualsContentAtSecondPrecision(otherEntry, ownEntry))
        return true;

      foreach (PwEntry version in otherEntry.History)
      {
        if (!PwEntryMergeUtil.EqualsContentAtSecondPrecision(version, ownEntry))
          continue;

        long versionSeconds = InSeconds(version.LastModificationTime);
        if (versionSeconds == ownSeconds || (otherSeconds >= ownSeconds && versionSeconds < ownSeconds))
          return true;
      }

      return false;
    }

    private static bool IsNewer(DateTime own, DateTime other)
    {
      return InSeconds(own) > InSeconds(other);
    }

    //the file format has no fractions of a second
    private static long InSeconds(DateTime time)
    {
      return TimeUtil.ToUtc(time, true).Ticks / TimeSpan.TicksPerSecond;
    }
  }
}
