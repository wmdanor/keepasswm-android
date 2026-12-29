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

namespace keepass2android.modern.Core
{
  public enum DeleteActionMode
  {
    MoveToRecycleBin = 0,
    DeletePermanently = 1
  }

  public enum RestorePlanKind
  {
    DirectRestore = 0,
    NeedsFolderPicker = 1
  }

  public sealed record RestoreItemCandidate(
      string ItemId,
      string? PreviousParentGroupId,
      bool HasValidPreviousParent);

  public sealed class RestorePlan
  {
    public RestorePlanKind Kind { get; init; }
    public IReadOnlyDictionary<string, string> TargetFolderIdsByItemId { get; init; } =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public string? SingleTargetFolderId { get; init; }
  }

  /// <summary>
  /// Pure decision and message-formatting helper for Modern UI Delete, Recycle Bin, Restore, and Empty Trash flows.
  /// </summary>
  public static class RecycleBinHelper
  {
    /// <summary>
    /// Determines whether deleting the selected item(s) should move them to the Recycle Bin or permanently delete them.
    /// </summary>
    public static DeleteActionMode ResolveDeleteMode(
        bool dbFormatCanRecycle,
        bool recycleBinEnabled,
        bool anyItemAlreadyInRecycleBin)
    {
      if (dbFormatCanRecycle && recycleBinEnabled && !anyItemAlreadyInRecycleBin)
        return DeleteActionMode.MoveToRecycleBin;

      return DeleteActionMode.DeletePermanently;
    }

    /// <summary>
    /// Verifies that a confirmed delete dialog can still execute safely after any concurrent in-place sync merge.
    /// Prevents silently escalating a confirmed "Move to Trash" action into an irreversible permanent delete,
    /// and rejects stale/detached item references.
    /// </summary>
    public static bool CanSafelyExecuteConfirmedDelete(
        DeleteActionMode confirmedMode,
        DeleteActionMode liveMode,
        bool liveDeleteOpCanRecycle,
        bool allItemsStillLive)
    {
      if (!allItemsStillLive)
        return false;

      if (confirmedMode == DeleteActionMode.MoveToRecycleBin)
        return liveMode == DeleteActionMode.MoveToRecycleBin && liveDeleteOpCanRecycle;

      return true;
    }

    /// <summary>
    /// Plans a Recycle Bin restore: when every item has a valid, non-recycled original folder
    /// (<c>PreviousParentGroup</c>), restores directly in 1 tap back to each item's original folder;
    /// otherwise falls back to opening the folder picker so the user chooses where to restore.
    /// </summary>
    public static RestorePlan PlanRestore(IReadOnlyList<RestoreItemCandidate>? candidates)
    {
      if (candidates == null || candidates.Count == 0)
        return new RestorePlan { Kind = RestorePlanKind.NeedsFolderPicker };

      var targets = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
      string? singleFolderId = null;
      bool allSameFolder = true;

      foreach (RestoreItemCandidate candidate in candidates)
      {
        if (candidate == null
            || string.IsNullOrWhiteSpace(candidate.ItemId)
            || !candidate.HasValidPreviousParent
            || string.IsNullOrWhiteSpace(candidate.PreviousParentGroupId))
        {
          return new RestorePlan { Kind = RestorePlanKind.NeedsFolderPicker };
        }

        targets[candidate.ItemId] = candidate.PreviousParentGroupId;
        if (singleFolderId == null)
        {
          singleFolderId = candidate.PreviousParentGroupId;
        }
        else if (!string.Equals(singleFolderId, candidate.PreviousParentGroupId, StringComparison.OrdinalIgnoreCase))
        {
          allSameFolder = false;
        }
      }

      return new RestorePlan
      {
        Kind = RestorePlanKind.DirectRestore,
        TargetFolderIdsByItemId = targets,
        SingleTargetFolderId = allSameFolder ? singleFolderId : null
      };
    }

    /// <summary>
    /// Formats a clean plain-text restore toast message for single or multi-item restore.
    /// </summary>
    public static string FormatRestoredMessage(int itemCount, string? singleFolderLabel)
    {
      string? safeFolder = string.IsNullOrWhiteSpace(singleFolderLabel)
          ? null
          : AppPickerFilter.SanitizeDisplayLabel(singleFolderLabel, "Vault Root");

      if (itemCount <= 1)
        return $"Restored to {safeFolder ?? "Vault Root"}";

      if (safeFolder != null)
        return $"Restored {itemCount} items to {safeFolder}";

      return $"Restored {itemCount} items to their original folders";
    }

    /// <summary>
    /// Returns true if the Recycle Bin contains at least one recycled entry or recycled subgroup.
    /// </summary>
    public static bool HasRecycleBinContent(int directEntryCount, int directGroupCount) =>
        directEntryCount > 0 || directGroupCount > 0;

    /// <summary>
    /// Formats a clear confirmation message for emptying the Recycle Bin, accurately reflecting
    /// both recycled entries (including those inside recycled folders) and recycled folders.
    /// </summary>
    public static string FormatEmptyRecycleBinMessage(int totalEntries, int totalFolders)
    {
      int safeEntries = Math.Max(0, totalEntries);
      int safeFolders = Math.Max(0, totalFolders);

      if (safeEntries > 0 && safeFolders > 0)
      {
        string entryLabel = safeEntries == 1 ? "1 item" : $"{safeEntries} items";
        string folderLabel = safeFolders == 1 ? "1 folder" : $"{safeFolders} folders";
        return $"Permanently delete {entryLabel} and {folderLabel} in Recycle Bin? This cannot be undone.";
      }

      if (safeEntries > 0)
      {
        return safeEntries == 1
            ? "Permanently delete 1 item in Recycle Bin? This cannot be undone."
            : $"Permanently delete all {safeEntries} items in Recycle Bin? This cannot be undone.";
      }

      if (safeFolders > 0)
      {
        return safeFolders == 1
            ? "Permanently delete 1 folder in Recycle Bin? This cannot be undone."
            : $"Permanently delete all {safeFolders} folders in Recycle Bin? This cannot be undone.";
      }

      return "Recycle Bin is already empty.";
    }

    /// <summary>
    /// Formats a clean confirmation message for moving item(s) to the Recycle Bin or permanently deleting them,
    /// never including raw storage URIs (such as <c>sftp://</c> URLs).
    /// </summary>
    public static string FormatDeleteConfirmationMessage(
        DeleteActionMode mode,
        int itemCount,
        string? singleItemName,
        bool isSingleFolder = false)
    {
      if (itemCount <= 1)
      {
        string fallback = isSingleFolder ? "this folder" : "this item";
        string safeName = string.IsNullOrWhiteSpace(singleItemName)
            ? fallback
            : $"\"{AppPickerFilter.SanitizeDisplayLabel(singleItemName, fallback)}\"";

        return mode == DeleteActionMode.MoveToRecycleBin
            ? $"Move {safeName} to the Recycle Bin?"
            : $"Permanently delete {safeName}? This cannot be undone.";
      }

      return mode == DeleteActionMode.MoveToRecycleBin
          ? $"Move {itemCount} selected items to the Recycle Bin?"
          : $"Permanently delete {itemCount} selected items? This cannot be undone.";
    }
  }
}
