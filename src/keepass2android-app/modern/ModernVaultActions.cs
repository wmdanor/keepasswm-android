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
using System.Linq;
using Android.App;
using Google.Android.Material.Dialog;
using KeePassLib;
using KeePassLib.Interfaces;
using keepass2android.database.edit;
using keepass2android.modern.Core;

namespace keepass2android.modern
{
  /// <summary>
  /// Shared Modern UI helpers for Move to Trash, Permanent Delete, Empty Recycle Bin, and Move/Restore.
  /// Never exposes raw storage URIs (such as <c>sftp://</c>) in confirmation prompts or status toasts.
  /// </summary>
  public static class ModernVaultActions
  {
    public static bool HasRecycleBinContent(Database? db)
    {
      PwGroup? bin = ModernTemplateDbAdapter.GetRecycleBinGroup(db);
      return bin != null && RecycleBinHelper.HasRecycleBinContent((int)bin.Entries.UCount, (int)bin.Groups.UCount);
    }

    public static void CountRecycleBinContent(Database? db, out int totalEntries, out int totalFolders)
    {
      PwGroup? bin = ModernTemplateDbAdapter.GetRecycleBinGroup(db);
      if (bin == null)
      {
        totalEntries = 0;
        totalFolders = 0;
        return;
      }

      totalEntries = (int)bin.GetEntries(true).UCount;
      totalFolders = (int)bin.GetGroups(true).UCount;
    }

    public static DeleteActionMode ResolveDeleteMode(Database db, IReadOnlyList<IStructureItem> items)
    {
      bool anyRecycled = items.Any(item =>
          item is PwEntry e
              ? ModernTemplateDbAdapter.IsRecycled(db, e)
              : item is PwGroup g && ModernTemplateDbAdapter.IsRecycled(db, g));

      return RecycleBinHelper.ResolveDeleteMode(
          db.DatabaseFormat.CanRecycle,
          db.KpDatabase.RecycleBinEnabled,
          anyRecycled);
    }

    /// <summary>
    /// Prompts for confirmation and executes Move to Recycle Bin or Permanent Delete with
    /// <c>ShowDatabaseIocInStatus = false</c> so raw <c>sftp://</c> URLs are never displayed.
    /// </summary>
    public static Dialog? ConfirmDeleteItems(
        Activity activity,
        Database db,
        List<IStructureItem> items,
        Action<bool, string?, DeleteActionMode> onFinished)
    {
      if (items.Count == 0 || !db.CanWrite)
        return null;

      DeleteActionMode mode = ResolveDeleteMode(db, items);
      bool isSingleFolder = items.Count == 1 && items[0] is PwGroup;
      string? singleName = null;
      if (items.Count == 1)
      {
        singleName = items[0] is PwEntry entry
            ? entry.Strings.ReadSafe(PwDefs.TitleField)
            : (items[0] as PwGroup)?.Name;
      }

      int titleRes = mode == DeleteActionMode.MoveToRecycleBin
          ? Resource.String.modern_move_to_trash_title
          : Resource.String.modern_delete_permanently_title;
      int positiveRes = mode == DeleteActionMode.MoveToRecycleBin
          ? Resource.String.modern_move_to_trash
          : Resource.String.modern_delete_permanently;
      string message = RecycleBinHelper.FormatDeleteConfirmationMessage(mode, items.Count, singleName, isSingleFolder);

      var dialog = new MaterialAlertDialogBuilder(activity)
          .SetTitle(titleRes)!
          .SetMessage(message)!
          .SetNegativeButton(Android.Resource.String.Cancel, (s, e) => { })!
          .SetPositiveButton(positiveRes, (s, e) =>
          {
            string abortedMsg = activity.GetString(Resource.String.modern_delete_aborted_changed);
            bool actuallyRecycled = false;

            DeleteMultipleItemsFromOneDatabase? deleteOp = null;
            App.Kp2a.DatabasesBackgroundModificationLock.EnterReadLock();
            try
            {
              lock (App.Kp2a.LiveDatabaseEditLock)
              {
                if (App.Kp2a.CurrentDb != db || !App.Kp2a.DatabaseIsUnlocked || !db.CanWrite)
                  return;

                deleteOp = new DeleteMultipleItemsFromOneDatabase(
                    activity,
                    db,
                    items,
                    new ActionOnOperationFinished(App.Kp2a, (success, msg, ctx) =>
                    {
                      activity.RunOnUiThread(() =>
                      {
                        if (activity.IsFinishing || activity.IsDestroyed)
                          return;

                        if (success)
                        {
                          string toastMsg = actuallyRecycled
                              ? (items.Count == 1
                                  ? activity.GetString(Resource.String.modern_moved_to_trash)
                                  : activity.GetString(Resource.String.modern_moved_items_to_trash, items.Count))
                              : (items.Count == 1
                                  ? activity.GetString(Resource.String.modern_deleted_permanently)
                                  : activity.GetString(Resource.String.modern_deleted_items_permanently, items.Count));
                          App.Kp2a.ShowMessage(activity, toastMsg, MessageSeverity.Info);
                        }
                        else if (!string.IsNullOrEmpty(msg))
                        {
                          MessageSeverity severity = string.Equals(msg, abortedMsg, StringComparison.Ordinal)
                              ? MessageSeverity.Warning
                              : MessageSeverity.Error;
                          App.Kp2a.ShowMessage(activity, msg, severity);
                        }

                        onFinished(success, msg, actuallyRecycled ? DeleteActionMode.MoveToRecycleBin : DeleteActionMode.DeletePermanently);
                      });
                    }),
                    App.Kp2a)
                {
                  ShowDatabaseIocInStatus = false,
                  DeletePermanently = (mode == DeleteActionMode.DeletePermanently)
                };

                deleteOp.PreDeleteValidator = () =>
                {
                  if (App.Kp2a.CurrentDb != db || !App.Kp2a.DatabaseIsUnlocked || !db.CanWrite)
                    return abortedMsg;

                  bool allItemsStillLive = AreAllItemsLiveInDatabase(db, items);
                  DeleteActionMode liveMode = allItemsStillLive
                      ? ResolveDeleteMode(db, items)
                      : DeleteActionMode.DeletePermanently;

                  if (!RecycleBinHelper.CanSafelyExecuteConfirmedDelete(mode, liveMode, deleteOp.CanRecycle, allItemsStillLive))
                    return abortedMsg;

                  actuallyRecycled = !deleteOp.DeletePermanently && deleteOp.CanRecycle;
                  return null;
                };
              }
            }
            finally
            {
              App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
            }

            if (deleteOp != null)
              new BlockingOperationStarter(App.Kp2a, deleteOp).Run();
          })!
          .Create();

      Util.MakeSecureDialog(dialog, activity);
      dialog.Show();
      return dialog;
    }

    private static bool AreAllItemsLiveInDatabase(Database db, IReadOnlyList<IStructureItem> items)
    {
      foreach (IStructureItem item in items)
      {
        if (item is PwEntry entry)
        {
          if (!db.EntriesById.TryGetValue(entry.Uuid, out PwEntry? liveEntry) || !ReferenceEquals(liveEntry, entry))
            return false;
        }
        else if (item is PwGroup group)
        {
          if (!db.GroupsById.TryGetValue(group.Uuid, out PwGroup? liveGroup) || !ReferenceEquals(liveGroup, group))
            return false;
        }
        else
        {
          return false;
        }
      }
      return true;
    }

    /// <summary>
    /// Prompts for confirmation and permanently deletes every entry and recycled subgroup that was
    /// present in the Recycle Bin when confirmed, recording UTC deletion tombstones and hiding raw storage URIs.
    /// </summary>
    public static Dialog? ConfirmEmptyRecycleBin(
        Activity activity,
        Database db,
        Action<bool, string?> onFinished)
    {
      if (!db.CanWrite)
        return null;

      var quotedDirectGroupIds = new HashSet<PwUuid>();
      var quotedDirectEntryIds = new HashSet<PwUuid>();
      var quotedAllGroupIds = new HashSet<PwUuid>();
      var quotedAllEntryIds = new HashSet<PwUuid>();
      int totalEntries;
      int totalFolders;

      App.Kp2a.DatabasesBackgroundModificationLock.EnterReadLock();
      try
      {
        lock (App.Kp2a.LiveDatabaseEditLock)
        {
          PwGroup? bin = ModernTemplateDbAdapter.GetRecycleBinGroup(db);
          if (bin == null || !RecycleBinHelper.HasRecycleBinContent((int)bin.Entries.UCount, (int)bin.Groups.UCount))
            return null;

          foreach (PwGroup subGroup in bin.Groups)
          {
            if (subGroup != null)
              quotedDirectGroupIds.Add(subGroup.Uuid);
          }
          foreach (PwEntry entry in bin.Entries)
          {
            if (entry != null)
              quotedDirectEntryIds.Add(entry.Uuid);
          }
          foreach (PwGroup descGroup in bin.GetGroups(true))
          {
            if (descGroup != null)
              quotedAllGroupIds.Add(descGroup.Uuid);
          }
          foreach (PwEntry descEntry in bin.GetEntries(true))
          {
            if (descEntry != null)
              quotedAllEntryIds.Add(descEntry.Uuid);
          }

          totalEntries = quotedAllEntryIds.Count;
          totalFolders = quotedAllGroupIds.Count;
        }
      }
      finally
      {
        App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
      }

      string message = RecycleBinHelper.FormatEmptyRecycleBinMessage(totalEntries, totalFolders);

      var dialog = new MaterialAlertDialogBuilder(activity)
          .SetTitle(Resource.String.modern_empty_recycle_bin_title)!
          .SetMessage(message)!
          .SetNegativeButton(Android.Resource.String.Cancel, (s, e) => { })!
          .SetPositiveButton(Resource.String.modern_empty_recycle_bin, (s, e) =>
          {
            string abortedMsg = activity.GetString(Resource.String.modern_delete_aborted_changed);
            DeleteMultipleItemsFromOneDatabase? deleteOp = null;
            bool nothingLeft = false;

            App.Kp2a.DatabasesBackgroundModificationLock.EnterReadLock();
            try
            {
              lock (App.Kp2a.LiveDatabaseEditLock)
              {
                if (App.Kp2a.CurrentDb != db || !App.Kp2a.DatabaseIsUnlocked || !db.CanWrite)
                  return;

                PwGroup? liveBin = ModernTemplateDbAdapter.GetRecycleBinGroup(db);
                if (liveBin == null)
                  return;

                var elementsToDelete = new List<IStructureItem>();
                foreach (PwGroup subGroup in liveBin.Groups)
                {
                  if (subGroup != null
                      && quotedDirectGroupIds.Contains(subGroup.Uuid)
                      && db.GroupsById.TryGetValue(subGroup.Uuid, out PwGroup? liveGroup)
                      && ReferenceEquals(liveGroup, subGroup))
                  {
                    elementsToDelete.Add(subGroup);
                  }
                }
                foreach (PwEntry entry in liveBin.Entries)
                {
                  if (entry != null
                      && quotedDirectEntryIds.Contains(entry.Uuid)
                      && db.EntriesById.TryGetValue(entry.Uuid, out PwEntry? liveEntry)
                      && ReferenceEquals(liveEntry, entry))
                  {
                    elementsToDelete.Add(entry);
                  }
                }

                if (elementsToDelete.Count == 0)
                {
                  nothingLeft = true;
                }
                else
                {
                  deleteOp = new DeleteMultipleItemsFromOneDatabase(
                      activity,
                      db,
                      elementsToDelete,
                      new ActionOnOperationFinished(App.Kp2a, (success, msg, ctx) =>
                      {
                        activity.RunOnUiThread(() =>
                        {
                          if (activity.IsFinishing || activity.IsDestroyed)
                            return;

                          if (success)
                          {
                            App.Kp2a.ShowMessage(activity, Resource.String.modern_recycle_bin_emptied, MessageSeverity.Info);
                          }
                          else if (!string.IsNullOrEmpty(msg))
                          {
                            MessageSeverity severity = string.Equals(msg, abortedMsg, StringComparison.Ordinal)
                                ? MessageSeverity.Warning
                                : MessageSeverity.Error;
                            App.Kp2a.ShowMessage(activity, msg, severity);
                          }

                          onFinished(success, msg);
                        });
                      }),
                      App.Kp2a)
                  {
                    ShowDatabaseIocInStatus = false,
                    DeletePermanently = true
                  };

                  deleteOp.PreDeleteValidator = () =>
                  {
                    if (App.Kp2a.CurrentDb != db || !App.Kp2a.DatabaseIsUnlocked || !db.CanWrite)
                      return abortedMsg;

                    PwGroup? currentBin = ModernTemplateDbAdapter.GetRecycleBinGroup(db);
                    if (currentBin == null)
                      return abortedMsg;

                    if (!AreAllItemsLiveInDatabase(db, elementsToDelete))
                      return abortedMsg;

                    foreach (IStructureItem item in elementsToDelete)
                    {
                      // Abort if any item was restored out of Recycle Bin concurrently.
                      if (!ReferenceEquals(item.ParentGroup, currentBin))
                        return abortedMsg;

                      if (item is PwGroup subGroup)
                      {
                        // Abort if a concurrent sync moved unquoted items into a quoted recycled folder.
                        foreach (PwGroup descGroup in subGroup.GetGroups(true))
                        {
                          if (descGroup != null && !quotedAllGroupIds.Contains(descGroup.Uuid))
                            return abortedMsg;
                        }
                        foreach (PwEntry descEntry in subGroup.GetEntries(true))
                        {
                          if (descEntry != null && !quotedAllEntryIds.Contains(descEntry.Uuid))
                            return abortedMsg;
                        }
                      }
                    }

                    return null;
                  };
                }
              }
            }
            finally
            {
              App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
            }

            if (nothingLeft)
            {
              onFinished(true, null);
              return;
            }

            if (deleteOp != null)
              new BlockingOperationStarter(App.Kp2a, deleteOp).Run();
          })!
          .Create();

      Util.MakeSecureDialog(dialog, activity);
      dialog.Show();
      return dialog;
    }

    /// <summary>
    /// Resolves <see cref="IStructureItem.PreviousParentGroup"/> to an existing, non-recycled folder
    /// in <paramref name="db"/> (excluding cycles when restoring a folder). Returns <c>null</c> when
    /// the original folder is unset, deleted, or itself recycled.
    /// </summary>
    public static PwGroup? ResolvePreviousParentGroup(Database? db, IStructureItem? item)
    {
      if (db == null || item == null)
        return null;

      PwUuid? prevUuid = item.PreviousParentGroup;
      if (prevUuid == null || prevUuid.Equals(PwUuid.Zero))
        return null;

      if (!db.GroupsById.TryGetValue(prevUuid, out PwGroup? targetGroup) || targetGroup == null)
        return null;

      if (ModernTemplateDbAdapter.IsRecycled(db, targetGroup))
        return null;

      if (item is PwGroup movingGroup && (targetGroup == movingGroup || targetGroup.IsContainedIn(movingGroup)))
        return null;

      return targetGroup;
    }

    public static bool CanDirectRestore(Database? db, IReadOnlyList<IStructureItem>? items)
    {
      if (db == null || items == null || items.Count == 0)
        return false;

      foreach (IStructureItem item in items)
      {
        if (ResolvePreviousParentGroup(db, item) == null)
          return false;
      }
      return true;
    }

    /// <summary>
    /// Restores recycled item(s) directly in 1 tap back to their <c>PreviousParentGroup</c> when
    /// every item's original folder still exists and is not recycled. Otherwise falls back to opening
    /// <see cref="ModernFolderPicker"/> so the user can choose a destination folder.
    /// </summary>
    public static Dialog? RestoreItemsOrShowPicker(
        Activity activity,
        Database db,
        List<IStructureItem> items,
        Action<bool, string?, PwGroup?> onFinished)
    {
      if (items.Count == 0 || !db.CanWrite)
        return null;

      RestorePlan plan;
      var elementMoves = new List<KeyValuePair<IStructureItem, PwGroup>>(items.Count);
      PwGroup? singleTargetGroup = null;

      App.Kp2a.DatabasesBackgroundModificationLock.EnterReadLock();
      try
      {
        lock (App.Kp2a.LiveDatabaseEditLock)
        {
          if (App.Kp2a.CurrentDb != db || !App.Kp2a.DatabaseIsUnlocked || App.Kp2a.QuickLocked || !db.CanWrite)
            return null;

          var candidates = new List<RestoreItemCandidate>(items.Count);
          var targetsById = new Dictionary<string, PwGroup>(StringComparer.OrdinalIgnoreCase);

          foreach (IStructureItem item in items)
          {
            string itemId = item.Uuid.ToHexString();
            PwGroup? prevGroup = ResolvePreviousParentGroup(db, item);
            string? prevId = prevGroup?.Uuid.ToHexString();
            candidates.Add(new RestoreItemCandidate(itemId, prevId, prevGroup != null));
            if (prevGroup != null && !string.IsNullOrEmpty(prevId))
              targetsById[prevId!] = prevGroup;
          }

          plan = RecycleBinHelper.PlanRestore(candidates);
          if (plan.Kind == RestorePlanKind.DirectRestore)
          {
            foreach (IStructureItem item in items)
            {
              string itemId = item.Uuid.ToHexString();
              if (!plan.TargetFolderIdsByItemId.TryGetValue(itemId, out string? targetId)
                  || !targetsById.TryGetValue(targetId, out PwGroup? targetGroup))
              {
                plan = new RestorePlan { Kind = RestorePlanKind.NeedsFolderPicker };
                elementMoves.Clear();
                break;
              }
              elementMoves.Add(new KeyValuePair<IStructureItem, PwGroup>(item, targetGroup));
            }

            if (plan.Kind == RestorePlanKind.DirectRestore && !string.IsNullOrEmpty(plan.SingleTargetFolderId))
            {
              targetsById.TryGetValue(plan.SingleTargetFolderId!, out singleTargetGroup);
            }
          }
        }
      }
      finally
      {
        App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
      }

      if (plan.Kind != RestorePlanKind.DirectRestore || elementMoves.Count == 0)
      {
        return ShowMoveOrRestorePicker(activity, db, items, isRestore: true, onFinished);
      }

      string? singleFolderLabel = singleTargetGroup != null
          ? ModernFolderPicker.FormatFolderLabel(activity, db, singleTargetGroup)
          : null;

      var moveOp = new MoveElements(
          elementMoves,
          App.Kp2a,
          new ActionOnOperationFinished(App.Kp2a, (success, msg, ctx) =>
          {
            activity.RunOnUiThread(() =>
            {
              if (activity.IsFinishing || activity.IsDestroyed)
                return;

              if (success)
              {
                string toastMsg;
                if (items.Count == 1)
                {
                  toastMsg = activity.GetString(Resource.String.modern_restored_to_folder, singleFolderLabel ?? activity.GetString(Resource.String.modern_folder_vault_root));
                }
                else if (singleFolderLabel != null)
                {
                  toastMsg = activity.GetString(Resource.String.modern_restored_items_to_folder, items.Count, singleFolderLabel);
                }
                else
                {
                  toastMsg = activity.GetString(Resource.String.modern_restored_items_original_folders, items.Count);
                }
                App.Kp2a.ShowMessage(activity, toastMsg, MessageSeverity.Info);
              }
              else if (!string.IsNullOrEmpty(msg))
              {
                App.Kp2a.ShowMessage(activity, msg, MessageSeverity.Error);
              }

              onFinished(success, msg, singleTargetGroup);
            });
          }),
          clearPreviousParentGroup: true)
      {
        RequireNonRecycledTargets = true
      };

      new BlockingOperationStarter(App.Kp2a, moveOp).Run();
      return null;
    }

    /// <summary>
    /// Shows <see cref="ModernFolderPicker"/> and executes <see cref="MoveElements"/> in one step.
    /// </summary>
    public static Dialog? ShowMoveOrRestorePicker(
        Activity activity,
        Database db,
        List<IStructureItem> items,
        bool isRestore,
        Action<bool, string?, PwGroup?> onFinished)
    {
      if (items.Count == 0 || !db.CanWrite)
        return null;

      var excludedGroups = items.OfType<PwGroup>().ToList();
      PwGroup? currentFolder = null;
      if (!isRestore)
      {
        string? commonParentId = FolderPickerModel.ResolveCommonParentId(
            items.Select(i => i.ParentGroup?.Uuid.ToHexString()));
        if (commonParentId != null)
        {
          currentFolder = items[0].ParentGroup;
        }
      }

      int titleRes = isRestore
          ? Resource.String.modern_folder_picker_restore_title
          : Resource.String.modern_folder_picker_move_title;

      return ModernFolderPicker.Show(activity, db, titleRes, currentFolder, excludedGroups, targetGroup =>
      {
        if (App.Kp2a.CurrentDb != db || !App.Kp2a.DatabaseIsUnlocked || App.Kp2a.QuickLocked || !db.CanWrite)
          return;

        string targetLabel = ModernFolderPicker.FormatFolderLabel(activity, db, targetGroup);
        var moveOp = new MoveElements(items, targetGroup, App.Kp2a,
            new ActionOnOperationFinished(App.Kp2a, (success, msg, ctx) =>
            {
              activity.RunOnUiThread(() =>
              {
                if (activity.IsFinishing || activity.IsDestroyed)
                  return;

                if (success)
                {
                  string toastMsg = isRestore
                      ? (items.Count == 1
                          ? activity.GetString(Resource.String.modern_restored_to_folder, targetLabel)
                          : activity.GetString(Resource.String.modern_restored_items_to_folder, items.Count, targetLabel))
                      : (items.Count == 1
                          ? activity.GetString(Resource.String.modern_moved_to_folder, targetLabel)
                          : activity.GetString(Resource.String.modern_moved_items_to_folder, items.Count, targetLabel));
                  App.Kp2a.ShowMessage(activity, toastMsg, MessageSeverity.Info);
                }
                else if (!string.IsNullOrEmpty(msg))
                {
                  App.Kp2a.ShowMessage(activity, msg, MessageSeverity.Error);
                }

                onFinished(success, msg, targetGroup);
              });
            }))
        {
          ClearPreviousParentGroup = isRestore,
          RequireNonRecycledTargets = isRestore
        };

        new BlockingOperationStarter(App.Kp2a, moveOp).Run();
      });
    }
  }
}
