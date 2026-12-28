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
            DeleteMultipleItemsFromOneDatabase? deleteOp = null;
            bool actuallyRecycled = false;
            bool abortedChanged = false;

            App.Kp2a.DatabasesBackgroundModificationLock.EnterReadLock();
            try
            {
              lock (App.Kp2a.LiveDatabaseEditLock)
              {
                if (App.Kp2a.CurrentDb != db || !App.Kp2a.DatabaseIsUnlocked || !db.CanWrite)
                  return;

                bool allItemsStillLive = AreAllItemsLiveInDatabase(db, items);
                DeleteActionMode liveMode = allItemsStillLive
                    ? ResolveDeleteMode(db, items)
                    : DeleteActionMode.DeletePermanently;

                DeleteMultipleItemsFromOneDatabase candidate = new DeleteMultipleItemsFromOneDatabase(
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
                          App.Kp2a.ShowMessage(activity, msg, MessageSeverity.Error);
                        }

                        onFinished(success, msg, actuallyRecycled ? DeleteActionMode.MoveToRecycleBin : DeleteActionMode.DeletePermanently);
                      });
                    }),
                    App.Kp2a)
                {
                  ShowDatabaseIocInStatus = false,
                  DeletePermanently = (mode == DeleteActionMode.DeletePermanently)
                };

                if (!RecycleBinHelper.CanSafelyExecuteConfirmedDelete(mode, liveMode, candidate.CanRecycle, allItemsStillLive))
                {
                  abortedChanged = true;
                }
                else
                {
                  actuallyRecycled = !candidate.DeletePermanently && candidate.CanRecycle;
                  deleteOp = candidate;
                }
              }
            }
            finally
            {
              App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
            }

            if (abortedChanged)
            {
              App.Kp2a.ShowMessage(activity, Resource.String.modern_delete_aborted_changed, MessageSeverity.Warning);
              onFinished(false, null, mode);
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

      PwGroup? bin = ModernTemplateDbAdapter.GetRecycleBinGroup(db);
      if (bin == null || !RecycleBinHelper.HasRecycleBinContent((int)bin.Entries.UCount, (int)bin.Groups.UCount))
        return null;

      var quotedGroupIds = new HashSet<PwUuid>();
      foreach (PwGroup subGroup in bin.Groups)
      {
        if (subGroup != null)
          quotedGroupIds.Add(subGroup.Uuid);
      }
      var quotedEntryIds = new HashSet<PwUuid>();
      foreach (PwEntry entry in bin.Entries)
      {
        if (entry != null)
          quotedEntryIds.Add(entry.Uuid);
      }

      CountRecycleBinContent(db, out int totalEntries, out int totalFolders);
      string message = RecycleBinHelper.FormatEmptyRecycleBinMessage(totalEntries, totalFolders);

      var dialog = new MaterialAlertDialogBuilder(activity)
          .SetTitle(Resource.String.modern_empty_recycle_bin_title)!
          .SetMessage(message)!
          .SetNegativeButton(Android.Resource.String.Cancel, (s, e) => { })!
          .SetPositiveButton(Resource.String.modern_empty_recycle_bin, (s, e) =>
          {
            List<IStructureItem> elementsToDelete = new List<IStructureItem>();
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

                foreach (PwGroup subGroup in liveBin.Groups)
                {
                  if (subGroup != null
                      && quotedGroupIds.Contains(subGroup.Uuid)
                      && db.GroupsById.TryGetValue(subGroup.Uuid, out PwGroup? liveGroup)
                      && ReferenceEquals(liveGroup, subGroup))
                  {
                    elementsToDelete.Add(subGroup);
                  }
                }
                foreach (PwEntry entry in liveBin.Entries)
                {
                  if (entry != null
                      && quotedEntryIds.Contains(entry.Uuid)
                      && db.EntriesById.TryGetValue(entry.Uuid, out PwEntry? liveEntry)
                      && ReferenceEquals(liveEntry, entry))
                  {
                    elementsToDelete.Add(entry);
                  }
                }
              }
            }
            finally
            {
              App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
            }

            if (elementsToDelete.Count == 0)
            {
              onFinished(true, null);
              return;
            }

            var deleteOp = new DeleteMultipleItemsFromOneDatabase(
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
                      App.Kp2a.ShowMessage(activity, Resource.String.modern_recycle_bin_emptied, MessageSeverity.Info);
                    else if (!string.IsNullOrEmpty(msg))
                      App.Kp2a.ShowMessage(activity, msg, MessageSeverity.Error);

                    onFinished(success, msg);
                  });
                }),
                App.Kp2a)
            {
              ShowDatabaseIocInStatus = false,
              DeletePermanently = true
            };

            new BlockingOperationStarter(App.Kp2a, deleteOp).Run();
          })!
          .Create();

      Util.MakeSecureDialog(dialog, activity);
      dialog.Show();
      return dialog;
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
        if (App.Kp2a.CurrentDb != db || !App.Kp2a.DatabaseIsUnlocked || !db.CanWrite)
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
            }));

        new BlockingOperationStarter(App.Kp2a, moveOp).Run();
      });
    }
  }
}
