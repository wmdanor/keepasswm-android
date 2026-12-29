// This file is part of Keepass2Android, Copyright 2025 Philipp Crocoll.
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

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Android.App;
using Android.Content;
using KeePassLib;
using KeePassLib.Interfaces;

namespace keepass2android.database.edit
{
  public class MoveElements : OperationWithFinishHandler
  {
    private readonly List<KeyValuePair<IStructureItem, PwGroup>> _elementMoves;
    private readonly IKp2aApp _app;

    /// <summary>
    /// When true, clears <see cref="IStructureItem.PreviousParentGroup"/> on every moved item.
    /// Items moved out of the Recycle Bin into a non-recycled group also clear it automatically.
    /// </summary>
    public bool ClearPreviousParentGroup { get; set; }

    /// <summary>
    /// When true (used by Recycle Bin restore), verifies atomically under database locks that
    /// every destination group is still live and not inside the Recycle Bin.
    /// </summary>
    public bool RequireNonRecycledTargets { get; set; }

    public MoveElements(List<IStructureItem> elementsToMove, PwGroup targetGroup, IKp2aApp app, OnOperationFinishedHandler operationFinishedHandler)
        : base(app, operationFinishedHandler)
    {
      _elementMoves = new List<KeyValuePair<IStructureItem, PwGroup>>(elementsToMove?.Count ?? 0);
      if (elementsToMove != null)
      {
        foreach (var element in elementsToMove)
        {
          _elementMoves.Add(new KeyValuePair<IStructureItem, PwGroup>(element, targetGroup));
        }
      }
      _app = app;
    }

    public MoveElements(
        IReadOnlyList<KeyValuePair<IStructureItem, PwGroup>> elementMoves,
        IKp2aApp app,
        OnOperationFinishedHandler operationFinishedHandler,
        bool clearPreviousParentGroup = false)
        : base(app, operationFinishedHandler)
    {
      _elementMoves = elementMoves != null
          ? new List<KeyValuePair<IStructureItem, PwGroup>>(elementMoves)
          : new List<KeyValuePair<IStructureItem, PwGroup>>();
      _app = app;
      ClearPreviousParentGroup = clearPreviousParentGroup;
    }

    private static bool IsGroupInRecycleBin(Database db, PwGroup group)
    {
      if (db?.KpDatabase == null || group == null || !db.KpDatabase.RecycleBinEnabled)
        return false;

      PwUuid binUuid = db.KpDatabase.RecycleBinUuid;
      if (binUuid == null || binUuid.Equals(PwUuid.Zero))
        return false;

      var visited = new HashSet<PwGroup>();
      PwGroup current = group;
      while (current != null && visited.Add(current))
      {
        if (current.Uuid.Equals(binUuid))
          return true;
        current = current.ParentGroup;
      }
      return false;
    }

    private List<Database> ResolveInvolvedDatabases(IKp2aApp app, out string error)
    {
      error = null;
      var dbs = new List<Database>();
      if (_elementMoves.Count == 0)
      {
        error = "Did not find target database. Did you lock it?";
        return null;
      }

      foreach (var move in _elementMoves)
      {
        IStructureItem elementToMove = move.Key;
        PwGroup targetGroup = move.Value;
        Database addDatabase = targetGroup != null ? app.TryFindDatabaseForElement(targetGroup) : null;
        if (addDatabase == null
            || !addDatabase.GroupsById.TryGetValue(targetGroup.Uuid, out PwGroup liveTarget)
            || !ReferenceEquals(liveTarget, targetGroup))
        {
          error = "Did not find target database. Did you lock it?";
          return null;
        }
        if (RequireNonRecycledTargets && IsGroupInRecycleBin(addDatabase, targetGroup))
        {
          error = "Target folder is no longer available.";
          return null;
        }
        if (!dbs.Contains(addDatabase))
          dbs.Add(addDatabase);

        if (elementToMove == null)
        {
          error = "Did not find source database. Did you lock it?";
          return null;
        }

        PwGroup pgParent = elementToMove.ParentGroup;
        if (pgParent != targetGroup && pgParent != null)
        {
          var dbRem = app.TryFindDatabaseForElement(elementToMove);
          bool isCurrent = dbRem != null && (
              (elementToMove is PwEntry e && dbRem.EntriesById.TryGetValue(e.Uuid, out PwEntry liveEntry) && ReferenceEquals(liveEntry, e))
              || (elementToMove is PwGroup g && dbRem.GroupsById.TryGetValue(g.Uuid, out PwGroup liveGroup) && ReferenceEquals(liveGroup, g)));
          if (!isCurrent)
          {
            error = "Did not find source database. Did you lock it?";
            return null;
          }
          if (!dbs.Contains(dbRem))
            dbs.Add(dbRem);
        }
      }
      return dbs;
    }

    public override IEnumerable<KeePassLib.Serialization.IOConnectionInfo> TargetDatabaseIocs
    {
      get
      {
        var dbs = ResolveInvolvedDatabases(_app, out _);
        return dbs != null
            ? dbs.Where(d => d?.Ioc != null).Select(d => d.Ioc).ToList()
            : Array.Empty<KeePassLib.Serialization.IOConnectionInfo>();
      }
    }

    public override bool RunsSaveInBackground
    {
      get
      {
        var dbs = ResolveInvolvedDatabases(_app, out _);
        return dbs != null && dbs.All(d => d.CanSaveInBackground);
      }
    }

    public override void RunInBackgroundSave(IKp2aApp app)
    {
      if (!TryApplyMoveInMemory(out List<Database> allDatabasesToSave, out string error))
      {
        Finish(false, error);
        return;
      }

      bool showIoc = allDatabasesToSave.Count > 1;
      foreach (Database db in allDatabasesToSave)
      {
        app.ScheduleBackgroundSave(db, showIoc);
      }

      Finish(true);
    }

    public override void Run()
    {
      if (!TryApplyMoveInMemory(out List<Database> allDatabasesToSave, out string error))
      {
        Finish(false, error);
        return;
      }

      int indexToSave = 0;
      bool allSavesSuccess = true;
      void ContinueSave(bool success, string message, Context activeActivity)
      {
        allSavesSuccess &= success;
        indexToSave++;
        if (indexToSave == allDatabasesToSave.Count)
        {
          operationFinishedHandler.SetResult(allSavesSuccess);
          operationFinishedHandler.Run();
          return;
        }
        SaveDb saveDb = new SaveDb(_app, allDatabasesToSave[indexToSave], new ActionOnOperationFinished(_app, ContinueSave), false, null);
        saveDb.SyncInBackground = _app.SyncInBackgroundPreference;
        saveDb.SetStatusLogger(StatusLogger);
        saveDb.ShowDatabaseIocInStatus = allDatabasesToSave.Count > 1;
        saveDb.Run();
      }


      SaveDb save = new SaveDb(_app, allDatabasesToSave[0], new ActionOnOperationFinished(_app, ContinueSave), false, null);
      save.SyncInBackground = _app.SyncInBackgroundPreference;
      save.SetStatusLogger(StatusLogger);
      save.ShowDatabaseIocInStatus = allDatabasesToSave.Count > 1;
      save.Run();
    }

    private bool TryApplyMoveInMemory(out List<Database> allDatabasesToSave, out string error)
    {
      allDatabasesToSave = null;
      error = null;

      //check if we will run into problems (including multi-group move cycles). Then finish with error before we start doing anything.
      var plannedParents = new Dictionary<PwGroup, PwGroup>();
      foreach (var move in _elementMoves)
      {
        IStructureItem elementToMove = move.Key;
        PwGroup targetGroup = move.Value;
        if (elementToMove == null || targetGroup == null)
          continue;

        PwGroup pgParent = elementToMove.ParentGroup;
        if (pgParent != targetGroup)
        {
          if (pgParent != null)
          {
            PwGroup group = elementToMove as PwGroup;
            if (group != null)
            {
              if ((targetGroup == group) || (targetGroup.IsContainedIn(group)))
              {
                error = _app.GetResourceString(UiStringKey.CannotMoveGroupHere);
                return false;
              }
              if (!plannedParents.TryAdd(group, targetGroup))
              {
                error = _app.GetResourceString(UiStringKey.CannotMoveGroupHere);
                return false;
              }
            }
          }
        }
      }

      foreach (var kv in plannedParents)
      {
        PwGroup movedGroup = kv.Key;
        var visited = new HashSet<PwGroup> { movedGroup };
        PwGroup current = kv.Value;
        while (current != null)
        {
          if (!visited.Add(current))
          {
            error = _app.GetResourceString(UiStringKey.CannotMoveGroupHere);
            return false;
          }
          current = plannedParents.TryGetValue(current, out PwGroup plannedParent)
              ? plannedParent
              : current.ParentGroup;
        }
      }

      var addDatabases = new List<Database>();
      var removeDatabases = new HashSet<Database>();
      List<Database> involved = ResolveInvolvedDatabases(_app, out error);
      if (involved == null)
        return false;

      // Pre-validate all involved databases before mutating any structure.
      foreach (var db in involved)
      {
        if (!db.CanWrite)
        {
          error = "Cannot save changes. File is read-only!";
          return false;
        }
      }

      DateTime dtNow = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);

      foreach (var move in _elementMoves)
      {
        IStructureItem elementToMove = move.Key;
        PwGroup targetGroup = move.Value;
        Database addDatabase = _app.FindDatabaseForElement(targetGroup);
        if (!addDatabases.Contains(addDatabase))
          addDatabases.Add(addDatabase);

        if (elementToMove.ParentGroup != null)
          _app.DirtyGroups.Add(elementToMove.ParentGroup);

        PwGroup pgParent = elementToMove.ParentGroup;
        if (pgParent != targetGroup)
        {
          if (pgParent != null) // Remove from parent
          {
            PwEntry entry = elementToMove as PwEntry;
            if (entry != null)
            {
              var dbRem = _app.FindDatabaseForElement(entry);
              bool clearPrev = ClearPreviousParentGroup
                  || (IsGroupInRecycleBin(dbRem, pgParent) && !IsGroupInRecycleBin(addDatabase, targetGroup));
              removeDatabases.Add(dbRem);
              dbRem.EntriesById.Remove(entry.Uuid);
              dbRem.Elements.Remove(entry);
              pgParent.Entries.Remove(entry);
              targetGroup.AddEntry(entry, true, true);
              entry.LocationChanged = dtNow;
              if (clearPrev)
                entry.PreviousParentGroup = PwUuid.Zero;
              addDatabase.EntriesById.Add(entry.Uuid, entry);
              addDatabase.Elements.Add(entry);
            }
            else
            {
              PwGroup group = (PwGroup)elementToMove;
              var dbRem = _app.FindDatabaseForElement(@group);
              bool clearPrev = ClearPreviousParentGroup
                  || (IsGroupInRecycleBin(dbRem, pgParent) && !IsGroupInRecycleBin(addDatabase, targetGroup));
              dbRem.GroupsById.Remove(group.Uuid);
              dbRem.Elements.Remove(group);
              removeDatabases.Add(dbRem);
              pgParent.Groups.Remove(group);
              targetGroup.AddGroup(group, true, true);
              group.LocationChanged = dtNow;
              if (clearPrev)
                group.PreviousParentGroup = PwUuid.Zero;
              addDatabase.GroupsById.Add(group.Uuid, group);
              addDatabase.Elements.Add(group);
            }
          }
        }

        _app.DirtyGroups.Add(targetGroup);
      }

      //first save the databases where we added the elements
      allDatabasesToSave = new List<Database>(addDatabases);
      //then all databases where we removed elements:
      foreach (var db in addDatabases)
        removeDatabases.Remove(db);
      allDatabasesToSave.AddRange(removeDatabases);
      return true;
    }
  }
}
