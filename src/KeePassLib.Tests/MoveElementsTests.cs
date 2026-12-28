using System;
using System.Collections.Generic;
using keepass2android;
using keepass2android.database.edit;
using KeePassLib;
using KeePassLib.Interfaces;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;
using Xunit;

namespace KeePassLibTests
{
  /// <summary>
  /// Regression tests for MoveElements: UTC whole-second LocationChanged stamping,
  /// Restore from Recycle Bin propagation via DatabaseComparison + MergeIn,
  /// cycle prevention when moving a folder into itself or a descendant, and read-only guard.
  /// </summary>
  public class MoveElementsTests
  {
    private static readonly DateTime FixedOldTime = DateTimeOffset.FromUnixTimeSeconds(1700000000L).UtcDateTime;

    private sealed class MoveTestApp : IKp2aApp
    {
      public List<Database> Databases { get; } = new List<Database>();
      public List<(Database Db, bool ShowIoc)> BackgroundSaves { get; } = new List<(Database, bool)>();
      public HashSet<PwGroup> DirtyGroups { get; } = new HashSet<PwGroup>();
      public IEnumerable<Database> OpenDatabases => Databases;
      public bool SyncInBackgroundPreference => false;
      public System.Threading.ReaderWriterLockSlim DatabasesBackgroundModificationLock { get; } =
          new System.Threading.ReaderWriterLockSlim(System.Threading.LockRecursionPolicy.SupportsRecursion);
      public object LiveDatabaseEditLock { get; } = new object();

      public string GetResourceString(UiStringKey key) => key.ToString();
      public IFileStorage GetFileStorage(IOConnectionInfo ioc) => null;
      public void AskYesNoCancel(
          UiStringKey title,
          UiStringKey message,
          EventHandler<Android.Content.DialogClickEventArgs> yes,
          EventHandler<Android.Content.DialogClickEventArgs> no,
          EventHandler<Android.Content.DialogClickEventArgs> cancel,
          string messageSuffix)
      {
      }
      public void ScheduleBackgroundSave(Database db, bool showIoc) => BackgroundSaves.Add((db, showIoc));
      public void Lock(bool allowQuickUnlock, bool lockWasTriggeredByTimeout) { }

      public Database TryFindDatabaseForElement(IStructureItem element)
      {
        foreach (var db in Databases)
        {
          if (element is PwGroup g && db.GroupsById.ContainsKey(g.Uuid))
            return db;
          if (element is PwEntry e && db.EntriesById.ContainsKey(e.Uuid))
            return db;
        }
        return null;
      }

      public Database FindDatabaseForElement(IStructureItem element) =>
          TryFindDatabaseForElement(element) ?? throw new InvalidOperationException("Database not found");
    }

    private static (MoveTestApp App, Database Db, PwDatabase Pd) CreateTestDb()
    {
      var pd = new PwDatabase();
      var key = new CompositeKey();
      key.AddUserKey(new KcpPassword("move-test-pass"));
      pd.New(new IOConnectionInfo(), key, "move-test");
      pd.RootGroup.Name = "Root";
      pd.RootGroup.CreationTime = FixedOldTime;
      pd.RootGroup.LastModificationTime = FixedOldTime;
      pd.RootGroup.LastAccessTime = FixedOldTime;
      pd.RootGroup.LocationChanged = FixedOldTime;

      var db = new Database
      {
        KpDatabase = pd,
        Root = pd.RootGroup,
        Ioc = pd.IOConnectionInfo,
        CanSaveInBackground = true,
        CanWrite = true
      };
      db.GroupsById[pd.RootGroup.Uuid] = pd.RootGroup;
      db.Elements.Add(pd.RootGroup);

      var app = new MoveTestApp();
      app.Databases.Add(db);
      return (app, db, pd);
    }

    private static PwGroup AddGroup(Database db, PwGroup parent, string name)
    {
      var g = new PwGroup(true, true, name, PwIcon.Folder)
      {
        CreationTime = FixedOldTime,
        LastModificationTime = FixedOldTime,
        LastAccessTime = FixedOldTime,
        LocationChanged = FixedOldTime
      };
      parent.AddGroup(g, true);
      db.GroupsById[g.Uuid] = g;
      db.Elements.Add(g);
      return g;
    }

    private static PwEntry AddEntry(Database db, PwGroup parent, string title)
    {
      var e = new PwEntry(true, true)
      {
        CreationTime = FixedOldTime,
        LastModificationTime = FixedOldTime,
        LastAccessTime = FixedOldTime,
        LocationChanged = FixedOldTime
      };
      e.Strings.Set(PwDefs.TitleField, new ProtectedString(false, title));
      parent.AddEntry(e, true);
      db.EntriesById[e.Uuid] = e;
      db.Elements.Add(e);
      return e;
    }

    private static PwDatabase CloneDb(PwDatabase source)
    {
      var copy = new PwDatabase();
      copy.New(new IOConnectionInfo(), source.MasterKey, "move-test-clone");
      copy.RootGroup = source.RootGroup.CloneDeep();
      copy.RecycleBinEnabled = source.RecycleBinEnabled;
      copy.RecycleBinUuid = source.RecycleBinUuid;
      copy.RecycleBinChanged = source.RecycleBinChanged;
      return copy;
    }

    [Fact]
    public void MoveEntry_StampsUtcWholeSecondLocationChanged_AndSyncPropagatesMove()
    {
      var (app, db, pd) = CreateTestDb();
      PwGroup src = AddGroup(db, pd.RootGroup, "Personal");
      PwGroup dst = AddGroup(db, pd.RootGroup, "Work");
      PwEntry entry = AddEntry(db, src, "VPN Login");

      PwDatabase remoteBeforeMove = CloneDb(pd);

      bool? finishedSuccess = null;
      var moveOp = new MoveElements(
          new List<IStructureItem> { entry },
          dst,
          app,
          new ActionOnOperationFinished(app, (ok, msg, ctx) => finishedSuccess = ok));

      DateTime beforeUtcSec = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);
      moveOp.RunInBackgroundSave(app);
      DateTime afterUtcSec = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);

      Assert.True(finishedSuccess);
      Assert.Same(dst, entry.ParentGroup);
      Assert.Empty(src.Entries);
      Assert.Single(dst.Entries);
      Assert.Equal(DateTimeKind.Utc, entry.LocationChanged.Kind);
      Assert.Equal(0L, entry.LocationChanged.Ticks % TimeSpan.TicksPerSecond);
      Assert.InRange(entry.LocationChanged, beforeUtcSec, afterUtcSec);
      Assert.True(entry.LocationChanged > FixedOldTime);

      // Background save for a single DB must NOT set ShowDatabaseIocInStatus (no raw SFTP URLs).
      Assert.Single(app.BackgroundSaves);
      Assert.False(app.BackgroundSaves[0].ShowIoc);

      // DatabaseComparison detects the move and Synchronize merges the new location into remote.
      Assert.False(DatabaseComparison.ContainsAllChanges(remoteBeforeMove, pd));
      remoteBeforeMove.MergeIn(CloneDb(pd), PwMergeMethod.Synchronize, null);
      PwEntry mergedEntry = remoteBeforeMove.RootGroup.FindEntry(entry.Uuid, true);
      Assert.NotNull(mergedEntry);
      Assert.Equal(dst.Uuid, mergedEntry.ParentGroup.Uuid);
    }

    [Fact]
    public void MoveFolder_StampsUtcWholeSecondLocationChanged_AndRejectsCycleIntoSelfOrDescendant()
    {
      var (app, db, pd) = CreateTestDb();
      PwGroup work = AddGroup(db, pd.RootGroup, "Work");
      PwGroup workSub = AddGroup(db, work, "Sub");
      PwGroup personal = AddGroup(db, pd.RootGroup, "Personal");

      // Attempt to move Work into its own descendant -> must fail cleanly without mutating anything.
      bool? cycleResult = null;
      string cycleMsg = null;
      var invalidMove = new MoveElements(
          new List<IStructureItem> { work },
          workSub,
          app,
          new ActionOnOperationFinished(app, (ok, msg, ctx) =>
          {
            cycleResult = ok;
            cycleMsg = msg;
          }));
      invalidMove.RunInBackgroundSave(app);

      Assert.False(cycleResult);
      Assert.Equal(UiStringKey.CannotMoveGroupHere.ToString(), cycleMsg);
      Assert.Same(pd.RootGroup, work.ParentGroup);
      Assert.Empty(app.BackgroundSaves);

      // Valid move of Work into Personal succeeds and stamps UTC whole-second LocationChanged.
      bool? validResult = null;
      var validMove = new MoveElements(
          new List<IStructureItem> { work },
          personal,
          app,
          new ActionOnOperationFinished(app, (ok, msg, ctx) => validResult = ok));

      DateTime beforeUtcSec = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);
      validMove.RunInBackgroundSave(app);
      DateTime afterUtcSec = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);

      Assert.True(validResult);
      Assert.Same(personal, work.ParentGroup);
      Assert.Equal(DateTimeKind.Utc, work.LocationChanged.Kind);
      Assert.Equal(0L, work.LocationChanged.Ticks % TimeSpan.TicksPerSecond);
      Assert.InRange(work.LocationChanged, beforeUtcSec, afterUtcSec);
    }

    [Fact]
    public void RestoreEntryFromRecycleBin_MovesBackToRootWithUtcLocationChanged()
    {
      var (app, db, pd) = CreateTestDb();
      PwGroup bin = AddGroup(db, pd.RootGroup, "Recycle Bin");
      pd.RecycleBinEnabled = true;
      pd.RecycleBinUuid = bin.Uuid;
      PwEntry trashed = AddEntry(db, bin, "Trashed Entry");

      PwDatabase remoteWithTrash = CloneDb(pd);

      bool? restored = null;
      var restoreOp = new MoveElements(
          new List<IStructureItem> { trashed },
          pd.RootGroup,
          app,
          new ActionOnOperationFinished(app, (ok, msg, ctx) => restored = ok));

      restoreOp.RunInBackgroundSave(app);

      Assert.True(restored);
      Assert.Same(pd.RootGroup, trashed.ParentGroup);
      Assert.Empty(bin.Entries);
      Assert.Equal(DateTimeKind.Utc, trashed.LocationChanged.Kind);
      Assert.Equal(0L, trashed.LocationChanged.Ticks % TimeSpan.TicksPerSecond);

      Assert.False(DatabaseComparison.ContainsAllChanges(remoteWithTrash, pd));
      remoteWithTrash.MergeIn(CloneDb(pd), PwMergeMethod.Synchronize, null);
      PwEntry merged = remoteWithTrash.RootGroup.FindEntry(trashed.Uuid, true);
      Assert.NotNull(merged);
      Assert.Equal(pd.RootGroup.Uuid, merged.ParentGroup.Uuid);
    }

    [Fact]
    public void MoveEntry_ReadOnlyDatabase_FailsWithoutMutatingStructure()
    {
      var (app, db, pd) = CreateTestDb();
      PwGroup src = AddGroup(db, pd.RootGroup, "Src");
      PwGroup dst = AddGroup(db, pd.RootGroup, "Dst");
      PwEntry entry = AddEntry(db, src, "Readonly Entry");
      db.CanWrite = false;

      bool? result = null;
      var moveOp = new MoveElements(
          new List<IStructureItem> { entry },
          dst,
          app,
          new ActionOnOperationFinished(app, (ok, msg, ctx) => result = ok));
      moveOp.RunInBackgroundSave(app);

      Assert.False(result);
      Assert.Same(src, entry.ParentGroup);
      Assert.Empty(dst.Entries);
      Assert.Empty(app.BackgroundSaves);
    }
  }
}
