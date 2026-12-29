using System;
using System.Collections.Generic;
using System.IO;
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
  /// Regression tests for Recycle Bin PreviousParentGroup parity with Desktop:
  /// - DeleteRunnable records PreviousParentGroup on recycled entries and folders
  /// - KdbxFile bumps minimum version to KDBX 4.1 when PreviousParentGroup is set and round-trips it cleanly
  /// - MoveElements supports 1-tap restore to per-item original folders, clears PreviousParentGroup,
  ///   stamps UTC whole-second LocationChanged, propagates via MergeIn, and aborts cleanly if a target
  ///   folder was deleted or recycled concurrently.
  /// </summary>
  public sealed class PreviousParentGroupRestoreTests
  {
    private static readonly DateTime FixedOldTime = DateTimeOffset.FromUnixTimeSeconds(1700000000L).UtcDateTime;

    private sealed class RestoreTestApp : IKp2aApp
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

    private sealed class TestRecycleDeleteRunnable : DeleteRunnable
    {
      public TestRecycleDeleteRunnable(Database db, IKp2aApp app)
          : base(null, app)
      {
        SetMembers(db);
        DeletePermanently = false;
      }

      public override bool CanRecycle => true;
      protected override UiStringKey QuestionRecycleResourceId => UiStringKey.AskDeletePermanentlyEntry;
      protected override UiStringKey QuestionNoRecycleResourceId => UiStringKey.AskDeletePermanentlyEntryNoRecycle;
      public override UiStringKey StatusMessage => UiStringKey.DeletingEntry;

      protected override void PerformDelete(List<PwGroup> touchedGroups, List<PwGroup> permanentlyDeletedGroups)
      {
      }

      public void RecycleEntry(PwEntry entry, List<PwGroup> touchedGroups) => DoDeleteEntry(entry, touchedGroups);

      public bool RecycleGroup(PwGroup group, List<PwGroup> touchedGroups, List<PwGroup> permanentlyDeletedGroups) =>
          DoDeleteGroup(group, touchedGroups, permanentlyDeletedGroups);
    }

    private static (RestoreTestApp App, Database Db, PwDatabase Pd) CreateTestDb()
    {
      var pd = new PwDatabase();
      var key = new CompositeKey();
      key.AddUserKey(new KcpPassword("restore-test-pass"));
      pd.New(new IOConnectionInfo(), key, "restore-test");
      pd.RecycleBinEnabled = true;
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

      var app = new RestoreTestApp();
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

    private static PwDatabase SaveAndReloadKdbx(PwDatabase pd)
    {
      using var ms = new MemoryStream();
      var writer = new KdbxFile(pd);
      writer.Save(ms, null, KdbxFormat.Default, null);
      byte[] bytes = ms.ToArray();
      Assert.NotEmpty(bytes);

      var reloaded = new PwDatabase { MasterKey = pd.MasterKey };
      using var readMs = new MemoryStream(bytes);
      var reader = new KdbxFile(reloaded);
      reader.Load(readMs, KdbxFormat.Default, null);
      return reloaded;
    }

    [Fact]
    public void DeleteRunnable_RecyclingEntryAndGroup_RecordsPreviousParentGroupAndRoundTripsKdbx41()
    {
      var (app, db, pd) = CreateTestDb();
      PwGroup work = AddGroup(db, pd.RootGroup, "Work");
      PwGroup subFolder = AddGroup(db, work, "Old Project");
      PwEntry entry = AddEntry(db, work, "Build Server");

      var recycler = new TestRecycleDeleteRunnable(db, app);
      var touched = new List<PwGroup>();
      var permDeleted = new List<PwGroup>();

      recycler.RecycleEntry(entry, touched);
      recycler.RecycleGroup(subFolder, touched, permDeleted);

      PwGroup bin = pd.RootGroup.FindGroup(pd.RecycleBinUuid, true);
      Assert.NotNull(bin);
      Assert.Same(bin, entry.ParentGroup);
      Assert.Equal(work.Uuid, entry.PreviousParentGroup);
      Assert.Same(bin, subFolder.ParentGroup);
      Assert.Equal(work.Uuid, subFolder.PreviousParentGroup);

      // Save and reload via KdbxFile: minimum version bumps to KDBX 4.1 so PreviousParentGroup survives.
      PwDatabase reloaded = SaveAndReloadKdbx(pd);
      PwEntry reloadedEntry = reloaded.RootGroup.FindEntry(entry.Uuid, true);
      PwGroup reloadedSubFolder = reloaded.RootGroup.FindGroup(subFolder.Uuid, true);

      Assert.NotNull(reloadedEntry);
      Assert.Equal(reloaded.RecycleBinUuid, reloadedEntry.ParentGroup.Uuid);
      Assert.Equal(work.Uuid, reloadedEntry.PreviousParentGroup);

      Assert.NotNull(reloadedSubFolder);
      Assert.Equal(reloaded.RecycleBinUuid, reloadedSubFolder.ParentGroup.Uuid);
      Assert.Equal(work.Uuid, reloadedSubFolder.PreviousParentGroup);
    }

    [Fact]
    public void MoveElements_OneTapRestoreToOriginalFolders_ClearsPreviousParentGroupAndPropagatesMerge()
    {
      var (app, db, pd) = CreateTestDb();
      PwGroup work = AddGroup(db, pd.RootGroup, "Work");
      PwGroup finance = AddGroup(db, pd.RootGroup, "Finance");
      PwEntry workEntry = AddEntry(db, work, "GitLab");
      PwEntry bankEntry = AddEntry(db, finance, "Bank");

      var recycler = new TestRecycleDeleteRunnable(db, app);
      var touched = new List<PwGroup>();
      recycler.RecycleEntry(workEntry, touched);
      recycler.RecycleEntry(bankEntry, touched);

      Assert.Equal(work.Uuid, workEntry.PreviousParentGroup);
      Assert.Equal(finance.Uuid, bankEntry.PreviousParentGroup);

      // Simulate an earlier recycle timestamp (>1s before restore) so KDBX whole-second
      // LocationChanged comparison is deterministic even when test steps run within 1s.
      DateTime earlierUtc = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow.AddSeconds(-10));
      workEntry.LocationChanged = earlierUtc;
      bankEntry.LocationChanged = earlierUtc;

      PwDatabase remoteBeforeRestore = SaveAndReloadKdbx(pd);

      bool? restoreSuccess = null;
      var restoreOp = new MoveElements(
          new List<KeyValuePair<IStructureItem, PwGroup>>
          {
            new KeyValuePair<IStructureItem, PwGroup>(workEntry, work),
            new KeyValuePair<IStructureItem, PwGroup>(bankEntry, finance)
          },
          app,
          new ActionOnOperationFinished(app, (ok, msg, ctx) => restoreSuccess = ok),
          clearPreviousParentGroup: true)
      {
        RequireNonRecycledTargets = true
      };

      DateTime beforeUtc = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);
      restoreOp.RunInBackgroundSave(app);
      DateTime afterUtc = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);

      Assert.True(restoreSuccess);
      Assert.Same(work, workEntry.ParentGroup);
      Assert.Same(finance, bankEntry.ParentGroup);
      Assert.Equal(PwUuid.Zero, workEntry.PreviousParentGroup);
      Assert.Equal(PwUuid.Zero, bankEntry.PreviousParentGroup);
      Assert.Equal(DateTimeKind.Utc, workEntry.LocationChanged.Kind);
      Assert.InRange(workEntry.LocationChanged, beforeUtc, afterUtc);

      // Propagates cleanly to remote copy via MergeIn.
      Assert.False(DatabaseComparison.ContainsAllChanges(remoteBeforeRestore, pd));
      remoteBeforeRestore.MergeIn(SaveAndReloadKdbx(pd), PwMergeMethod.Synchronize, null);
      Assert.Equal(work.Uuid, remoteBeforeRestore.RootGroup.FindEntry(workEntry.Uuid, true).ParentGroup.Uuid);
      Assert.Equal(finance.Uuid, remoteBeforeRestore.RootGroup.FindEntry(bankEntry.Uuid, true).ParentGroup.Uuid);
    }

    [Fact]
    public void MoveElements_RestoreWithRequireNonRecycledTargets_AbortsCleanlyWhenTargetWasRecycled()
    {
      var (app, db, pd) = CreateTestDb();
      PwGroup originalFolder = AddGroup(db, pd.RootGroup, "Deleted Project");
      PwEntry entry = AddEntry(db, originalFolder, "API Token");

      var recycler = new TestRecycleDeleteRunnable(db, app);
      var touched = new List<PwGroup>();
      var permDeleted = new List<PwGroup>();
      recycler.RecycleEntry(entry, touched);
      // Now the original folder itself is recycled too!
      recycler.RecycleGroup(originalFolder, touched, permDeleted);

      PwGroup bin = pd.RootGroup.FindGroup(pd.RecycleBinUuid, true);
      Assert.NotNull(bin);
      Assert.Same(bin, entry.ParentGroup);
      Assert.Same(bin, originalFolder.ParentGroup);

      bool? restoreSuccess = null;
      var restoreOp = new MoveElements(
          new List<KeyValuePair<IStructureItem, PwGroup>>
          {
            new KeyValuePair<IStructureItem, PwGroup>(entry, originalFolder)
          },
          app,
          new ActionOnOperationFinished(app, (ok, msg, ctx) => restoreSuccess = ok),
          clearPreviousParentGroup: true)
      {
        RequireNonRecycledTargets = true
      };

      restoreOp.RunInBackgroundSave(app);

      Assert.False(restoreSuccess);
      Assert.Same(bin, entry.ParentGroup);
      Assert.Equal(originalFolder.Uuid, entry.PreviousParentGroup);
      Assert.Empty(app.BackgroundSaves);
    }

    [Fact]
    public void MoveElements_MultiGroupSwapCycle_IsRejectedAtomicallyWithoutMutation()
    {
      var (app, db, pd) = CreateTestDb();
      PwGroup groupA = AddGroup(db, pd.RootGroup, "Group A");
      PwGroup groupB = AddGroup(db, pd.RootGroup, "Group B");

      bool? moveSuccess = null;
      var cycleOp = new MoveElements(
          new List<KeyValuePair<IStructureItem, PwGroup>>
          {
            new KeyValuePair<IStructureItem, PwGroup>(groupA, groupB),
            new KeyValuePair<IStructureItem, PwGroup>(groupB, groupA)
          },
          app,
          new ActionOnOperationFinished(app, (ok, msg, ctx) => moveSuccess = ok));

      cycleOp.RunInBackgroundSave(app);

      Assert.False(moveSuccess);
      Assert.Same(pd.RootGroup, groupA.ParentGroup);
      Assert.Same(pd.RootGroup, groupB.ParentGroup);
      Assert.Empty(app.BackgroundSaves);
    }
  }
}
