using System;
using System.Collections.Generic;
using System.IO;
using keepass2android;
using KeePassLib;
using KeePassLib.KeepasswmCore;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;
using Xunit;

namespace KeePassLibTests
{
  /// <summary>
  /// Regression tests for issue #52: DeleteRunnable must record UTC whole-second deletion
  /// tombstones, and PwDatabase.MergeIn (Synchronize) must normalize deletion timestamp
  /// comparisons to UTC whole seconds regardless of DateTimeKind (Local/Unspecified/Utc)
  /// or sub-second fractional ticks.
  /// </summary>
  [Collection("LocalTimeZone")]
  public class DeletionTombstoneUtcTests
  {
    private static readonly PwUuid FixedRootUuid = new PwUuid(Convert.FromHexString("11111111111111111111111111111111"));
    private static readonly DateTime FixedRootTime = DateTimeOffset.FromUnixTimeSeconds(1700000000L).UtcDateTime;

    private sealed class FakeKp2aApp : IKp2aApp
    {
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

      public List<Database> OpenDatabaseList { get; } = new List<Database>();
      public IEnumerable<Database> OpenDatabases => OpenDatabaseList;
      public HashSet<PwGroup> DirtyGroups { get; } = new HashSet<PwGroup>();
      public void ScheduleBackgroundSave(Database db, bool showIoc) { }
      public void Lock(bool allowQuickUnlock, bool lockWasTriggeredByTimeout) { }
      public bool SyncInBackgroundPreference => false;
      public Database TryFindDatabaseForElement(KeePassLib.Interfaces.IStructureItem element) => null;
      public Database FindDatabaseForElement(KeePassLib.Interfaces.IStructureItem element) => null;
      public System.Threading.ReaderWriterLockSlim DatabasesBackgroundModificationLock { get; } =
          new System.Threading.ReaderWriterLockSlim(System.Threading.LockRecursionPolicy.SupportsRecursion);
      public object LiveDatabaseEditLock { get; } = new object();
    }

    private sealed class TestDeleteRunnable : DeleteRunnable
    {
      private readonly bool _canRecycle;

      public TestDeleteRunnable(Database db, IKp2aApp app, bool canRecycle = false)
          : base(null, app)
      {
        _canRecycle = canRecycle;
        SetMembers(db);
        DeletePermanently = !canRecycle;
      }

      public override bool CanRecycle => _canRecycle;
      protected override UiStringKey QuestionRecycleResourceId => UiStringKey.AskDeletePermanentlyEntry;
      protected override UiStringKey QuestionNoRecycleResourceId => UiStringKey.AskDeletePermanentlyEntryNoRecycle;
      public override UiStringKey StatusMessage => UiStringKey.DeletingEntry;

      protected override void PerformDelete(List<PwGroup> touchedGroups, List<PwGroup> permanentlyDeletedGroups)
      {
      }

      public void DeleteEntryNow(PwEntry entry, List<PwGroup> touchedGroups)
      {
        DoDeleteEntry(entry, touchedGroups);
      }

      public bool DeleteGroupNow(PwGroup group, List<PwGroup> touchedGroups, List<PwGroup> permanentlyDeletedGroups)
      {
        return DoDeleteGroup(group, touchedGroups, permanentlyDeletedGroups);
      }
    }

    private static void RunWithTimeZone(string tzId, Action action)
    {
      string prevTz = Environment.GetEnvironmentVariable("TZ");
      try
      {
        Environment.SetEnvironmentVariable("TZ", tzId);
        TimeZoneInfo.ClearCachedData();
        action();
      }
      finally
      {
        Environment.SetEnvironmentVariable("TZ", prevTz);
        TimeZoneInfo.ClearCachedData();
      }
    }

    private static PwDatabase CreateDb()
    {
      var db = new PwDatabase();
      var key = new CompositeKey();
      key.AddUserKey(new KcpPassword("test-pass"));
      db.New(new IOConnectionInfo(), key, "tombstone-utc-test");
      db.RootGroup.Uuid = FixedRootUuid;
      db.RootGroup.Name = "Root";
      db.RootGroup.CreationTime = FixedRootTime;
      db.RootGroup.LastModificationTime = FixedRootTime;
      db.RootGroup.LastAccessTime = FixedRootTime;
      db.RootGroup.LocationChanged = FixedRootTime;
      db.HistoryMaxItems = 10;
      db.HistoryMaxSize = -1;
      return db;
    }

    private static PwDatabase CloneDb(PwDatabase source)
    {
      var copy = new PwDatabase();
      copy.New(new IOConnectionInfo(), source.MasterKey, "tombstone-utc-test");
      copy.RootGroup = source.RootGroup.CloneDeep();
      copy.HistoryMaxItems = source.HistoryMaxItems;
      copy.HistoryMaxSize = source.HistoryMaxSize;
      copy.RecycleBinEnabled = source.RecycleBinEnabled;
      copy.RecycleBinUuid = source.RecycleBinUuid;
      copy.RecycleBinChanged = source.RecycleBinChanged;
      copy.DeletedObjects.Clear();
      foreach (PwDeletedObject del in source.DeletedObjects)
        copy.DeletedObjects.Add(del.CloneDeep());
      copy.CustomIcons.Clear();
      foreach (PwCustomIcon ci in source.CustomIcons)
        copy.CustomIcons.Add(ci.Clone());
      return copy;
    }

    private static PwEntry CreateEntry(PwUuid uuid, string title, DateTime lastMod)
    {
      var pe = new PwEntry(false, false)
      {
        Uuid = uuid,
        CreationTime = FixedRootTime,
        LastModificationTime = lastMod,
        LastAccessTime = lastMod,
        LocationChanged = FixedRootTime,
      };
      pe.Strings.Set(PwDefs.TitleField, new ProtectedString(false, title));
      pe.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "pw-" + title));
      return pe;
    }

    [Theory]
    [InlineData("Etc/GMT-5")] // UTC+05:00
    [InlineData("Etc/GMT+5")] // UTC-05:00
    public void DeleteRunnable_PermanentEntryDelete_RecordsUtcWholeSecondTombstone(string tzId)
    {
      RunWithTimeZone(tzId, () =>
      {
        Assert.NotEqual(TimeSpan.Zero, TimeZoneInfo.Local.BaseUtcOffset);

        PwDatabase pd = CreateDb();
        PwEntry entry = CreateEntry(new PwUuid(true), "Bank", FixedRootTime);
        pd.RootGroup.AddEntry(entry, true);

        var db = new Database
        {
          KpDatabase = pd,
          Root = pd.RootGroup,
          Ioc = pd.IOConnectionInfo,
        };
        db.EntriesById[entry.Uuid] = entry;
        db.Elements.Add(entry);

        var deleter = new TestDeleteRunnable(db, new FakeKp2aApp());
        var touched = new List<PwGroup>();

        DateTime beforeUtcSec = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);
        deleter.DeleteEntryNow(entry, touched);
        DateTime afterUtcSec = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);

        Assert.Null(pd.RootGroup.FindEntry(entry.Uuid, true));
        Assert.Equal(1u, pd.DeletedObjects.UCount);

        PwDeletedObject pdo = pd.DeletedObjects.GetAt(0);
        Assert.Equal(entry.Uuid, pdo.Uuid);
        Assert.Equal(DateTimeKind.Utc, pdo.DeletionTime.Kind);
        Assert.Equal(0L, pdo.DeletionTime.Ticks % TimeSpan.TicksPerSecond);
        Assert.InRange(pdo.DeletionTime, beforeUtcSec, afterUtcSec);

        // Saving and reloading KDBX4 must succeed without Debug.Assert(value.Kind == DateTimeKind.Utc) failures
        // and preserve the exact whole-second UTC deletion timestamp.
        using var ms = new MemoryStream();
        var kdbx = new KdbxFile(pd);
        kdbx.Save(ms, null, KdbxFormat.Default, null);
        byte[] saved = ms.ToArray();
        Assert.NotEmpty(saved);

        var reloaded = new PwDatabase { MasterKey = pd.MasterKey };
        using var readMs = new MemoryStream(saved);
        var kdbxRead = new KdbxFile(reloaded);
        kdbxRead.Load(readMs, KdbxFormat.Default, null);
        Assert.Equal(1u, reloaded.DeletedObjects.UCount);
        Assert.Equal(pdo.DeletionTime, reloaded.DeletedObjects.GetAt(0).DeletionTime);
        Assert.Equal(DateTimeKind.Utc, reloaded.DeletedObjects.GetAt(0).DeletionTime.Kind);
      });
    }

    [Theory]
    [InlineData("Etc/GMT-5")] // UTC+05:00
    [InlineData("Etc/GMT+5")] // UTC-05:00
    public void DeleteRunnable_PermanentGroupDelete_RecordsUtcWholeSecondTombstoneAndTemplatesTime(string tzId)
    {
      RunWithTimeZone(tzId, () =>
      {
        Assert.NotEqual(TimeSpan.Zero, TimeZoneInfo.Local.BaseUtcOffset);

        PwDatabase pd = CreateDb();
        var templatesGroup = new PwGroup(true, true, "Templates", PwIcon.Folder)
        {
          CreationTime = FixedRootTime,
          LastModificationTime = FixedRootTime,
          LastAccessTime = FixedRootTime,
          LocationChanged = FixedRootTime,
        };
        PwEntry childEntry = CreateEntry(new PwUuid(true), "Child", FixedRootTime);
        templatesGroup.AddEntry(childEntry, true);
        pd.RootGroup.AddGroup(templatesGroup, true);
        pd.EntryTemplatesGroup = templatesGroup.Uuid;

        var db = new Database
        {
          KpDatabase = pd,
          Root = pd.RootGroup,
          Ioc = pd.IOConnectionInfo,
        };
        var deleter = new TestDeleteRunnable(db, new FakeKp2aApp());
        var touched = new List<PwGroup>();
        var deletedGroups = new List<PwGroup>();

        DateTime beforeUtcSec = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);
        bool deleted = deleter.DeleteGroupNow(templatesGroup, touched, deletedGroups);
        DateTime afterUtcSec = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);

        Assert.True(deleted);
        Assert.Equal(PwUuid.Zero, pd.EntryTemplatesGroup);
        Assert.Equal(DateTimeKind.Utc, pd.EntryTemplatesGroupChanged.Kind);
        Assert.Equal(0L, pd.EntryTemplatesGroupChanged.Ticks % TimeSpan.TicksPerSecond);
        Assert.InRange(pd.EntryTemplatesGroupChanged, beforeUtcSec, afterUtcSec);

        PwDeletedObject groupTombstone = null;
        PwDeletedObject childTombstone = null;
        foreach (PwDeletedObject pdo in pd.DeletedObjects)
        {
          if (pdo.Uuid.Equals(templatesGroup.Uuid)) groupTombstone = pdo;
          if (pdo.Uuid.Equals(childEntry.Uuid)) childTombstone = pdo;
        }

        Assert.NotNull(groupTombstone);
        Assert.Equal(DateTimeKind.Utc, groupTombstone.DeletionTime.Kind);
        Assert.Equal(0L, groupTombstone.DeletionTime.Ticks % TimeSpan.TicksPerSecond);
        Assert.InRange(groupTombstone.DeletionTime, beforeUtcSec, afterUtcSec);

        Assert.NotNull(childTombstone);
        Assert.Equal(DateTimeKind.Utc, childTombstone.DeletionTime.Kind);
      });
    }

    [Theory]
    [InlineData("Etc/GMT-5")] // UTC+05:00: local ticks are +5h ahead of UTC
    [InlineData("Etc/GMT+5")] // UTC-05:00: local ticks are -5h behind UTC
    public void Synchronize_LocalKindTombstone_InNonZeroOffset_MatchesUtcInstantAndShadowCheck(string tzId)
    {
      RunWithTimeZone(tzId, () =>
      {
        Assert.NotEqual(TimeSpan.Zero, TimeZoneInfo.Local.BaseUtcOffset);

        const long BaseSec = 1766700000L;
        // Delta of 60 seconds is much smaller than the 5-hour UTC offset, so comparing raw ticks
        // without timezone conversion produces the WRONG outcome for at least one offset direction.
        DateTime tEditEarlierUtc = DateTimeOffset.FromUnixTimeSeconds(BaseSec).UtcDateTime;
        DateTime tDelLaterUtc = DateTimeOffset.FromUnixTimeSeconds(BaseSec + 60).UtcDateTime;
        DateTime tEditSameUtc = DateTimeOffset.FromUnixTimeSeconds(BaseSec + 60).UtcDateTime;
        DateTime tEditLaterUtc = DateTimeOffset.FromUnixTimeSeconds(BaseSec + 120).UtcDateTime;

        PwUuid idDeleteWins = new PwUuid(Convert.FromHexString("20000000000000000000000000000001"));
        PwUuid idSameSecEditWins = new PwUuid(Convert.FromHexString("20000000000000000000000000000002"));
        PwUuid idNewerEditWins = new PwUuid(Convert.FromHexString("20000000000000000000000000000003"));

        PwDatabase localDb = CreateDb();
        PwDatabase remoteDb = CreateDb();

        // Local has pre-existing DateTimeKind.Local tombstones (with sub-second ticks).
        DateTime localDelWithSubSec = tDelLaterUtc.AddMilliseconds(750).ToLocalTime();
        Assert.Equal(DateTimeKind.Local, localDelWithSubSec.Kind);

        localDb.DeletedObjects.Add(new PwDeletedObject(idDeleteWins, localDelWithSubSec));
        localDb.DeletedObjects.Add(new PwDeletedObject(idSameSecEditWins, localDelWithSubSec));
        localDb.DeletedObjects.Add(new PwDeletedObject(idNewerEditWins, localDelWithSubSec));

        // Remote has concurrent UTC edits within +/- 60s of the deletion instant.
        remoteDb.RootGroup.AddEntry(CreateEntry(idDeleteWins, "OlderEdit", tEditEarlierUtc), true);
        remoteDb.RootGroup.AddEntry(CreateEntry(idSameSecEditWins, "SameSecEdit", tEditSameUtc), true);
        remoteDb.RootGroup.AddEntry(CreateEntry(idNewerEditWins, "NewerEdit", tEditLaterUtc), true);

        PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localDb, remoteDb);
        Assert.True(pre.Valid);

        PwDatabase postLocal = CloneDb(localDb);
        PwDatabase postRemote = CloneDb(remoteDb);
        PwDatabase remoteInputForLocal = CloneDb(remoteDb);
        PwDatabase localInputForRemote = CloneDb(localDb);

        postLocal.MergeIn(remoteInputForLocal, PwMergeMethod.Synchronize, null);
        postRemote.MergeIn(localInputForRemote, PwMergeMethod.Synchronize, null);

        // Both merge directions must converge identically:
        // - idDeleteWins: edit(Base) < del(Base+60) -> deleted, tombstone kept as UTC whole second
        // - idSameSecEditWins: edit(Base+60) == del(Base+60) -> edit survives, tombstone dropped
        // - idNewerEditWins: edit(Base+120) > del(Base+60) -> edit survives, tombstone dropped
        foreach (PwDatabase merged in new[] { postLocal, postRemote })
        {
          Assert.Null(merged.RootGroup.FindEntry(idDeleteWins, true));
          Assert.NotNull(merged.RootGroup.FindEntry(idSameSecEditWins, true));
          Assert.NotNull(merged.RootGroup.FindEntry(idNewerEditWins, true));

          Assert.Equal(1u, merged.DeletedObjects.UCount);
          PwDeletedObject kept = merged.DeletedObjects.GetAt(0);
          Assert.Equal(idDeleteWins, kept.Uuid);
          Assert.Equal(DateTimeKind.Utc, kept.DeletionTime.Kind);
          Assert.Equal(tDelLaterUtc, kept.DeletionTime);
        }

        // Source database passed to MergeIn must not have its tombstones mutated.
        Assert.Equal(DateTimeKind.Local, localInputForRemote.DeletedObjects.GetAt(0).DeletionTime.Kind);

        // Rust keepasswm_core shadow check must report 0 differences.
        ShadowComparisonResult shadow = MergeShadowCheck.RunShadowCheck(pre, postLocal, postRemote);
        Assert.True(shadow.Matched, $"TZ={tzId} mismatch: {string.Join(", ", shadow.CategoryCounts.Keys)}");
      });
    }

    [Fact]
    public void Synchronize_SubSecondDeletionVsWholeSecondEdit_SameSecondKeepsEditAndNextSecondDeletes()
    {
      const long BaseSec = 1766701000L;
      DateTime tWholeUtc = DateTimeOffset.FromUnixTimeSeconds(BaseSec).UtcDateTime;
      DateTime tSameSec999MsUtc = tWholeUtc.AddMilliseconds(999);
      DateTime tNextSecUtc = DateTimeOffset.FromUnixTimeSeconds(BaseSec + 1).UtcDateTime;

      PwUuid idSameSec = new PwUuid(Convert.FromHexString("30000000000000000000000000000001"));
      PwUuid idNextSecDel = new PwUuid(Convert.FromHexString("30000000000000000000000000000002"));

      PwDatabase localDb = CreateDb();
      PwDatabase remoteDb = CreateDb();

      // Exact same UTC second (edit at T.000Z vs deletion at T.999Z) -> edit_time >= deletion_time -> survives.
      localDb.RootGroup.AddEntry(CreateEntry(idSameSec, "SameSec", tWholeUtc), true);
      remoteDb.DeletedObjects.Add(new PwDeletedObject(idSameSec, tSameSec999MsUtc));

      // Edit at T.999Z vs deletion at (T+1).000Z -> edit_time < deletion_time -> stays deleted.
      localDb.RootGroup.AddEntry(CreateEntry(idNextSecDel, "EarlierSec", tSameSec999MsUtc), true);
      remoteDb.DeletedObjects.Add(new PwDeletedObject(idNextSecDel, tNextSecUtc));

      PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localDb, remoteDb);
      Assert.True(pre.Valid);

      PwDatabase postLocal = CloneDb(localDb);
      PwDatabase postRemote = CloneDb(remoteDb);
      postLocal.MergeIn(CloneDb(remoteDb), PwMergeMethod.Synchronize, null);
      postRemote.MergeIn(CloneDb(localDb), PwMergeMethod.Synchronize, null);

      foreach (PwDatabase merged in new[] { postLocal, postRemote })
      {
        Assert.NotNull(merged.RootGroup.FindEntry(idSameSec, true));
        Assert.Null(merged.RootGroup.FindEntry(idNextSecDel, true));
        Assert.Equal(1u, merged.DeletedObjects.UCount);
        Assert.Equal(idNextSecDel, merged.DeletedObjects.GetAt(0).Uuid);
        Assert.Equal(tNextSecUtc, merged.DeletedObjects.GetAt(0).DeletionTime);
      }

      ShadowComparisonResult shadow = MergeShadowCheck.RunShadowCheck(pre, postLocal, postRemote);
      Assert.True(shadow.Matched, $"Sub-second boundary mismatch: {string.Join(", ", shadow.CategoryCounts.Keys)}");
    }

    [Theory]
    [InlineData("Etc/GMT-5")] // UTC+05:00
    [InlineData("Etc/GMT+5")] // UTC-05:00
    public void Synchronize_TwoSidedTombstones_LocalVsUtc_KeepsMaxUtcInstantSymmetrically(string tzId)
    {
      RunWithTimeZone(tzId, () =>
      {
        Assert.NotEqual(TimeSpan.Zero, TimeZoneInfo.Local.BaseUtcOffset);

        const long BaseSec = 1766702000L;
        DateTime olderUtc = DateTimeOffset.FromUnixTimeSeconds(BaseSec).UtcDateTime;
        DateTime newerUtc = DateTimeOffset.FromUnixTimeSeconds(BaseSec + 90).UtcDateTime;

        PwUuid idLocalOlder = new PwUuid(Convert.FromHexString("40000000000000000000000000000001"));
        PwUuid idLocalNewer = new PwUuid(Convert.FromHexString("40000000000000000000000000000002"));

        PwDatabase localDb = CreateDb();
        PwDatabase remoteDb = CreateDb();

        // idLocalOlder: local has Local-kind olderUtc (+600ms), remote has Utc newerUtc -> newerUtc must win.
        localDb.DeletedObjects.Add(new PwDeletedObject(idLocalOlder, olderUtc.AddMilliseconds(600).ToLocalTime()));
        remoteDb.DeletedObjects.Add(new PwDeletedObject(idLocalOlder, newerUtc));

        // idLocalNewer: local has Local-kind newerUtc (+400ms), remote has Utc olderUtc -> newerUtc must win.
        localDb.DeletedObjects.Add(new PwDeletedObject(idLocalNewer, newerUtc.AddMilliseconds(400).ToLocalTime()));
        remoteDb.DeletedObjects.Add(new PwDeletedObject(idLocalNewer, olderUtc));

        PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localDb, remoteDb);
        Assert.True(pre.Valid);

        PwDatabase postLocal = CloneDb(localDb);
        PwDatabase postRemote = CloneDb(remoteDb);
        postLocal.MergeIn(CloneDb(remoteDb), PwMergeMethod.Synchronize, null);
        postRemote.MergeIn(CloneDb(localDb), PwMergeMethod.Synchronize, null);

        foreach (PwDatabase merged in new[] { postLocal, postRemote })
        {
          Assert.Equal(2u, merged.DeletedObjects.UCount);
          foreach (PwDeletedObject pdo in merged.DeletedObjects)
          {
            Assert.Equal(DateTimeKind.Utc, pdo.DeletionTime.Kind);
            Assert.Equal(newerUtc, pdo.DeletionTime);
          }
        }

        ShadowComparisonResult shadow = MergeShadowCheck.RunShadowCheck(pre, postLocal, postRemote);
        Assert.True(shadow.Matched, $"Two-sided tombstone TZ={tzId} mismatch: {string.Join(", ", shadow.CategoryCounts.Keys)}");
      });
    }

    [Theory]
    [InlineData("Etc/GMT-5")] // UTC+05:00
    [InlineData("Etc/GMT+5")] // UTC-05:00
    public void Synchronize_GroupAndCustomIcon_LocalAndSubSecondTombstones_NormalizeToUtcSeconds(string tzId)
    {
      RunWithTimeZone(tzId, () =>
      {
        Assert.NotEqual(TimeSpan.Zero, TimeZoneInfo.Local.BaseUtcOffset);

        const long BaseSec = 1766703000L;
        DateTime tOldUtc = DateTimeOffset.FromUnixTimeSeconds(BaseSec).UtcDateTime;
        DateTime tDelUtc = DateTimeOffset.FromUnixTimeSeconds(BaseSec + 60).UtcDateTime;
        DateTime tNewUtc = DateTimeOffset.FromUnixTimeSeconds(BaseSec + 120).UtcDateTime;

        PwUuid groupDelId = new PwUuid(Convert.FromHexString("50000000000000000000000000000001"));
        PwUuid groupKeepId = new PwUuid(Convert.FromHexString("50000000000000000000000000000002"));
        PwUuid iconDelId = new PwUuid(Convert.FromHexString("50000000000000000000000000000003"));
        PwUuid iconKeepId = new PwUuid(Convert.FromHexString("50000000000000000000000000000004"));

        PwDatabase localDb = CreateDb();
        PwDatabase remoteDb = CreateDb();

        DateTime localDel = tDelUtc.AddMilliseconds(800).ToLocalTime();
        localDb.DeletedObjects.Add(new PwDeletedObject(groupDelId, localDel));
        localDb.DeletedObjects.Add(new PwDeletedObject(groupKeepId, localDel));
        localDb.DeletedObjects.Add(new PwDeletedObject(iconDelId, localDel));
        localDb.DeletedObjects.Add(new PwDeletedObject(iconKeepId, localDel));

        remoteDb.RootGroup.AddGroup(new PwGroup(false, false)
        {
          Uuid = groupDelId,
          Name = "OldGroup",
          CreationTime = FixedRootTime,
          LastModificationTime = tOldUtc,
          LastAccessTime = tOldUtc,
          LocationChanged = FixedRootTime,
        }, true);

        remoteDb.RootGroup.AddGroup(new PwGroup(false, false)
        {
          Uuid = groupKeepId,
          Name = "SameSecGroup",
          CreationTime = FixedRootTime,
          LastModificationTime = tDelUtc, // Same whole UTC second -> group survives
          LastAccessTime = tDelUtc,
          LocationChanged = FixedRootTime,
        }, true);

        remoteDb.CustomIcons.Add(new PwCustomIcon(iconDelId, new byte[] { 1, 2, 3 })
        {
          LastModificationTime = tOldUtc,
        });
        remoteDb.CustomIcons.Add(new PwCustomIcon(iconKeepId, new byte[] { 4, 5, 6 })
        {
          LastModificationTime = tNewUtc,
        });

        PwDatabase postLocal = CloneDb(localDb);
        PwDatabase postRemote = CloneDb(remoteDb);
        postLocal.MergeIn(CloneDb(remoteDb), PwMergeMethod.Synchronize, null);
        postRemote.MergeIn(CloneDb(localDb), PwMergeMethod.Synchronize, null);

        foreach (PwDatabase merged in new[] { postLocal, postRemote })
        {
          Assert.Null(merged.RootGroup.FindGroup(groupDelId, true));
          Assert.NotNull(merged.RootGroup.FindGroup(groupKeepId, true));

          Assert.DoesNotContain(merged.CustomIcons, ci => ci.Uuid.Equals(iconDelId));
          Assert.Contains(merged.CustomIcons, ci => ci.Uuid.Equals(iconKeepId));
        }
      });
    }

    [Theory]
    [InlineData("Etc/GMT-5")] // UTC+05:00
    [InlineData("Etc/GMT+5")] // UTC-05:00
    public void EndToEnd_DeleteRunnableThenSynchronize_MatchesConcurrentUtcEditsWithZeroShadowDiffs(string tzId)
    {
      RunWithTimeZone(tzId, () =>
      {
        Assert.NotEqual(TimeSpan.Zero, TimeZoneInfo.Local.BaseUtcOffset);

        PwUuid idStaleRemote = new PwUuid(Convert.FromHexString("60000000000000000000000000000001"));
        PwUuid idFreshRemote = new PwUuid(Convert.FromHexString("60000000000000000000000000000002"));

        PwDatabase localDb = CreateDb();
        PwEntry eStale = CreateEntry(idStaleRemote, "Stale", FixedRootTime);
        PwEntry eFresh = CreateEntry(idFreshRemote, "Fresh", FixedRootTime);
        localDb.RootGroup.AddEntry(eStale, true);
        localDb.RootGroup.AddEntry(eFresh, true);

        var dbWrapper = new Database
        {
          KpDatabase = localDb,
          Root = localDb.RootGroup,
          Ioc = localDb.IOConnectionInfo,
        };
        var deleter = new TestDeleteRunnable(dbWrapper, new FakeKp2aApp());
        var touched = new List<PwGroup>();
        deleter.DeleteEntryNow(eStale, touched);
        deleter.DeleteEntryNow(eFresh, touched);

        DateTime delSec = localDb.DeletedObjects.GetAt(0).DeletionTime;
        Assert.Equal(DateTimeKind.Utc, delSec.Kind);

        PwDatabase remoteDb = CreateDb();
        // Both remote edits are within +/- 60 seconds of deletion (well inside the 5-hour UTC offset).
        remoteDb.RootGroup.AddEntry(CreateEntry(idStaleRemote, "StaleEditedBeforeDel", delSec.AddSeconds(-60)), true);
        remoteDb.RootGroup.AddEntry(CreateEntry(idFreshRemote, "FreshEditedAfterDel", delSec.AddSeconds(60)), true);

        PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localDb, remoteDb);
        Assert.True(pre.Valid);

        PwDatabase postLocal = CloneDb(localDb);
        PwDatabase postRemote = CloneDb(remoteDb);
        postLocal.MergeIn(CloneDb(remoteDb), PwMergeMethod.Synchronize, null);
        postRemote.MergeIn(CloneDb(localDb), PwMergeMethod.Synchronize, null);

        foreach (PwDatabase merged in new[] { postLocal, postRemote })
        {
          Assert.Null(merged.RootGroup.FindEntry(idStaleRemote, true));
          Assert.NotNull(merged.RootGroup.FindEntry(idFreshRemote, true));
        }

        ShadowComparisonResult shadow = MergeShadowCheck.RunShadowCheck(pre, postLocal, postRemote);
        Assert.True(shadow.Matched, $"End-to-end TZ={tzId} mismatch: {string.Join(", ", shadow.CategoryCounts.Keys)}");
      });
    }

    [Theory]
    [InlineData("Etc/GMT-5")] // UTC+05:00
    [InlineData("Etc/GMT+5")] // UTC-05:00
    public void DeleteRunnable_EnsureRecycleBinExists_UpdatesRecycleBinChangedToUtcSecondsAndSyncs(string tzId)
    {
      RunWithTimeZone(tzId, () =>
      {
        Assert.NotEqual(TimeSpan.Zero, TimeZoneInfo.Local.BaseUtcOffset);

        // 1. Recycling an entry when no Recycle Bin exists yet creates one and stamps RecycleBinChanged (UTC whole seconds).
        PwDatabase pd = CreateDb();
        pd.RecycleBinEnabled = true;
        pd.RecycleBinUuid = PwUuid.Zero;
        pd.RecycleBinChanged = FixedRootTime;
        PwEntry entry = CreateEntry(new PwUuid(true), "RecycledEntry", FixedRootTime);
        pd.RootGroup.AddEntry(entry, true);

        PwDatabase staleRemote = CloneDb(pd);
        staleRemote.RecycleBinEnabled = true;
        staleRemote.RecycleBinUuid = PwUuid.Zero;
        staleRemote.RecycleBinChanged = FixedRootTime;

        var db = new Database
        {
          KpDatabase = pd,
          Root = pd.RootGroup,
          Ioc = pd.IOConnectionInfo,
        };
        db.EntriesById[entry.Uuid] = entry;
        db.Elements.Add(entry);

        var recycler = new TestDeleteRunnable(db, new FakeKp2aApp(), canRecycle: true);
        var touched = new List<PwGroup>();

        DateTime beforeUtcSec = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);
        recycler.DeleteEntryNow(entry, touched);
        DateTime afterUtcSec = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);

        Assert.NotEqual(PwUuid.Zero, pd.RecycleBinUuid);
        PwGroup createdBin = pd.RootGroup.FindGroup(pd.RecycleBinUuid, true);
        Assert.NotNull(createdBin);
        Assert.Same(createdBin, entry.ParentGroup);
        Assert.Equal(DateTimeKind.Utc, entry.LocationChanged.Kind);
        Assert.Equal(0L, entry.LocationChanged.Ticks % TimeSpan.TicksPerSecond);
        Assert.InRange(entry.LocationChanged, beforeUtcSec, afterUtcSec);
        Assert.Equal(DateTimeKind.Utc, pd.RecycleBinChanged.Kind);
        Assert.Equal(0L, pd.RecycleBinChanged.Ticks % TimeSpan.TicksPerSecond);
        Assert.InRange(pd.RecycleBinChanged, beforeUtcSec, afterUtcSec);
        Assert.True(pd.RecycleBinChanged > FixedRootTime);

        // DatabaseComparison must detect the newly created Recycle Bin and MergeInDbProperties must adopt it.
        Assert.False(DatabaseComparison.ContainsAllChanges(staleRemote, pd));
        staleRemote.MergeIn(CloneDb(pd), PwMergeMethod.Synchronize, null);
        Assert.Equal(pd.RecycleBinUuid, staleRemote.RecycleBinUuid);
        Assert.Equal(pd.RecycleBinChanged, staleRemote.RecycleBinChanged);

        // 2. Recycling a group when no Recycle Bin exists yet also stamps RecycleBinChanged (UTC whole seconds).
        PwDatabase pdGroup = CreateDb();
        pdGroup.RecycleBinEnabled = true;
        pdGroup.RecycleBinUuid = PwUuid.Zero;
        pdGroup.RecycleBinChanged = FixedRootTime;
        var grp = new PwGroup(true, true, "RecycledGroup", PwIcon.Folder)
        {
          CreationTime = FixedRootTime,
          LastModificationTime = FixedRootTime,
          LastAccessTime = FixedRootTime,
          LocationChanged = FixedRootTime,
        };
        pdGroup.RootGroup.AddGroup(grp, true);

        var dbGroup = new Database
        {
          KpDatabase = pdGroup,
          Root = pdGroup.RootGroup,
          Ioc = pdGroup.IOConnectionInfo,
        };
        var groupRecycler = new TestDeleteRunnable(dbGroup, new FakeKp2aApp(), canRecycle: true);
        var groupTouched = new List<PwGroup>();
        var permDeleted = new List<PwGroup>();

        DateTime beforeGrpSec = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);
        Assert.True(groupRecycler.DeleteGroupNow(grp, groupTouched, permDeleted));
        DateTime afterGrpSec = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);

        Assert.NotEqual(PwUuid.Zero, pdGroup.RecycleBinUuid);
        Assert.Equal(DateTimeKind.Utc, grp.LocationChanged.Kind);
        Assert.Equal(0L, grp.LocationChanged.Ticks % TimeSpan.TicksPerSecond);
        Assert.InRange(grp.LocationChanged, beforeGrpSec, afterGrpSec);
        Assert.Equal(DateTimeKind.Utc, pdGroup.RecycleBinChanged.Kind);
        Assert.Equal(0L, pdGroup.RecycleBinChanged.Ticks % TimeSpan.TicksPerSecond);
        Assert.InRange(pdGroup.RecycleBinChanged, beforeGrpSec, afterGrpSec);
        Assert.True(pdGroup.RecycleBinChanged > FixedRootTime);
      });
    }

    [Fact]
    public void DeleteRunnable_PermanentDeleteRecycledFolderSubtree_CleansNestedCachesAndWritesUtcTombstones()
    {
      PwDatabase pd = CreateDb();
      var bin = new PwGroup(true, true, "Recycle Bin", PwIcon.TrashBin);
      pd.RootGroup.AddGroup(bin, true);
      pd.RecycleBinEnabled = true;
      pd.RecycleBinUuid = bin.Uuid;

      var outerFolder = new PwGroup(true, true, "Old Work", PwIcon.Folder);
      var nestedFolder = new PwGroup(true, true, "Sub", PwIcon.Folder);
      var outerEntry = CreateEntry(new PwUuid(true), "Outer Entry", FixedRootTime);
      var nestedEntry = CreateEntry(new PwUuid(true), "Nested Entry", FixedRootTime);

      outerFolder.AddEntry(outerEntry, true);
      nestedFolder.AddEntry(nestedEntry, true);
      outerFolder.AddGroup(nestedFolder, true);
      bin.AddGroup(outerFolder, true);
      pd.EntryTemplatesGroup = nestedFolder.Uuid;
      pd.EntryTemplatesGroupChanged = FixedRootTime;

      var db = new Database
      {
        KpDatabase = pd,
        Root = pd.RootGroup,
        Ioc = pd.IOConnectionInfo,
      };
      db.GroupsById[bin.Uuid] = bin;
      db.GroupsById[outerFolder.Uuid] = outerFolder;
      db.GroupsById[nestedFolder.Uuid] = nestedFolder;
      db.EntriesById[outerEntry.Uuid] = outerEntry;
      db.EntriesById[nestedEntry.Uuid] = nestedEntry;
      db.Elements.Add(bin);
      db.Elements.Add(outerFolder);
      db.Elements.Add(nestedFolder);
      db.Elements.Add(outerEntry);
      db.Elements.Add(nestedEntry);

      var deleter = new TestDeleteRunnable(db, new FakeKp2aApp(), canRecycle: false);
      var touched = new List<PwGroup>();
      var permDeleted = new List<PwGroup>();

      DateTime beforeUtcSec = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);
      Assert.True(deleter.DeleteGroupNow(outerFolder, touched, permDeleted));
      DateTime afterUtcSec = PwEntryMergeUtil.TruncateToUtcSeconds(DateTime.UtcNow);

      // Nested entries must be removed immediately from Db.EntriesById and Db.Elements (no UI ghosts!)
      Assert.DoesNotContain(outerEntry.Uuid, db.EntriesById.Keys);
      Assert.DoesNotContain(nestedEntry.Uuid, db.EntriesById.Keys);
      Assert.DoesNotContain(outerEntry, db.Elements);
      Assert.DoesNotContain(nestedEntry, db.Elements);

      // Both outerFolder and nestedFolder must be reported in permanentlyDeletedGroups for cache cleanup
      Assert.Contains(outerFolder, permDeleted);
      Assert.Contains(nestedFolder, permDeleted);
      Assert.Empty(bin.Groups);

      // EntryTemplatesGroup pointed to nestedFolder and must be cleared with UTC whole-second timestamp
      Assert.Equal(PwUuid.Zero, pd.EntryTemplatesGroup);
      Assert.Equal(DateTimeKind.Utc, pd.EntryTemplatesGroupChanged.Kind);
      Assert.Equal(0L, pd.EntryTemplatesGroupChanged.Ticks % TimeSpan.TicksPerSecond);
      Assert.InRange(pd.EntryTemplatesGroupChanged, beforeUtcSec, afterUtcSec);

      // All four deleted items must have UTC whole-second tombstones
      var expectedUuids = new[] { outerFolder.Uuid, nestedFolder.Uuid, outerEntry.Uuid, nestedEntry.Uuid };
      foreach (PwUuid uuid in expectedUuids)
      {
        PwDeletedObject found = null;
        foreach (PwDeletedObject d in pd.DeletedObjects)
        {
          if (d.Uuid.Equals(uuid))
          {
            found = d;
            break;
          }
        }
        Assert.NotNull(found);
        Assert.Equal(DateTimeKind.Utc, found.DeletionTime.Kind);
        Assert.Equal(0L, found.DeletionTime.Ticks % TimeSpan.TicksPerSecond);
        Assert.InRange(found.DeletionTime, beforeUtcSec, afterUtcSec);
      }
    }

    [Theory]
    [InlineData("Etc/GMT-5")] // UTC+05:00
    [InlineData("Etc/GMT+5")] // UTC-05:00
    public void MergeInDbProperties_Synchronize_NormalizesRecycleBinAndTemplatesChangedToUtcSeconds(string tzId)
    {
      RunWithTimeZone(tzId, () =>
      {
        DateTime baseUtc = DateTimeOffset.FromUnixTimeSeconds(1700001000L).UtcDateTime;
        DateTime newerUtc = baseUtc.AddSeconds(10);

        PwDatabase target = CreateDb();
        var binA = new PwGroup(true, true, "BinA", PwIcon.TrashBin);
        var binB = new PwGroup(true, true, "BinB", PwIcon.TrashBin);
        var tmplA = new PwGroup(true, true, "TmplA", PwIcon.Folder);
        var tmplB = new PwGroup(true, true, "TmplB", PwIcon.Folder);
        target.RootGroup.AddGroup(binA, true);
        target.RootGroup.AddGroup(binB, true);
        target.RootGroup.AddGroup(tmplA, true);
        target.RootGroup.AddGroup(tmplB, true);

        target.RecycleBinEnabled = true;
        target.RecycleBinUuid = binA.Uuid;
        target.RecycleBinChanged = baseUtc.AddMilliseconds(900); // sub-second older than newerUtc
        target.EntryTemplatesGroup = tmplA.Uuid;
        target.EntryTemplatesGroupChanged = baseUtc.AddMilliseconds(900);

        PwDatabase source = CloneDb(target);
        source.RecycleBinEnabled = true;
        source.RecycleBinUuid = binB.Uuid;
        // Local-kind timestamp representing newerUtc (e.g. from legacy writer)
        source.RecycleBinChanged = TimeZoneInfo.ConvertTimeFromUtc(newerUtc, TimeZoneInfo.Local);
        source.EntryTemplatesGroup = tmplB.Uuid;
        source.EntryTemplatesGroupChanged = TimeZoneInfo.ConvertTimeFromUtc(newerUtc, TimeZoneInfo.Local);

        target.MergeIn(source, PwMergeMethod.Synchronize, null);

        Assert.Equal(binB.Uuid, target.RecycleBinUuid);
        Assert.Equal(DateTimeKind.Utc, target.RecycleBinChanged.Kind);
        Assert.Equal(newerUtc, target.RecycleBinChanged);
        Assert.Equal(tmplB.Uuid, target.EntryTemplatesGroup);
        Assert.Equal(DateTimeKind.Utc, target.EntryTemplatesGroupChanged.Kind);
        Assert.Equal(newerUtc, target.EntryTemplatesGroupChanged);
      });
    }

    private sealed class RecordingDeleteRunnable : DeleteRunnable
    {
      private readonly PwEntry _entry;
      public bool PerformDeleteCalled { get; private set; }

      public RecordingDeleteRunnable(Database db, PwEntry entry, IKp2aApp app, OnOperationFinishedHandler handler)
          : base(handler, app)
      {
        _entry = entry;
        SetMembers(db);
        DeletePermanently = true;
      }

      public override bool CanRecycle => false;
      protected override UiStringKey QuestionRecycleResourceId => UiStringKey.AskDeletePermanentlyEntry;
      protected override UiStringKey QuestionNoRecycleResourceId => UiStringKey.AskDeletePermanentlyEntryNoRecycle;
      public override UiStringKey StatusMessage => UiStringKey.DeletingEntry;

      protected override void PerformDelete(List<PwGroup> touchedGroups, List<PwGroup> permanentlyDeletedGroups)
      {
        PerformDeleteCalled = true;
        DoDeleteEntry(_entry, touchedGroups);
      }
    }

    [Fact]
    public void DeleteRunnable_PreDeleteValidatorAndReadOnly_AbortBothBackgroundAndForegroundPathsWithZeroMutations()
    {
      PwDatabase pd = CreateDb();
      PwEntry entry = CreateEntry(new PwUuid(true), "Guarded", FixedRootTime);
      pd.RootGroup.AddEntry(entry, true);

      var db = new Database
      {
        KpDatabase = pd,
        Root = pd.RootGroup,
        Ioc = pd.IOConnectionInfo,
        CanWrite = true,
      };
      db.EntriesById[entry.Uuid] = entry;
      db.Elements.Add(entry);

      var app = new FakeKp2aApp();
      app.OpenDatabaseList.Add(db);

      // 1. PreDeleteValidator abort on RunInBackgroundSave
      bool? bgSuccess = null;
      string bgMsg = null;
      var bgOp = new RecordingDeleteRunnable(db, entry, app, new ActionOnOperationFinished(app, (ok, msg, ctx) =>
      {
        bgSuccess = ok;
        bgMsg = msg;
      }))
      {
        PreDeleteValidator = () => "Vault changed while confirming."
      };
      bgOp.RunInBackgroundSave(app);

      Assert.False(bgSuccess);
      Assert.Equal("Vault changed while confirming.", bgMsg);
      Assert.False(bgOp.PerformDeleteCalled);
      Assert.Same(pd.RootGroup, entry.ParentGroup);
      Assert.Empty(pd.DeletedObjects);

      // 2. PreDeleteValidator abort on foreground Run() (verifies lock held during validator!)
      bool? fgSuccess = null;
      string fgMsg = null;
      bool validatorSawReadLock = false;
      var fgOp = new RecordingDeleteRunnable(db, entry, app, new ActionOnOperationFinished(app, (ok, msg, ctx) =>
      {
        fgSuccess = ok;
        fgMsg = msg;
      }))
      {
        PreDeleteValidator = () =>
        {
          validatorSawReadLock = app.DatabasesBackgroundModificationLock.IsReadLockHeld;
          return "Concurrent restore detected.";
        }
      };
      fgOp.Run();

      Assert.True(validatorSawReadLock);
      Assert.False(fgSuccess);
      Assert.Equal("Concurrent restore detected.", fgMsg);
      Assert.False(fgOp.PerformDeleteCalled);
      Assert.Same(pd.RootGroup, entry.ParentGroup);
      Assert.Empty(pd.DeletedObjects);

      // 3. Read-only database abort on foreground Run()
      db.CanWrite = false;
      bool? roSuccess = null;
      var roOp = new RecordingDeleteRunnable(db, entry, app, new ActionOnOperationFinished(app, (ok, msg, ctx) =>
      {
        roSuccess = ok;
      }));
      roOp.Run();

      Assert.False(roSuccess);
      Assert.False(roOp.PerformDeleteCalled);
      Assert.Empty(pd.DeletedObjects);
    }
  }
}
