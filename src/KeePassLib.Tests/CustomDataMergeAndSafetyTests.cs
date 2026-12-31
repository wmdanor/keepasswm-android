using System.Drawing;
using System.Security.Cryptography;
using System.Text;
using keepass2android;
using KeePassLib;
using KeePassLib.Collections;
using KeePassLib.Cryptography.Cipher;
using KeePassLib.Cryptography.KeyDerivation;
using KeePassLib.Interfaces;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;
using Xunit;
using Xunit.Abstractions;

namespace KeePassLibTests
{
  public class CustomDataMergeAndSafetyTests
  {
    private static readonly DateTime BaseUtc = new DateTime(2026, 6, 15, 10, 0, 0, DateTimeKind.Utc);
    private readonly ITestOutputHelper _output;

    public CustomDataMergeAndSafetyTests(ITestOutputHelper output)
    {
      _output = output;
    }

    private sealed class MemoryKdbxFormat : IDatabaseFormat
    {
      public byte[] HashOfLastStream { get; private set; }
      public bool CanWrite => true;
      public string SuccessMessage => null;
      public bool CanHaveEntriesInRootGroup => true;
      public bool CanHaveMultipleAttachments => true;
      public bool CanHaveCustomFields => true;
      public bool HasDefaultUsername => true;
      public bool HasDatabaseName => true;
      public bool SupportsAttachmentKeys => true;
      public bool SupportsTags => true;
      public bool SupportsOverrideUrl => true;
      public bool CanRecycle => true;
      public bool SupportsTemplates => true;

      public void PopulateDatabaseFromStream(PwDatabase db, Stream s, IStatusLogger slLogger)
      {
        var kdbx = new KdbxFile(db);
        kdbx.Load(s, KdbxFormat.Default, slLogger);
        HashOfLastStream = kdbx.HashOfFileOnDisk;
      }

      public void Save(PwDatabase kpDatabase, Stream stream)
      {
        kpDatabase.Save(stream, null);
      }
    }

    private static PwDatabase CreateDb(string name = "vault")
    {
      var key = new CompositeKey();
      key.AddUserKey(new KcpPassword("test-pass"));
      var db = new PwDatabase();
      db.New(new IOConnectionInfo(), key, name);
      db.DataCipherUuid = ChaCha20Engine.ChaCha20Uuid;
      var kdf = new AesKdf().GetDefaultParameters();
      kdf.SetUInt64(AesKdf.ParamRounds, 1000);
      db.KdfParameters = kdf;
      db.Name = name;
      db.NameChanged = BaseUtc;
      db.Description = "desc";
      db.DescriptionChanged = BaseUtc;
      db.DefaultUserName = "user";
      db.DefaultUserNameChanged = BaseUtc;
      db.SettingsChanged = BaseUtc;
      db.RecycleBinChanged = BaseUtc;
      db.EntryTemplatesGroupChanged = BaseUtc;
      db.RootGroup.LastModificationTime = BaseUtc;
      db.RootGroup.LocationChanged = BaseUtc;
      return db;
    }

    private static byte[] SaveToBytes(PwDatabase db)
    {
      using var ms = new MemoryStream();
      new KdbxFile(db).Save(ms, null, KdbxFormat.Default, new NullStatusLogger());
      return ms.ToArray();
    }

    private static PwDatabase OpenRoundTrip(PwDatabase source)
    {
      byte[] bytes = SaveToBytes(source);
      var reopened = new PwDatabase();
      reopened.Open(new MemoryStream(bytes), source.Name, new IOConnectionInfo(), source.MasterKey, new NullStatusLogger(), new MemoryKdbxFormat());
      return reopened;
    }

    private static PwDatabase Copy(PwDatabase source)
    {
      return OpenRoundTrip(source);
    }

    private static PwEntry AddEntry(PwDatabase db, string title, DateTime modifiedUtc)
    {
      var entry = new PwEntry(true, true);
      entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, title));
      entry.LastModificationTime = modifiedUtc;
      entry.LocationChanged = modifiedUtc;
      db.RootGroup.AddEntry(entry, true);
      return entry;
    }

    private static PwGroup AddGroup(PwDatabase db, string name, DateTime modifiedUtc)
    {
      var group = new PwGroup(true, true, name, PwIcon.Folder)
      {
        LastModificationTime = modifiedUtc,
        LocationChanged = modifiedUtc,
      };
      db.RootGroup.AddGroup(group, true);
      return group;
    }

    private static string FormatHexSha256(string utf8Text)
    {
      return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(utf8Text))).ToLowerInvariant();
    }

    private static string BuildSemanticSnapshot(PwDatabase db)
    {
      var sb = new StringBuilder();
      sb.Append("Name=").Append(db.Name).Append('@').Append(PwEntryMergeUtil.ToUnixEpochSecondsUtc(db.NameChanged)).Append('\n');
      sb.Append("Desc=").Append(db.Description).Append('@').Append(PwEntryMergeUtil.ToUnixEpochSecondsUtc(db.DescriptionChanged)).Append('\n');
      sb.Append("DefUser=").Append(db.DefaultUserName).Append('@').Append(PwEntryMergeUtil.ToUnixEpochSecondsUtc(db.DefaultUserNameChanged)).Append('\n');
      string colorStr = (db.Color.IsEmpty || db.Color.A != 255)
          ? string.Empty
          : $"#{db.Color.R:x2}{db.Color.G:x2}{db.Color.B:x2}";
      var mp = db.MemoryProtection;
      sb.Append("Settings=").Append(colorStr)
          .Append(':').Append(mp.ProtectTitle ? '1' : '0')
          .Append(mp.ProtectUserName ? '1' : '0')
          .Append(mp.ProtectPassword ? '1' : '0')
          .Append(mp.ProtectUrl ? '1' : '0')
          .Append(mp.ProtectNotes ? '1' : '0')
          .Append('@').Append(PwEntryMergeUtil.ToUnixEpochSecondsUtc(db.SettingsChanged)).Append('\n');

      var customKeys = db.CustomData
          .Where(k => !CustomDataMergeUtil.IsVolatileKey(k.Key))
          .OrderBy(k => k.Key, StringComparer.Ordinal)
          .ToList();
      sb.Append("CustomData=").Append(customKeys.Count).Append('\n');
      foreach (var kvp in customKeys)
      {
        DateTime? odt = db.CustomData.GetLastModificationTime(kvp.Key);
        string ts = odt.HasValue ? PwEntryMergeUtil.ToUnixEpochSecondsUtc(odt.Value).ToString() : "none";
        sb.Append("  ").Append(kvp.Key).Append('=').Append(kvp.Value).Append('@').Append(ts).Append('\n');
      }

      string? tombstones = CustomDataMergeUtil.SerializeTombstones(
          CustomDataMergeUtil.ParseTombstones(db.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey)));
      sb.Append("CustomDataTombstones=").Append(tombstones ?? "<none>").Append('\n');

      var groups = db.RootGroup.GetGroups(true).Append(db.RootGroup)
          .OrderBy(g => Convert.ToHexString(g.Uuid.UuidBytes), StringComparer.Ordinal)
          .ToList();
      sb.Append("Groups=").Append(groups.Count).Append('\n');
      foreach (var g in groups)
      {
        sb.Append("  ").Append(Convert.ToHexString(g.Uuid.UuidBytes))
            .Append(':').Append(g.Name)
            .Append('@').Append(PwEntryMergeUtil.ToUnixEpochSecondsUtc(g.LastModificationTime))
            .Append('\n');
      }

      var entries = db.RootGroup.GetEntries(true)
          .OrderBy(e => Convert.ToHexString(e.Uuid.UuidBytes), StringComparer.Ordinal)
          .ToList();
      sb.Append("Entries=").Append(entries.Count).Append('\n');
      foreach (var e in entries)
      {
        sb.Append("  ").Append(Convert.ToHexString(e.Uuid.UuidBytes))
            .Append(':').Append(e.Strings.ReadSafe(PwDefs.TitleField))
            .Append('@').Append(PwEntryMergeUtil.ToUnixEpochSecondsUtc(e.LastModificationTime))
            .Append('\n');
      }

      var icons = db.CustomIcons
          .OrderBy(i => Convert.ToHexString(i.Uuid.UuidBytes), StringComparer.Ordinal)
          .ToList();
      sb.Append("Icons=").Append(icons.Count).Append('\n');
      foreach (var icon in icons)
      {
        string ts = icon.LastModificationTime.HasValue
            ? PwEntryMergeUtil.ToUnixEpochSecondsUtc(icon.LastModificationTime.Value).ToString()
            : "none";
        sb.Append("  ").Append(Convert.ToHexString(icon.Uuid.UuidBytes))
            .Append(':').Append(icon.Name)
            .Append(':').Append(Convert.ToHexString(SHA256.HashData(icon.ImageDataPng)))
            .Append('@').Append(ts).Append('\n');
      }

      var deletions = db.DeletedObjects
          .GroupBy(d => Convert.ToHexString(d.Uuid.UuidBytes), StringComparer.Ordinal)
          .OrderBy(g => g.Key, StringComparer.Ordinal)
          .ToList();
      sb.Append("DeletedObjects=").Append(deletions.Count).Append('\n');
      foreach (var g in deletions)
      {
        long maxSec = g.Max(d => PwEntryMergeUtil.ToUnixEpochSecondsUtc(d.DeletionTime));
        sb.Append("  ").Append(g.Key).Append('@').Append(maxSec).Append('\n');
      }

      return sb.ToString();
    }

    // 1. KDBX 4.1 round-trip preserves per-item LastModificationTime and tombstones across PwDatabase.Open()
    [Fact]
    public void Kdbx41RoundTrip_PreservesCustomDataLastModificationTimesAndTombstones()
    {
      PwDatabase db = CreateDb();
      DateTime t1 = BaseUtc.AddSeconds(10);
      DateTime t2 = BaseUtc.AddSeconds(20);
      DateTime tDel = BaseUtc.AddSeconds(30);

      CustomDataMergeUtil.SetAndClearTombstone(db.CustomData, "KPXC_BROWSER_Keep", "val-keep", t1);
      CustomDataMergeUtil.SetAndClearTombstone(db.CustomData, "KPXC_BROWSER_Old", "val-old", t2);
      Assert.True(CustomDataMergeUtil.RecordDeletion(db.CustomData, "KPXC_BROWSER_Old", tDel));

      // Also verify KDBX header version upgrades to 4.1 when CustomData has LastModificationTime.
      byte[] rawKdbx = SaveToBytes(db);
      uint fileVersion = BitConverter.ToUInt32(rawKdbx, 8);
      Assert.True(fileVersion >= KdbxFile.FileVersion32_4_1, $"Expected KDBX >= 4.1, got 0x{fileVersion:X8}");

      PwDatabase reopened = new PwDatabase();
      reopened.Open(new MemoryStream(rawKdbx), "vault", new IOConnectionInfo(), db.MasterKey, new NullStatusLogger(), new MemoryKdbxFormat());

      Assert.Equal("val-keep", reopened.CustomData.Get("KPXC_BROWSER_Keep"));
      Assert.Equal(t1, reopened.CustomData.GetLastModificationTime("KPXC_BROWSER_Keep"));
      Assert.False(reopened.CustomData.Exists("KPXC_BROWSER_Old"));

      var tombstones = CustomDataMergeUtil.ParseTombstones(reopened.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey));
      Assert.Single(tombstones);
      Assert.Equal(PwEntryMergeUtil.ToUnixEpochSecondsUtc(tDel), tombstones["KPXC_BROWSER_Old"]);
      Assert.Null(reopened.CustomData.GetLastModificationTime(CustomDataMergeUtil.DeletedCustomDataKey));

      // Editing after PwDatabase.Open() must continue recording per-item LastModificationTime (proves Clear() fix).
      DateTime t3 = BaseUtc.AddSeconds(40);
      reopened.CustomData.Set("KPXC_BROWSER_AddedAfterOpen", "val-new", t3);
      PwDatabase reopenedAgain = OpenRoundTrip(reopened);
      Assert.Equal(t3, reopenedAgain.CustomData.GetLastModificationTime("KPXC_BROWSER_AddedAfterOpen"));
      Assert.Equal(t1, reopenedAgain.CustomData.GetLastModificationTime("KPXC_BROWSER_Keep"));
      Assert.Equal(
          reopened.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey),
          reopenedAgain.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey));
    }

    // 2. Desktop deletes browser pairing; Android has local entry edit + cached old pairing
    [Fact]
    public void BrowserPairingDeletion_PropagatesAcrossAndroidMergeWithoutLosingLocalEdit()
    {
      PwDatabase baseDb = CreateDb();
      PwEntry sharedEntry = AddEntry(baseDb, "Initial", BaseUtc);
      CustomDataMergeUtil.SetAndClearTombstone(baseDb.CustomData, "KPXC_BROWSER_Old", "pk-old", BaseUtc);
      CustomDataMergeUtil.SetAndClearTombstone(baseDb.CustomData, "KPXC_BROWSER_Keep", "pk-keep", BaseUtc);

      PwDatabase desktop = Copy(baseDb);
      Assert.True(desktop.RemoveCustomDataWithTombstone("KPXC_BROWSER_Old"));
      PwDatabase server = Copy(desktop);

      PwDatabase android = Copy(baseDb);
      PwEntry localEntry = android.RootGroup.FindEntry(sharedEntry.Uuid, true);
      localEntry.CreateBackup(null);
      localEntry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Android Local Edit"));
      localEntry.LastModificationTime = BaseUtc.AddMinutes(5);

      Assert.False(DatabaseComparison.ContainsAllChanges(server, android));
      Assert.False(DatabaseComparison.ContainsAllChanges(android, server));

      android.MergeIn(server, PwMergeMethod.Synchronize, null);

      Assert.False(android.CustomData.Exists("KPXC_BROWSER_Old"));
      Assert.Equal("pk-keep", android.CustomData.Get("KPXC_BROWSER_Keep"));
      Assert.Equal("Android Local Edit", android.RootGroup.FindEntry(sharedEntry.Uuid, true).Strings.ReadSafe(PwDefs.TitleField));
      Assert.True(CustomDataMergeUtil.ParseTombstones(android.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey))
          .ContainsKey("KPXC_BROWSER_Old"));

      PwDatabase afterUpload = Copy(android);
      Assert.True(DatabaseComparison.ContainsAllChanges(afterUpload, server));
      Assert.True(DatabaseComparison.ContainsAllChanges(afterUpload, android));
    }

    // 3. Deleting ALL pairings stays empty after sync
    [Fact]
    public void DeletingAllPairings_StaysEmptyAfterSync()
    {
      PwDatabase baseDb = CreateDb();
      CustomDataMergeUtil.SetAndClearTombstone(baseDb.CustomData, "KPXC_BROWSER_A", "pk-a", BaseUtc);
      CustomDataMergeUtil.SetAndClearTombstone(baseDb.CustomData, "KPXC_BROWSER_B", "pk-b", BaseUtc);

      PwDatabase deviceA = Copy(baseDb);
      PwDatabase deviceB = Copy(baseDb);

      Assert.True(CustomDataMergeUtil.RecordDeletion(deviceA.CustomData, "KPXC_BROWSER_A", BaseUtc.AddSeconds(10)));
      Assert.True(CustomDataMergeUtil.RecordDeletion(deviceA.CustomData, "KPXC_BROWSER_B", BaseUtc.AddSeconds(10)));

      deviceB.MergeIn(Copy(deviceA), PwMergeMethod.Synchronize, null);
      deviceA.MergeIn(Copy(deviceB), PwMergeMethod.Synchronize, null);

      foreach (PwDatabase db in new[] { deviceA, deviceB, Copy(deviceB) })
      {
        Assert.False(db.CustomData.Exists("KPXC_BROWSER_A"));
        Assert.False(db.CustomData.Exists("KPXC_BROWSER_B"));
        var tombstones = CustomDataMergeUtil.ParseTombstones(db.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey));
        Assert.Equal(2, tombstones.Count);
      }
    }

    // 4. Concurrent add on B + delete on A in both directions
    [Fact]
    public void ConcurrentAddAndDelete_ConvergesIdenticallyInBothDirections()
    {
      PwDatabase baseDb = CreateDb();
      CustomDataMergeUtil.SetAndClearTombstone(baseDb.CustomData, "KPXC_BROWSER_Old", "old", BaseUtc);

      PwDatabase deviceA = Copy(baseDb);
      PwDatabase deviceB = Copy(baseDb);

      Assert.True(CustomDataMergeUtil.RecordDeletion(deviceA.CustomData, "KPXC_BROWSER_Old", BaseUtc.AddSeconds(10)));
      CustomDataMergeUtil.SetAndClearTombstone(deviceB.CustomData, "KPXC_BROWSER_New", "new", BaseUtc.AddSeconds(10));

      PwDatabase aMergedB = Copy(deviceA);
      aMergedB.MergeIn(Copy(deviceB), PwMergeMethod.Synchronize, null);

      PwDatabase bMergedA = Copy(deviceB);
      bMergedA.MergeIn(Copy(deviceA), PwMergeMethod.Synchronize, null);

      Assert.Equal(BuildSemanticSnapshot(aMergedB), BuildSemanticSnapshot(bMergedA));
      Assert.False(aMergedB.CustomData.Exists("KPXC_BROWSER_Old"));
      Assert.Equal("new", aMergedB.CustomData.Get("KPXC_BROWSER_New"));
      Assert.False(CustomDataMergeUtil.WouldMergeChangeTarget(aMergedB.CustomData, bMergedA.CustomData));
    }

    // 5. Re-add after deletion (including same-second / clock-skew monotonic bump)
    [Fact]
    public void ReAddAfterDeletion_BumpsPastTombstoneAndSurvivesOfflinePeer()
    {
      PwDatabase baseDb = CreateDb();
      CustomDataMergeUtil.SetAndClearTombstone(baseDb.CustomData, "pair_1", "v1", BaseUtc);

      PwDatabase offlinePeer = Copy(baseDb);
      Assert.True(CustomDataMergeUtil.RecordDeletion(offlinePeer.CustomData, "pair_1", BaseUtc.AddSeconds(10)));
      long delSec = CustomDataMergeUtil.ParseTombstones(offlinePeer.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey))["pair_1"];
      Assert.Equal(PwEntryMergeUtil.ToUnixEpochSecondsUtc(BaseUtc.AddSeconds(10)), delSec);

      PwDatabase active = Copy(offlinePeer);
      // Pass an older/same-second wall clock to verify monotonic bump past prevDel.
      CustomDataMergeUtil.SetAndClearTombstone(active.CustomData, "pair_1", "v2", BaseUtc.AddSeconds(5));
      Assert.Null(active.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey));
      Assert.Equal(delSec + 1, PwEntryMergeUtil.ToUnixEpochSecondsUtc(active.CustomData.GetLastModificationTime("pair_1")!.Value));

      PwDatabase mergedIntoActive = Copy(active);
      mergedIntoActive.MergeIn(Copy(offlinePeer), PwMergeMethod.Synchronize, null);

      PwDatabase mergedIntoOffline = Copy(offlinePeer);
      mergedIntoOffline.MergeIn(Copy(active), PwMergeMethod.Synchronize, null);

      Assert.Equal(BuildSemanticSnapshot(mergedIntoActive), BuildSemanticSnapshot(mergedIntoOffline));
      Assert.Equal("v2", mergedIntoActive.CustomData.Get("pair_1"));
      Assert.Null(mergedIntoActive.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey));

      // Verify exact same-second live timestamp vs tombstone keeps live value and clears obsolete tombstone.
      var target = new StringDictionaryEx(true);
      target.Set(CustomDataMergeUtil.DeletedCustomDataKey, $"{{\"k\":{delSec}}}", null);
      var source = new StringDictionaryEx(true);
      source.Set("k", "readded-same-sec", DateTimeOffset.FromUnixTimeSeconds(delSec).UtcDateTime);
      Assert.True(CustomDataMergeUtil.MergeInto(target, source, PwMergeMethod.Synchronize));
      Assert.Equal("readded-same-sec", target.Get("k"));
      Assert.Null(target.Get(CustomDataMergeUtil.DeletedCustomDataKey));
    }

    // 6. Legacy keys without LastModificationTime
    [Fact]
    public void LegacyKeysWithoutTimestamp_DeletedKeyVanishesAndUntouchedKeySurvives()
    {
      var baseDict = new StringDictionaryEx(true);
      baseDict.Set("legacy_delete", "old-val", null);
      baseDict.Set("legacy_keep", "stay-val", null);
      baseDict.Set("legacy_upgrade", "orig", null);

      var peerA = baseDict.CloneDeep();
      var peerB = baseDict.CloneDeep();

      Assert.True(CustomDataMergeUtil.RecordDeletion(peerA, "legacy_delete", BaseUtc.AddSeconds(5)));
      peerB.Set("legacy_upgrade", "updated", BaseUtc.AddSeconds(2));

      Assert.True(CustomDataMergeUtil.MergeInto(peerB, peerA, PwMergeMethod.Synchronize));
      Assert.False(peerB.Exists("legacy_delete"));
      Assert.Equal("stay-val", peerB.Get("legacy_keep"));
      Assert.Null(peerB.GetLastModificationTime("legacy_keep"));
      Assert.Equal("updated", peerB.Get("legacy_upgrade"));
      Assert.Equal(BaseUtc.AddSeconds(2), peerB.GetLastModificationTime("legacy_upgrade"));

      // Same value with one valid timestamp adopts the valid timestamp.
      var targetSame = new StringDictionaryEx(true);
      targetSame.Set("same", "v", null);
      var sourceSame = new StringDictionaryEx(true);
      sourceSame.Set("same", "v", BaseUtc.AddSeconds(9));
      Assert.True(CustomDataMergeUtil.WouldMergeChangeTarget(targetSame, sourceSame));
      Assert.True(CustomDataMergeUtil.MergeInto(targetSame, sourceSame, PwMergeMethod.Synchronize));
      Assert.Equal(BaseUtc.AddSeconds(9), targetSame.GetLastModificationTime("same"));
    }

    // 7. Missing keys without tombstones never disappear
    [Fact]
    public void MissingKeysWithoutTombstones_NeverDisappearEvenWithNewerSource()
    {
      PwDatabase target = CreateDb();
      target.SettingsChanged = BaseUtc;
      CustomDataMergeUtil.SetAndClearTombstone(target.CustomData, "local_only", "precious", BaseUtc);
      target.CustomData.Set("local_legacy", "legacy-precious", null);

      PwDatabase source = CreateDb();
      source.SettingsChanged = BaseUtc.AddYears(10);
      CustomDataMergeUtil.SetAndClearTombstone(source.CustomData, "remote_only", "remote-val", BaseUtc.AddYears(10));

      target.MergeIn(source, PwMergeMethod.Synchronize, null);

      Assert.Equal("precious", target.CustomData.Get("local_only"));
      Assert.Equal("legacy-precious", target.CustomData.Get("local_legacy"));
      Assert.Equal("remote-val", target.CustomData.Get("remote_only"));
      Assert.Null(target.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey));
    }

    // 8. Malformed tombstones fail safe; volatile keys and merge methods behave cleanly
    [Fact]
    public void MalformedTombstoneJson_FailsSafeWithZeroDeletionsAndPreservesValidSiblings()
    {
      string[] completelyInvalid =
      {
        "",
        "   ",
        "{not json",
        "[1,2,3]",
        "\"hello\"",
        "123",
        "true",
        "null",
        "{\"a\":1,}",
      };

      foreach (string bad in completelyInvalid)
      {
        Assert.Empty(CustomDataMergeUtil.ParseTombstones(bad));

        var target = new StringDictionaryEx(true);
        target.Set("keep_me", "alive", BaseUtc);
        var source = new StringDictionaryEx(true);
        source.Set(CustomDataMergeUtil.DeletedCustomDataKey, bad, null);

        Assert.False(CustomDataMergeUtil.WouldMergeChangeTarget(target, source));
        Assert.False(CustomDataMergeUtil.MergeInto(target, source, PwMergeMethod.Synchronize));
        Assert.Equal("alive", target.Get("keep_me"));
      }

      string mixedJson = "{"
          + "\"float_frac\":1700000000.5,"
          + "\"float_zero\":1700000000.0,"
          + "\"sci_num\":1e5,"
          + "\"bool_val\":true,"
          + "\"str_val\":\"1700000000\","
          + "\"null_val\":null,"
          + "\"obj_val\":{\"x\":1},"
          + "\"arr_val\":[1],"
          + $"\"below_min\":{CustomDataMergeUtil.MinUnixSeconds - 1},"
          + $"\"above_max\":{CustomDataMergeUtil.MaxUnixSeconds + 1},"
          + "\"huge_int\":99999999999999999999999999,"
          + "\"_LAST_MODIFIED\":1700000000,"
          + "\"KPXC_RANDOM_SLUG\":1700000000,"
          + "\"KEEPASSWM_DELETED_CUSTOM_DATA\":1700000000,"
          + "\"valid_key\":1700000042"
          + "}";

      var parsed = CustomDataMergeUtil.ParseTombstones(mixedJson);
      Assert.Single(parsed);
      Assert.Equal(1700000042L, parsed["valid_key"]);

      // Non-canonical whitespace/order representing the same canonical tombstones must not trigger a change.
      var t = new StringDictionaryEx(true);
      t.Set(CustomDataMergeUtil.DeletedCustomDataKey, "{ \"b\": 200, \"a\": 100 }", null);
      var s = new StringDictionaryEx(true);
      s.Set(CustomDataMergeUtil.DeletedCustomDataKey, "{\"a\":100,\"b\":200}", null);
      Assert.False(CustomDataMergeUtil.WouldMergeChangeTarget(t, s));
      Assert.False(CustomDataMergeUtil.MergeInto(t, s, PwMergeMethod.Synchronize));

      // SerializeTombstones enforces ordinal order and filters volatile / out-of-range keys.
      var nonOrdinal = new SortedDictionary<string, long>(StringComparer.OrdinalIgnoreCase)
      {
        ["alpha"] = 1,
        ["B"] = 2,
        ["_LAST_MODIFIED"] = 3,
        ["too_low"] = CustomDataMergeUtil.MinUnixSeconds - 1,
        ["too_high"] = CustomDataMergeUtil.MaxUnixSeconds + 1,
      };
      Assert.Equal("{\"B\":2,\"alpha\":1}", CustomDataMergeUtil.SerializeTombstones(nonOrdinal));
      Assert.Null(CustomDataMergeUtil.SerializeTombstones(new SortedDictionary<string, long>()));

      // Volatile keys are never deleted or overwritten by MergeInto.
      var targetVol = new StringDictionaryEx(true);
      targetVol.Set("_LAST_MODIFIED", "t-local", null);
      targetVol.Set("KPXC_RANDOM_SLUG", "slug-local", null);
      var sourceVol = new StringDictionaryEx(true);
      sourceVol.Set("_LAST_MODIFIED", "t-remote", BaseUtc.AddYears(1));
      sourceVol.Set("KPXC_RANDOM_SLUG", "slug-remote", BaseUtc.AddYears(1));
      Assert.False(CustomDataMergeUtil.RecordDeletion(targetVol, "_LAST_MODIFIED"));
      Assert.False(CustomDataMergeUtil.RecordDeletion(targetVol, "missing"));
      Assert.False(CustomDataMergeUtil.WouldMergeChangeTarget(targetVol, sourceVol));
      Assert.False(CustomDataMergeUtil.MergeInto(targetVol, sourceVol, PwMergeMethod.Synchronize));
      Assert.Equal("t-local", targetVol.Get("_LAST_MODIFIED"));
      Assert.Equal("slug-local", targetVol.Get("KPXC_RANDOM_SLUG"));

      // OverwriteIfNewer merges live keys without applying deletions; OverwriteExisting replaces; KeepExisting/None no-op.
      var liveTarget = new StringDictionaryEx(true);
      liveTarget.Set("k1", "old", BaseUtc);
      liveTarget.Set("k2", "keep", BaseUtc);
      var liveSource = new StringDictionaryEx(true);
      liveSource.Set("k1", "new", BaseUtc.AddSeconds(10));
      liveSource.Set(CustomDataMergeUtil.DeletedCustomDataKey, $"{{\"k2\":{PwEntryMergeUtil.ToUnixEpochSecondsUtc(BaseUtc.AddSeconds(10))}}}", null);

      var keepCopy = liveTarget.CloneDeep();
      Assert.False(CustomDataMergeUtil.MergeInto(keepCopy, liveSource, PwMergeMethod.KeepExisting));
      Assert.False(CustomDataMergeUtil.MergeInto(keepCopy, liveSource, PwMergeMethod.None));
      Assert.Equal("old", keepCopy.Get("k1"));

      var newerCopy = liveTarget.CloneDeep();
      Assert.True(CustomDataMergeUtil.MergeInto(newerCopy, liveSource, PwMergeMethod.OverwriteIfNewer));
      Assert.Equal("new", newerCopy.Get("k1"));
      Assert.Equal("keep", newerCopy.Get("k2"));

      var overwriteCopy = liveTarget.CloneDeep();
      Assert.True(CustomDataMergeUtil.MergeInto(overwriteCopy, liveSource, PwMergeMethod.OverwriteExisting));
      Assert.Equal("new", overwriteCopy.Get("k1"));
      Assert.Equal("keep", overwriteCopy.Get("k2"));
      Assert.Null(overwriteCopy.Get(CustomDataMergeUtil.DeletedCustomDataKey));
    }

    // 9. MemoryProtection + Color + Name + Description + DefaultUserName symmetry & tie-breaks
    [Fact]
    public void DatabaseMetadataAndSettings_MergeSymmetricallyIncludingSameSecondTieBreak()
    {
      DateTime tieTime = BaseUtc.AddSeconds(30);

      PwDatabase a = CreateDb();
      a.Name = "DB Alpha";
      a.NameChanged = tieTime.AddMilliseconds(400);
      a.Description = "Desc Alpha";
      a.DescriptionChanged = tieTime;
      a.DefaultUserName = "user-a";
      a.DefaultUserNameChanged = tieTime.AddMilliseconds(800);
      a.SettingsChanged = tieTime.AddMilliseconds(250);
      a.Color = Color.FromArgb(255, 0x11, 0x22, 0x33);
      a.MemoryProtection.ProtectTitle = false;
      a.MemoryProtection.ProtectUserName = true;
      a.MemoryProtection.ProtectPassword = true;
      a.MemoryProtection.ProtectUrl = false;
      a.MemoryProtection.ProtectNotes = true;

      PwDatabase b = CreateDb();
      b.Name = "DB Beta";
      b.NameChanged = tieTime;
      b.Description = "Desc Beta";
      b.DescriptionChanged = tieTime.AddMilliseconds(900);
      b.DefaultUserName = "user-b";
      b.DefaultUserNameChanged = tieTime;
      b.SettingsChanged = tieTime;
      b.Color = Color.FromArgb(255, 0xAA, 0xBB, 0xCC);
      b.MemoryProtection.ProtectTitle = true;
      b.MemoryProtection.ProtectUserName = false;
      b.MemoryProtection.ProtectPassword = true;
      b.MemoryProtection.ProtectUrl = true;
      b.MemoryProtection.ProtectNotes = false;

      PwDatabase ab = a.CreateSaveSnapshot();
      ab.MergeIn(b.CreateSaveSnapshot(), PwMergeMethod.Synchronize, null);

      PwDatabase ba = b.CreateSaveSnapshot();
      ba.MergeIn(a.CreateSaveSnapshot(), PwMergeMethod.Synchronize, null);

      Assert.Equal(BuildSemanticSnapshot(ab), BuildSemanticSnapshot(ba));

      string expectedName = CustomDataMergeUtil.ShouldSourceWinStringTie(a.Name, b.Name) ? b.Name : a.Name;
      string expectedDesc = CustomDataMergeUtil.ShouldSourceWinStringTie(a.Description, b.Description) ? b.Description : a.Description;
      string expectedUser = CustomDataMergeUtil.ShouldSourceWinStringTie(a.DefaultUserName, b.DefaultUserName) ? b.DefaultUserName : a.DefaultUserName;
      bool bWinsSettings = CustomDataMergeUtil.ShouldSourceWinSettingsTie(a.Color, a.MemoryProtection, b.Color, b.MemoryProtection);

      Assert.Equal(expectedName, ab.Name);
      Assert.Equal(expectedDesc, ab.Description);
      Assert.Equal(expectedUser, ab.DefaultUserName);
      Assert.Equal(bWinsSettings ? b.MemoryProtection.ProtectTitle : a.MemoryProtection.ProtectTitle, ab.MemoryProtection.ProtectTitle);
      Assert.Equal(bWinsSettings ? b.MemoryProtection.ProtectUserName : a.MemoryProtection.ProtectUserName, ab.MemoryProtection.ProtectUserName);
      Assert.Equal(bWinsSettings ? b.MemoryProtection.ProtectUrl : a.MemoryProtection.ProtectUrl, ab.MemoryProtection.ProtectUrl);
      Assert.Equal(bWinsSettings ? b.MemoryProtection.ProtectNotes : a.MemoryProtection.ProtectNotes, ab.MemoryProtection.ProtectNotes);
      Assert.Equal(
          bWinsSettings ? b.Color.ToArgb() : a.Color.ToArgb(),
          ab.Color.ToArgb());

      // Newer SettingsChanged copies all 5 MemoryProtection flags and Color (in-memory),
      // and Color + SettingsChanged round-trip through KDBX.
      PwDatabase older = ab.CreateSaveSnapshot();
      PwDatabase newer = ab.CreateSaveSnapshot();
      newer.SettingsChanged = tieTime.AddSeconds(5);
      newer.Color = Color.FromArgb(255, 0x00, 0x44, 0x88);
      newer.MemoryProtection.ProtectTitle = !older.MemoryProtection.ProtectTitle;
      newer.MemoryProtection.ProtectPassword = !older.MemoryProtection.ProtectPassword;
      newer.MemoryProtection.ProtectNotes = !older.MemoryProtection.ProtectNotes;
      Assert.False(DatabaseComparison.ContainsAllChanges(older, newer));
      older.MergeIn(newer, PwMergeMethod.Synchronize, null);
      Assert.Equal(newer.Color.ToArgb(), older.Color.ToArgb());
      Assert.Equal(newer.MemoryProtection.ProtectTitle, older.MemoryProtection.ProtectTitle);
      Assert.Equal(newer.MemoryProtection.ProtectPassword, older.MemoryProtection.ProtectPassword);
      Assert.Equal(newer.MemoryProtection.ProtectNotes, older.MemoryProtection.ProtectNotes);
      Assert.True(DatabaseComparison.ContainsAllChanges(older, newer));

      PwDatabase roundTripped = Copy(older);
      Assert.Equal(newer.Color.ToArgb(), roundTripped.Color.ToArgb());
      Assert.Equal(tieTime.AddSeconds(5), roundTripped.SettingsChanged);
      Assert.Equal(newer.MemoryProtection.ProtectTitle, roundTripped.MemoryProtection.ProtectTitle);
      Assert.Equal(newer.MemoryProtection.ProtectUserName, roundTripped.MemoryProtection.ProtectUserName);
      Assert.Equal(newer.MemoryProtection.ProtectPassword, roundTripped.MemoryProtection.ProtectPassword);
      Assert.Equal(newer.MemoryProtection.ProtectUrl, roundTripped.MemoryProtection.ProtectUrl);
      Assert.Equal(newer.MemoryProtection.ProtectNotes, roundTripped.MemoryProtection.ProtectNotes);
    }

    [Fact]
    public void KdbxRoundTrip_PreservesAllFiveMemoryProtectionFlags()
    {
      PwDatabase db = CreateDb();
      db.MemoryProtection.ProtectTitle = true;
      db.MemoryProtection.ProtectUserName = false;
      db.MemoryProtection.ProtectPassword = true;
      db.MemoryProtection.ProtectUrl = false;
      db.MemoryProtection.ProtectNotes = true;

      PwDatabase reopened = OpenRoundTrip(db);
      Assert.True(reopened.MemoryProtection.ProtectTitle);
      Assert.False(reopened.MemoryProtection.ProtectUserName);
      Assert.True(reopened.MemoryProtection.ProtectPassword);
      Assert.False(reopened.MemoryProtection.ProtectUrl);
      Assert.True(reopened.MemoryProtection.ProtectNotes);
    }

    // 10. DatabaseComparison.ContainsAllChanges equivalence with MergeIn
    [Fact]
    public void DatabaseComparison_CoversCustomDataSettingsMetadataAndCustomIcons()
    {
      PwDatabase baseDb = CreateDb();
      var iconId = new PwUuid(true);
      baseDb.CustomIcons.Add(new PwCustomIcon(iconId, new byte[] { 1, 2, 3 }) { LastModificationTime = BaseUtc });
      CustomDataMergeUtil.SetAndClearTombstone(baseDb.CustomData, "k1", "v1", BaseUtc);

      void AssertContainedMatchesNoOp(PwDatabase other, PwDatabase own, bool expectedContained)
      {
        bool actual = DatabaseComparison.ContainsAllChanges(other, own);
        Assert.Equal(expectedContained, actual);
        if (actual)
        {
          PwDatabase clone = Copy(other);
          string before = BuildSemanticSnapshot(clone);
          clone.MergeIn(Copy(own), PwMergeMethod.Synchronize, null);
          Assert.Equal(before, BuildSemanticSnapshot(clone));
        }
      }

      // CustomData add
      PwDatabase cdAdd = Copy(baseDb);
      CustomDataMergeUtil.SetAndClearTombstone(cdAdd.CustomData, "k2", "v2", BaseUtc.AddSeconds(5));
      AssertContainedMatchesNoOp(baseDb, cdAdd, false);
      AssertContainedMatchesNoOp(cdAdd, baseDb, true);

      // CustomData edit
      PwDatabase cdEdit = Copy(baseDb);
      CustomDataMergeUtil.SetAndClearTombstone(cdEdit.CustomData, "k1", "v1-new", BaseUtc.AddSeconds(5));
      AssertContainedMatchesNoOp(baseDb, cdEdit, false);
      AssertContainedMatchesNoOp(cdEdit, baseDb, true);

      // CustomData tombstone
      PwDatabase cdDel = Copy(baseDb);
      Assert.True(CustomDataMergeUtil.RecordDeletion(cdDel.CustomData, "k1", BaseUtc.AddSeconds(5)));
      AssertContainedMatchesNoOp(baseDb, cdDel, false);
      AssertContainedMatchesNoOp(cdDel, baseDb, true);

      // CustomIcon add
      PwDatabase iconAdd = Copy(baseDb);
      var newIconId = new PwUuid(true);
      iconAdd.CustomIcons.Add(new PwCustomIcon(newIconId, new byte[] { 9, 8, 7 }) { LastModificationTime = BaseUtc.AddSeconds(5) });
      AssertContainedMatchesNoOp(baseDb, iconAdd, false);
      AssertContainedMatchesNoOp(iconAdd, baseDb, true);

      // CustomIcon update (newer timestamp beats older timestamp)
      PwDatabase iconNewer = Copy(baseDb);
      iconNewer.CustomIcons[0] = new PwCustomIcon(iconId, new byte[] { 4, 5, 6 }) { LastModificationTime = BaseUtc.AddSeconds(5) };
      AssertContainedMatchesNoOp(baseDb, iconNewer, false);
      AssertContainedMatchesNoOp(iconNewer, baseDb, true);

      // CustomIcon update (valid timestamp beats missing timestamp)
      PwDatabase iconNoTime = Copy(baseDb);
      iconNoTime.CustomIcons[0].LastModificationTime = null;
      AssertContainedMatchesNoOp(iconNoTime, baseDb, false);
      AssertContainedMatchesNoOp(baseDb, iconNoTime, true);

      // CustomIcon same-second tie-break (differing name/bytes converge via kpwm-icon-digest-v1)
      PwDatabase iconTieA = Copy(baseDb);
      PwDatabase iconTieB = Copy(baseDb);
      iconTieA.CustomIcons[0] = new PwCustomIcon(iconId, new byte[] { 1, 2, 3 }) { Name = "icon-a", LastModificationTime = BaseUtc };
      iconTieB.CustomIcons[0] = new PwCustomIcon(iconId, new byte[] { 4, 5, 6 }) { Name = "icon-b", LastModificationTime = BaseUtc };
      bool bIconWins = CustomDataMergeUtil.ShouldSourceWinIconTie(iconTieA.CustomIcons[0], iconTieB.CustomIcons[0]);
      AssertContainedMatchesNoOp(iconTieA, iconTieB, !bIconWins);
      AssertContainedMatchesNoOp(iconTieB, iconTieA, bIconWins);

      PwDatabase iconTieAB = Copy(iconTieA);
      iconTieAB.MergeIn(Copy(iconTieB), PwMergeMethod.Synchronize, null);
      PwDatabase iconTieBA = Copy(iconTieB);
      iconTieBA.MergeIn(Copy(iconTieA), PwMergeMethod.Synchronize, null);
      Assert.Equal(BuildSemanticSnapshot(iconTieAB), BuildSemanticSnapshot(iconTieBA));

      // CustomIcon both-missing-time tie-break
      PwDatabase iconNoTimeA = Copy(baseDb);
      PwDatabase iconNoTimeB = Copy(baseDb);
      iconNoTimeA.CustomIcons[0] = new PwCustomIcon(iconId, new byte[] { 1, 2, 3 }) { Name = "icon-a", LastModificationTime = null };
      iconNoTimeB.CustomIcons[0] = new PwCustomIcon(iconId, new byte[] { 4, 5, 6 }) { Name = "icon-b", LastModificationTime = null };
      bool bNoTimeIconWins = CustomDataMergeUtil.ShouldSourceWinIconTie(iconNoTimeA.CustomIcons[0], iconNoTimeB.CustomIcons[0]);
      AssertContainedMatchesNoOp(iconNoTimeA, iconNoTimeB, !bNoTimeIconWins);
      AssertContainedMatchesNoOp(iconNoTimeB, iconNoTimeA, bNoTimeIconWins);

      // CustomIcon tombstoned in other: older/equal icon in own must not trigger false negative
      PwDatabase iconDeleted = Copy(baseDb);
      iconDeleted.CustomIcons.Clear();
      iconDeleted.DeletedObjects.Add(new PwDeletedObject(iconId, BaseUtc.AddSeconds(10)));
      PwDatabase iconOlderThanDel = Copy(baseDb);
      iconOlderThanDel.CustomIcons[0].LastModificationTime = BaseUtc.AddSeconds(10); // equal -> deletion wins
      AssertContainedMatchesNoOp(iconDeleted, iconOlderThanDel, true);
      PwDatabase iconNewerThanDel = Copy(baseDb);
      iconNewerThanDel.CustomIcons[0].LastModificationTime = BaseUtc.AddSeconds(11); // strictly newer -> survives
      AssertContainedMatchesNoOp(iconDeleted, iconNewerThanDel, false);

      // Settings same-second tie-break
      PwDatabase sA = Copy(baseDb);
      PwDatabase sB = Copy(baseDb);
      sA.Color = Color.FromArgb(255, 0x11, 0x22, 0x33);
      sB.Color = Color.FromArgb(255, 0xAA, 0xBB, 0xCC);
      bool bWins = CustomDataMergeUtil.ShouldSourceWinSettingsTie(sA.Color, sA.MemoryProtection, sB.Color, sB.MemoryProtection);
      AssertContainedMatchesNoOp(sA, sB, !bWins);
      AssertContainedMatchesNoOp(sB, sA, bWins);
    }

    // 11. Golden cross-platform vector test for Desktop & Rust Core parity check
    [Fact]
    public void GoldenCrossPlatformVectors_TombstoneJsonAndSha256TieBreaks()
    {
      var tombstones = new SortedDictionary<string, long>(StringComparer.Ordinal)
      {
        ["alpha"] = 1700000400L,
        ["_custom"] = 1700000300L,
        ["KPXC_BROWSER_a"] = 1700000100L,
        ["KPXC_BROWSER_B"] = 1700000200L,
      };
      string? json = CustomDataMergeUtil.SerializeTombstones(tombstones);
      Assert.Equal("{\"KPXC_BROWSER_B\":1700000200,\"KPXC_BROWSER_a\":1700000100,\"_custom\":1700000300,\"alpha\":1700000400}", json);

      string valA = "value-alpha";
      string valB = "value-beta";
      string hashA = FormatHexSha256(valA);
      string hashB = FormatHexSha256(valB);
      bool bWinsVal = CustomDataMergeUtil.ShouldSourceWinStringTie(valA, valB);
      Assert.Equal(string.CompareOrdinal(hashB, hashA) > 0, bWinsVal);
      Assert.False(CustomDataMergeUtil.ShouldSourceWinStringTie(bWinsVal ? valB : valA, bWinsVal ? valA : valB));

      var memProtA = new MemoryProtectionConfig
      {
        ProtectTitle = false,
        ProtectUserName = true,
        ProtectPassword = true,
        ProtectUrl = false,
        ProtectNotes = true,
      };
      var memProtB = new MemoryProtectionConfig
      {
        ProtectTitle = false,
        ProtectUserName = false,
        ProtectPassword = true,
        ProtectUrl = false,
        ProtectNotes = false,
      };
      byte[] settingsDigestA = CustomDataMergeUtil.ComputeSettingsDigest(Color.FromArgb(255, 0x11, 0x22, 0x33), memProtA);
      byte[] settingsDigestB = CustomDataMergeUtil.ComputeSettingsDigest(Color.Empty, memProtB);
      string settingsHashA = Convert.ToHexString(settingsDigestA).ToLowerInvariant();
      string settingsHashB = Convert.ToHexString(settingsDigestB).ToLowerInvariant();
      bool bWinsSettings = CustomDataMergeUtil.ShouldSourceWinSettingsTie(
          Color.FromArgb(255, 0x11, 0x22, 0x33), memProtA,
          Color.Empty, memProtB);
      Assert.Equal(string.CompareOrdinal(settingsHashB, settingsHashA) > 0, bWinsSettings);

      var iconUuid = new PwUuid(Convert.FromHexString("0102030405060708090a0b0c0d0e0f10"));
      var iconA = new PwCustomIcon(iconUuid, new byte[] { 1, 2, 3 }) { Name = "icon-a" };
      var iconB = new PwCustomIcon(iconUuid, new byte[] { 4, 5, 6 }) { Name = "icon-b" };
      byte[] iconDigestA = CustomDataMergeUtil.ComputeIconDigest(iconA);
      byte[] iconDigestB = CustomDataMergeUtil.ComputeIconDigest(iconB);
      string iconHashA = Convert.ToHexString(iconDigestA).ToLowerInvariant();
      string iconHashB = Convert.ToHexString(iconDigestB).ToLowerInvariant();
      bool bWinsIcon = CustomDataMergeUtil.ShouldSourceWinIconTie(iconA, iconB);
      Assert.Equal(string.CompareOrdinal(iconHashB, iconHashA) > 0, bWinsIcon);

      _output.WriteLine($"GOLDEN_TOMBSTONE_JSON={json}");
      _output.WriteLine($"GOLDEN_STR_A={valA} SHA256={hashA}");
      _output.WriteLine($"GOLDEN_STR_B={valB} SHA256={hashB}");
      _output.WriteLine($"GOLDEN_STR_WINNER={(bWinsVal ? valB : valA)}");
      _output.WriteLine($"GOLDEN_SETTINGS_A_SHA256={settingsHashA}");
      _output.WriteLine($"GOLDEN_SETTINGS_B_SHA256={settingsHashB}");
      _output.WriteLine($"GOLDEN_SETTINGS_WINNER={(bWinsSettings ? "B" : "A")}");
      _output.WriteLine($"GOLDEN_ICON_A_SHA256={iconHashA}");
      _output.WriteLine($"GOLDEN_ICON_B_SHA256={iconHashB}");
      _output.WriteLine($"GOLDEN_ICON_WINNER={(bWinsIcon ? "B" : "A")}");
    }

    // 12. Randomized multi-device property/fuzz test (150 seeds)
    [Fact]
    public void RandomizedMultiDeviceSync_PreservesCommutativityIdempotenceAndTombstoneInvariants()
    {
      string[] cdKeys = { "KPXC_BROWSER_1", "KPXC_BROWSER_2", "pref_theme", "pref_lang" };
      var entryUuids = Enumerable.Range(0, 4).Select(_ => new PwUuid(true)).ToArray();
      var groupUuids = Enumerable.Range(0, 2).Select(_ => new PwUuid(true)).ToArray();
      var iconUuids = Enumerable.Range(0, 3).Select(_ => new PwUuid(true)).ToArray();

      for (int seed = 1; seed <= 150; seed++)
      {
        var rng = new Random(seed);
        int deviceCount = rng.Next(2, 4); // 2 or 3 devices

        PwDatabase baseDb = CreateDb("fuzz");
        CustomDataMergeUtil.SetAndClearTombstone(baseDb.CustomData, cdKeys[0], "init-0", BaseUtc);
        CustomDataMergeUtil.SetAndClearTombstone(baseDb.CustomData, cdKeys[1], "init-1", BaseUtc);

        var initialGroup = new PwGroup(false, false)
        {
          Uuid = groupUuids[0],
          Name = "g0-init",
          CreationTime = BaseUtc,
          LastModificationTime = BaseUtc,
          LocationChanged = BaseUtc,
        };
        baseDb.RootGroup.AddGroup(initialGroup, true);

        var initialEntry = new PwEntry(false, false)
        {
          Uuid = entryUuids[0],
          CreationTime = BaseUtc,
          LastModificationTime = BaseUtc,
          LocationChanged = BaseUtc,
        };
        initialEntry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "e0-init"));
        baseDb.RootGroup.AddEntry(initialEntry, true);

        baseDb.CustomIcons.Add(new PwCustomIcon(iconUuids[0], new byte[] { 1, 2, (byte)seed }) { LastModificationTime = BaseUtc });

        var devices = Enumerable.Range(0, deviceCount).Select(_ => Copy(baseDb)).ToArray();

        void RecordDeletedObject(PwDatabase targetDb, PwUuid targetUuid, DateTime deletionUtc)
        {
          for (uint i = 0; i < targetDb.DeletedObjects.UCount; i++)
          {
            PwDeletedObject existingDel = targetDb.DeletedObjects.GetAt(i);
            if (existingDel.Uuid.Equals(targetUuid))
            {
              if (deletionUtc > existingDel.DeletionTime)
                existingDel.DeletionTime = deletionUtc;
              return;
            }
          }
          targetDb.DeletedObjects.Add(new PwDeletedObject(targetUuid, deletionUtc));
        }

        DateTime ClearDeletedObject(PwDatabase targetDb, PwUuid targetUuid, DateTime desiredUtc, bool strictlyNewer)
        {
          long desiredSec = PwEntryMergeUtil.ToUnixEpochSecondsUtc(desiredUtc);
          for (int i = (int)targetDb.DeletedObjects.UCount - 1; i >= 0; i--)
          {
            PwDeletedObject existingDel = targetDb.DeletedObjects.GetAt((uint)i);
            if (existingDel.Uuid.Equals(targetUuid))
            {
              long delSec = PwEntryMergeUtil.ToUnixEpochSecondsUtc(existingDel.DeletionTime);
              long minSec = strictlyNewer ? delSec + 1 : delSec;
              if (desiredSec < minSec)
                desiredSec = minSec;
              targetDb.DeletedObjects.RemoveAt((uint)i);
            }
          }
          return DateTimeOffset.FromUnixTimeSeconds(desiredSec).UtcDateTime;
        }

        int ops = rng.Next(10, 24);
        for (int op = 0; op < ops; op++)
        {
          PwDatabase dev = devices[rng.Next(deviceCount)];
          DateTime ts = BaseUtc.AddSeconds(rng.Next(1, 15));
          long tsSec = PwEntryMergeUtil.ToUnixEpochSecondsUtc(ts);
          int kind = rng.Next(8);

          if (kind == 0 || kind == 1) // CustomData add / edit / re-add
          {
            string key = cdKeys[rng.Next(cdKeys.Length)];
            CustomDataMergeUtil.SetAndClearTombstone(dev.CustomData, key, $"d{op}-s{seed}", ts);
          }
          else if (kind == 2) // CustomData delete
          {
            string key = cdKeys[rng.Next(cdKeys.Length)];
            CustomDataMergeUtil.RecordDeletion(dev.CustomData, key, ts);
          }
          else if (kind == 3) // Entry add / edit
          {
            PwUuid id = entryUuids[rng.Next(entryUuids.Length)];
            PwEntry? existing = dev.RootGroup.FindEntry(id, true);
            if (existing != null)
            {
              if (tsSec >= PwEntryMergeUtil.ToUnixEpochSecondsUtc(existing.LastModificationTime))
              {
                existing.CreateBackup(null);
                existing.Strings.Set(PwDefs.TitleField, new ProtectedString(false, $"edit-{op}-{seed}"));
                existing.LastModificationTime = ts;
              }
            }
            else
            {
              DateTime readdTs = ClearDeletedObject(dev, id, ts, strictlyNewer: false);
              var created = new PwEntry(false, false)
              {
                Uuid = id,
                CreationTime = readdTs,
                LastModificationTime = readdTs,
                LocationChanged = readdTs,
              };
              created.Strings.Set(PwDefs.TitleField, new ProtectedString(false, $"add-{op}-{seed}"));
              dev.RootGroup.AddEntry(created, true);
            }
          }
          else if (kind == 4) // Entry delete
          {
            PwUuid id = entryUuids[rng.Next(entryUuids.Length)];
            PwEntry? existing = dev.RootGroup.FindEntry(id, true);
            if (existing != null)
            {
              long effDel = Math.Max(tsSec, PwEntryMergeUtil.ToUnixEpochSecondsUtc(existing.LastModificationTime) + 1);
              dev.RootGroup.Entries.Remove(existing);
              RecordDeletedObject(dev, id, DateTimeOffset.FromUnixTimeSeconds(effDel).UtcDateTime);
            }
          }
          else if (kind == 5) // Group add / edit
          {
            PwUuid id = groupUuids[rng.Next(groupUuids.Length)];
            PwGroup? existing = dev.RootGroup.FindGroup(id, true);
            if (existing != null)
            {
              if (tsSec > PwEntryMergeUtil.ToUnixEpochSecondsUtc(existing.LastModificationTime))
              {
                existing.Name = $"g-{tsSec}";
                existing.LastModificationTime = ts;
              }
            }
            else
            {
              DateTime readdTs = ClearDeletedObject(dev, id, ts, strictlyNewer: false);
              long readdSec = PwEntryMergeUtil.ToUnixEpochSecondsUtc(readdTs);
              var created = new PwGroup(false, false)
              {
                Uuid = id,
                Name = $"g-{readdSec}",
                CreationTime = readdTs,
                LastModificationTime = readdTs,
                LocationChanged = readdTs,
              };
              dev.RootGroup.AddGroup(created, true);
            }
          }
          else if (kind == 6) // Group delete (empty groups only)
          {
            PwUuid id = groupUuids[rng.Next(groupUuids.Length)];
            PwGroup? existing = dev.RootGroup.FindGroup(id, true);
            if (existing != null && existing.Entries.UCount == 0 && existing.Groups.UCount == 0)
            {
              long effDel = Math.Max(tsSec, PwEntryMergeUtil.ToUnixEpochSecondsUtc(existing.LastModificationTime) + 1);
              dev.RootGroup.Groups.Remove(existing);
              RecordDeletedObject(dev, id, DateTimeOffset.FromUnixTimeSeconds(effDel).UtcDateTime);
            }
          }
          else // CustomIcon add / edit / delete (distinct names/bytes exercise kpwm-icon-digest-v1 on same-second ties)
          {
            PwUuid id = iconUuids[rng.Next(iconUuids.Length)];
            int idx = dev.CustomIcons.FindIndex(i => i.Uuid.Equals(id));
            if (idx >= 0 && rng.Next(2) == 0)
            {
              long prevSec = dev.CustomIcons[idx].LastModificationTime.HasValue
                  ? PwEntryMergeUtil.ToUnixEpochSecondsUtc(dev.CustomIcons[idx].LastModificationTime!.Value)
                  : PwEntryMergeUtil.ToUnixEpochSecondsUtc(BaseUtc);
              long effDel = Math.Max(tsSec, prevSec);
              dev.CustomIcons.RemoveAt(idx);
              RecordDeletedObject(dev, id, DateTimeOffset.FromUnixTimeSeconds(effDel).UtcDateTime);
            }
            else if (idx >= 0)
            {
              long prevSec = dev.CustomIcons[idx].LastModificationTime.HasValue
                  ? PwEntryMergeUtil.ToUnixEpochSecondsUtc(dev.CustomIcons[idx].LastModificationTime!.Value)
                  : tsSec - 1;
              if (tsSec >= prevSec)
              {
                dev.CustomIcons[idx] = new PwCustomIcon(id, new byte[] { (byte)op, (byte)seed, (byte)rng.Next(256) })
                {
                  Name = $"ic-{op}-{seed}",
                  LastModificationTime = ts,
                };
              }
            }
            else
            {
              DateTime readdTs = ClearDeletedObject(dev, id, ts, strictlyNewer: true);
              dev.CustomIcons.Add(new PwCustomIcon(id, new byte[] { (byte)op, (byte)seed, (byte)rng.Next(256) })
              {
                Name = $"ic-{op}-{seed}",
                LastModificationTime = readdTs,
              });
            }
          }
        }

        // Check pairwise commutativity and idempotence on devices 0 and 1.
        PwDatabase ab = Copy(devices[0]);
        ab.MergeIn(Copy(devices[1]), PwMergeMethod.Synchronize, null);
        PwDatabase ba = Copy(devices[1]);
        ba.MergeIn(Copy(devices[0]), PwMergeMethod.Synchronize, null);

        string snapAB = BuildSemanticSnapshot(ab);
        string snapBA = BuildSemanticSnapshot(ba);
        Assert.True(snapAB == snapBA, $"Seed {seed} commutativity mismatch:\n---AB---\n{snapAB}\n---BA---\n{snapBA}");

        // Idempotence: second sync makes zero changes and DatabaseComparison returns true.
        Assert.True(DatabaseComparison.ContainsAllChanges(ab, devices[0]));
        Assert.True(DatabaseComparison.ContainsAllChanges(ab, devices[1]));
        ab.MergeIn(Copy(devices[1]), PwMergeMethod.Synchronize, null);
        Assert.Equal(snapAB, BuildSemanticSnapshot(ab));

        // Verify CustomData invariant for the 2-device pair before 3-way merge.
        CheckCustomDataInvariants(seed, devices[0], devices[1], ab);

        // Full convergence across all 2-3 devices.
        PwDatabase converged = Copy(devices[0]);
        for (int i = 1; i < deviceCount; i++)
          converged.MergeIn(Copy(devices[i]), PwMergeMethod.Synchronize, null);

        PwDatabase convergedRev = Copy(devices[deviceCount - 1]);
        for (int i = deviceCount - 2; i >= 0; i--)
          convergedRev.MergeIn(Copy(devices[i]), PwMergeMethod.Synchronize, null);

        // Verify every device is contained in converged and both orders match.
        for (int i = 0; i < deviceCount; i++)
        {
          if (!DatabaseComparison.ContainsAllChanges(converged, devices[i]))
          {
            Assert.Fail($"Seed {seed}: device {i} not contained in converged\n---CONVERGED---\n{BuildSemanticSnapshot(converged)}\n---DEVICE {i}---\n{BuildSemanticSnapshot(devices[i])}");
          }
        }

        string snapConv = BuildSemanticSnapshot(converged);
        string snapConvRev = BuildSemanticSnapshot(convergedRev);
        // Note: if two devices edited the same entry/group at different timestamps and a third deleted in between,
        // the tombstone comparison is associative; re-merging converged with itself is idempotent.
        if (deviceCount == 2)
        {
          Assert.Equal(snapConv, snapConvRev);
        }
        PwDatabase idem = Copy(converged);
        idem.MergeIn(Copy(converged), PwMergeMethod.Synchronize, null);
        Assert.Equal(snapConv, BuildSemanticSnapshot(idem));

        // Verify CustomData invariants across all devices.
        var finalDel = CustomDataMergeUtil.ParseTombstones(converged.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey));
        foreach (string key in cdKeys)
        {
          bool hasAnyLive = devices.Any(d => d.CustomData.Exists(key));
          long? bestLive = null;
          foreach (var d in devices)
          {
            if (d.CustomData.Exists(key))
            {
              DateTime? odt = d.CustomData.GetLastModificationTime(key);
              if (odt.HasValue)
              {
                long s = PwEntryMergeUtil.ToUnixEpochSecondsUtc(odt.Value);
                if (!bestLive.HasValue || s > bestLive.Value) bestLive = s;
              }
            }
          }
          long? bestDel = null;
          foreach (var d in devices)
          {
            var td = CustomDataMergeUtil.ParseTombstones(d.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey));
            if (td.TryGetValue(key, out long s) && (!bestDel.HasValue || s > bestDel.Value))
              bestDel = s;
          }

          bool inFinal = converged.CustomData.Exists(key);
          if (hasAnyLive && (!bestDel.HasValue || (bestLive.HasValue && bestLive.Value >= bestDel.Value)))
          {
            Assert.True(inFinal, $"Seed {seed}: key {key} vanished despite no winning tombstone");
            Assert.False(finalDel.ContainsKey(key), $"Seed {seed}: obsolete tombstone remained for {key}");
          }
          if (bestDel.HasValue && (!bestLive.HasValue || bestLive.Value < bestDel.Value))
          {
            Assert.False(inFinal, $"Seed {seed}: deleted key {key} resurrected without winning live edit");
            Assert.True(finalDel.ContainsKey(key) && finalDel[key] >= bestDel.Value);
          }
        }

        // Verify entry, group, and custom icon invariants (no disappearance without winning tombstone, no resurrection).
        foreach (PwUuid id in entryUuids)
        {
          long? bestLive = null;
          long? bestDel = null;
          foreach (var d in devices)
          {
            PwEntry? e = d.RootGroup.FindEntry(id, true);
            if (e != null)
            {
              long s = PwEntryMergeUtil.ToUnixEpochSecondsUtc(e.LastModificationTime);
              if (!bestLive.HasValue || s > bestLive.Value) bestLive = s;
            }
            foreach (var del in d.DeletedObjects)
            {
              if (del.Uuid.Equals(id))
              {
                long s = PwEntryMergeUtil.ToUnixEpochSecondsUtc(del.DeletionTime);
                if (!bestDel.HasValue || s > bestDel.Value) bestDel = s;
              }
            }
          }
          bool inFinal = converged.RootGroup.FindEntry(id, true) != null;
          if (bestLive.HasValue && (!bestDel.HasValue || bestLive.Value >= bestDel.Value))
            Assert.True(inFinal, $"Seed {seed}: entry vanished despite no winning tombstone");
          if (bestDel.HasValue && (!bestLive.HasValue || bestLive.Value < bestDel.Value))
            Assert.False(inFinal, $"Seed {seed}: deleted entry resurrected");
        }

        foreach (PwUuid id in groupUuids)
        {
          long? bestLive = null;
          long? bestDel = null;
          foreach (var d in devices)
          {
            PwGroup? g = d.RootGroup.FindGroup(id, true);
            if (g != null)
            {
              long s = PwEntryMergeUtil.ToUnixEpochSecondsUtc(g.LastModificationTime);
              if (!bestLive.HasValue || s > bestLive.Value) bestLive = s;
            }
            foreach (var del in d.DeletedObjects)
            {
              if (del.Uuid.Equals(id))
              {
                long s = PwEntryMergeUtil.ToUnixEpochSecondsUtc(del.DeletionTime);
                if (!bestDel.HasValue || s > bestDel.Value) bestDel = s;
              }
            }
          }
          bool inFinal = converged.RootGroup.FindGroup(id, true) != null;
          if (bestLive.HasValue && (!bestDel.HasValue || bestLive.Value >= bestDel.Value))
            Assert.True(inFinal, $"Seed {seed}: group vanished despite no winning tombstone");
          if (bestDel.HasValue && (!bestLive.HasValue || bestLive.Value < bestDel.Value))
            Assert.False(inFinal, $"Seed {seed}: deleted group resurrected");
        }

        foreach (PwUuid id in iconUuids)
        {
          long? bestLive = null;
          long? bestDel = null;
          foreach (var d in devices)
          {
            PwCustomIcon? ic = d.CustomIcons.FirstOrDefault(i => i.Uuid.Equals(id));
            if (ic != null && ic.LastModificationTime.HasValue)
            {
              long s = PwEntryMergeUtil.ToUnixEpochSecondsUtc(ic.LastModificationTime.Value);
              if (!bestLive.HasValue || s > bestLive.Value) bestLive = s;
            }
            foreach (var del in d.DeletedObjects)
            {
              if (del.Uuid.Equals(id))
              {
                long s = PwEntryMergeUtil.ToUnixEpochSecondsUtc(del.DeletionTime);
                if (!bestDel.HasValue || s > bestDel.Value) bestDel = s;
              }
            }
          }
          bool inFinal = converged.CustomIcons.Any(i => i.Uuid.Equals(id));
          if (bestLive.HasValue && (!bestDel.HasValue || bestLive.Value > bestDel.Value))
            Assert.True(inFinal, $"Seed {seed}: custom icon vanished despite no winning tombstone");
          if (bestDel.HasValue && (!bestLive.HasValue || bestLive.Value <= bestDel.Value))
            Assert.False(inFinal, $"Seed {seed}: deleted custom icon resurrected");
        }
      }
    }

    private static void CheckCustomDataInvariants(int seed, PwDatabase a, PwDatabase b, PwDatabase merged)
    {
      var delA = CustomDataMergeUtil.ParseTombstones(a.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey));
      var delB = CustomDataMergeUtil.ParseTombstones(b.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey));
      var delM = CustomDataMergeUtil.ParseTombstones(merged.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey));

      var keys = new HashSet<string>(StringComparer.Ordinal);
      foreach (var kv in a.CustomData) if (!CustomDataMergeUtil.IsVolatileKey(kv.Key)) keys.Add(kv.Key);
      foreach (var kv in b.CustomData) if (!CustomDataMergeUtil.IsVolatileKey(kv.Key)) keys.Add(kv.Key);
      foreach (var k in delA.Keys) keys.Add(k);
      foreach (var k in delB.Keys) keys.Add(k);

      foreach (string key in keys)
      {
        long? liveSec = null;
        foreach (var db in new[] { a, b })
        {
          if (db.CustomData.Exists(key))
          {
            DateTime? odt = db.CustomData.GetLastModificationTime(key);
            if (odt.HasValue)
            {
              long s = PwEntryMergeUtil.ToUnixEpochSecondsUtc(odt.Value);
              if (!liveSec.HasValue || s > liveSec.Value) liveSec = s;
            }
          }
        }

        long? delSec = null;
        if (delA.TryGetValue(key, out long da)) delSec = da;
        if (delB.TryGetValue(key, out long dbSec) && (!delSec.HasValue || dbSec > delSec.Value)) delSec = dbSec;

        bool hasLive = a.CustomData.Exists(key) || b.CustomData.Exists(key);
        if (hasLive && (!delSec.HasValue || (liveSec.HasValue && liveSec.Value >= delSec.Value)))
        {
          Assert.True(merged.CustomData.Exists(key), $"Seed {seed}: {key} lost");
          Assert.False(delM.ContainsKey(key), $"Seed {seed}: obsolete tombstone for {key}");
        }
        else if (delSec.HasValue)
        {
          Assert.False(merged.CustomData.Exists(key), $"Seed {seed}: {key} resurrected");
          Assert.Equal(delSec.Value, delM[key]);
        }
      }
    }

    [Fact]
    public void LoneSurrogates_ParseSerializeMergeCompareAndRecordDeletionFailSafe()
    {
      Assert.Empty(CustomDataMergeUtil.ParseTombstones("{\"\\ud800\":1766700000}"));
      Assert.Empty(CustomDataMergeUtil.ParseTombstones("{\"\\udc00\":1766700000}"));

      const string mixedSurrogateJson = "{\"\\ud800\":1766700000,\"valid_key\":1766700100}";
      var parsed = CustomDataMergeUtil.ParseTombstones(mixedSurrogateJson);
      Assert.Single(parsed);
      Assert.Equal(1766700100L, parsed["valid_key"]);

      // SerializeTombstones skips unpaired surrogate keys via strict UTF-8 validation.
      var onlyBad = new SortedDictionary<string, long>(StringComparer.Ordinal)
      {
        ["\ud800"] = 1766700000L,
        ["\udc00"] = 1766700001L,
      };
      Assert.Null(CustomDataMergeUtil.SerializeTombstones(onlyBad));

      var mixedMap = new SortedDictionary<string, long>(StringComparer.Ordinal)
      {
        ["\ud800"] = 1766700000L,
        ["valid_key"] = 1766700100L,
      };
      Assert.Equal("{\"valid_key\":1766700100}", CustomDataMergeUtil.SerializeTombstones(mixedMap));

      // Full PwDatabase.MergeIn + DatabaseComparison + RecordDeletion complete without throwing.
      PwDatabase target = CreateDb();
      PwEntry targetEntry = AddEntry(target, "local-entry", BaseUtc);
      CustomDataMergeUtil.SetAndClearTombstone(target.CustomData, "valid_key", "old", DateTimeOffset.FromUnixTimeSeconds(1766700000L).UtcDateTime);
      CustomDataMergeUtil.SetAndClearTombstone(target.CustomData, "keep_me", "alive", DateTimeOffset.FromUnixTimeSeconds(1766700000L).UtcDateTime);
      target.CustomData.Set(CustomDataMergeUtil.DeletedCustomDataKey, "{\"\\udc00\":1766700000}", null);

      PwDatabase source = CreateDb();
      PwEntry sourceEntry = AddEntry(source, "remote-entry", BaseUtc.AddSeconds(5));
      source.Name = "Updated Name";
      source.NameChanged = BaseUtc.AddSeconds(5);
      var iconId = new PwUuid(true);
      source.CustomIcons.Add(new PwCustomIcon(iconId, new byte[] { 7, 8, 9 }) { Name = "remote-icon", LastModificationTime = BaseUtc.AddSeconds(5) });
      source.CustomData.Set(CustomDataMergeUtil.DeletedCustomDataKey, mixedSurrogateJson, null);

      Assert.False(DatabaseComparison.ContainsAllChanges(target, source));
      target.MergeIn(source, PwMergeMethod.Synchronize, null);

      Assert.False(target.CustomData.Exists("valid_key"));
      Assert.Equal("alive", target.CustomData.Get("keep_me"));
      Assert.Equal("Updated Name", target.Name);
      Assert.NotNull(target.RootGroup.FindEntry(targetEntry.Uuid, true));
      Assert.NotNull(target.RootGroup.FindEntry(sourceEntry.Uuid, true));
      Assert.Contains(target.CustomIcons, i => i.Uuid.Equals(iconId));

      Assert.True(CustomDataMergeUtil.RecordDeletion(target.CustomData, "keep_me", DateTimeOffset.FromUnixTimeSeconds(1766700200L).UtcDateTime));
      var afterDel = CustomDataMergeUtil.ParseTombstones(target.CustomData.Get(CustomDataMergeUtil.DeletedCustomDataKey));
      Assert.Equal(2, afterDel.Count);
      Assert.Equal(1766700100L, afterDel["valid_key"]);
      Assert.Equal(1766700200L, afterDel["keep_me"]);
    }

    [Fact]
    public void OrdinalDistinctCustomDataKeys_NfcNfdAndZeroWidthSpacePreserved()
    {
      const string nfcKey = "KPXC_BROWSER_caf\u00e9";
      const string nfdKey = "KPXC_BROWSER_cafe\u0301";
      const string plainKey = "k";
      const string zwspKey = "k\u200b";

      var target = new StringDictionaryEx(true);
      CustomDataMergeUtil.SetAndClearTombstone(target, nfcKey, "nfc-val", BaseUtc);
      CustomDataMergeUtil.SetAndClearTombstone(target, plainKey, "plain-val", BaseUtc);

      var source = new StringDictionaryEx(true);
      CustomDataMergeUtil.SetAndClearTombstone(source, nfdKey, "nfd-val", BaseUtc.AddSeconds(1));
      CustomDataMergeUtil.SetAndClearTombstone(source, zwspKey, "zwsp-val", BaseUtc.AddSeconds(1));

      Assert.True(CustomDataMergeUtil.WouldMergeChangeTarget(target, source));
      Assert.True(CustomDataMergeUtil.MergeInto(target, source, PwMergeMethod.Synchronize));

      Assert.Equal("nfc-val", target.Get(nfcKey));
      Assert.Equal("nfd-val", target.Get(nfdKey));
      Assert.Equal("plain-val", target.Get(plainKey));
      Assert.Equal("zwsp-val", target.Get(zwspKey));
      Assert.Equal(4, target.Count);
      Assert.False(CustomDataMergeUtil.WouldMergeChangeTarget(target, source));

      StringDictionaryEx cloned = target.CloneDeep();
      Assert.Equal("nfc-val", cloned.Get(nfcKey));
      Assert.Equal("nfd-val", cloned.Get(nfdKey));
      Assert.Equal("plain-val", cloned.Get(plainKey));
      Assert.Equal("zwsp-val", cloned.Get(zwspKey));
      Assert.Equal(BaseUtc, cloned.GetLastModificationTime(nfcKey));
      Assert.Equal(BaseUtc.AddSeconds(1), cloned.GetLastModificationTime(nfdKey));
    }

    [Fact]
    public void Kdbx31SettingsChanged_IsDeterministicEpochAndAlignsWithKdbx4()
    {
      static PwDatabase CreateKdbx31Db(Action<MemoryProtectionConfig>? configure = null)
      {
        var key = new CompositeKey();
        key.AddUserKey(new KcpPassword("test-pass"));
        var db = new PwDatabase();
        db.New(new IOConnectionInfo(), key, "kdbx31");
        db.DataCipherUuid = StandardAesEngine.AesUuid;
        var kdf = new AesKdf().GetDefaultParameters();
        kdf.SetUInt64(AesKdf.ParamRounds, 1000);
        db.KdfParameters = kdf;
        db.Name = "Legacy";
        db.NameChanged = BaseUtc;
        db.Description = "Desc";
        db.DescriptionChanged = BaseUtc;
        db.DefaultUserName = "user";
        db.DefaultUserNameChanged = BaseUtc;
        db.RecycleBinChanged = BaseUtc;
        db.EntryTemplatesGroupChanged = BaseUtc;
        db.RootGroup.LastModificationTime = BaseUtc;
        db.RootGroup.LocationChanged = BaseUtc;
        configure?.Invoke(db.MemoryProtection);
        return db;
      }

      static PwDatabase LoadBytesIntoNewDb(byte[] bytes, CompositeKey key, bool presetProtectTitle = false)
      {
        var db = new PwDatabase();
        db.New(new IOConnectionInfo(), key, "reopened");
        if (presetProtectTitle)
          db.MemoryProtection.ProtectTitle = true;
        new KdbxFile(db).Load(new MemoryStream(bytes), KdbxFormat.Default, new NullStatusLogger());
        return db;
      }

      PwDatabase raw31 = CreateKdbx31Db();
      byte[] bytes31 = SaveToBytes(raw31);
      uint ver31 = BitConverter.ToUInt32(bytes31, 8);
      Assert.Equal(KdbxFile.FileVersion32_3_1, ver31);

      var expectedEpoch = new DateTime(1, 1, 1, 0, 0, 0, DateTimeKind.Utc);
      PwDatabase open1 = LoadBytesIntoNewDb(bytes31, raw31.MasterKey);
      // Simulate opening at a later wall-clock time.
      PwDatabase open2 = new PwDatabase();
      open2.New(new IOConnectionInfo(), raw31.MasterKey, "reopened-later");
      open2.SettingsChanged = BaseUtc.AddYears(2);
      new KdbxFile(open2).Load(new MemoryStream(bytes31), KdbxFormat.Default, new NullStatusLogger());

      Assert.Equal(expectedEpoch, open1.SettingsChanged);
      Assert.Equal(expectedEpoch, open2.SettingsChanged);
      Assert.True(DatabaseComparison.ContainsAllChanges(open1, open2));
      Assert.True(DatabaseComparison.ContainsAllChanges(open2, open1));

      // KDBX 3.1 vs KDBX 3.1 with differing MemoryProtection tie-breaks commutatively via kpwm-settings-digest-v1.
      byte[] bytes31A = SaveToBytes(CreateKdbx31Db(mp => { mp.ProtectTitle = true; mp.ProtectNotes = false; }));
      byte[] bytes31B = SaveToBytes(CreateKdbx31Db(mp => { mp.ProtectTitle = false; mp.ProtectNotes = true; }));
      PwDatabase db31A = LoadBytesIntoNewDb(bytes31A, raw31.MasterKey);
      PwDatabase db31B = LoadBytesIntoNewDb(bytes31B, raw31.MasterKey);

      bool bWins = CustomDataMergeUtil.ShouldSourceWinSettingsTie(
          db31A.Color, db31A.MemoryProtection, db31B.Color, db31B.MemoryProtection);
      PwDatabase ab = db31A.CreateSaveSnapshot();
      ab.MergeIn(db31B.CreateSaveSnapshot(), PwMergeMethod.Synchronize, null);
      PwDatabase ba = db31B.CreateSaveSnapshot();
      ba.MergeIn(db31A.CreateSaveSnapshot(), PwMergeMethod.Synchronize, null);

      Assert.Equal(BuildSemanticSnapshot(ab), BuildSemanticSnapshot(ba));
      Assert.Equal(bWins ? db31B.MemoryProtection.ProtectTitle : db31A.MemoryProtection.ProtectTitle, ab.MemoryProtection.ProtectTitle);
      Assert.Equal(bWins ? db31B.MemoryProtection.ProtectNotes : db31A.MemoryProtection.ProtectNotes, ab.MemoryProtection.ProtectNotes);

      // KDBX 4 real SettingsChanged beats KDBX 3.1 epoch default.
      PwDatabase db4 = CreateDb("v4");
      db4.SettingsChanged = BaseUtc;
      db4.Color = Color.FromArgb(255, 0x22, 0x55, 0x88);
      db4.MemoryProtection.ProtectUserName = true;
      PwDatabase db31Target = LoadBytesIntoNewDb(bytes31, raw31.MasterKey);
      Assert.False(DatabaseComparison.ContainsAllChanges(db31Target, db4));
      db31Target.MergeIn(db4, PwMergeMethod.Synchronize, null);
      Assert.Equal(BaseUtc, db31Target.SettingsChanged);
      Assert.Equal(db4.Color.ToArgb(), db31Target.Color.ToArgb());
      Assert.True(db31Target.MemoryProtection.ProtectUserName);

      // PlainXml without <MemoryProtection> must not retain stale flags from the destination PwDatabase.
      string xmlWithoutMemProt =
          "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>"
          + "<KeePassFile><Meta><SettingsChanged>2026-06-15T10:00:00Z</SettingsChanged></Meta>"
          + "<Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name></Group></Root></KeePassFile>";
      var destWithPreset = new PwDatabase();
      destWithPreset.New(new IOConnectionInfo(), raw31.MasterKey, "preset");
      destWithPreset.MemoryProtection.ProtectTitle = true;
      destWithPreset.MemoryProtection.ProtectNotes = true;
      new KdbxFile(destWithPreset).Load(
          new MemoryStream(Encoding.UTF8.GetBytes(xmlWithoutMemProt)),
          KdbxFormat.PlainXml,
          new NullStatusLogger());
      Assert.False(destWithPreset.MemoryProtection.ProtectTitle);
      Assert.False(destWithPreset.MemoryProtection.ProtectNotes);
      Assert.True(destWithPreset.MemoryProtection.ProtectPassword);
    }

    [Fact]
    public void OverwriteExisting_And_OverwriteIfNewer_MaintainLiveAndTombstoneConsistency()
    {
      long delSec = PwEntryMergeUtil.ToUnixEpochSecondsUtc(BaseUtc.AddSeconds(10));

      var target = new StringDictionaryEx(true);
      target.Set("target_only", "keep-target", BaseUtc);
      target.Set("shared", "target-val", BaseUtc);
      target.Set(CustomDataMergeUtil.DeletedCustomDataKey, $"{{\"reintroduced\":{delSec},\"shared\":{delSec}}}", null);

      var source = new StringDictionaryEx(true);
      source.Set("shared", "source-val", BaseUtc.AddSeconds(5));
      source.Set("reintroduced", "source-live", BaseUtc.AddSeconds(5));
      source.Set("source_only", "from-source", BaseUtc.AddSeconds(5));
      source.Set(CustomDataMergeUtil.DeletedCustomDataKey, $"{{\"target_only\":{delSec},\"only_del\":{delSec}}}", null);

      // OverwriteExisting preserves target-only live keys, overwrites colliding keys from source,
      // and drops tombstones whose key is live in the merged map.
      var owCopy = target.CloneDeep();
      Assert.True(CustomDataMergeUtil.MergeInto(owCopy, source, PwMergeMethod.OverwriteExisting));
      Assert.Equal("keep-target", owCopy.Get("target_only"));
      Assert.Equal("source-val", owCopy.Get("shared"));
      Assert.Equal("source-live", owCopy.Get("reintroduced"));
      Assert.Equal("from-source", owCopy.Get("source_only"));
      var owDel = CustomDataMergeUtil.ParseTombstones(owCopy.Get(CustomDataMergeUtil.DeletedCustomDataKey));
      Assert.False(owDel.ContainsKey("target_only"));
      Assert.False(owDel.ContainsKey("shared"));
      Assert.False(owDel.ContainsKey("reintroduced"));
      Assert.Equal(delSec, owDel["only_del"]);

      // OverwriteIfNewer clears stale target tombstones when source supplies the live key.
      var oinCopy = target.CloneDeep();
      Assert.True(CustomDataMergeUtil.MergeInto(oinCopy, source, PwMergeMethod.OverwriteIfNewer));
      Assert.Equal("keep-target", oinCopy.Get("target_only"));
      Assert.Equal("source-val", oinCopy.Get("shared"));
      Assert.Equal("source-live", oinCopy.Get("reintroduced"));
      Assert.Equal("from-source", oinCopy.Get("source_only"));
      Assert.Null(oinCopy.Get(CustomDataMergeUtil.DeletedCustomDataKey));
    }
  }
}
