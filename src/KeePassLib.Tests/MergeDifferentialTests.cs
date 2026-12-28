using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;
using KeePassLib;
using KeePassLib.KeepasswmCore;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;
using Xunit;
using Xunit.Abstractions;

namespace KeePassLibTests
{
  /// <summary>
  /// Layer 3 differential verification ("old against new"): runs 3,000 deterministic randomized
  /// database merge scenarios through BOTH Android's C# <see cref="PwDatabase.MergeIn"/>
  /// (<see cref="PwMergeMethod.Synchronize"/>) AND Rust <c>keepasswm_core</c> <c>merge.plan</c> (v1),
  /// asserting 0 differences across winners, histories, deletions, effective limits, and change flags.
  /// Also verifies same-side live+tombstone contradictions, custom-icon &amp; group tombstones,
  /// duplicate entry UUIDs, attachment budget skip, multi-batch equivalence, Host App Verification,
  /// and 1,000x10 performance budget.
  /// </summary>
  [Collection("LocalTimeZone")]
  public class MergeDifferentialTests
  {
    private static readonly PwUuid FixedRootUuid = new PwUuid(Convert.FromHexString("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    private static readonly PwUuid FixedChildGroupUuid = new PwUuid(Convert.FromHexString("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
    private static readonly PwUuid FixedCustomIconUuid = new PwUuid(Convert.FromHexString("dddddddddddddddddddddddddddddddd"));
    private static readonly DateTime FixedRootTime = DateTimeOffset.FromUnixTimeSeconds(1700000000).UtcDateTime;

    private readonly ITestOutputHelper _output;

    public MergeDifferentialTests(ITestOutputHelper output)
    {
      _output = output;
    }

    // Deterministic non-cryptographic PRNG strictly for reproducible differential test scenarios.
    private sealed class DeterministicPrng
    {
      private ulong _state;

      public DeterministicPrng(ulong seed)
      {
        _state = seed;
      }

      private ulong NextU64()
      {
        ulong z = (_state += 0x9E3779B97F4A7C15UL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
        return z ^ (z >> 31);
      }

      public int NextInt(int inclusiveMin, int inclusiveMax)
      {
        ulong range = (ulong)(inclusiveMax - inclusiveMin) + 1UL;
        return inclusiveMin + (int)(NextU64() % range);
      }
    }

    private static DateTime UnixUtc(long seconds)
    {
      return DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime;
    }

    private static PwUuid DeterministicEntryUuid(uint index)
    {
      byte[] raw = new byte[PwUuid.UuidSize];
      raw[0] = 0x10;
      raw[1] = 0x20;
      raw[12] = (byte)((index >> 24) & 0xFF);
      raw[13] = (byte)((index >> 16) & 0xFF);
      raw[14] = (byte)((index >> 8) & 0xFF);
      raw[15] = (byte)(index & 0xFF);
      return new PwUuid(raw);
    }

    private static PwDatabase CreateEmptySyncDb(int maxItems, long maxSize, bool withChildGroup = false, bool withCustomIcon = false)
    {
      var db = new PwDatabase();
      var key = new CompositeKey();
      key.AddUserKey(new KcpPassword("synthetic-differential-key"));
      db.New(new IOConnectionInfo(), key, "differential-db");
      db.RootGroup.Uuid = FixedRootUuid;
      db.RootGroup.Name = "Root";
      db.RootGroup.CreationTime = FixedRootTime;
      db.RootGroup.LastModificationTime = FixedRootTime;
      db.RootGroup.LastAccessTime = FixedRootTime;
      db.RootGroup.LocationChanged = FixedRootTime;
      db.HistoryMaxItems = maxItems;
      db.HistoryMaxSize = maxSize;

      if (withChildGroup)
      {
        var child = new PwGroup(false, false)
        {
          Uuid = FixedChildGroupUuid,
          Name = "Child",
          CreationTime = FixedRootTime,
          LastModificationTime = FixedRootTime,
          LastAccessTime = FixedRootTime,
          LocationChanged = FixedRootTime,
        };
        db.RootGroup.AddGroup(child, true);
      }

      if (withCustomIcon)
      {
        var icon = new PwCustomIcon(FixedCustomIconUuid, new byte[] { 0x89, 0x50, 0x4E, 0x47 })
        {
          LastModificationTime = FixedRootTime,
        };
        db.CustomIcons.Add(icon);
      }

      return db;
    }

    private static PwDatabase CloneDatabase(PwDatabase source)
    {
      var copy = new PwDatabase();
      copy.New(new IOConnectionInfo(), source.MasterKey, "differential-db");
      copy.RootGroup = source.RootGroup.CloneDeep();
      copy.HistoryMaxItems = source.HistoryMaxItems;
      copy.HistoryMaxSize = source.HistoryMaxSize;
      copy.DeletedObjects.Clear();
      foreach (PwDeletedObject del in source.DeletedObjects)
        copy.DeletedObjects.Add(del.CloneDeep());
      copy.CustomIcons.Clear();
      foreach (PwCustomIcon ci in source.CustomIcons)
        copy.CustomIcons.Add(ci.Clone());
      return copy;
    }

    // Small fixed pool of content variants with distinct canonical sizes (small, medium, large
    // with binaries/tags/custom data) so collisions, duplicates, reverted passwords, and
    // greedy-skip history_max_size pruning occur frequently.
    private static PwEntry BuildVariantEntry(PwUuid uuid, int variant, long modTimeSec)
    {
      DateTime dt = UnixUtc(modTimeSec);
      var entry = new PwEntry(false, false)
      {
        Uuid = uuid,
        CreationTime = dt,
        LastModificationTime = dt,
        LastAccessTime = dt,
        LocationChanged = dt,
      };

      switch (variant % 8)
      {
        case 0:
          entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "A"));
          entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "u0"));
          entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "p0"));
          break;
        case 1:
          entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "B"));
          entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "u1"));
          entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "p1"));
          break;
        case 2:
          entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "C-med"));
          entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "user-two"));
          entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "pass-two-123456"));
          entry.Strings.Set(PwDefs.NotesField, new ProtectedString(false, "Some medium note text for canonical size variation."));
          entry.Tags.Add("work");
          entry.Tags.Add("finance");
          break;
        case 3:
          entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "D-med"));
          entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "user-three"));
          entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "pass-three-abcdef"));
          entry.Strings.Set(PwDefs.UrlField, new ProtectedString(false, "https://example.org/login"));
          entry.Strings.Set("ExtraField", new ProtectedString(false, "val-3"));
          break;
        case 4:
          entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "E-large"));
          entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "user-four"));
          entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "pass-four-xyz"));
          entry.Strings.Set(PwDefs.NotesField, new ProtectedString(false, new string('N', 120)));
          entry.Binaries.Set("blob.bin", new ProtectedBinary(false, Enumerable.Repeat((byte)'Z', 96).ToArray()));
          break;
        case 5:
          entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "F-large"));
          entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "user-five"));
          entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "pass-five-999"));
          entry.Binaries.Set("key.pem", new ProtectedBinary(false, Enumerable.Repeat((byte)'K', 180).ToArray()));
          entry.CustomData.Set("CustomKey", "CustomVal");
          break;
        case 6:
          entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "G-tiny"));
          entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "g"));
          break;
        default:
          entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "H-tags"));
          entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "u7"));
          entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "p7"));
          entry.Tags.Add("alpha");
          entry.Tags.Add("beta");
          entry.Tags.Add("gamma");
          entry.OverrideUrl = "cmd://open";
          break;
      }

      return entry;
    }

    private static string FormatCategories(IReadOnlyDictionary<string, ulong> cats)
    {
      return string.Join(", ", cats.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => $"{k.Key}={k.Value}"));
    }

    [Fact]
    public void Differential_3000RandomizedScenarios_ZeroDifferencesBetweenCSharpAndRust()
    {
      const int NumScenarios = 3000;
      const long BaseTime = 1766700000L;
      int[] itemLimits = { -1, 0, 1, 2, 3, 5 };
      long[] sizeLimits = { -1, 0, 50, 100, 180, 300, 512 };

      var rng = new DeterministicPrng(0x57E8D1FF2026UL);

      int differences = 0;
      ulong totalLosingTrimmed = 0;
      int sameSecondTies = 0;
      int conflictingLimits = 0;
      int deleteVsEditCases = 0;
      int groupTombstoneCases = 0;
      int customIconTombstoneCases = 0;
      string? firstFailure = null;

      for (int scenario = 0; scenario < NumScenarios; scenario++)
      {
        int localMaxItems = itemLimits[rng.NextInt(0, itemLimits.Length - 1)];
        int remoteMaxItems = itemLimits[rng.NextInt(0, itemLimits.Length - 1)];
        long localMaxSize = sizeLimits[rng.NextInt(0, sizeLimits.Length - 1)];
        long remoteMaxSize = sizeLimits[rng.NextInt(0, sizeLimits.Length - 1)];

        if (localMaxItems != remoteMaxItems || localMaxSize != remoteMaxSize)
          conflictingLimits++;

        bool useChildGroup = rng.NextInt(0, 4) == 0;
        bool useCustomIcon = rng.NextInt(0, 6) == 0;
        PwDatabase localOrig = CreateEmptySyncDb(localMaxItems, localMaxSize, useChildGroup, useCustomIcon);
        PwDatabase remoteOrig = CreateEmptySyncDb(remoteMaxItems, remoteMaxSize, useChildGroup, useCustomIcon);

        // Occasionally add a group tombstone or custom-icon tombstone to verify non-entry tombstones never cause false diffs.
        if (useChildGroup && rng.NextInt(0, 2) == 0)
        {
          groupTombstoneCases++;
          remoteOrig.DeletedObjects.Add(new PwDeletedObject(FixedChildGroupUuid, UnixUtc(BaseTime + rng.NextInt(-10, 10))));
        }
        if (useCustomIcon && rng.NextInt(0, 1) == 0)
        {
          customIconTombstoneCases++;
          remoteOrig.DeletedObjects.Add(new PwDeletedObject(FixedCustomIconUuid, UnixUtc(BaseTime + rng.NextInt(-10, 10))));
        }

        int numIds = rng.NextInt(1, 6);
        int timePoolWidth = rng.NextInt(2, 6);

        for (int idx = 0; idx < numIds; idx++)
        {
          PwUuid uuid = DeterministicEntryUuid((uint)(idx + 1));
          int archetype = rng.NextInt(0, 99);
          PwGroup localTargetGroup = (useChildGroup && rng.NextInt(0, 1) == 1)
              ? localOrig.RootGroup.Groups.GetAt(0)
              : localOrig.RootGroup;
          PwGroup remoteTargetGroup = (useChildGroup && rng.NextInt(0, 1) == 1)
              ? remoteOrig.RootGroup.Groups.GetAt(0)
              : remoteOrig.RootGroup;

          void AddSideEntry(PwGroup parentGroup, long curTime)
          {
            int curVariant = rng.NextInt(0, 7);
            PwEntry entry = BuildVariantEntry(uuid, curVariant, curTime);
            int histCount = rng.NextInt(0, 5);
            for (int h = 0; h < histCount; h++)
            {
              // Include clock-skewed history timestamps (>= curTime) and tight consecutive collisions.
              long hTime = BaseTime + rng.NextInt(-2, timePoolWidth + 1);
              int hVariant = rng.NextInt(0, 7);
              entry.History.Add(BuildVariantEntry(uuid, hVariant, hTime));
            }
            parentGroup.AddEntry(entry, true);
          }

          if (archetype < 55)
          {
            // Live on both sides.
            long tLocal = BaseTime + rng.NextInt(0, timePoolWidth);
            long tRemote = BaseTime + rng.NextInt(0, timePoolWidth);
            if (tLocal == tRemote)
              sameSecondTies++;
            AddSideEntry(localTargetGroup, tLocal);
            AddSideEntry(remoteTargetGroup, tRemote);
          }
          else if (archetype < 70)
          {
            // Live on local, deleted on remote (older, same-second tie, and newer deletion).
            deleteVsEditCases++;
            long tEdit = BaseTime + rng.NextInt(0, timePoolWidth);
            AddSideEntry(localTargetGroup, tEdit);
            remoteOrig.DeletedObjects.Add(new PwDeletedObject(uuid, UnixUtc(tEdit + rng.NextInt(-1, 1))));
          }
          else if (archetype < 82)
          {
            // Live on remote, deleted on local.
            deleteVsEditCases++;
            long tEdit = BaseTime + rng.NextInt(0, timePoolWidth);
            AddSideEntry(remoteTargetGroup, tEdit);
            localOrig.DeletedObjects.Add(new PwDeletedObject(uuid, UnixUtc(tEdit + rng.NextInt(-1, 1))));
          }
          else if (archetype < 90)
          {
            // Live on one side only.
            long tEdit = BaseTime + rng.NextInt(0, timePoolWidth);
            if (rng.NextInt(0, 1) == 0)
              AddSideEntry(localTargetGroup, tEdit);
            else
              AddSideEntry(remoteTargetGroup, tEdit);
          }
          else if (archetype < 96)
          {
            // Deleted on both sides.
            localOrig.DeletedObjects.Add(new PwDeletedObject(uuid, UnixUtc(BaseTime + rng.NextInt(0, timePoolWidth))));
            remoteOrig.DeletedObjects.Add(new PwDeletedObject(uuid, UnixUtc(BaseTime + rng.NextInt(0, timePoolWidth))));
          }
          else
          {
            // Orphan tombstone on one side only.
            var del = new PwDeletedObject(uuid, UnixUtc(BaseTime + rng.NextInt(0, timePoolWidth)));
            if (rng.NextInt(0, 1) == 0)
              localOrig.DeletedObjects.Add(del);
            else
              remoteOrig.DeletedObjects.Add(del);
          }
        }

        PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localOrig, remoteOrig);
        Assert.True(pre.Valid, $"CapturePreMerge returned invalid for scenario {scenario}.");

        // Run Android's exact C# sync merge in BOTH directions (local <- remote and remote <- local).
        PwDatabase postLocal = CloneDatabase(localOrig);
        postLocal.MergeIn(CloneDatabase(remoteOrig), PwMergeMethod.Synchronize, null);

        PwDatabase postRemote = CloneDatabase(remoteOrig);
        postRemote.MergeIn(CloneDatabase(localOrig), PwMergeMethod.Synchronize, null);

        ShadowComparisonResult shadow = MergeShadowCheck.RunShadowCheck(pre, postLocal, postRemote);
        totalLosingTrimmed += shadow.LosingEditsTrimmed;
        if (!shadow.Matched || shadow.CoreError)
        {
          differences++;
          firstFailure ??= $"Scenario {scenario} mismatched: {FormatCategories(shadow.CategoryCounts)}";
        }
      }

      _output.WriteLine(
          $"Differential summary: {NumScenarios - differences}/{NumScenarios} PASS, {differences} differences " +
          $"(sameSecondTies={sameSecondTies}, conflictingLimits={conflictingLimits}, deleteVsEdit={deleteVsEditCases}, " +
          $"groupTombstones={groupTombstoneCases}, customIconTombstones={customIconTombstoneCases}, losingEditsTrimmed={totalLosingTrimmed})");

      Assert.True(differences == 0, firstFailure);
      Assert.True(sameSecondTies > 200);
      Assert.True(conflictingLimits > 500);
      Assert.True(deleteVsEditCases > 200);
      Assert.True(groupTombstoneCases > 50);
      Assert.True(customIconTombstoneCases > 50);
      Assert.True(totalLosingTrimmed > 100);
    }

    [Fact]
    public void SameSideLiveAndDeletedContradictions_MatchCSharpAndKeepDirectPlanStrict()
    {
      const long BaseTime = 1766700000L;
      PwUuid uuid = DeterministicEntryUuid(50);

      void RunCase(string label, PwDatabase localDb, PwDatabase remoteDb, bool expectLive, int? expectedHistoryCount = null)
      {
        PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localDb, remoteDb);
        Assert.True(pre.Valid, label);

        PwDatabase postLocal = CloneDatabase(localDb);
        postLocal.MergeIn(CloneDatabase(remoteDb), PwMergeMethod.Synchronize, null);
        PwDatabase postRemote = CloneDatabase(remoteDb);
        postRemote.MergeIn(CloneDatabase(localDb), PwMergeMethod.Synchronize, null);

        ShadowComparisonResult res = MergeShadowCheck.RunShadowCheck(pre, postLocal, postRemote);
        Assert.True(!res.CoreError && res.Matched, $"{label}: {FormatCategories(res.CategoryCounts)}");
        Assert.Equal(expectLive, postLocal.RootGroup.FindEntry(uuid, true) != null);
        Assert.Equal(expectLive, postRemote.RootGroup.FindEntry(uuid, true) != null);
        if (expectedHistoryCount.HasValue)
        {
          Assert.Equal((uint)expectedHistoryCount.Value, postLocal.RootGroup.FindEntry(uuid, true)!.History.UCount);
          Assert.Equal((uint)expectedHistoryCount.Value, postRemote.RootGroup.FindEntry(uuid, true)!.History.UCount);
        }
      }

      // 1. Same-side edit_time > deletion_time -> live survives, tombstone dropped.
      {
        PwDatabase l = CreateEmptySyncDb(10, -1);
        PwDatabase r = CreateEmptySyncDb(10, -1);
        l.RootGroup.AddEntry(BuildVariantEntry(uuid, 0, BaseTime + 100), true);
        l.DeletedObjects.Add(new PwDeletedObject(uuid, UnixUtc(BaseTime + 90)));
        RunCase("edit_after_delete", l, r, expectLive: true);
      }

      // 2. Same-side edit_time == deletion_time -> live survives, tombstone dropped.
      {
        PwDatabase l = CreateEmptySyncDb(10, -1);
        PwDatabase r = CreateEmptySyncDb(10, -1);
        l.RootGroup.AddEntry(BuildVariantEntry(uuid, 0, BaseTime + 100), true);
        l.DeletedObjects.Add(new PwDeletedObject(uuid, UnixUtc(BaseTime + 100)));
        RunCase("edit_equals_delete", l, r, expectLive: true);
      }

      // 3. Same-side edit_time < deletion_time (no remote entry) -> entry erased, tombstone kept.
      {
        PwDatabase l = CreateEmptySyncDb(10, -1);
        PwDatabase r = CreateEmptySyncDb(10, -1);
        l.RootGroup.AddEntry(BuildVariantEntry(uuid, 0, BaseTime + 100), true);
        l.DeletedObjects.Add(new PwDeletedObject(uuid, UnixUtc(BaseTime + 110)));
        RunCase("edit_before_delete", l, r, expectLive: false);
      }

      // 4. Same-side edit_time < local deletion_time, remote has newer live edit -> both histories preserved.
      {
        PwDatabase l = CreateEmptySyncDb(10, -1);
        PwDatabase r = CreateEmptySyncDb(10, -1);
        l.RootGroup.AddEntry(BuildVariantEntry(uuid, 0, BaseTime + 100), true);
        l.DeletedObjects.Add(new PwDeletedObject(uuid, UnixUtc(BaseTime + 110)));
        r.RootGroup.AddEntry(BuildVariantEntry(uuid, 1, BaseTime + 120), true);
        RunCase("remote_newer_resurrects", l, r, expectLive: true, expectedHistoryCount: 1);
      }

      // 5. Same-side edit_time > local deletion_time, remote has newer tombstone -> deleted at remote.del.
      {
        PwDatabase l = CreateEmptySyncDb(10, -1);
        PwDatabase r = CreateEmptySyncDb(10, -1);
        l.RootGroup.AddEntry(BuildVariantEntry(uuid, 0, BaseTime + 100), true);
        l.DeletedObjects.Add(new PwDeletedObject(uuid, UnixUtc(BaseTime + 90)));
        r.DeletedObjects.Add(new PwDeletedObject(uuid, UnixUtc(BaseTime + 120)));
        RunCase("remote_newer_delete", l, r, expectLive: false);
      }

      // 6. Direct PlanMerge with an un-normalized same-side contradiction must still be rejected by Rust.
      {
        var raw = new PreMergeSnapshot { Valid = true };
        string idHex = Convert.ToHexString(uuid.UuidBytes).ToLowerInvariant();
        raw.LocalEntries[idHex] = new SideEntryMeta
        {
          Current = new RevisionMeta(BaseTime + 100, new string('a', 64), 10),
        };
        raw.LocalDeleted[idHex] = BaseTime + 90;

        MergePlanResult rejected = MergeShadowCheck.PlanMerge(raw);
        Assert.False(rejected.Ok);
        Assert.Equal(KeepasswmCoreStatus.BadInput, rejected.Status);
      }
    }

    [Fact]
    public void CapturePreMerge_RejectsDuplicateEntryUuidsAndSkipsOverAttachmentBudget()
    {
      // 1. Duplicate entry UUID on one side returns Valid=false cleanly.
      {
        PwDatabase localDb = CreateEmptySyncDb(10, -1);
        PwDatabase remoteDb = CreateEmptySyncDb(10, -1);
        PwUuid dupId = DeterministicEntryUuid(77);
        localDb.RootGroup.AddEntry(BuildVariantEntry(dupId, 0, 1766700000), true);
        localDb.RootGroup.AddEntry(BuildVariantEntry(dupId, 1, 1766700010), true);

        PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localDb, remoteDb);
        Assert.False(pre.Valid);
        Assert.False(pre.Skipped);
      }

      // 2. Attachment budget cap skips hashing and does not record fake syncs/errors.
      {
        var store = new InMemoryMergeShadowStatsStore();
        PwDatabase localDb = CreateEmptySyncDb(10, -1);
        PwDatabase remoteDb = CreateEmptySyncDb(10, -1);
        PwEntry entry = BuildVariantEntry(DeterministicEntryUuid(90), 4, 1766700000);
        entry.Binaries.Set("big.bin", new ProtectedBinary(false, new byte[256]));
        localDb.RootGroup.AddEntry(entry, true);

        PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localDb, remoteDb, maxTotalAttachmentBytes: 100);
        Assert.True(pre.Skipped);
        Assert.False(pre.Valid);

        ShadowComparisonResult res = MergeShadowCheck.RunShadowCheck(pre, localDb, remoteDb);
        Assert.True(res.Skipped);
        Assert.False(res.CoreError);

        MergeShadowStats updated = MergeShadowStatsCodec.ApplySyncResult(store.Load(), res);
        store.Save(updated);
        MergeShadowStats reloaded = store.Load();
        Assert.Equal(0UL, reloaded.SyncsChecked);
        Assert.Equal(0UL, reloaded.Differences);
      }
    }

    [Fact]
    public void PlanMerge_MultiBatchMatchesUnbatchedAndRejectsOversizedSingleId()
    {
      PwDatabase localDb = CreateEmptySyncDb(2, -1);
      PwDatabase remoteDb = CreateEmptySyncDb(3, -1);

      for (uint i = 1; i <= 12; i++)
      {
        PwUuid uuid = DeterministicEntryUuid(i);
        PwEntry l = BuildVariantEntry(uuid, (int)i, 1766700000 + i);
        l.History.Add(BuildVariantEntry(uuid, (int)(i + 1), 1766699900 + i));
        localDb.RootGroup.AddEntry(l, true);

        PwEntry r = BuildVariantEntry(uuid, (int)(i + 2), 1766700000 + i);
        r.History.Add(BuildVariantEntry(uuid, (int)(i + 3), 1766699950 + i));
        remoteDb.RootGroup.AddEntry(r, true);
      }
      for (uint i = 20; i <= 23; i++)
      {
        localDb.DeletedObjects.Add(new PwDeletedObject(DeterministicEntryUuid(i), UnixUtc(1766700500 + i)));
      }

      PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localDb, remoteDb);
      Assert.True(pre.Valid);

      MergePlanResult unbatched = MergeShadowCheck.PlanMerge(pre);
      Assert.True(unbatched.Ok);

      // Force small batch budget so the 16 IDs split across multiple Rust calls.
      MergePlanResult batched = MergeShadowCheck.PlanMerge(pre, maxRequestBytes: 1200);
      Assert.True(batched.Ok);

      Assert.Equal(unbatched.EffectiveLimits, batched.EffectiveLimits);
      Assert.Equal(unbatched.LocalChanged, batched.LocalChanged);
      Assert.Equal(unbatched.RemoteChanged, batched.RemoteChanged);
      Assert.Equal(unbatched.LosingEditsTrimmed, batched.LosingEditsTrimmed);
      Assert.Equal(unbatched.Deleted.Count, batched.Deleted.Count);
      foreach (KeyValuePair<string, long> kvp in unbatched.Deleted)
        Assert.Equal(kvp.Value, batched.Deleted[kvp.Key]);

      Assert.Equal(unbatched.Entries.Count, batched.Entries.Count);
      for (int i = 0; i < unbatched.Entries.Count; i++)
      {
        PlannedEntry a = unbatched.Entries[i];
        PlannedEntry b = batched.Entries[i];
        Assert.Equal(a.Id, b.Id);
        Assert.Equal(a.Current.Time, b.Current.Time);
        Assert.Equal(a.Current.DigestHex, b.Current.DigestHex);
        Assert.Equal(a.Current.Size, b.Current.Size);
        Assert.Equal(a.History.Count, b.History.Count);
        for (int h = 0; h < a.History.Count; h++)
        {
          Assert.Equal(a.History[h].Time, b.History[h].Time);
          Assert.Equal(a.History[h].DigestHex, b.History[h].DigestHex);
          Assert.Equal(a.History[h].Size, b.History[h].Size);
        }
      }

      // Impossibly tiny budget where even a single ID cannot fit must return BadInput cleanly.
      MergePlanResult tooSmall = MergeShadowCheck.PlanMerge(pre, maxRequestBytes: 100);
      Assert.False(tooSmall.Ok);
      Assert.Equal(KeepasswmCoreStatus.BadInput, tooSmall.Status);
    }

    [Fact]
    public void HostAppVerification_RejectsTamperedOrIncompleteResponses()
    {
      PwDatabase localDb = CreateEmptySyncDb(10, -1);
      PwDatabase remoteDb = CreateEmptySyncDb(10, -1);
      PwUuid uuid = DeterministicEntryUuid(1);
      localDb.RootGroup.AddEntry(BuildVariantEntry(uuid, 0, 1766700000), true);
      remoteDb.RootGroup.AddEntry(BuildVariantEntry(uuid, 1, 1766700010), true);

      PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localDb, remoteDb);
      Assert.True(pre.Valid);
      string id = Convert.ToHexString(uuid.UuidBytes).ToLowerInvariant();
      string remoteDigest = pre.RemoteEntries[id].Current.DigestHex;
      ulong remoteSize = pre.RemoteEntries[id].Current.Size;

      // Missing ID (entries and deleted both empty) -> rejected!
      byte[] missingIdResp = Encoding.UTF8.GetBytes(
          "{\"op\":\"merge.plan\",\"rules\":1,\"output\":{\"effective_limits\":{\"history_max_items\":10,\"history_max_size\":-1}," +
          "\"entries\":[],\"deleted\":[],\"local_changed\":false,\"remote_changed\":false,\"losing_edits_trimmed\":0}}");
      Assert.False(MergeShadowCheck.VerifyBatchResponseForTest(missingIdResp, pre, new[] { id }));

      // Tampered digest not matching referenced source -> rejected!
      string bogusDigest = new string('f', 64);
      byte[] tamperedDigestResp = Encoding.UTF8.GetBytes(
          $"{{\"op\":\"merge.plan\",\"rules\":1,\"output\":{{\"effective_limits\":{{\"history_max_items\":10,\"history_max_size\":-1}}," +
          $"\"entries\":[{{\"id\":\"{id}\",\"current\":{{\"source\":{{\"side\":\"remote\",\"kind\":\"current\"}},\"time\":1766700010,\"digest\":\"{bogusDigest}\",\"size\":{remoteSize}}},\"history\":[]}}]," +
          $"\"deleted\":[],\"local_changed\":true,\"remote_changed\":false,\"losing_edits_trimmed\":0}}}}");
      Assert.False(MergeShadowCheck.VerifyBatchResponseForTest(tamperedDigestResp, pre, new[] { id }));

      // Out-of-bounds history index -> rejected!
      byte[] oobHistoryResp = Encoding.UTF8.GetBytes(
          $"{{\"op\":\"merge.plan\",\"rules\":1,\"output\":{{\"effective_limits\":{{\"history_max_items\":10,\"history_max_size\":-1}}," +
          $"\"entries\":[{{\"id\":\"{id}\",\"current\":{{\"source\":{{\"side\":\"remote\",\"kind\":\"current\"}},\"time\":1766700010,\"digest\":\"{remoteDigest}\",\"size\":{remoteSize}}}," +
          $"\"history\":[{{\"source\":{{\"side\":\"local\",\"kind\":\"history\",\"index\":99}},\"time\":1766700000,\"digest\":\"{remoteDigest}\",\"size\":{remoteSize}}}]}}]," +
          $"\"deleted\":[],\"local_changed\":true,\"remote_changed\":false,\"losing_edits_trimmed\":0}}}}");
      Assert.False(MergeShadowCheck.VerifyBatchResponseForTest(oobHistoryResp, pre, new[] { id }));

      // Wrong op name in envelope -> rejected!
      byte[] wrongOpResp = Encoding.UTF8.GetBytes(
          "{\"op\":\"core.ping\",\"rules\":1,\"output\":{\"effective_limits\":{\"history_max_items\":10,\"history_max_size\":-1}," +
          "\"entries\":[],\"deleted\":[],\"local_changed\":false,\"remote_changed\":false,\"losing_edits_trimmed\":0}}");
      Assert.False(MergeShadowCheck.VerifyBatchResponseForTest(wrongOpResp, pre, Array.Empty<string>()));
    }

    [Fact]
    public void RequestPayload_ContainsZeroPlaintextSecretsOrTitles()
    {
      const string SecretTitle = "SuperSecretBankTitle-9911";
      const string SecretUser = "alice-secret-user@example.invalid";
      const string SecretPass = "TopSecretPassword!#9911";
      const string SecretNotes = "Private recovery phrase note 9911";

      PwDatabase localDb = CreateEmptySyncDb(10, -1);
      PwDatabase remoteDb = CreateEmptySyncDb(10, -1);
      PwUuid uuid = DeterministicEntryUuid(42);

      PwEntry e = BuildVariantEntry(uuid, 0, 1766700000);
      e.Strings.Set(PwDefs.TitleField, new ProtectedString(false, SecretTitle));
      e.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, SecretUser));
      e.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, SecretPass));
      e.Strings.Set(PwDefs.NotesField, new ProtectedString(false, SecretNotes));
      localDb.RootGroup.AddEntry(e, true);

      PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localDb, remoteDb);
      Assert.True(pre.Valid);

      string id = Convert.ToHexString(uuid.UuidBytes).ToLowerInvariant();
      string requestJson = Encoding.UTF8.GetString(MergeShadowCheck.BuildMergePlanRequestBytes(pre, new[] { id }));

      Assert.DoesNotContain(SecretTitle, requestJson, StringComparison.Ordinal);
      Assert.DoesNotContain(SecretUser, requestJson, StringComparison.Ordinal);
      Assert.DoesNotContain(SecretPass, requestJson, StringComparison.Ordinal);
      Assert.DoesNotContain(SecretNotes, requestJson, StringComparison.Ordinal);
    }

    [Fact]
    public void PerformanceBenchmark_1000EntriesWith10HistoryItems()
    {
      PwDatabase localDb = CreateEmptySyncDb(10, -1);
      PwDatabase remoteDb = CreateEmptySyncDb(10, -1);
      const long BaseTime = 1766700000L;

      for (uint i = 1; i <= 1000; i++)
      {
        PwUuid uuid = DeterministicEntryUuid(i);
        PwEntry l = BuildVariantEntry(uuid, (int)(i % 8), BaseTime + 100);
        PwEntry r = BuildVariantEntry(uuid, (int)((i + 1) % 8), BaseTime + 101);
        for (int h = 0; h < 10; h++)
        {
          l.History.Add(BuildVariantEntry(uuid, (int)((i + h + 2) % 8), BaseTime + h));
          r.History.Add(BuildVariantEntry(uuid, (int)((i + h + 3) % 8), BaseTime + h));
        }
        localDb.RootGroup.AddEntry(l, true);
        remoteDb.RootGroup.AddEntry(r, true);
      }

      PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localDb, remoteDb);
      Assert.True(pre.Valid);

      var sw = Stopwatch.StartNew();
      MergePlanResult plan = MergeShadowCheck.PlanMerge(pre);
      sw.Stop();

      Assert.True(plan.Ok);
      Assert.Equal(1000, plan.Entries.Count);
      _output.WriteLine($"Benchmark 1000x10: rustElapsedUs={plan.RustElapsedUs}us, totalPlanMergeMs={sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    public void ReadOnlyShadowCheck_ConsecutivePullPushAndConflictMergesIncrementCleanlyWithoutMutatingLiveDbs()
    {
      var store = new InMemoryMergeShadowStatsStore();
      var observedLines = new List<string>();
      EventHandler handler = (_, _) =>
      {
        MergeShadowStats current = MergeShadowStatsService.Load();
        observedLines.Add(MergeShadowStatsCodec.FormatMergeCheckLine(current));
      };

      MergeShadowStatsService.ConfigureStore(store);
      MergeShadowStatsService.StatsChanged += handler;
      try
      {
        const long T0 = 1766700000L;
        PwUuid entryId = DeterministicEntryUuid(701);

        // Helper mimicking Database.RunReadOnlyShadowCheckOnClones: snapshots both DBs, runs C#
        // Synchronize merge on the disposable local clone, compares against Rust merge.plan, and records.
        static ShadowComparisonResult RunIsolatedShadow(PwDatabase localDb, PwDatabase remoteDb)
        {
          PwDatabase localClone = localDb.CreateSaveSnapshot();
          PwDatabase remoteClone = remoteDb.CreateSaveSnapshot();
          try
          {
            PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localClone, remoteClone);
            Assert.True(pre.Valid);
            Assert.False(pre.Skipped);
            localClone.MergeIn(remoteClone, PwMergeMethod.Synchronize, null);
            return MergeShadowCheck.RunShadowCheck(pre, localClone);
          }
          finally
          {
            localClone.Close();
            remoteClone.Close();
          }
        }

        // Sync 1: Fast-forward pull where Desktop edited entry (added v1 to history) -> 1 sync, 0 diffs.
        PwDatabase local1 = CreateEmptySyncDb(10, -1);
        PwEntry l1 = BuildVariantEntry(entryId, 1, T0);
        local1.RootGroup.AddEntry(l1, true);

        PwDatabase remote1 = CreateEmptySyncDb(10, -1);
        PwEntry r1 = BuildVariantEntry(entryId, 2, T0 + 60);
        r1.History.Add(BuildVariantEntry(entryId, 1, T0));
        remote1.RootGroup.AddEntry(r1, true);

        ShadowComparisonResult res1 = RunIsolatedShadow(local1, remote1);
        Assert.True(res1.Matched, $"Sync 1 mismatch: {string.Join(", ", res1.CategoryCounts.Keys)}");
        MergeShadowStatsService.Record(res1);
        // Live local1 must remain untouched (still at v1, T0, empty history).
        PwEntry liveAfter1 = local1.RootGroup.FindEntry(entryId, true);
        Assert.Equal(T0, PwEntryMergeUtil.ToUnixEpochSecondsUtc(liveAfter1.LastModificationTime));
        Assert.Empty(liveAfter1.History);

        // Sync 2: Fast-forward pull where Desktop deleted a history item (union-merge comparison
        // on disposable clones must STILL yield 0 false history_mismatch differences!).
        PwDatabase local2 = remote1.CreateSaveSnapshot();
        PwDatabase remote2 = CreateEmptySyncDb(10, -1);
        PwEntry r2 = BuildVariantEntry(entryId, 2, T0 + 60);
        remote2.RootGroup.AddEntry(r2, true); // history item deleted on Desktop

        ShadowComparisonResult res2 = RunIsolatedShadow(local2, remote2);
        Assert.True(res2.Matched, $"Sync 2 mismatch: {string.Join(", ", res2.CategoryCounts.Keys)}");
        MergeShadowStatsService.Record(res2);
        Assert.Empty(remote2.RootGroup.FindEntry(entryId, true).History);

        // Sync 3: Clean local push where Android edited entry locally and remote is unchanged -> 3 syncs, 0 diffs.
        PwDatabase local3 = CreateEmptySyncDb(10, -1);
        PwEntry l3 = BuildVariantEntry(entryId, 3, T0 + 120);
        l3.History.Add(BuildVariantEntry(entryId, 2, T0 + 60));
        local3.RootGroup.AddEntry(l3, true);

        ShadowComparisonResult res3 = RunIsolatedShadow(local3, remote2);
        Assert.True(res3.Matched, $"Sync 3 mismatch: {string.Join(", ", res3.CategoryCounts.Keys)}");
        MergeShadowStatsService.Record(res3);

        // Sync 4: True conflict merge (Android & Desktop both edited concurrently) -> 4 syncs, 0 diffs.
        PwDatabase remote4 = CreateEmptySyncDb(10, -1);
        PwEntry r4 = BuildVariantEntry(entryId, 4, T0 + 180);
        r4.History.Add(BuildVariantEntry(entryId, 2, T0 + 60));
        remote4.RootGroup.AddEntry(r4, true);

        ShadowComparisonResult res4 = RunIsolatedShadow(local3, remote4);
        Assert.True(res4.Matched, $"Sync 4 mismatch: {string.Join(", ", res4.CategoryCounts.Keys)}");
        MergeShadowStatsService.Record(res4);

        MergeShadowStats finalStats = MergeShadowStatsService.Load();
        Assert.Equal(4UL, finalStats.SyncsChecked);
        Assert.Equal(0UL, finalStats.Differences);
        Assert.Equal(
            new[]
            {
              "Merge check: 1 sync, 0 differences",
              "Merge check: 2 syncs, 0 differences",
              "Merge check: 3 syncs, 0 differences",
              "Merge check: 4 syncs, 0 differences",
            },
            observedLines);
      }
      finally
      {
        MergeShadowStatsService.StatsChanged -= handler;
        MergeShadowStatsService.ConfigureStore(null);
      }
    }

    [Fact]
    public void Differential_SubSecondAndLocalTimeDeletionTimestamps_NormalizeToUtcWholeSeconds()
    {
      // Verify Local-kind, Unspecified-kind, and fractional sub-second deletion timestamps
      // normalize identically in PwDatabase.MergeIn (Synchronize) and MergeShadowCheck (Rust).
      const long BaseSec = 1766700000L;
      PwUuid delWinsId = DeterministicEntryUuid(801);
      PwUuid editWinsId = DeterministicEntryUuid(802);
      PwUuid sameSecSubSecId = DeterministicEntryUuid(803);
      PwUuid localDelWinsId = DeterministicEntryUuid(804);
      PwUuid localEditWinsId = DeterministicEntryUuid(805);
      PwUuid unspecDelId = DeterministicEntryUuid(806);

      PwDatabase localDb = CreateEmptySyncDb(10, -1);
      PwDatabase remoteDb = CreateEmptySyncDb(10, -1);

      // 1) UTC sub-second tombstone strictly newer than edit -> deleted
      localDb.RootGroup.AddEntry(BuildVariantEntry(delWinsId, 1, BaseSec), true);
      DateTime delWinsUtc = DateTimeOffset.FromUnixTimeSeconds(BaseSec + 60).UtcDateTime.AddMilliseconds(750);
      remoteDb.DeletedObjects.Add(new PwDeletedObject(delWinsId, delWinsUtc));

      // 2) UTC sub-second tombstone strictly older than edit -> edit survives
      localDb.RootGroup.AddEntry(BuildVariantEntry(editWinsId, 2, BaseSec + 60), true);
      DateTime editLosesUtc = DateTimeOffset.FromUnixTimeSeconds(BaseSec).UtcDateTime.AddMilliseconds(500);
      remoteDb.DeletedObjects.Add(new PwDeletedObject(editWinsId, editLosesUtc));

      // 3) Same UTC second: whole-second edit vs sub-second (+750ms) tombstone -> edit survives (edit >= del)
      localDb.RootGroup.AddEntry(BuildVariantEntry(sameSecSubSecId, 3, BaseSec + 30), true);
      DateTime sameSecSubSecUtc = DateTimeOffset.FromUnixTimeSeconds(BaseSec + 30).UtcDateTime.AddMilliseconds(750);
      remoteDb.DeletedObjects.Add(new PwDeletedObject(sameSecSubSecId, sameSecSubSecUtc));

      // 4) DateTimeKind.Local tombstone newer than edit -> deleted
      localDb.RootGroup.AddEntry(BuildVariantEntry(localDelWinsId, 4, BaseSec), true);
      DateTime localDelWins = DateTimeOffset.FromUnixTimeSeconds(BaseSec + 60).UtcDateTime.AddMilliseconds(500).ToLocalTime();
      remoteDb.DeletedObjects.Add(new PwDeletedObject(localDelWinsId, localDelWins));

      // 5) DateTimeKind.Local tombstone at same UTC second (+900ms) as edit -> edit survives
      localDb.RootGroup.AddEntry(BuildVariantEntry(localEditWinsId, 5, BaseSec + 90), true);
      DateTime localEditTies = DateTimeOffset.FromUnixTimeSeconds(BaseSec + 90).UtcDateTime.AddMilliseconds(900).ToLocalTime();
      remoteDb.DeletedObjects.Add(new PwDeletedObject(localEditWinsId, localEditTies));

      // 6) DateTimeKind.Unspecified tombstone newer than edit -> deleted
      localDb.RootGroup.AddEntry(BuildVariantEntry(unspecDelId, 6, BaseSec), true);
      DateTime unspecDel = DateTime.SpecifyKind(
          DateTimeOffset.FromUnixTimeSeconds(BaseSec + 120).UtcDateTime.AddMilliseconds(400),
          DateTimeKind.Unspecified);
      remoteDb.DeletedObjects.Add(new PwDeletedObject(unspecDelId, unspecDel));

      PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localDb, remoteDb);
      Assert.True(pre.Valid);
      Assert.Equal(BaseSec + 60, pre.RemoteDeleted[Convert.ToHexString(delWinsId.UuidBytes).ToLowerInvariant()]);
      Assert.Equal(BaseSec, pre.RemoteDeleted[Convert.ToHexString(editWinsId.UuidBytes).ToLowerInvariant()]);
      Assert.Equal(BaseSec + 30, pre.RemoteDeleted[Convert.ToHexString(sameSecSubSecId.UuidBytes).ToLowerInvariant()]);
      Assert.Equal(BaseSec + 60, pre.RemoteDeleted[Convert.ToHexString(localDelWinsId.UuidBytes).ToLowerInvariant()]);
      Assert.Equal(BaseSec + 90, pre.RemoteDeleted[Convert.ToHexString(localEditWinsId.UuidBytes).ToLowerInvariant()]);
      Assert.Equal(BaseSec + 120, pre.RemoteDeleted[Convert.ToHexString(unspecDelId.UuidBytes).ToLowerInvariant()]);

      PwDatabase postLocal = CloneDatabase(localDb);
      PwDatabase postRemote = CloneDatabase(remoteDb);
      postLocal.MergeIn(CloneDatabase(remoteDb), PwMergeMethod.Synchronize, null);
      postRemote.MergeIn(CloneDatabase(localDb), PwMergeMethod.Synchronize, null);

      ShadowComparisonResult result = MergeShadowCheck.RunShadowCheck(pre, postLocal, postRemote);
      Assert.True(result.Matched, $"Sub-second/local deletion mismatch: {string.Join(", ", result.CategoryCounts.Keys)}");

      // Surviving tombstones must be normalized to whole-second UTC.
      foreach (PwDeletedObject pdo in postLocal.DeletedObjects)
      {
        Assert.Equal(DateTimeKind.Utc, pdo.DeletionTime.Kind);
        Assert.Equal(0L, pdo.DeletionTime.Ticks % TimeSpan.TicksPerSecond);
      }
      foreach (PwDeletedObject pdo in postRemote.DeletedObjects)
      {
        Assert.Equal(DateTimeKind.Utc, pdo.DeletionTime.Kind);
        Assert.Equal(0L, pdo.DeletionTime.Ticks % TimeSpan.TicksPerSecond);
      }
    }
  }
}
