using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using KeePassLib;
using KeePassLib.Collections;
using KeePassLib.Interfaces;
using KeePassLib.KeepasswmCore;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;
using Xunit;

namespace KeePassLibTests
{
  /// <summary>
  /// Runs every shared merge vector and test case from the pinned
  /// <c>wmdanor/keepasswm-core</c> repository (<c>cases/merge/*.json</c>) against
  /// Android's current C# merge implementation (<see cref="PwDatabase.MergeIn"/>,
  /// <see cref="PwEntryMergeUtil"/>, and <see cref="PwEntry.GetSize"/>).
  ///
  /// Non-allowlisted cases must pass (including symmetry and settling checks).
  /// Allowlisted known-failing cases still execute and assert they currently mismatch,
  /// linked to their tracking GitHub issues for Step 5.
  /// </summary>
  public class SharedMergeCasesTests
  {
    /// <summary>
    /// Documented Step 4 baseline failures on Android's current C# merge code, mapped
    /// to the tracking GitHub issue in <c>wmdanor/keepasswm-android</c> to fix in Step 5.
    /// </summary>
    private static readonly IReadOnlyDictionary<string, string> KnownFailingMergeCases =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
          // #45: Canonical kpwm-entry-size-v1 and greedy-skip HistoryMaxSize pruning
          ["17_history_size_limit_exact_fit"] = "https://github.com/wmdanor/keepasswm-android/issues/45",
          ["18_history_size_limit_greedy_skip_keeps_smaller_older"] = "https://github.com/wmdanor/keepasswm-android/issues/45",
          ["19_history_size_limit_oversized_losing_edit_trimmed"] = "https://github.com/wmdanor/keepasswm-android/issues/45",
          ["31_three_devices_full_history_and_size_limit"] = "https://github.com/wmdanor/keepasswm-android/issues/45",

          // #46: Symmetric resolution of conflicting database history limits (more generous wins)
          ["20_conflicting_db_limits_more_generous_wins"] = "https://github.com/wmdanor/keepasswm-android/issues/46",
          ["21_conflicting_db_limits_unlimited_beats_finite"] = "https://github.com/wmdanor/keepasswm-android/issues/46",

          // #47: Integrated max-digest heap sweep for same-second / consecutive-second placement
          ["09_consecutive_seconds_full_history_loser_survives"] = "https://github.com/wmdanor/keepasswm-android/issues/47",
          ["32_three_devices_same_second_tie_and_deletion"] = "https://github.com/wmdanor/keepasswm-android/issues/47",

          // #48: Clamp clock-skewed history timestamps strictly below winner.time
          ["27_clock_skew_far_past_and_far_future_and_clamped_history"] = "https://github.com/wmdanor/keepasswm-android/issues/48",
        };

    private static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions
    {
      PropertyNameCaseInsensitive = false,
      ReadCommentHandling = JsonCommentHandling.Disallow,
    };

    private static string FindCasesDirectory()
    {
      string? dir = AppContext.BaseDirectory;
      while (!string.IsNullOrEmpty(dir))
      {
        string candidate = Path.Combine(dir, "build", "keepasswm-core", "src", "cases", "merge");
        if (Directory.Exists(candidate))
          return candidate;
        dir = Path.GetDirectoryName(dir);
      }

      throw new DirectoryNotFoundException(
          "Could not locate build/keepasswm-core/src/cases/merge. Run ./scripts/dev/build-core.sh host.");
    }

    private static DateTime UnixSecondsToUtc(long unixSeconds)
    {
      return DateTimeOffset.FromUnixTimeSeconds(unixSeconds).UtcDateTime;
    }

    private static long UtcToUnixSeconds(DateTime dt)
    {
      return PwEntryMergeUtil.ToUnixEpochSecondsUtc(dt);
    }

    private static PwUuid ParseUuid(string hex32)
    {
      byte[] bytes = Convert.FromHexString(hex32);
      if (bytes.Length != PwUuid.UuidSize)
        throw new System.IO.InvalidDataException($"Expected 16-byte UUID, got {bytes.Length} bytes for '{hex32}'.");
      return new PwUuid(bytes);
    }

    private static string FormatUuid(PwUuid uuid)
    {
      return Convert.ToHexString(uuid.UuidBytes).ToLowerInvariant();
    }

    private static string FormatDigest(PwEntry entry)
    {
      return Convert.ToHexString(PwEntryMergeUtil.ComputeContentDigest(entry)).ToLowerInvariant();
    }

    private static Color ParseColor(string? colorStr)
    {
      if (string.IsNullOrWhiteSpace(colorStr))
        return Color.Empty;
      string trimmed = colorStr.Trim();
      if (trimmed.Length == 7 && trimmed[0] == '#')
      {
        if (int.TryParse(trimmed.Substring(1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int r)
            && int.TryParse(trimmed.Substring(3, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int g)
            && int.TryParse(trimmed.Substring(5, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int b))
        {
          return Color.FromArgb(255, r, g, b);
        }
      }
      return Color.Empty;
    }

    private static PwEntry BuildEntry(string entryIdHex, ContentDto? content, long? modTimeUnix = null)
    {
      var entry = new PwEntry(false, false)
      {
        Uuid = ParseUuid(entryIdHex),
      };

      ContentDto c = content ?? new ContentDto();
      var protectedSet = new HashSet<string>(c.ProtectedStrings ?? new List<string>(), StringComparer.Ordinal);

      void SetStdString(string key, string? value)
      {
        bool isProtected = protectedSet.Contains(key);
        if (value != null || isProtected)
          entry.Strings.Set(key, new ProtectedString(isProtected, value ?? string.Empty));
      }

      SetStdString(PwDefs.TitleField, c.Title);
      SetStdString(PwDefs.UserNameField, c.Username);
      SetStdString(PwDefs.PasswordField, c.Password);
      SetStdString(PwDefs.UrlField, c.Url);
      SetStdString(PwDefs.NotesField, c.Notes);

      if (c.CustomStrings != null)
      {
        foreach (KeyValuePair<string, string> kvp in c.CustomStrings)
        {
          bool isProtected = protectedSet.Contains(kvp.Key);
          entry.Strings.Set(kvp.Key, new ProtectedString(isProtected, kvp.Value ?? string.Empty));
        }
      }

      if (c.Binaries != null)
      {
        foreach (KeyValuePair<string, string> kvp in c.Binaries)
        {
          byte[] raw = Convert.FromBase64String(kvp.Value ?? string.Empty);
          entry.Binaries.Set(kvp.Key, new ProtectedBinary(false, raw));
        }
      }

      if (c.Tags != null)
      {
        foreach (string tag in c.Tags)
          entry.Tags.Add(tag);
      }

      entry.OverrideUrl = c.OverrideUrl ?? string.Empty;
      entry.Expires = c.Expires ?? false;
      if (c.ExpiryTime.HasValue)
        entry.ExpiryTime = UnixSecondsToUtc(c.ExpiryTime.Value);

      if (c.IconId.HasValue)
        entry.IconId = (PwIcon)c.IconId.Value;
      if (!string.IsNullOrEmpty(c.CustomIconUuid))
        entry.CustomIconUuid = ParseUuid(c.CustomIconUuid);

      entry.ForegroundColor = ParseColor(c.ForegroundColor);
      entry.BackgroundColor = ParseColor(c.BackgroundColor);

      if (c.AutoType != null)
      {
        entry.AutoType.Enabled = c.AutoType.Enabled ?? true;
        entry.AutoType.ObfuscationOptions = (AutoTypeObfuscationOptions)(c.AutoType.Obfuscation ?? 0);
        entry.AutoType.DefaultSequence = c.AutoType.DefaultSequence ?? string.Empty;
        if (c.AutoType.Associations != null)
        {
          foreach (AutoTypeAssocDto assoc in c.AutoType.Associations)
            entry.AutoType.Add(new AutoTypeAssociation(assoc.Window ?? string.Empty, assoc.Sequence ?? string.Empty));
        }
      }

      if (c.CustomData != null)
      {
        foreach (KeyValuePair<string, string> kvp in c.CustomData)
          entry.CustomData.Set(kvp.Key, kvp.Value ?? string.Empty);
      }

      entry.QualityCheck = !(c.ExcludeFromReports ?? false);

      if (modTimeUnix.HasValue)
      {
        DateTime utc = UnixSecondsToUtc(modTimeUnix.Value);
        entry.CreationTime = utc;
        entry.LastModificationTime = utc;
        entry.LastAccessTime = utc;
        entry.LocationChanged = utc;
      }

      return entry;
    }

    private static PwDatabase CreateDatabase(
        LimitsDto limits,
        IEnumerable<(string Id, SideEntryDto Side)> entries,
        IEnumerable<DeletedDto> deleted)
    {
      var db = new PwDatabase();
      var key = new CompositeKey();
      key.AddUserKey(new KcpPassword("synthetic-shared-case-key"));
      db.New(new IOConnectionInfo(), key, "shared-case-db");
      DateTime baseTime = UnixSecondsToUtc(1700000000);
      db.RootGroup.LastModificationTime = baseTime;
      db.RootGroup.LocationChanged = baseTime;
      db.HistoryMaxItems = checked((int)limits.HistoryMaxItems);
      db.HistoryMaxSize = limits.HistoryMaxSize;

      foreach ((string id, SideEntryDto side) in entries)
      {
        PwEntry entry = BuildEntry(id, side.Current.Content, side.Current.Time);
        Assert.Equal(side.Current.Digest, FormatDigest(entry));

        foreach (RevisionDto histRev in side.History)
        {
          PwEntry histEntry = BuildEntry(id, histRev.Content, histRev.Time);
          Assert.Equal(histRev.Digest, FormatDigest(histEntry));
          entry.History.Add(histEntry);
        }

        db.RootGroup.AddEntry(entry, true);
      }

      foreach (DeletedDto del in deleted)
        db.DeletedObjects.Add(new PwDeletedObject(ParseUuid(del.Id), UnixSecondsToUtc(del.Time)));

      return db;
    }

    private static PwDatabase CloneDatabase(PwDatabase source)
    {
      var copy = new PwDatabase();
      copy.New(new IOConnectionInfo(), source.MasterKey, "shared-case-db");
      copy.RootGroup = source.RootGroup.CloneDeep();
      copy.HistoryMaxItems = source.HistoryMaxItems;
      copy.HistoryMaxSize = source.HistoryMaxSize;
      copy.DeletedObjects.Clear();
      foreach (PwDeletedObject del in source.DeletedObjects)
        copy.DeletedObjects.Add(del.CloneDeep());
      return copy;
    }

    private static List<string> CompareDatabaseToExpected(
        PwDatabase actual,
        LimitsDto expectedLimits,
        List<ExpectedEntryDto> expectedEntries,
        List<DeletedDto> expectedDeleted)
    {
      var diffs = new List<string>();

      if (actual.HistoryMaxItems != expectedLimits.HistoryMaxItems
          || actual.HistoryMaxSize != expectedLimits.HistoryMaxSize)
      {
        diffs.Add(
            $"effective_limits mismatch: expected ({expectedLimits.HistoryMaxItems}, {expectedLimits.HistoryMaxSize}), " +
            $"actual ({actual.HistoryMaxItems}, {actual.HistoryMaxSize})");
      }

      List<PwEntry> actualEntries = actual.RootGroup.GetEntries(true)
          .OrderBy(e => FormatUuid(e.Uuid), StringComparer.Ordinal)
          .ToList();

      List<string> actualIds = actualEntries.Select(e => FormatUuid(e.Uuid)).ToList();
      List<string> expectedIds = expectedEntries.Select(e => e.Id).OrderBy(id => id, StringComparer.Ordinal).ToList();
      if (!actualIds.SequenceEqual(expectedIds))
      {
        diffs.Add($"live entry IDs mismatch: expected [{string.Join(",", expectedIds)}], actual [{string.Join(",", actualIds)}]");
      }
      else
      {
        foreach (ExpectedEntryDto exp in expectedEntries.OrderBy(e => e.Id, StringComparer.Ordinal))
        {
          PwEntry act = actualEntries.Single(e => FormatUuid(e.Uuid) == exp.Id);
          long actTime = UtcToUnixSeconds(act.LastModificationTime);
          string actDigest = FormatDigest(act);
          if (actTime != exp.Current.Time || actDigest != exp.Current.Digest)
          {
            diffs.Add(
                $"entry {exp.Id} current mismatch: expected (t={exp.Current.Time}, d={exp.Current.Digest[..8]}), " +
                $"actual (t={actTime}, d={actDigest[..8]})");
          }

          var actHistory = act.History
              .Select(h => (Time: UtcToUnixSeconds(h.LastModificationTime), Digest: FormatDigest(h)))
              .ToList();
          var expHistory = exp.History
              .Select(h => (Time: h.Time, Digest: h.Digest))
              .ToList();

          if (!actHistory.SequenceEqual(expHistory))
          {
            string expStr = string.Join(", ", expHistory.Select(h => $"({h.Time},{h.Digest[..8]})"));
            string actStr = string.Join(", ", actHistory.Select(h => $"({h.Time},{h.Digest[..8]})"));
            diffs.Add($"entry {exp.Id} history mismatch: expected [{expStr}], actual [{actStr}]");
          }
        }
      }

      var actualDeleted = actual.DeletedObjects
          .Select(d => (Id: FormatUuid(d.Uuid), Time: UtcToUnixSeconds(d.DeletionTime)))
          .OrderBy(d => d.Id, StringComparer.Ordinal)
          .ThenBy(d => d.Time)
          .ToList();
      var expDeleted = expectedDeleted
          .Select(d => (Id: d.Id, Time: d.Time))
          .OrderBy(d => d.Id, StringComparer.Ordinal)
          .ThenBy(d => d.Time)
          .ToList();

      if (!actualDeleted.SequenceEqual(expDeleted))
      {
        string expStr = string.Join(", ", expDeleted.Select(d => $"({d.Id},{d.Time})"));
        string actStr = string.Join(", ", actualDeleted.Select(d => $"({d.Id},{d.Time})"));
        diffs.Add($"deleted mismatch: expected [{expStr}], actual [{actStr}]");
      }

      return diffs;
    }

    private static string DatabaseStateSignature(PwDatabase db)
    {
      var parts = new List<string>
      {
        $"limits=({db.HistoryMaxItems},{db.HistoryMaxSize})",
      };
      foreach (PwEntry e in db.RootGroup.GetEntries(true).OrderBy(x => FormatUuid(x.Uuid), StringComparer.Ordinal))
      {
        string hist = string.Join(",", e.History.Select(h => $"{UtcToUnixSeconds(h.LastModificationTime)}:{FormatDigest(h)}"));
        parts.Add($"E:{FormatUuid(e.Uuid)}={UtcToUnixSeconds(e.LastModificationTime)}:{FormatDigest(e)}[{hist}]");
      }
      foreach (PwDeletedObject d in db.DeletedObjects.OrderBy(x => FormatUuid(x.Uuid), StringComparer.Ordinal))
      {
        parts.Add($"D:{FormatUuid(d.Uuid)}={UtcToUnixSeconds(d.DeletionTime)}");
      }
      return string.Join("|", parts);
    }

    public static IEnumerable<object[]> FingerprintVectorIds()
    {
      string path = Path.Combine(FindCasesDirectory(), "fingerprints.json");
      FingerprintsFileDto fp = JsonSerializer.Deserialize<FingerprintsFileDto>(File.ReadAllText(path), JsonOptions)!;
      foreach (FingerprintVectorDto vec in fp.Vectors)
        yield return new object[] { vec.Id };
    }

    public static IEnumerable<object[]> TwoDeviceCaseFiles()
    {
      foreach (string file in Directory.GetFiles(FindCasesDirectory(), "*.json").OrderBy(f => f, StringComparer.Ordinal))
      {
        if (string.Equals(Path.GetFileName(file), "fingerprints.json", StringComparison.Ordinal))
          continue;
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(file));
        if (doc.RootElement.GetProperty("kind").GetString() == "two_device")
          yield return new object[] { Path.GetFileName(file) };
      }
    }

    public static IEnumerable<object[]> ThreeDeviceCaseFiles()
    {
      foreach (string file in Directory.GetFiles(FindCasesDirectory(), "*.json").OrderBy(f => f, StringComparer.Ordinal))
      {
        if (string.Equals(Path.GetFileName(file), "fingerprints.json", StringComparison.Ordinal))
          continue;
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(file));
        if (doc.RootElement.GetProperty("kind").GetString() == "three_device")
          yield return new object[] { Path.GetFileName(file) };
      }
    }

    public static IEnumerable<object[]> BadInputCaseFiles()
    {
      foreach (string file in Directory.GetFiles(FindCasesDirectory(), "*.json").OrderBy(f => f, StringComparer.Ordinal))
      {
        if (string.Equals(Path.GetFileName(file), "fingerprints.json", StringComparison.Ordinal))
          continue;
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(file));
        if (doc.RootElement.GetProperty("kind").GetString() == "bad_input")
          yield return new object[] { Path.GetFileName(file) };
      }
    }

    [Fact]
    public void SharedCaseCorpus_AllFilesDiscoveredAndAllowlistHasNoStaleEntries()
    {
      string casesDir = FindCasesDirectory();
      string[] allFiles = Directory.GetFiles(casesDir, "*.json").OrderBy(f => f, StringComparer.Ordinal).ToArray();
      Assert.True(allFiles.Length >= 36, $"Expected at least 36 shared JSON files, found {allFiles.Length}.");

      var discoveredIds = new HashSet<string>(StringComparer.Ordinal);
      int twoDevice = 0, threeDevice = 0, badInput = 0, fingerprints = 0;

      foreach (string file in allFiles)
      {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(file));
        string kind = doc.RootElement.GetProperty("kind").GetString()!;
        switch (kind)
        {
          case "fingerprints":
            fingerprints++;
            break;
          case "two_device":
            twoDevice++;
            discoveredIds.Add(doc.RootElement.GetProperty("id").GetString()!);
            break;
          case "three_device":
            threeDevice++;
            discoveredIds.Add(doc.RootElement.GetProperty("id").GetString()!);
            break;
          case "bad_input":
            badInput++;
            discoveredIds.Add(doc.RootElement.GetProperty("id").GetString()!);
            break;
          default:
            Assert.Fail($"Unrecognized shared case kind '{kind}' in {Path.GetFileName(file)}.");
            break;
        }
      }

      Assert.Equal(1, fingerprints);
      Assert.True(twoDevice >= 32, $"Expected at least 32 two_device cases, found {twoDevice}.");
      Assert.True(threeDevice >= 2, $"Expected at least 2 three_device cases, found {threeDevice}.");
      Assert.True(badInput >= 1, $"Expected at least 1 bad_input case, found {badInput}.");

      foreach (string knownId in KnownFailingMergeCases.Keys)
      {
        Assert.Contains(knownId, discoveredIds);
      }
    }

    [Theory]
    [MemberData(nameof(FingerprintVectorIds))]
    public void Fingerprints_DigestMatchesKpwmEntryDigestV1(string vectorId)
    {
      string path = Path.Combine(FindCasesDirectory(), "fingerprints.json");
      FingerprintsFileDto fp = JsonSerializer.Deserialize<FingerprintsFileDto>(File.ReadAllText(path), JsonOptions)!;
      FingerprintVectorDto vec = fp.Vectors.Single(v => v.Id == vectorId);

      PwEntry entry = BuildEntry(vec.EntryId, vec.Content);
      string actualDigest = FormatDigest(entry);

      Assert.Equal(vec.ExpectedDigest, actualDigest);
    }

    [Fact]
    public void Fingerprints_LegacyGetSizeCurrentlyDiffersFromKpwmEntrySizeV1_Issue45()
    {
      // Tracked in https://github.com/wmdanor/keepasswm-android/issues/45 (fixed in Step 5).
      // Android currently only exposes PwEntry.GetSize() (in-memory struct estimate) rather
      // than canonical kpwm-entry-size-v1. Assert every vector still mismatches so Step 5
      // replaces this assertion with exact kpwm-entry-size-v1 equality.
      string path = Path.Combine(FindCasesDirectory(), "fingerprints.json");
      FingerprintsFileDto fp = JsonSerializer.Deserialize<FingerprintsFileDto>(File.ReadAllText(path), JsonOptions)!;

      Assert.Equal(9, fp.Vectors.Count);
      foreach (FingerprintVectorDto vec in fp.Vectors)
      {
        PwEntry entry = BuildEntry(vec.EntryId, vec.Content);
        Assert.NotEqual(vec.ExpectedSize, entry.GetSize());
      }
    }

    [Theory]
    [MemberData(nameof(TwoDeviceCaseFiles))]
    public void TwoDeviceSharedCase_MatchesRulesOrIsTrackedForStep5(string fileName)
    {
      string raw = File.ReadAllText(Path.Combine(FindCasesDirectory(), fileName));
      TwoDeviceCaseDto tc = JsonSerializer.Deserialize<TwoDeviceCaseDto>(raw, JsonOptions)!;

      var localEntries = tc.Input.Entries.Where(e => e.Local != null).Select(e => (e.Id, e.Local!));
      var remoteEntries = tc.Input.Entries.Where(e => e.Remote != null).Select(e => (e.Id, e.Remote!));

      PwDatabase localOrig = CreateDatabase(tc.Input.LimitsLocal, localEntries, tc.Input.DeletedLocal);
      PwDatabase remoteOrig = CreateDatabase(tc.Input.LimitsRemote, remoteEntries, tc.Input.DeletedRemote);

      PwDatabase mergedForward = CloneDatabase(localOrig);
      mergedForward.MergeIn(CloneDatabase(remoteOrig), PwMergeMethod.Synchronize, null);

      PwDatabase mergedReverse = CloneDatabase(remoteOrig);
      mergedReverse.MergeIn(CloneDatabase(localOrig), PwMergeMethod.Synchronize, null);

      List<string> diffs = CompareDatabaseToExpected(
          mergedForward,
          tc.Expected.EffectiveLimits,
          tc.Expected.Entries,
          tc.Expected.Deleted);

      string forwardSig = DatabaseStateSignature(mergedForward);
      string reverseSig = DatabaseStateSignature(mergedReverse);
      if (!string.Equals(forwardSig, reverseSig, StringComparison.Ordinal))
        diffs.Add("symmetry violated: merge(local, remote) != merge(remote, local)");

      PwDatabase settleWithLocal = CloneDatabase(mergedForward);
      settleWithLocal.MergeIn(CloneDatabase(localOrig), PwMergeMethod.Synchronize, null);
      if (!string.Equals(forwardSig, DatabaseStateSignature(settleWithLocal), StringComparison.Ordinal))
        diffs.Add("settles violated: merge(M, local) changed M");

      PwDatabase settleWithRemote = CloneDatabase(mergedForward);
      settleWithRemote.MergeIn(CloneDatabase(remoteOrig), PwMergeMethod.Synchronize, null);
      if (!string.Equals(forwardSig, DatabaseStateSignature(settleWithRemote), StringComparison.Ordinal))
        diffs.Add("settles violated: merge(M, remote) changed M");

      if (KnownFailingMergeCases.TryGetValue(tc.Id, out string? issueUrl))
      {
        Assert.True(
            diffs.Count > 0,
            $"Known-failing case '{tc.Id}' ({issueUrl}) now passes! Remove it from KnownFailingMergeCases.");
      }
      else
      {
        Assert.True(
            diffs.Count == 0,
            $"Shared case '{tc.Id}' failed:\n- " + string.Join("\n- ", diffs));
      }
    }

    [Theory]
    [MemberData(nameof(ThreeDeviceCaseFiles))]
    public void ThreeDeviceSharedCase_MatchesRulesOrIsTrackedForStep5(string fileName)
    {
      string raw = File.ReadAllText(Path.Combine(FindCasesDirectory(), fileName));
      ThreeDeviceCaseDto tc = JsonSerializer.Deserialize<ThreeDeviceCaseDto>(raw, JsonOptions)!;

      var diffs = new List<string>();
      foreach (ThreeDeviceOrderDto order in tc.Orders)
      {
        var dbs = new Dictionary<string, PwDatabase>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, DeviceSnapshotDto> kvp in tc.Devices)
        {
          var entries = kvp.Value.Entries.Select(e => (e.Id, new SideEntryDto { Current = e.Current, History = e.History }));
          dbs[kvp.Key] = CreateDatabase(kvp.Value.Limits, entries, kvp.Value.Deleted);
        }

        foreach (List<string> step in order.Steps)
        {
          string s1 = step[0];
          string s2 = step[1];
          PwDatabase snap1 = CloneDatabase(dbs[s1]);
          PwDatabase snap2 = CloneDatabase(dbs[s2]);
          dbs[s1].MergeIn(snap2, PwMergeMethod.Synchronize, null);
          dbs[s2].MergeIn(snap1, PwMergeMethod.Synchronize, null);
        }

        string sigA = DatabaseStateSignature(dbs["a"]);
        string sigB = DatabaseStateSignature(dbs["b"]);
        string sigC = DatabaseStateSignature(dbs["c"]);
        if (sigA != sigB || sigB != sigC)
          diffs.Add($"order={order.Name}: devices did not converge (a/b/c differ)");

        foreach (string devName in new[] { "a", "b", "c" })
        {
          foreach (string dd in CompareDatabaseToExpected(
              dbs[devName],
              order.ExpectedFinal.EffectiveLimits,
              order.ExpectedFinal.Entries,
              order.ExpectedFinal.Deleted))
          {
            diffs.Add($"order={order.Name} dev={devName}: {dd}");
          }
        }
      }

      if (KnownFailingMergeCases.TryGetValue(tc.Id, out string? issueUrl))
      {
        Assert.True(
            diffs.Count > 0,
            $"Known-failing three-device case '{tc.Id}' ({issueUrl}) now passes! Remove it from KnownFailingMergeCases.");
      }
      else
      {
        Assert.True(
            diffs.Count == 0,
            $"Three-device shared case '{tc.Id}' failed:\n- " + string.Join("\n- ", diffs));
      }
    }

    [Theory]
    [MemberData(nameof(BadInputCaseFiles))]
    public void BadInputSharedCase_ProtocolRequestCurrentlyReturnsUnknownOpUntilStep6(string fileName)
    {
      // Step 4 pins keepasswm-core before merge.plan is implemented in Step 6.
      // Verify the bad_input case's JSON request parses cleanly and that keepasswm_core
      // rejects unknown op 'merge.plan' with UnknownOp without crashing or leaking output.
      // Tracked for Step 5/6 alongside https://github.com/wmdanor/keepasswm-android/issues/48.
      string raw = File.ReadAllText(Path.Combine(FindCasesDirectory(), fileName));
      using JsonDocument doc = JsonDocument.Parse(raw);
      Assert.Equal("BAD_INPUT", doc.RootElement.GetProperty("expected_status").GetString());

      string requestJson = doc.RootElement.GetProperty("request").GetRawText();
      byte[] requestBytes = Encoding.UTF8.GetBytes(requestJson);
      KeepasswmCoreStatus status = KeepasswmCoreClient.TryCallRaw(requestBytes, out byte[]? response);

      Assert.Equal(KeepasswmCoreStatus.UnknownOp, status);
      Assert.Null(response);
    }

    // DTOs matching cases/merge/*.json schema (rules/merge.md Section 10)
    private sealed class FingerprintsFileDto
    {
      [JsonPropertyName("vectors")]
      public List<FingerprintVectorDto> Vectors { get; set; } = new();
    }

    private sealed class FingerprintVectorDto
    {
      [JsonPropertyName("id")]
      public string Id { get; set; } = string.Empty;

      [JsonPropertyName("entry_id")]
      public string EntryId { get; set; } = string.Empty;

      [JsonPropertyName("content")]
      public ContentDto Content { get; set; } = new();

      [JsonPropertyName("expected_digest")]
      public string ExpectedDigest { get; set; } = string.Empty;

      [JsonPropertyName("expected_size")]
      public ulong ExpectedSize { get; set; }
    }

    private sealed class ContentDto
    {
      [JsonPropertyName("title")]
      public string? Title { get; set; }

      [JsonPropertyName("username")]
      public string? Username { get; set; }

      [JsonPropertyName("password")]
      public string? Password { get; set; }

      [JsonPropertyName("url")]
      public string? Url { get; set; }

      [JsonPropertyName("notes")]
      public string? Notes { get; set; }

      [JsonPropertyName("custom_strings")]
      public Dictionary<string, string>? CustomStrings { get; set; }

      [JsonPropertyName("protected_strings")]
      public List<string>? ProtectedStrings { get; set; }

      [JsonPropertyName("binaries")]
      public Dictionary<string, string>? Binaries { get; set; }

      [JsonPropertyName("tags")]
      public List<string>? Tags { get; set; }

      [JsonPropertyName("override_url")]
      public string? OverrideUrl { get; set; }

      [JsonPropertyName("expires")]
      public bool? Expires { get; set; }

      [JsonPropertyName("expiry_time")]
      public long? ExpiryTime { get; set; }

      [JsonPropertyName("icon_id")]
      public uint? IconId { get; set; }

      [JsonPropertyName("custom_icon_uuid")]
      public string? CustomIconUuid { get; set; }

      [JsonPropertyName("foreground_color")]
      public string? ForegroundColor { get; set; }

      [JsonPropertyName("background_color")]
      public string? BackgroundColor { get; set; }

      [JsonPropertyName("auto_type")]
      public AutoTypeDto? AutoType { get; set; }

      [JsonPropertyName("custom_data")]
      public Dictionary<string, string>? CustomData { get; set; }

      [JsonPropertyName("exclude_from_reports")]
      public bool? ExcludeFromReports { get; set; }
    }

    private sealed class AutoTypeDto
    {
      [JsonPropertyName("enabled")]
      public bool? Enabled { get; set; }

      [JsonPropertyName("obfuscation")]
      public uint? Obfuscation { get; set; }

      [JsonPropertyName("default_sequence")]
      public string? DefaultSequence { get; set; }

      [JsonPropertyName("associations")]
      public List<AutoTypeAssocDto>? Associations { get; set; }
    }

    private sealed class AutoTypeAssocDto
    {
      [JsonPropertyName("window")]
      public string? Window { get; set; }

      [JsonPropertyName("sequence")]
      public string? Sequence { get; set; }
    }

    private sealed class LimitsDto
    {
      [JsonPropertyName("history_max_items")]
      public long HistoryMaxItems { get; set; }

      [JsonPropertyName("history_max_size")]
      public long HistoryMaxSize { get; set; }
    }

    private sealed class RevisionDto
    {
      [JsonPropertyName("time")]
      public long Time { get; set; }

      [JsonPropertyName("digest")]
      public string Digest { get; set; } = string.Empty;

      [JsonPropertyName("size")]
      public ulong Size { get; set; }

      [JsonPropertyName("content")]
      public ContentDto? Content { get; set; }
    }

    private sealed class SideEntryDto
    {
      [JsonPropertyName("current")]
      public RevisionDto Current { get; set; } = new();

      [JsonPropertyName("history")]
      public List<RevisionDto> History { get; set; } = new();
    }

    private sealed class InputEntryPairDto
    {
      [JsonPropertyName("id")]
      public string Id { get; set; } = string.Empty;

      [JsonPropertyName("local")]
      public SideEntryDto? Local { get; set; }

      [JsonPropertyName("remote")]
      public SideEntryDto? Remote { get; set; }
    }

    private sealed class DeletedDto
    {
      [JsonPropertyName("id")]
      public string Id { get; set; } = string.Empty;

      [JsonPropertyName("time")]
      public long Time { get; set; }
    }

    private sealed class TwoDeviceInputDto
    {
      [JsonPropertyName("limits_local")]
      public LimitsDto LimitsLocal { get; set; } = new();

      [JsonPropertyName("limits_remote")]
      public LimitsDto LimitsRemote { get; set; } = new();

      [JsonPropertyName("entries")]
      public List<InputEntryPairDto> Entries { get; set; } = new();

      [JsonPropertyName("deleted_local")]
      public List<DeletedDto> DeletedLocal { get; set; } = new();

      [JsonPropertyName("deleted_remote")]
      public List<DeletedDto> DeletedRemote { get; set; } = new();
    }

    private sealed class ExpectedEntryDto
    {
      [JsonPropertyName("id")]
      public string Id { get; set; } = string.Empty;

      [JsonPropertyName("current")]
      public RevisionDto Current { get; set; } = new();

      [JsonPropertyName("history")]
      public List<RevisionDto> History { get; set; } = new();
    }

    private sealed class ExpectedOutputDto
    {
      [JsonPropertyName("effective_limits")]
      public LimitsDto EffectiveLimits { get; set; } = new();

      [JsonPropertyName("entries")]
      public List<ExpectedEntryDto> Entries { get; set; } = new();

      [JsonPropertyName("deleted")]
      public List<DeletedDto> Deleted { get; set; } = new();
    }

    private sealed class TwoDeviceCaseDto
    {
      [JsonPropertyName("id")]
      public string Id { get; set; } = string.Empty;

      [JsonPropertyName("input")]
      public TwoDeviceInputDto Input { get; set; } = new();

      [JsonPropertyName("expected")]
      public ExpectedOutputDto Expected { get; set; } = new();
    }

    private sealed class DeviceEntryDto
    {
      [JsonPropertyName("id")]
      public string Id { get; set; } = string.Empty;

      [JsonPropertyName("current")]
      public RevisionDto Current { get; set; } = new();

      [JsonPropertyName("history")]
      public List<RevisionDto> History { get; set; } = new();
    }

    private sealed class DeviceSnapshotDto
    {
      [JsonPropertyName("limits")]
      public LimitsDto Limits { get; set; } = new();

      [JsonPropertyName("entries")]
      public List<DeviceEntryDto> Entries { get; set; } = new();

      [JsonPropertyName("deleted")]
      public List<DeletedDto> Deleted { get; set; } = new();
    }

    private sealed class ThreeDeviceOrderDto
    {
      [JsonPropertyName("name")]
      public string Name { get; set; } = string.Empty;

      [JsonPropertyName("steps")]
      public List<List<string>> Steps { get; set; } = new();

      [JsonPropertyName("expected_final")]
      public ExpectedOutputDto ExpectedFinal { get; set; } = new();
    }

    private sealed class ThreeDeviceCaseDto
    {
      [JsonPropertyName("id")]
      public string Id { get; set; } = string.Empty;

      [JsonPropertyName("devices")]
      public Dictionary<string, DeviceSnapshotDto> Devices { get; set; } = new();

      [JsonPropertyName("orders")]
      public List<ThreeDeviceOrderDto> Orders { get; set; } = new();
    }
  }
}
