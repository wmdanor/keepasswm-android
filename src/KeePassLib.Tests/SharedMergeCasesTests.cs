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
  /// Android's current C# sync-merge implementation (<see cref="PwDatabase.MergeIn"/>,
  /// <see cref="PwEntryMergeUtil"/>, and <see cref="PwEntry.MaintainBackups"/>).
  ///
  /// Every shared vector and case must pass 100% (including symmetry, settling,
  /// canonical digest/size parity, and 3-device convergence) with zero allowlisted failures.
  /// </summary>
  public class SharedMergeCasesTests
  {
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
        Assert.Equal(side.Current.Size, PwEntryMergeUtil.ComputeCanonicalSize(entry));

        foreach (RevisionDto histRev in side.History)
        {
          PwEntry histEntry = BuildEntry(id, histRev.Content, histRev.Time);
          Assert.Equal(histRev.Digest, FormatDigest(histEntry));
          Assert.Equal(histRev.Size, PwEntryMergeUtil.ComputeCanonicalSize(histEntry));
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

    private static PwDatabase RoundTripKdbx(PwDatabase source)
    {
      using var ms = new MemoryStream();
      new KdbxFile(source).Save(ms, null, KdbxFormat.Default, new NullStatusLogger());
      var loaded = new PwDatabase();
      loaded.New(new IOConnectionInfo(), source.MasterKey, "shared-case-db");
      new KdbxFile(loaded).Load(new MemoryStream(ms.ToArray()), KdbxFormat.Default, new NullStatusLogger());
      return loaded;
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
          ulong actSize = PwEntryMergeUtil.ComputeCanonicalSize(act);
          if (actTime != exp.Current.Time || actDigest != exp.Current.Digest || actSize != exp.Current.Size)
          {
            diffs.Add(
                $"entry {exp.Id} current mismatch: expected (t={exp.Current.Time}, d={exp.Current.Digest[..8]}, s={exp.Current.Size}), " +
                $"actual (t={actTime}, d={actDigest[..8]}, s={actSize})");
          }

          var actHistory = act.History
              .Select(h => (Time: UtcToUnixSeconds(h.LastModificationTime), Digest: FormatDigest(h), Size: PwEntryMergeUtil.ComputeCanonicalSize(h)))
              .ToList();
          var expHistory = exp.History
              .Select(h => (Time: h.Time, Digest: h.Digest, Size: h.Size))
              .ToList();

          if (!actHistory.SequenceEqual(expHistory))
          {
            string expStr = string.Join(", ", expHistory.Select(h => $"({h.Time},{h.Digest[..8]},{h.Size})"));
            string actStr = string.Join(", ", actHistory.Select(h => $"({h.Time},{h.Digest[..8]},{h.Size})"));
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
    public void SharedCaseCorpus_AllFilesDiscovered()
    {
      string casesDir = FindCasesDirectory();
      string[] allFiles = Directory.GetFiles(casesDir, "*.json").OrderBy(f => f, StringComparer.Ordinal).ToArray();
      Assert.True(allFiles.Length >= 36, $"Expected at least 36 shared JSON files, found {allFiles.Length}.");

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
            break;
          case "three_device":
            threeDevice++;
            break;
          case "bad_input":
            badInput++;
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

    [Theory]
    [MemberData(nameof(FingerprintVectorIds))]
    public void Fingerprints_CanonicalSizeMatchesKpwmEntrySizeV1(string vectorId)
    {
      string path = Path.Combine(FindCasesDirectory(), "fingerprints.json");
      FingerprintsFileDto fp = JsonSerializer.Deserialize<FingerprintsFileDto>(File.ReadAllText(path), JsonOptions)!;
      FingerprintVectorDto vec = fp.Vectors.Single(v => v.Id == vectorId);

      PwEntry entry = BuildEntry(vec.EntryId, vec.Content);
      ulong actualSize = PwEntryMergeUtil.ComputeCanonicalSize(entry);

      Assert.Equal(vec.ExpectedSize, actualSize);
    }

    [Fact]
    public void ComputeCanonicalSize_DoesNotDemoteProtectedStrings()
    {
      byte[] secretUtf8 = Encoding.UTF8.GetBytes("TopSecret\r\nPassword!");
      var protectedPw = new ProtectedString(true, secretUtf8);
      Array.Clear(secretUtf8, 0, secretUtf8.Length);

      var entry = new PwEntry(true, true);
      entry.Strings.Set(PwDefs.PasswordField, protectedPw);

      var plainTextField = typeof(ProtectedString).GetField(
          "m_strPlainText",
          System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
      Assert.NotNull(plainTextField);
      Assert.Null(plainTextField!.GetValue(protectedPw));

      // 29 standard key bytes + "TopSecret\nPassword!" (19 bytes after CRLF->LF) = 48
      Assert.Equal(48UL, PwEntryMergeUtil.ComputeCanonicalSize(entry));
      Assert.Null(plainTextField.GetValue(protectedPw));
    }

    [Theory]
    [MemberData(nameof(TwoDeviceCaseFiles))]
    public void TwoDeviceSharedCase_MatchesRulesWithSymmetryAndSettling(string fileName)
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

      Assert.True(
          diffs.Count == 0,
          $"Shared case '{tc.Id}' failed:\n- " + string.Join("\n- ", diffs));
    }

    [Theory]
    [MemberData(nameof(ThreeDeviceCaseFiles))]
    public void ThreeDeviceSharedCase_MatchesRulesAndConverges(string fileName)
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

      Assert.True(
          diffs.Count == 0,
          $"Three-device shared case '{tc.Id}' failed:\n- " + string.Join("\n- ", diffs));
    }

    [Theory]
    [MemberData(nameof(TwoDeviceCaseFiles))]
    public void TwoDeviceSharedCase_RustMergePlanMatchesExpectedAndCSharp(string fileName)
    {
      string raw = File.ReadAllText(Path.Combine(FindCasesDirectory(), fileName));
      TwoDeviceCaseDto tc = JsonSerializer.Deserialize<TwoDeviceCaseDto>(raw, JsonOptions)!;

      var localEntries = tc.Input.Entries.Where(e => e.Local != null).Select(e => (e.Id, e.Local!));
      var remoteEntries = tc.Input.Entries.Where(e => e.Remote != null).Select(e => (e.Id, e.Remote!));

      PwDatabase localOrig = CreateDatabase(tc.Input.LimitsLocal, localEntries, tc.Input.DeletedLocal);
      PwDatabase remoteOrig = CreateDatabase(tc.Input.LimitsRemote, remoteEntries, tc.Input.DeletedRemote);

      PreMergeSnapshot pre = MergeShadowCheck.CapturePreMerge(localOrig, remoteOrig);
      Assert.True(pre.Valid, $"CapturePreMerge failed for '{tc.Id}'.");

      MergePlanResult plan = MergeShadowCheck.PlanMerge(pre);
      Assert.True(plan.Ok, $"Rust merge.plan failed for '{tc.Id}' with status {plan.Status}.");

      Assert.Equal(tc.Expected.EffectiveLimits.HistoryMaxItems, plan.EffectiveLimits.MaxItems);
      Assert.Equal(tc.Expected.EffectiveLimits.HistoryMaxSize, plan.EffectiveLimits.MaxSize);
      Assert.Equal(tc.Expected.LocalChanged, plan.LocalChanged);
      Assert.Equal(tc.Expected.RemoteChanged, plan.RemoteChanged);
      Assert.Equal(tc.Expected.LosingEditsTrimmed, plan.LosingEditsTrimmed);

      List<ExpectedEntryDto> expEntries = tc.Expected.Entries.OrderBy(e => e.Id, StringComparer.Ordinal).ToList();
      Assert.Equal(expEntries.Count, plan.Entries.Count);
      for (int i = 0; i < expEntries.Count; i++)
      {
        ExpectedEntryDto exp = expEntries[i];
        PlannedEntry act = plan.Entries[i];
        Assert.Equal(exp.Id, act.Id);
        Assert.Equal(exp.Current.Time, act.Current.Time);
        Assert.Equal(exp.Current.Digest, act.Current.DigestHex);
        Assert.Equal(exp.Current.Size, act.Current.Size);
        Assert.Equal(exp.History.Count, act.History.Count);
        for (int h = 0; h < exp.History.Count; h++)
        {
          Assert.Equal(exp.History[h].Time, act.History[h].Time);
          Assert.Equal(exp.History[h].Digest, act.History[h].DigestHex);
          Assert.Equal(exp.History[h].Size, act.History[h].Size);
        }
      }

      var expDeleted = tc.Expected.Deleted
          .OrderBy(d => d.Id, StringComparer.Ordinal)
          .Select(d => (d.Id, d.Time))
          .ToList();
      var actDeleted = plan.Deleted
          .OrderBy(kvp => kvp.Key, StringComparer.Ordinal)
          .Select(kvp => (kvp.Key, kvp.Value))
          .ToList();
      Assert.Equal(expDeleted, actDeleted);

      // Also verify read-only shadow comparison against both C# merge directions reports 0 differences.
      PwDatabase postLocal = CloneDatabase(localOrig);
      postLocal.MergeIn(CloneDatabase(remoteOrig), PwMergeMethod.Synchronize, null);
      PwDatabase postRemote = CloneDatabase(remoteOrig);
      postRemote.MergeIn(CloneDatabase(localOrig), PwMergeMethod.Synchronize, null);

      ShadowComparisonResult shadow = MergeShadowCheck.RunShadowCheck(pre, postLocal, postRemote);
      Assert.True(
          shadow.Matched && !shadow.CoreError,
          $"Shadow check mismatched for '{tc.Id}': " + string.Join(", ", shadow.CategoryCounts.Select(k => $"{k.Key}={k.Value}")));
      Assert.Equal(tc.Expected.LosingEditsTrimmed, shadow.LosingEditsTrimmed);
    }

    [Theory]
    [MemberData(nameof(BadInputCaseFiles))]
    public void BadInputSharedCase_ProtocolRequestReturnsBadInput(string fileName)
    {
      // keepasswm-core implements merge.plan v1 (Step 7); verify the bad_input case's
      // JSON request is rejected cleanly with BadInput and zero output buffer.
      string raw = File.ReadAllText(Path.Combine(FindCasesDirectory(), fileName));
      using JsonDocument doc = JsonDocument.Parse(raw);
      Assert.Equal("BAD_INPUT", doc.RootElement.GetProperty("expected_status").GetString());

      string requestJson = doc.RootElement.GetProperty("request").GetRawText();
      byte[] requestBytes = Encoding.UTF8.GetBytes(requestJson);
      KeepasswmCoreStatus status = KeepasswmCoreClient.TryCallRaw(requestBytes, out byte[]? response);

      Assert.Equal(KeepasswmCoreStatus.BadInput, status);
      Assert.Null(response);
    }

    [Fact]
    public void SyncMerge_MinTimeClampRejectedWhenHistoryMaxItemsNonZero_Issue48()
    {
      var limits = new LimitsDto { HistoryMaxItems = 1, HistoryMaxSize = -1 };
      string id = "34343434343434343434343434343434";

      PwDatabase BuildSingle(string title, long timeSec)
      {
        var db = new PwDatabase();
        var key = new CompositeKey();
        key.AddUserKey(new KcpPassword("synthetic-min-time-key"));
        db.New(new IOConnectionInfo(), key, "min-time-db");
        db.HistoryMaxItems = (int)limits.HistoryMaxItems;
        db.HistoryMaxSize = limits.HistoryMaxSize;
        PwEntry entry = BuildEntry(id, new ContentDto { Title = title }, timeSec);
        db.RootGroup.AddEntry(entry, true);
        return db;
      }

      PwDatabase local = BuildSingle("epoch-b", PwEntryMergeUtil.MinUnixTimeSeconds);
      PwDatabase remote = BuildSingle("epoch-a", PwEntryMergeUtil.MinUnixTimeSeconds);

      Assert.Throws<InvalidOperationException>(
          () => local.MergeIn(remote, PwMergeMethod.Synchronize, null));

      // Entry must remain unmutated when planning rejects MIN_TIME clamp underflow.
      PwEntry after = local.RootGroup.FindEntry(ParseUuid(id), true);
      Assert.Equal("epoch-b", after.Strings.ReadSafe(PwDefs.TitleField));
      Assert.Equal(0u, after.History.UCount);
    }

    [Fact]
    public void SyncMerge_MinTimeExactFitAndSlotExhaustion_Issue48()
    {
      string id = "34343434343434343434343434343434";

      PwDatabase BuildDb(string title, long timeSec, int maxItems, params (string Title, long TimeSec)[] hist)
      {
        var db = new PwDatabase();
        var key = new CompositeKey();
        key.AddUserKey(new KcpPassword("synthetic-min-time-key"));
        db.New(new IOConnectionInfo(), key, "min-time-db");
        db.HistoryMaxItems = maxItems;
        db.HistoryMaxSize = -1;
        PwEntry entry = BuildEntry(id, new ContentDto { Title = title }, timeSec);
        foreach ((string hTitle, long hTime) in hist)
          entry.History.Add(BuildEntry(id, new ContentDto { Title = hTitle }, hTime));
        db.RootGroup.AddEntry(entry, true);
        return db;
      }

      // Single history item at MIN_TIME with winner at MIN_TIME + 1 succeeds.
      PwDatabase fitLocal = BuildDb("winner", PwEntryMergeUtil.MinUnixTimeSeconds + 1, 2);
      PwDatabase fitRemote = BuildDb("loser", PwEntryMergeUtil.MinUnixTimeSeconds + 1, 2);
      fitLocal.MergeIn(fitRemote, PwMergeMethod.Synchronize, null);
      PwEntry fitEntry = fitLocal.RootGroup.FindEntry(ParseUuid(id), true);
      Assert.Equal(1u, fitEntry.History.UCount);
      Assert.Equal(PwEntryMergeUtil.MinUnixTimeSeconds, UtcToUnixSeconds(fitEntry.History.GetAt(0).LastModificationTime));

      // Two distinct history candidates needing slots <= MIN_TIME with max_items=2 exhausts slots and throws.
      PwDatabase exhaustLocal = BuildDb(
          "winner",
          PwEntryMergeUtil.MinUnixTimeSeconds + 1,
          2,
          ("hist-at-min", PwEntryMergeUtil.MinUnixTimeSeconds));
      PwDatabase exhaustRemote = BuildDb("loser", PwEntryMergeUtil.MinUnixTimeSeconds + 1, 2);
      Assert.Throws<InvalidOperationException>(
          () => exhaustLocal.MergeIn(exhaustRemote, PwMergeMethod.Synchronize, null));
    }

    [Fact]
    public void SyncMerge_KdbxSaveAndLoadPreservesGreedySkipCanonicalSizeHistory_Issue45()
    {
      string raw = File.ReadAllText(Path.Combine(
          FindCasesDirectory(),
          "18_history_size_limit_greedy_skip_keeps_smaller_older.json"));
      TwoDeviceCaseDto tc = JsonSerializer.Deserialize<TwoDeviceCaseDto>(raw, JsonOptions)!;

      var localEntries = tc.Input.Entries.Where(e => e.Local != null).Select(e => (e.Id, e.Local!));
      var remoteEntries = tc.Input.Entries.Where(e => e.Remote != null).Select(e => (e.Id, e.Remote!));
      PwDatabase local = CreateDatabase(tc.Input.LimitsLocal, localEntries, tc.Input.DeletedLocal);
      PwDatabase remote = CreateDatabase(tc.Input.LimitsRemote, remoteEntries, tc.Input.DeletedRemote);

      local.MergeIn(remote, PwMergeMethod.Synchronize, null);
      string beforeSaveSig = DatabaseStateSignature(local);

      // KdbxFile.Save and KdbxFile.Load both invoke MaintainBackups() — must preserve exact synced history.
      PwDatabase reloaded = RoundTripKdbx(local);
      Assert.Equal(beforeSaveSig, DatabaseStateSignature(reloaded));
    }

    [Fact]
    public void DatabaseComparison_DetectsMoreGenerousHistoryLimits_Issue46()
    {
      var dbTight = new PwDatabase();
      var key = new CompositeKey();
      key.AddUserKey(new KcpPassword("synthetic-limits-key"));
      dbTight.New(new IOConnectionInfo(), key, "limits-db");
      dbTight.HistoryMaxItems = 2;
      dbTight.HistoryMaxSize = 500;

      PwDatabase dbGenerous = CloneDatabase(dbTight);
      dbGenerous.HistoryMaxItems = 4;

      // Remote (tight) does not contain own's (generous) history limit.
      Assert.False(keepass2android.DatabaseComparison.ContainsAllChanges(dbTight, dbGenerous));
      // Remote (generous) already contains own's (tight) history limit.
      Assert.True(keepass2android.DatabaseComparison.ContainsAllChanges(dbGenerous, dbTight));

      // After syncing, both have (4, 500) and settle.
      dbTight.MergeIn(CloneDatabase(dbGenerous), PwMergeMethod.Synchronize, null);
      Assert.Equal(4, dbTight.HistoryMaxItems);
      Assert.Equal(500L, dbTight.HistoryMaxSize);
      Assert.True(keepass2android.DatabaseComparison.ContainsAllChanges(dbTight, dbGenerous));
      Assert.True(keepass2android.DatabaseComparison.ContainsAllChanges(dbGenerous, dbTight));
    }

    [Fact]
    public void SyncMerge_OneSidedEntryClampsClockSkewAndPrunesByCanonicalSize()
    {
      string localOnlyId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
      string remoteOnlyId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

      PwDatabase MakeDb(string id, long currentTime, long skewedHistTime)
      {
        var db = new PwDatabase();
        var key = new CompositeKey();
        key.AddUserKey(new KcpPassword("synthetic-onesided-key"));
        db.New(new IOConnectionInfo(), key, "onesided-db");
        db.HistoryMaxItems = 10;
        db.HistoryMaxSize = 100;

        PwEntry entry = BuildEntry(id, new ContentDto { Title = "Cur", Password = "p" }, currentTime);
        // Skewed history item (>= currentTime) that fits (size ~33)
        entry.History.Add(BuildEntry(id, new ContentDto { Title = "Skew", Password = "s" }, skewedHistTime));
        // Oversized history item (> 100 bytes) that must be greedily skipped
        entry.History.Add(BuildEntry(id, new ContentDto { Title = "Big", Password = new string('x', 120) }, currentTime - 10));
        // Smaller older history item that still fits alongside Skew
        entry.History.Add(BuildEntry(id, new ContentDto { Title = "Old", Password = "o" }, currentTime - 20));
        db.RootGroup.AddEntry(entry, true);
        return db;
      }

      PwDatabase local = MakeDb(localOnlyId, 1766700500, 1766700999);
      PwDatabase remote = MakeDb(remoteOnlyId, 1766700600, 1766700999);

      local.MergeIn(remote, PwMergeMethod.Synchronize, null);

      PwEntry mergedLocalOnly = local.RootGroup.FindEntry(ParseUuid(localOnlyId), true);
      Assert.Equal(2u, mergedLocalOnly.History.UCount);
      Assert.Equal(1766700480L, UtcToUnixSeconds(mergedLocalOnly.History.GetAt(0).LastModificationTime));
      Assert.Equal("Old", mergedLocalOnly.History.GetAt(0).Strings.ReadSafe(PwDefs.TitleField));
      Assert.Equal(1766700499L, UtcToUnixSeconds(mergedLocalOnly.History.GetAt(1).LastModificationTime));
      Assert.Equal("Skew", mergedLocalOnly.History.GetAt(1).Strings.ReadSafe(PwDefs.TitleField));

      PwEntry mergedRemoteOnly = local.RootGroup.FindEntry(ParseUuid(remoteOnlyId), true);
      Assert.Equal(2u, mergedRemoteOnly.History.UCount);
      Assert.Equal(1766700580L, UtcToUnixSeconds(mergedRemoteOnly.History.GetAt(0).LastModificationTime));
      Assert.Equal("Old", mergedRemoteOnly.History.GetAt(0).Strings.ReadSafe(PwDefs.TitleField));
      Assert.Equal(1766700599L, UtcToUnixSeconds(mergedRemoteOnly.History.GetAt(1).LastModificationTime));
      Assert.Equal("Skew", mergedRemoteOnly.History.GetAt(1).Strings.ReadSafe(PwDefs.TitleField));
    }

    [Fact]
    public void SyncMerge_MultiEntryAndOneSidedMinTimeRejectionLeavesDatabaseUntouched()
    {
      string id1 = "11111111111111111111111111111111";
      string id2 = "22222222222222222222222222222222";
      string id3 = "33333333333333333333333333333333";
      string id4 = "44444444444444444444444444444444";

      PwDatabase MakeBaseDb(int maxItems, long maxSize)
      {
        var db = new PwDatabase();
        var key = new CompositeKey();
        key.AddUserKey(new KcpPassword("synthetic-atomic-key"));
        db.New(new IOConnectionInfo(), key, "atomic-db");
        db.HistoryMaxItems = maxItems;
        db.HistoryMaxSize = maxSize;
        return db;
      }

      // Case A: Later two-sided entry triggers MIN_TIME clamp rejection after an earlier valid entry,
      // a deletion tombstone, and different DB limits.
      PwDatabase localA = MakeBaseDb(2, 500);
      localA.RootGroup.AddEntry(BuildEntry(id1, new ContentDto { Title = "Local-1" }, 1766700100), true);
      localA.RootGroup.AddEntry(BuildEntry(id2, new ContentDto { Title = "MinTime-Local" }, PwEntryMergeUtil.MinUnixTimeSeconds), true);
      localA.RootGroup.AddEntry(BuildEntry(id3, new ContentDto { Title = "ToDelete" }, 1766700100), true);

      PwDatabase remoteA = MakeBaseDb(10, 1000);
      remoteA.RootGroup.AddEntry(BuildEntry(id1, new ContentDto { Title = "Remote-1-Newer" }, 1766700200), true);
      remoteA.RootGroup.AddEntry(BuildEntry(id2, new ContentDto { Title = "MinTime-Remote" }, PwEntryMergeUtil.MinUnixTimeSeconds), true);
      remoteA.RootGroup.AddEntry(BuildEntry(id4, new ContentDto { Title = "Remote-New" }, 1766700200), true);
      remoteA.DeletedObjects.Add(new PwDeletedObject(ParseUuid(id3), UnixSecondsToUtc(1766700200)));

      string sigBeforeA = DatabaseStateSignature(localA);
      Assert.Throws<InvalidOperationException>(() => localA.MergeIn(remoteA, PwMergeMethod.Synchronize, null));
      Assert.Equal(sigBeforeA, DatabaseStateSignature(localA));

      // Case B: One-sided remote entry at MIN_TIME with history at MIN_TIME rejects atomically
      // without applying earlier two-sided edits, deletions, or DB history limit changes.
      PwDatabase localB = MakeBaseDb(2, 500);
      localB.RootGroup.AddEntry(BuildEntry(id1, new ContentDto { Title = "Local-1" }, 1766700100), true);
      localB.RootGroup.AddEntry(BuildEntry(id3, new ContentDto { Title = "ToDelete" }, 1766700100), true);

      PwDatabase remoteB = MakeBaseDb(10, 1000);
      remoteB.RootGroup.AddEntry(BuildEntry(id1, new ContentDto { Title = "Remote-1-Newer" }, 1766700200), true);
      PwEntry badRemoteOnly = BuildEntry(id4, new ContentDto { Title = "Bad-Remote-Only" }, PwEntryMergeUtil.MinUnixTimeSeconds);
      badRemoteOnly.History.Add(BuildEntry(id4, new ContentDto { Title = "Bad-Hist" }, PwEntryMergeUtil.MinUnixTimeSeconds));
      remoteB.RootGroup.AddEntry(badRemoteOnly, true);
      remoteB.DeletedObjects.Add(new PwDeletedObject(ParseUuid(id3), UnixSecondsToUtc(1766700200)));

      string sigBeforeB = DatabaseStateSignature(localB);
      Assert.Throws<InvalidOperationException>(() => localB.MergeIn(remoteB, PwMergeMethod.Synchronize, null));
      Assert.Equal(sigBeforeB, DatabaseStateSignature(localB));
    }

    [Fact]
    public void SyncMerge_DuplicateEntryUuidsRejectWithoutLeakingOrMutatingDatabase()
    {
      string dupId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
      string otherId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
      string delId = "cccccccccccccccccccccccccccccccc";
      string dupBase64 = Convert.ToBase64String(ParseUuid(dupId).UuidBytes);

      PwDatabase MakeBaseDb(int maxItems, long maxSize)
      {
        var db = new PwDatabase();
        var key = new CompositeKey();
        key.AddUserKey(new KcpPassword("synthetic-dup-key"));
        db.New(new IOConnectionInfo(), key, "dup-db");
        db.HistoryMaxItems = maxItems;
        db.HistoryMaxSize = maxSize;
        return db;
      }

      void AssertRejectsWithoutLeak(PwDatabase local, PwDatabase remote, string expectedSide)
      {
        string localBefore = DatabaseStateSignature(local);
        string remoteBefore = DatabaseStateSignature(remote);
        var ex = Assert.Throws<InvalidOperationException>(() => local.MergeIn(remote, PwMergeMethod.Synchronize, null));
        Assert.Contains("duplicate entry UUIDs", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(expectedSide, ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(dupId, ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(dupBase64, ex.Message, StringComparison.Ordinal);
        Assert.Equal(localBefore, DatabaseStateSignature(local));
        Assert.Equal(remoteBefore, DatabaseStateSignature(remote));
      }

      // Case 1: Remote has two copies (newer + older) of an entry that also exists locally,
      // plus another valid edit, a deletion tombstone, and different DB history limits.
      PwDatabase local1 = MakeBaseDb(2, 500);
      local1.RootGroup.AddEntry(BuildEntry(dupId, new ContentDto { Title = "Local-Base" }, 1766700001), true);
      local1.RootGroup.AddEntry(BuildEntry(otherId, new ContentDto { Title = "Other-Local" }, 1766700001), true);
      local1.RootGroup.AddEntry(BuildEntry(delId, new ContentDto { Title = "ToDelete" }, 1766700001), true);

      PwDatabase remote1 = MakeBaseDb(10, 1000);
      remote1.RootGroup.AddEntry(BuildEntry(dupId, new ContentDto { Title = "Remote-New" }, 1766700010), true);
      remote1.RootGroup.AddEntry(BuildEntry(dupId, new ContentDto { Title = "Remote-Old" }, 1766700005), true);
      remote1.RootGroup.AddEntry(BuildEntry(otherId, new ContentDto { Title = "Other-Remote-Newer" }, 1766700010), true);
      remote1.DeletedObjects.Add(new PwDeletedObject(ParseUuid(delId), UnixSecondsToUtc(1766700010)));
      AssertRejectsWithoutLeak(local1, remote1, "remote");

      // Case 2: Local has two copies with distinct histories and remote is empty.
      PwDatabase local2 = MakeBaseDb(10, 1000);
      PwEntry localDupA = BuildEntry(dupId, new ContentDto { Title = "Local-A" }, 1766700010);
      localDupA.History.Add(BuildEntry(dupId, new ContentDto { Title = "Local-A-Hist" }, 1766700002));
      PwEntry localDupB = BuildEntry(dupId, new ContentDto { Title = "Local-B" }, 1766700005);
      localDupB.History.Add(BuildEntry(dupId, new ContentDto { Title = "Local-B-Hist" }, 1766700003));
      local2.RootGroup.AddEntry(localDupA, true);
      local2.RootGroup.AddEntry(localDupB, true);
      AssertRejectsWithoutLeak(local2, MakeBaseDb(10, 1000), "local");

      // Case 3: Remote-only duplicate copies spread across root and a subgroup.
      PwDatabase local3 = MakeBaseDb(10, 1000);
      local3.RootGroup.AddEntry(BuildEntry(otherId, new ContentDto { Title = "Keep" }, 1766700001), true);
      PwDatabase remote3 = MakeBaseDb(10, 1000);
      PwGroup sub3 = new PwGroup(true, true) { Name = "Sub" };
      remote3.RootGroup.AddGroup(sub3, true);
      remote3.RootGroup.AddEntry(BuildEntry(dupId, new ContentDto { Title = "Remote-Root" }, 1766700010), true);
      sub3.AddEntry(BuildEntry(dupId, new ContentDto { Title = "Remote-Sub" }, 1766700005), true);
      AssertRejectsWithoutLeak(local3, remote3, "remote");

      // Case 4: Local has duplicate copies across subgroups while remote holds a newer two-sided update.
      PwDatabase local4 = MakeBaseDb(2, 500);
      PwGroup sub4 = new PwGroup(true, true) { Name = "Sub" };
      local4.RootGroup.AddGroup(sub4, true);
      local4.RootGroup.AddEntry(BuildEntry(dupId, new ContentDto { Title = "Local-Root" }, 1766700001), true);
      sub4.AddEntry(BuildEntry(dupId, new ContentDto { Title = "Local-Sub" }, 1766700002), true);
      PwDatabase remote4 = MakeBaseDb(10, 1000);
      remote4.RootGroup.AddEntry(BuildEntry(dupId, new ContentDto { Title = "Remote-Newer" }, 1766700010), true);
      AssertRejectsWithoutLeak(local4, remote4, "local");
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

      [JsonPropertyName("local_changed")]
      public bool LocalChanged { get; set; }

      [JsonPropertyName("remote_changed")]
      public bool RemoteChanged { get; set; }

      [JsonPropertyName("losing_edits_trimmed")]
      public ulong LosingEditsTrimmed { get; set; }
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
