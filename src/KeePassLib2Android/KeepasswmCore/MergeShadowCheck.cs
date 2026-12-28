// This file is part of KeePassWM Android, Copyright 2026 KeePassWM Contributors.
//
//   KeePassWM Android is free software: you can redistribute it and/or modify
//   it under the terms of the GNU General Public License as published by
//   the Free Software Foundation, either version 3 of the License, or
//   (at your option) any later version.
//
//   KeePassWM Android is distributed in the hope that it will be useful,
//   but WITHOUT ANY WARRANTY; without even the implied warranty of
//   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//   GNU General Public License for more details.
//
//   You should have received a copy of the GNU General Public License
//   along with KeePassWM Android.  If not, see <http://www.gnu.org/licenses/>.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using KeePassLib.Collections;
using KeePassLib.Delegates;
using KeePassLib.Security;

namespace KeePassLib.KeepasswmCore
{
  public readonly struct HistoryLimits : IEquatable<HistoryLimits>
  {
    public long MaxItems { get; }
    public long MaxSize { get; }

    public HistoryLimits(long maxItems, long maxSize)
    {
      MaxItems = maxItems;
      MaxSize = maxSize;
    }

    public bool Equals(HistoryLimits other) => MaxItems == other.MaxItems && MaxSize == other.MaxSize;
    public override bool Equals(object? obj) => obj is HistoryLimits other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(MaxItems, MaxSize);
    public static bool operator ==(HistoryLimits left, HistoryLimits right) => left.Equals(right);
    public static bool operator !=(HistoryLimits left, HistoryLimits right) => !left.Equals(right);
  }

  public readonly struct RevisionMeta : IEquatable<RevisionMeta>
  {
    public long Time { get; }
    public string DigestHex { get; }
    public ulong Size { get; }

    public RevisionMeta(long time, string digestHex, ulong size)
    {
      Time = time;
      DigestHex = digestHex ?? string.Empty;
      Size = size;
    }

    public bool Equals(RevisionMeta other) =>
        Time == other.Time
        && string.Equals(DigestHex, other.DigestHex, StringComparison.Ordinal)
        && Size == other.Size;

    public override bool Equals(object? obj) => obj is RevisionMeta other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(Time, DigestHex, Size);
    public static bool operator ==(RevisionMeta left, RevisionMeta right) => left.Equals(right);
    public static bool operator !=(RevisionMeta left, RevisionMeta right) => !left.Equals(right);
  }

  public sealed class SideEntryMeta
  {
    public RevisionMeta Current { get; set; }
    public List<RevisionMeta> History { get; } = new List<RevisionMeta>();
  }

  public sealed class PreMergeSnapshot
  {
    public HistoryLimits LocalLimits { get; set; } = new HistoryLimits(-1, -1);
    public HistoryLimits RemoteLimits { get; set; } = new HistoryLimits(-1, -1);
    public Dictionary<string, SideEntryMeta> LocalEntries { get; } = new Dictionary<string, SideEntryMeta>(StringComparer.Ordinal);
    public Dictionary<string, SideEntryMeta> RemoteEntries { get; } = new Dictionary<string, SideEntryMeta>(StringComparer.Ordinal);
    public Dictionary<string, long> LocalDeleted { get; } = new Dictionary<string, long>(StringComparer.Ordinal);
    public Dictionary<string, long> RemoteDeleted { get; } = new Dictionary<string, long>(StringComparer.Ordinal);
    // Live group and custom-icon UUIDs captured before merge so non-entry tombstones never cause false diffs.
    public HashSet<string> ExcludedNonEntryIds { get; } = new HashSet<string>(StringComparer.Ordinal);
    public bool Skipped { get; set; }
    public bool Valid { get; set; }
  }

  public readonly struct SourceRef
  {
    public bool IsLocal { get; }
    public bool IsCurrent { get; }
    public uint HistoryIndex { get; }

    public SourceRef(bool isLocal, bool isCurrent, uint historyIndex)
    {
      IsLocal = isLocal;
      IsCurrent = isCurrent;
      HistoryIndex = historyIndex;
    }
  }

  public sealed class PlannedRevision
  {
    public SourceRef Source { get; set; }
    public long Time { get; set; }
    public string DigestHex { get; set; } = string.Empty;
    public ulong Size { get; set; }
  }

  public sealed class PlannedEntry
  {
    public string Id { get; set; } = string.Empty;
    public PlannedRevision Current { get; set; } = new PlannedRevision();
    public List<PlannedRevision> History { get; } = new List<PlannedRevision>();
  }

  public sealed class MergePlanResult
  {
    public KeepasswmCoreStatus Status { get; set; } = KeepasswmCoreStatus.InternalError;
    public HistoryLimits EffectiveLimits { get; set; } = new HistoryLimits(-1, -1);
    public List<PlannedEntry> Entries { get; } = new List<PlannedEntry>();
    public Dictionary<string, long> Deleted { get; } = new Dictionary<string, long>(StringComparer.Ordinal);
    public bool LocalChanged { get; set; }
    public bool RemoteChanged { get; set; }
    public ulong LosingEditsTrimmed { get; set; }
    public long RustElapsedUs { get; set; }

    public bool Ok => Status == KeepasswmCoreStatus.Ok;
  }

  /// <summary>
  /// Read-only translator, batching client, strict Section 7 Host App Verifier, and post-merge
  /// shadow comparator between Android's C# <see cref="PwDatabase.MergeIn"/> (<see cref="PwMergeMethod.Synchronize"/>)
  /// and Rust <c>keepasswm_core</c> <c>merge.plan</c> (rules v1).
  ///
  /// Strictly obeys the core security boundary: never passes entry titles, usernames, passwords,
  /// notes, URLs, or attachments to Rust — only opaque 32-hex UUIDs, UTC whole-second timestamps,
  /// canonical <c>kpwm-entry-digest-v1</c> digests, <c>kpwm-entry-size-v1</c> sizes, normalized
  /// history limits, and entry tombstones.
  /// </summary>
  public static class MergeShadowCheck
  {
    // Skip shadow hashing when total raw pre-merge attachment bytes exceed 8 MiB to keep sync responsive.
    public const ulong MaxTotalAttachmentBytes = 8UL * 1024UL * 1024UL;

    /// <summary>
    /// Captures metadata-only pre-merge state from <paramref name="localDb"/> and <paramref name="remoteDb"/>
    /// without mutating either database or copying any plaintext secret fields.
    /// </summary>
    public static PreMergeSnapshot CapturePreMerge(
        PwDatabase? localDb,
        PwDatabase? remoteDb,
        ulong maxTotalAttachmentBytes = MaxTotalAttachmentBytes)
    {
      var snap = new PreMergeSnapshot();
      if (localDb?.RootGroup == null || remoteDb?.RootGroup == null)
      {
        snap.Valid = false;
        return snap;
      }

      ulong totalAttachmentBytes = 0;
      if (ExceedsAttachmentBudget(localDb, maxTotalAttachmentBytes, ref totalAttachmentBytes)
          || ExceedsAttachmentBudget(remoteDb, maxTotalAttachmentBytes, ref totalAttachmentBytes))
      {
        snap.Skipped = true;
        snap.Valid = false;
        return snap;
      }

      snap.LocalLimits = ExtractLimits(localDb);
      snap.RemoteLimits = ExtractLimits(remoteDb);

      CollectNonEntryIds(localDb, snap.ExcludedNonEntryIds);
      CollectNonEntryIds(remoteDb, snap.ExcludedNonEntryIds);

      if (!ExtractSideState(localDb, snap.ExcludedNonEntryIds, snap.LocalEntries, snap.LocalDeleted)
          || !ExtractSideState(remoteDb, snap.ExcludedNonEntryIds, snap.RemoteEntries, snap.RemoteDeleted))
      {
        snap.Valid = false;
        return snap;
      }

      ResolveSameSideContradictions(snap.LocalEntries, snap.RemoteEntries, snap.LocalDeleted, snap.RemoteDeleted);
      snap.Valid = true;
      return snap;
    }

    /// <summary>
    /// Serializes a compact UTF-8 JSON <c>merge.plan</c> (v1) request envelope for the specified
    /// sorted subset of IDs using <see cref="Utf8JsonWriter"/>.
    /// </summary>
    public static byte[] BuildMergePlanRequestBytes(PreMergeSnapshot pre, IReadOnlyList<string> sortedIds)
    {
      if (pre == null)
        throw new ArgumentNullException(nameof(pre));
      if (sortedIds == null)
        throw new ArgumentNullException(nameof(sortedIds));

      using var ms = new MemoryStream();
      using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = false }))
      {
        writer.WriteStartObject();
        writer.WriteString("op", KeepasswmCoreClient.MergePlanOp);
        writer.WriteNumber("rules", KeepasswmCoreClient.MergePlanRulesVersion);
        writer.WritePropertyName("input");

        writer.WriteStartObject();
        WriteLimits(writer, "limits_local", pre.LocalLimits);
        WriteLimits(writer, "limits_remote", pre.RemoteLimits);

        writer.WriteStartArray("entries");
        for (int i = 0; i < sortedIds.Count; i++)
        {
          string id = sortedIds[i];
          bool hasLocal = pre.LocalEntries.TryGetValue(id, out SideEntryMeta? localSide);
          bool hasRemote = pre.RemoteEntries.TryGetValue(id, out SideEntryMeta? remoteSide);
          if (!hasLocal && !hasRemote)
            continue;

          writer.WriteStartObject();
          writer.WriteString("id", id);
          if (hasLocal && localSide != null)
            WriteSideEntry(writer, "local", localSide);
          else
            writer.WriteNull("local");

          if (hasRemote && remoteSide != null)
            WriteSideEntry(writer, "remote", remoteSide);
          else
            writer.WriteNull("remote");

          writer.WriteEndObject();
        }
        writer.WriteEndArray();

        writer.WriteStartArray("deleted_local");
        for (int i = 0; i < sortedIds.Count; i++)
        {
          string id = sortedIds[i];
          if (pre.LocalDeleted.TryGetValue(id, out long delTime))
          {
            writer.WriteStartObject();
            writer.WriteString("id", id);
            writer.WriteNumber("time", delTime);
            writer.WriteEndObject();
          }
        }
        writer.WriteEndArray();

        writer.WriteStartArray("deleted_remote");
        for (int i = 0; i < sortedIds.Count; i++)
        {
          string id = sortedIds[i];
          if (pre.RemoteDeleted.TryGetValue(id, out long delTime))
          {
            writer.WriteStartObject();
            writer.WriteString("id", id);
            writer.WriteNumber("time", delTime);
            writer.WriteEndObject();
          }
        }
        writer.WriteEndArray();

        writer.WriteEndObject();
        writer.WriteEndObject();
      }

      return ms.ToArray();
    }

    /// <summary>
    /// Calls Rust <c>keepasswm_core</c> <c>merge.plan</c> (v1) with automatic Section 7 batching
    /// whenever the serialized request exceeds <paramref name="maxRequestBytes"/> (capped at
    /// <see cref="KeepasswmCoreClient.MaxInputBytes"/>), and performs strict Host App Verification
    /// on every response batch.
    /// </summary>
    public static MergePlanResult PlanMerge(
        PreMergeSnapshot? pre,
        int maxRequestBytes = KeepasswmCoreClient.MaxInputBytes)
    {
      var combined = new MergePlanResult();
      if (pre == null || !pre.Valid || maxRequestBytes <= 0)
      {
        combined.Status = KeepasswmCoreStatus.BadInput;
        return combined;
      }

      int effectiveLimit = Math.Min(maxRequestBytes, KeepasswmCoreClient.MaxInputBytes);

      // Collect sorted union of all entry and deletion IDs.
      var idSet = new HashSet<string>(StringComparer.Ordinal);
      foreach (string id in pre.LocalEntries.Keys) idSet.Add(id);
      foreach (string id in pre.RemoteEntries.Keys) idSet.Add(id);
      foreach (string id in pre.LocalDeleted.Keys) idSet.Add(id);
      foreach (string id in pre.RemoteDeleted.Keys) idSet.Add(id);

      var allIds = new List<string>(idSet);
      allIds.Sort(StringComparer.Ordinal);

      // Partition into batches <= effectiveLimit (normal case is 1 single batch).
      var batches = new List<(List<string> Ids, byte[] RequestUtf8)>();
      if (allIds.Count == 0)
      {
        byte[] emptyReq = BuildMergePlanRequestBytes(pre, allIds);
        if (emptyReq.Length > effectiveLimit)
        {
          combined.Status = KeepasswmCoreStatus.BadInput;
          return combined;
        }
        batches.Add((allIds, emptyReq));
      }
      else
      {
        byte[] fullReq = BuildMergePlanRequestBytes(pre, allIds);
        if (fullReq.Length <= effectiveLimit)
        {
          batches.Add((allIds, fullReq));
        }
        else
        {
          // Binary-search largest fitting prefix per batch so large vaults batch in O(N log N).
          int start = 0;
          while (start < allIds.Count)
          {
            int lo = 1;
            int hi = allIds.Count - start;
            int bestCount = 0;
            byte[]? bestReq = null;

            while (lo <= hi)
            {
              int mid = lo + (hi - lo) / 2;
              List<string> slice = allIds.GetRange(start, mid);
              byte[] candidate = BuildMergePlanRequestBytes(pre, slice);
              if (candidate.Length <= effectiveLimit)
              {
                bestCount = mid;
                bestReq = candidate;
                lo = mid + 1;
              }
              else
              {
                hi = mid - 1;
              }
            }

            if (bestCount == 0 || bestReq == null)
            {
              // A single ID alone exceeds effectiveLimit: reject per rules/merge.md Section 7.
              combined.Status = KeepasswmCoreStatus.BadInput;
              return combined;
            }

            batches.Add((allIds.GetRange(start, bestCount), bestReq));
            start += bestCount;
          }
        }
      }

      bool haveLimits = false;
      long totalTicks = 0;

      foreach ((List<string> batchIds, byte[] requestUtf8) in batches)
      {
        long t0 = Stopwatch.GetTimestamp();
        KeepasswmCoreStatus status = KeepasswmCoreClient.TryCallRaw(requestUtf8, out byte[]? responseUtf8);
        totalTicks += Stopwatch.GetTimestamp() - t0;

        if (status != KeepasswmCoreStatus.Ok || responseUtf8 == null)
        {
          combined.Status = status == KeepasswmCoreStatus.Ok ? KeepasswmCoreStatus.InternalError : status;
          combined.RustElapsedUs = TicksToMicroseconds(totalTicks);
          return combined;
        }

        if (!ParseAndVerifyBatchResponse(
                responseUtf8,
                pre,
                batchIds,
                out HistoryLimits batchLimits,
                out List<PlannedEntry> batchEntries,
                out Dictionary<string, long> batchDeleted,
                out bool batchLocalChanged,
                out bool batchRemoteChanged,
                out ulong batchTrimmed))
        {
          combined.Status = KeepasswmCoreStatus.InternalError;
          combined.RustElapsedUs = TicksToMicroseconds(totalTicks);
          return combined;
        }

        if (!haveLimits)
        {
          combined.EffectiveLimits = batchLimits;
          haveLimits = true;
        }
        else if (combined.EffectiveLimits != batchLimits)
        {
          combined.Status = KeepasswmCoreStatus.InternalError;
          combined.RustElapsedUs = TicksToMicroseconds(totalTicks);
          return combined;
        }

        combined.Entries.AddRange(batchEntries);
        foreach (KeyValuePair<string, long> kvp in batchDeleted)
          combined.Deleted[kvp.Key] = kvp.Value;

        combined.LocalChanged |= batchLocalChanged;
        combined.RemoteChanged |= batchRemoteChanged;
        combined.LosingEditsTrimmed = MergeShadowStatsCodec.SaturatingAdd(combined.LosingEditsTrimmed, batchTrimmed);
      }

      combined.Status = KeepasswmCoreStatus.Ok;
      combined.RustElapsedUs = TicksToMicroseconds(totalTicks);
      return combined;
    }

    /// <summary>
    /// Executes Rust <c>merge.plan</c> (v1) in read-only shadow mode and compares its verified plan
    /// against Android's post-merge <see cref="PwDatabase"/>(s). Never modifies any database or
    /// records sensitive identifiers.
    /// </summary>
    public static ShadowComparisonResult RunShadowCheck(
        PreMergeSnapshot? pre,
        PwDatabase? postLocal,
        PwDatabase? postRemote = null)
    {
      if (pre != null && pre.Skipped)
        return ShadowComparisonResult.CreateSkipped();

      MergePlanResult plan = PlanMerge(pre);
      if (!plan.Ok)
        return ShadowComparisonResult.CreateCoreError(plan.RustElapsedUs);

      var result = new ShadowComparisonResult
      {
        LosingEditsTrimmed = plan.LosingEditsTrimmed,
        RustElapsedUs = plan.RustElapsedUs,
      };

      ComparePlanAgainstPostDatabase(plan, pre!, postLocal, isLocalSide: true, result.CategoryCounts);
      if (postRemote != null)
        ComparePlanAgainstPostDatabase(plan, pre!, postRemote, isLocalSide: false, result.CategoryCounts);

      result.Matched = result.CategoryCounts.Count == 0;
      return result;
    }

    /// <summary>
    /// Internal hook exposed for Host App Verification unit tests to verify malformed or tampered
    /// JSON responses are strictly rejected.
    /// </summary>
    internal static bool VerifyBatchResponseForTest(
        byte[] responseUtf8,
        PreMergeSnapshot pre,
        IReadOnlyList<string> batchIds)
    {
      return ParseAndVerifyBatchResponse(
          responseUtf8,
          pre,
          batchIds,
          out _,
          out _,
          out _,
          out _,
          out _,
          out _);
    }

    private static long TicksToMicroseconds(long ticks)
    {
      return (long)((ticks * 1_000_000.0) / Stopwatch.Frequency);
    }

    private static string FormatUuidHex(PwUuid uuid)
    {
      return Convert.ToHexString(uuid.UuidBytes).ToLowerInvariant();
    }

    private static bool IsNullOrZeroUuid(PwUuid? uuid)
    {
      return uuid == null || uuid.Equals(PwUuid.Zero);
    }

    private static bool IsLowerHex(string? s, int expectedLength)
    {
      if (s == null || s.Length != expectedLength)
        return false;

      for (int i = 0; i < s.Length; i++)
      {
        char ch = s[i];
        bool ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
        if (!ok)
          return false;
      }
      return true;
    }

    private static HistoryLimits ExtractLimits(PwDatabase db)
    {
      return new HistoryLimits(
          PwEntryMergeUtil.NormalizeHistoryLimit(db.HistoryMaxItems),
          PwEntryMergeUtil.NormalizeHistoryLimit(db.HistoryMaxSize));
    }

    private static RevisionMeta ExtractRevisionMeta(PwEntry entry)
    {
      long time = PwEntryMergeUtil.ToUnixEpochSecondsUtc(entry.LastModificationTime);
      string digestHex = Convert.ToHexString(PwEntryMergeUtil.ComputeContentDigest(entry)).ToLowerInvariant();
      ulong size = PwEntryMergeUtil.ComputeCanonicalSize(entry);
      return new RevisionMeta(time, digestHex, size);
    }

    // Sums ProtectedBinary.Length in O(1) without decrypting or copying binary data.
    private static bool ExceedsAttachmentBudget(PwDatabase db, ulong maxBytes, ref ulong runningTotal)
    {
      bool exceeded = false;

      bool AddEntryAttachments(PwEntry entry, ref ulong total)
      {
        foreach (KeyValuePair<string, ProtectedBinary> kvp in entry.Binaries)
        {
          if (kvp.Value == null)
            continue;
          ulong len = kvp.Value.Length;
          if (len > maxBytes - total)
            return true;
          total += len;
        }
        return false;
      }

      ulong localTotal = runningTotal;
      EntryHandler eh = delegate (PwEntry pe)
      {
        if (AddEntryAttachments(pe, ref localTotal))
        {
          exceeded = true;
          return false;
        }
        foreach (PwEntry hist in pe.History)
        {
          if (hist != null && AddEntryAttachments(hist, ref localTotal))
          {
            exceeded = true;
            return false;
          }
        }
        return true;
      };

      db.RootGroup.TraverseTree(TraversalMethod.PreOrder, null, eh);
      runningTotal = localTotal;
      return exceeded;
    }

    private static void CollectNonEntryIds(PwDatabase db, HashSet<string> outIds)
    {
      if (db.RootGroup != null)
      {
        if (!IsNullOrZeroUuid(db.RootGroup.Uuid))
          outIds.Add(FormatUuidHex(db.RootGroup.Uuid));

        GroupHandler gh = delegate (PwGroup pg)
        {
          if (!IsNullOrZeroUuid(pg.Uuid))
            outIds.Add(FormatUuidHex(pg.Uuid));
          return true;
        };
        db.RootGroup.TraverseTree(TraversalMethod.PreOrder, gh, null);
      }

      if (db.CustomIcons != null)
      {
        foreach (PwCustomIcon ci in db.CustomIcons)
        {
          if (ci != null && !IsNullOrZeroUuid(ci.Uuid))
            outIds.Add(FormatUuidHex(ci.Uuid));
        }
      }
    }

    private static bool ExtractSideState(
        PwDatabase db,
        HashSet<string> excludedNonEntryIds,
        Dictionary<string, SideEntryMeta> entriesOut,
        Dictionary<string, long> deletedOut)
    {
      entriesOut.Clear();
      deletedOut.Clear();
      if (db.RootGroup == null)
        return false;

      bool hasDuplicateEntryUuid = false;
      EntryHandler eh = delegate (PwEntry pe)
      {
        if (IsNullOrZeroUuid(pe.Uuid))
          return true;

        string id = FormatUuidHex(pe.Uuid);
        if (entriesOut.ContainsKey(id))
        {
          hasDuplicateEntryUuid = true;
          return false;
        }

        var side = new SideEntryMeta
        {
          Current = ExtractRevisionMeta(pe),
        };
        foreach (PwEntry hist in pe.History)
        {
          if (hist != null)
            side.History.Add(ExtractRevisionMeta(hist));
        }
        entriesOut[id] = side;
        return true;
      };
      db.RootGroup.TraverseTree(TraversalMethod.PreOrder, null, eh);

      if (hasDuplicateEntryUuid)
        return false;

      foreach (PwDeletedObject pdo in db.DeletedObjects)
      {
        if (pdo == null || IsNullOrZeroUuid(pdo.Uuid))
          continue;

        string id = FormatUuidHex(pdo.Uuid);
        if (excludedNonEntryIds.Contains(id))
          continue;

        long sec = PwEntryMergeUtil.ToUnixEpochSecondsUtc(pdo.DeletionTime);
        if (!deletedOut.TryGetValue(id, out long existing) || sec > existing)
          deletedOut[id] = sec;
      }

      return true;
    }

    // Resolves entries that are both live and tombstoned on the same side before sending to Rust
    // (rules/merge.md Section 7 item 6 forbids SameSideLiveAndDeleted). Matches PwDatabase.MergeIn
    // (Synchronize): max(edit_time) >= max(deletion_time) keeps live entries and drops tombstones;
    // max(edit_time) < max(deletion_time) drops live entries and keeps tombstones.
    private static void ResolveSameSideContradictions(
        Dictionary<string, SideEntryMeta> localEntries,
        Dictionary<string, SideEntryMeta> remoteEntries,
        Dictionary<string, long> localDeleted,
        Dictionary<string, long> remoteDeleted)
    {
      var contradictedIds = new HashSet<string>(StringComparer.Ordinal);
      foreach (string id in localEntries.Keys)
      {
        if (localDeleted.ContainsKey(id))
          contradictedIds.Add(id);
      }
      foreach (string id in remoteEntries.Keys)
      {
        if (remoteDeleted.ContainsKey(id))
          contradictedIds.Add(id);
      }

      foreach (string id in contradictedIds)
      {
        bool hasDel = false;
        long maxDel = 0;
        if (localDeleted.TryGetValue(id, out long localDelTime))
        {
          maxDel = localDelTime;
          hasDel = true;
        }
        if (remoteDeleted.TryGetValue(id, out long remoteDelTime))
        {
          maxDel = hasDel ? Math.Max(maxDel, remoteDelTime) : remoteDelTime;
          hasDel = true;
        }

        bool hasEdit = false;
        long maxEdit = 0;
        if (localEntries.TryGetValue(id, out SideEntryMeta? localSide))
        {
          maxEdit = localSide.Current.Time;
          hasEdit = true;
        }
        if (remoteEntries.TryGetValue(id, out SideEntryMeta? remoteSide))
        {
          maxEdit = hasEdit ? Math.Max(maxEdit, remoteSide.Current.Time) : remoteSide.Current.Time;
          hasEdit = true;
        }

        if (!hasDel || !hasEdit)
          continue;

        if (maxEdit >= maxDel)
        {
          localDeleted.Remove(id);
          remoteDeleted.Remove(id);
        }
        else
        {
          localEntries.Remove(id);
          remoteEntries.Remove(id);
        }
      }
    }

    private static void WriteLimits(Utf8JsonWriter writer, string propertyName, HistoryLimits limits)
    {
      writer.WritePropertyName(propertyName);
      writer.WriteStartObject();
      writer.WriteNumber("history_max_items", limits.MaxItems);
      writer.WriteNumber("history_max_size", limits.MaxSize);
      writer.WriteEndObject();
    }

    private static void WriteRevision(Utf8JsonWriter writer, RevisionMeta rev)
    {
      writer.WriteStartObject();
      writer.WriteNumber("time", rev.Time);
      writer.WriteString("digest", rev.DigestHex);
      writer.WriteNumber("size", rev.Size);
      writer.WriteEndObject();
    }

    private static void WriteSideEntry(Utf8JsonWriter writer, string propertyName, SideEntryMeta side)
    {
      writer.WritePropertyName(propertyName);
      writer.WriteStartObject();
      writer.WritePropertyName("current");
      WriteRevision(writer, side.Current);
      writer.WriteStartArray("history");
      for (int i = 0; i < side.History.Count; i++)
        WriteRevision(writer, side.History[i]);
      writer.WriteEndArray();
      writer.WriteEndObject();
    }

    // Performs strict Section 7 Host App Verification on a single merge.plan response batch.
    private static bool ParseAndVerifyBatchResponse(
        byte[] responseUtf8,
        PreMergeSnapshot pre,
        IReadOnlyList<string> batchIds,
        out HistoryLimits limitsOut,
        out List<PlannedEntry> entriesOut,
        out Dictionary<string, long> deletedOut,
        out bool localChangedOut,
        out bool remoteChangedOut,
        out ulong losingTrimmedOut)
    {
      limitsOut = default;
      entriesOut = new List<PlannedEntry>();
      deletedOut = new Dictionary<string, long>(StringComparer.Ordinal);
      localChangedOut = false;
      remoteChangedOut = false;
      losingTrimmedOut = 0;

      JsonDocument doc;
      try
      {
        doc = JsonDocument.Parse(responseUtf8);
      }
      catch (JsonException)
      {
        return false;
      }

      using (doc)
      {
        // 1. Validate response envelope (op, rules, output object).
        JsonElement root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
          return false;
        if (!root.TryGetProperty("op", out JsonElement opEl)
            || opEl.ValueKind != JsonValueKind.String
            || !string.Equals(opEl.GetString(), KeepasswmCoreClient.MergePlanOp, StringComparison.Ordinal))
        {
          return false;
        }
        if (!root.TryGetProperty("rules", out JsonElement rulesEl)
            || rulesEl.ValueKind != JsonValueKind.Number
            || !rulesEl.TryGetUInt32(out uint rulesVer)
            || rulesVer != KeepasswmCoreClient.MergePlanRulesVersion)
        {
          return false;
        }
        if (!root.TryGetProperty("output", out JsonElement output) || output.ValueKind != JsonValueKind.Object)
          return false;

        // 2. Validate required top-level output fields and exact integer/boolean types.
        if (!output.TryGetProperty("effective_limits", out JsonElement limitsEl) || limitsEl.ValueKind != JsonValueKind.Object
            || !output.TryGetProperty("entries", out JsonElement entriesEl) || entriesEl.ValueKind != JsonValueKind.Array
            || !output.TryGetProperty("deleted", out JsonElement deletedEl) || deletedEl.ValueKind != JsonValueKind.Array
            || !output.TryGetProperty("local_changed", out JsonElement localChangedEl)
            || (localChangedEl.ValueKind != JsonValueKind.True && localChangedEl.ValueKind != JsonValueKind.False)
            || !output.TryGetProperty("remote_changed", out JsonElement remoteChangedEl)
            || (remoteChangedEl.ValueKind != JsonValueKind.True && remoteChangedEl.ValueKind != JsonValueKind.False)
            || !output.TryGetProperty("losing_edits_trimmed", out JsonElement trimmedEl)
            || trimmedEl.ValueKind != JsonValueKind.Number
            || !trimmedEl.TryGetUInt64(out losingTrimmedOut))
        {
          return false;
        }

        // 3. Validate normalized effective history limits (>= -1).
        if (!limitsEl.TryGetProperty("history_max_items", out JsonElement maxItemsEl)
            || maxItemsEl.ValueKind != JsonValueKind.Number
            || !maxItemsEl.TryGetInt64(out long maxItems)
            || maxItems < -1
            || !limitsEl.TryGetProperty("history_max_size", out JsonElement maxSizeEl)
            || maxSizeEl.ValueKind != JsonValueKind.Number
            || !maxSizeEl.TryGetInt64(out long maxSize)
            || maxSize < -1)
        {
          return false;
        }

        limitsOut = new HistoryLimits(maxItems, maxSize);
        localChangedOut = localChangedEl.GetBoolean();
        remoteChangedOut = remoteChangedEl.GetBoolean();

        // 4. Verify entries and deletions exhaustively partition batchIds with no duplicates.
        var expectedIds = new HashSet<string>(batchIds, StringComparer.Ordinal);
        var seenIds = new HashSet<string>(StringComparer.Ordinal);

        if (!ParseAndVerifyEntries(entriesEl, pre, expectedIds, seenIds, entriesOut))
          return false;
        if (!ParseAndVerifyDeleted(deletedEl, expectedIds, seenIds, deletedOut))
          return false;

        return seenIds.Count == expectedIds.Count;
      }
    }

    // Validates output.entries: strict ascending 32-hex IDs, no duplicates, verified source refs.
    private static bool ParseAndVerifyEntries(
        JsonElement entriesArr,
        PreMergeSnapshot pre,
        HashSet<string> expectedIds,
        HashSet<string> seenIds,
        List<PlannedEntry> entriesOut)
    {
      string? prevEntryId = null;
      foreach (JsonElement eo in entriesArr.EnumerateArray())
      {
        if (eo.ValueKind != JsonValueKind.Object)
          return false;
        if (!eo.TryGetProperty("id", out JsonElement idEl) || idEl.ValueKind != JsonValueKind.String)
          return false;

        string id = idEl.GetString() ?? string.Empty;
        if (!IsLowerHex(id, 32) || !expectedIds.Contains(id) || seenIds.Contains(id))
          return false;
        if (prevEntryId != null && string.CompareOrdinal(id, prevEntryId) <= 0)
          return false;

        prevEntryId = id;
        seenIds.Add(id);

        pre.LocalEntries.TryGetValue(id, out SideEntryMeta? localSide);
        pre.RemoteEntries.TryGetValue(id, out SideEntryMeta? remoteSide);

        if (!eo.TryGetProperty("current", out JsonElement curEl) || curEl.ValueKind != JsonValueKind.Object
            || !eo.TryGetProperty("history", out JsonElement histEl) || histEl.ValueKind != JsonValueKind.Array)
        {
          return false;
        }

        if (!VerifyAndParseRevision(curEl, localSide, remoteSide, mustBeCurrentKind: true, out PlannedRevision currentRev))
          return false;

        var planned = new PlannedEntry
        {
          Id = id,
          Current = currentRev,
        };

        foreach (JsonElement hv in histEl.EnumerateArray())
        {
          if (hv.ValueKind != JsonValueKind.Object)
            return false;
          if (!VerifyAndParseRevision(hv, localSide, remoteSide, mustBeCurrentKind: false, out PlannedRevision histRev))
            return false;
          planned.History.Add(histRev);
        }

        entriesOut.Add(planned);
      }

      return true;
    }

    // Validates output.deleted: strict ascending 32-hex IDs, disjoint from output.entries.
    private static bool ParseAndVerifyDeleted(
        JsonElement deletedArr,
        HashSet<string> expectedIds,
        HashSet<string> seenIds,
        Dictionary<string, long> deletedOut)
    {
      string? prevDelId = null;
      foreach (JsonElement dobj in deletedArr.EnumerateArray())
      {
        if (dobj.ValueKind != JsonValueKind.Object)
          return false;
        if (!dobj.TryGetProperty("id", out JsonElement idEl) || idEl.ValueKind != JsonValueKind.String
            || !dobj.TryGetProperty("time", out JsonElement timeEl) || timeEl.ValueKind != JsonValueKind.Number
            || !timeEl.TryGetInt64(out long delTime))
        {
          return false;
        }

        string id = idEl.GetString() ?? string.Empty;
        if (!IsLowerHex(id, 32) || !expectedIds.Contains(id) || seenIds.Contains(id))
          return false;
        if (prevDelId != null && string.CompareOrdinal(id, prevDelId) <= 0)
          return false;

        prevDelId = id;
        seenIds.Add(id);
        deletedOut[id] = delTime;
      }

      return true;
    }

    private static bool VerifyAndParseRevision(
        JsonElement obj,
        SideEntryMeta? localSide,
        SideEntryMeta? remoteSide,
        bool mustBeCurrentKind,
        out PlannedRevision revOut)
    {
      revOut = new PlannedRevision();
      if (!obj.TryGetProperty("source", out JsonElement srcObj) || srcObj.ValueKind != JsonValueKind.Object)
        return false;
      if (!srcObj.TryGetProperty("side", out JsonElement sideEl) || sideEl.ValueKind != JsonValueKind.String
          || !srcObj.TryGetProperty("kind", out JsonElement kindEl) || kindEl.ValueKind != JsonValueKind.String)
      {
        return false;
      }

      string sideStr = sideEl.GetString() ?? string.Empty;
      string kindStr = kindEl.GetString() ?? string.Empty;

      bool isLocal;
      if (string.Equals(sideStr, "local", StringComparison.Ordinal))
        isLocal = true;
      else if (string.Equals(sideStr, "remote", StringComparison.Ordinal))
        isLocal = false;
      else
        return false;

      SideEntryMeta? sideMeta = isLocal ? localSide : remoteSide;
      if (sideMeta == null)
        return false;

      bool isCurrent;
      uint historyIndex = 0;
      RevisionMeta referenced;
      if (string.Equals(kindStr, "current", StringComparison.Ordinal))
      {
        if (srcObj.TryGetProperty("index", out _))
          return false;
        isCurrent = true;
        referenced = sideMeta.Current;
      }
      else if (!mustBeCurrentKind && string.Equals(kindStr, "history", StringComparison.Ordinal))
      {
        if (!srcObj.TryGetProperty("index", out JsonElement idxEl)
            || idxEl.ValueKind != JsonValueKind.Number
            || !idxEl.TryGetUInt32(out historyIndex))
        {
          return false;
        }
        if (historyIndex >= (uint)sideMeta.History.Count)
          return false;
        isCurrent = false;
        referenced = sideMeta.History[(int)historyIndex];
      }
      else
      {
        return false;
      }

      if (!obj.TryGetProperty("time", out JsonElement timeEl) || timeEl.ValueKind != JsonValueKind.Number
          || !timeEl.TryGetInt64(out long timeVal)
          || !obj.TryGetProperty("size", out JsonElement sizeEl) || sizeEl.ValueKind != JsonValueKind.Number
          || !sizeEl.TryGetUInt64(out ulong sizeVal)
          || !obj.TryGetProperty("digest", out JsonElement digestEl) || digestEl.ValueKind != JsonValueKind.String)
      {
        return false;
      }

      string digestHex = digestEl.GetString() ?? string.Empty;
      if (!IsLowerHex(digestHex, 64))
        return false;

      // Host App Verification (rules/merge.md Section 7): referenced input revision's digest and size must match.
      if (!string.Equals(digestHex, referenced.DigestHex, StringComparison.Ordinal) || sizeVal != referenced.Size)
        return false;

      revOut = new PlannedRevision
      {
        Source = new SourceRef(isLocal, isCurrent, historyIndex),
        Time = timeVal,
        DigestHex = digestHex,
        Size = sizeVal,
      };
      return true;
    }

    // Exact Section 6.4 entry-and-tombstone change comparison for a single side.
    private static bool SideStateChanged(
        Dictionary<string, SideEntryMeta> preEntries,
        Dictionary<string, long> preDeleted,
        Dictionary<string, SideEntryMeta> postEntries,
        Dictionary<string, long> postDeleted)
    {
      if (!DictionariesEqual(preDeleted, postDeleted))
        return true;
      if (preEntries.Count != postEntries.Count)
        return true;

      foreach (KeyValuePair<string, SideEntryMeta> kvp in postEntries)
      {
        if (!preEntries.TryGetValue(kvp.Key, out SideEntryMeta? preSide))
          return true;

        SideEntryMeta postSide = kvp.Value;
        if (preSide.Current.Time != postSide.Current.Time
            || !string.Equals(preSide.Current.DigestHex, postSide.Current.DigestHex, StringComparison.Ordinal))
        {
          return true;
        }

        if (preSide.History.Count != postSide.History.Count)
          return true;

        var preHist = new List<(long Time, string Digest)>(preSide.History.Count);
        var postHist = new List<(long Time, string Digest)>(postSide.History.Count);
        for (int i = 0; i < preSide.History.Count; i++)
          preHist.Add((preSide.History[i].Time, preSide.History[i].DigestHex));
        for (int i = 0; i < postSide.History.Count; i++)
          postHist.Add((postSide.History[i].Time, postSide.History[i].DigestHex));

        int ComparePair((long Time, string Digest) a, (long Time, string Digest) b)
        {
          int tCmp = a.Time.CompareTo(b.Time);
          return tCmp != 0 ? tCmp : string.CompareOrdinal(a.Digest, b.Digest);
        }

        preHist.Sort(ComparePair);
        postHist.Sort(ComparePair);

        for (int i = 0; i < preHist.Count; i++)
        {
          if (preHist[i].Time != postHist[i].Time
              || !string.Equals(preHist[i].Digest, postHist[i].Digest, StringComparison.Ordinal))
          {
            return true;
          }
        }
      }

      return false;
    }

    private static bool DictionariesEqual(Dictionary<string, long> a, Dictionary<string, long> b)
    {
      if (a.Count != b.Count)
        return false;
      foreach (KeyValuePair<string, long> kvp in a)
      {
        if (!b.TryGetValue(kvp.Key, out long bVal) || bVal != kvp.Value)
          return false;
      }
      return true;
    }

    private static void ComparePlanAgainstPostDatabase(
        MergePlanResult plan,
        PreMergeSnapshot pre,
        PwDatabase? postDb,
        bool isLocalSide,
        Dictionary<string, ulong> categoriesOut)
    {
      if (postDb?.RootGroup == null)
      {
        MergeShadowStatsCodec.BumpCategory(categoriesOut, MergeShadowStatsCodec.CategoryCoreError);
        return;
      }

      HistoryLimits postLimits = ExtractLimits(postDb);
      if (postLimits != plan.EffectiveLimits)
        MergeShadowStatsCodec.BumpCategory(categoriesOut, MergeShadowStatsCodec.CategoryLimitsMismatch);

      var excludedNonEntryIds = new HashSet<string>(pre.ExcludedNonEntryIds, StringComparer.Ordinal);
      CollectNonEntryIds(postDb, excludedNonEntryIds);

      var postEntries = new Dictionary<string, SideEntryMeta>(StringComparer.Ordinal);
      var postDeleted = new Dictionary<string, long>(StringComparer.Ordinal);
      if (!ExtractSideState(postDb, excludedNonEntryIds, postEntries, postDeleted))
      {
        MergeShadowStatsCodec.BumpCategory(categoriesOut, MergeShadowStatsCodec.CategoryCoreError);
        return;
      }

      if (!DictionariesEqual(postDeleted, plan.Deleted))
        MergeShadowStatsCodec.BumpCategory(categoriesOut, MergeShadowStatsCodec.CategoryDeletionMismatch);

      var plannedById = new Dictionary<string, PlannedEntry>(plan.Entries.Count, StringComparer.Ordinal);
      foreach (PlannedEntry pe in plan.Entries)
        plannedById[pe.Id] = pe;

      var allLiveIds = new HashSet<string>(plannedById.Keys, StringComparer.Ordinal);
      foreach (string id in postEntries.Keys)
        allLiveIds.Add(id);

      foreach (string id in allLiveIds)
      {
        bool inPlan = plannedById.TryGetValue(id, out PlannedEntry? pe);
        bool inPost = postEntries.TryGetValue(id, out SideEntryMeta? actual);

        if (!inPlan || pe == null)
        {
          MergeShadowStatsCodec.BumpCategory(
              categoriesOut,
              plan.Deleted.ContainsKey(id)
                  ? MergeShadowStatsCodec.CategoryDeletionMismatch
                  : MergeShadowStatsCodec.CategoryWinnerMismatch);
          continue;
        }

        if (!inPost || actual == null)
        {
          MergeShadowStatsCodec.BumpCategory(
              categoriesOut,
              postDeleted.ContainsKey(id)
                  ? MergeShadowStatsCodec.CategoryDeletionMismatch
                  : MergeShadowStatsCodec.CategoryWinnerMismatch);
          continue;
        }

        if (actual.Current.Time != pe.Current.Time
            || !string.Equals(actual.Current.DigestHex, pe.Current.DigestHex, StringComparison.Ordinal)
            || actual.Current.Size != pe.Current.Size)
        {
          MergeShadowStatsCodec.BumpCategory(categoriesOut, MergeShadowStatsCodec.CategoryWinnerMismatch);
        }

        bool historyMatches = actual.History.Count == pe.History.Count;
        if (historyMatches)
        {
          for (int i = 0; i < actual.History.Count; i++)
          {
            RevisionMeta actRev = actual.History[i];
            PlannedRevision expRev = pe.History[i];
            if (actRev.Time != expRev.Time
                || !string.Equals(actRev.DigestHex, expRev.DigestHex, StringComparison.Ordinal)
                || actRev.Size != expRev.Size)
            {
              historyMatches = false;
              break;
            }
          }
        }
        if (!historyMatches)
          MergeShadowStatsCodec.BumpCategory(categoriesOut, MergeShadowStatsCodec.CategoryHistoryMismatch);
      }

      bool actualChanged = isLocalSide
          ? SideStateChanged(pre.LocalEntries, pre.LocalDeleted, postEntries, postDeleted)
          : SideStateChanged(pre.RemoteEntries, pre.RemoteDeleted, postEntries, postDeleted);
      bool plannedChanged = isLocalSide ? plan.LocalChanged : plan.RemoteChanged;
      if (actualChanged != plannedChanged)
        MergeShadowStatsCodec.BumpCategory(categoriesOut, MergeShadowStatsCodec.CategoryChangesMismatch);
    }
  }
}
