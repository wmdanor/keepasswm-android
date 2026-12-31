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

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Drawing;
using System.Security.Cryptography;
using System.Text;

using KeePassLib.Collections;
using KeePassLib.Security;
using KeePassLib.Utility;

namespace KeePassLib
{
  /// <summary>
  /// Helpers for KDBX 1-second timestamp comparison, memory-safe entry content comparison
  /// (without demoting <see cref="ProtectedString"/> to plaintext strings), deterministic
  /// cross-platform same-second merge tie-breaking (<c>kpwm-entry-digest-v1</c>), and
  /// in-place change detection for entry views.
  /// </summary>
  public static class PwEntryMergeUtil
  {
    private static readonly byte[] CanonicalDigestDomainSeparator =
        Encoding.ASCII.GetBytes("kpwm-entry-digest-v1\0");

    private static readonly string[] StandardStringFields =
    {
      PwDefs.NotesField,
      PwDefs.PasswordField,
      PwDefs.TitleField,
      PwDefs.UrlField,
      PwDefs.UserNameField,
    };

    private static readonly char[] AsciiWhitespaceChars = { ' ', '\t', '\n', '\r', '\v', '\f' };

    private static readonly byte[] ZeroUuidBytes = new byte[PwUuid.UuidSize];

    private static readonly DateTime UnknownMinUtc =
        new DateTime(2999, 12, 27, 23, 59, 59, DateTimeKind.Utc);
    private static readonly DateTime UnknownMaxUtc =
        new DateTime(2999, 12, 29, 23, 59, 59, DateTimeKind.Utc);

    /// <summary>
    /// Minimum valid UTC Unix epoch second in KDBX / <c>rules/merge.md</c> (<c>0001-01-01T00:00:00Z</c>).
    /// </summary>
    public const long MinUnixTimeSeconds = -62135596800L;

    /// <summary>
    /// Maximum valid UTC Unix epoch second in KDBX / <c>rules/merge.md</c> (<c>9999-12-31T23:59:59Z</c>).
    /// </summary>
    public const long MaxUnixTimeSeconds = 253402300799L;

    /// <summary>
    /// Normalizes any negative KDBX history item limit to <c>-1</c> (unlimited).
    /// </summary>
    public static int NormalizeHistoryLimit(int limit)
    {
      return limit < 0 ? -1 : limit;
    }

    /// <summary>
    /// Normalizes any negative KDBX history byte-size limit to <c>-1</c> (unlimited).
    /// </summary>
    public static long NormalizeHistoryLimit(long limit)
    {
      return limit < 0 ? -1L : limit;
    }

    /// <summary>
    /// Resolves conflicting database history item limits symmetrically: unlimited (<c>-1</c>)
    /// beats any finite cap, otherwise the larger finite cap wins (<c>rules/merge.md</c> Section 6.1).
    /// </summary>
    public static int ResolveEffectiveHistoryLimit(int localLimit, int remoteLimit)
    {
      int a = NormalizeHistoryLimit(localLimit);
      int b = NormalizeHistoryLimit(remoteLimit);
      return (a < 0 || b < 0) ? -1 : Math.Max(a, b);
    }

    /// <summary>
    /// Resolves conflicting database history byte-size limits symmetrically: unlimited (<c>-1</c>)
    /// beats any finite cap, otherwise the larger finite cap wins (<c>rules/merge.md</c> Section 6.1).
    /// </summary>
    public static long ResolveEffectiveHistoryLimit(long localLimit, long remoteLimit)
    {
      long a = NormalizeHistoryLimit(localLimit);
      long b = NormalizeHistoryLimit(remoteLimit);
      return (a < 0 || b < 0) ? -1L : Math.Max(a, b);
    }

    /// <summary>
    /// Returns true for volatile auto-generated Desktop (KeePassXC / KeePassWM) CustomData keys
    /// that are refreshed on open/save and must be excluded from canonical content equality and digesting.
    /// </summary>
    public static bool IsVolatileCustomDataKey(string key)
    {
      return string.Equals(key, "_LAST_MODIFIED", StringComparison.Ordinal)
          || string.Equals(key, "KPXC_RANDOM_SLUG", StringComparison.Ordinal);
    }

    public static long ToUtcSeconds(DateTime dt)
    {
      return TimeUtil.ToUtc(dt, true).Ticks / TimeSpan.TicksPerSecond;
    }

    public static long ToUnixEpochSecondsUtc(DateTime dt)
    {
      return new DateTimeOffset(TimeUtil.ToUtc(dt, true)).ToUnixTimeSeconds();
    }

    public static DateTime TruncateToUtcSeconds(DateTime dt)
    {
      long wholeSecondsTicks = ToUtcSeconds(dt) * TimeSpan.TicksPerSecond;
      return new DateTime(wholeSecondsTicks, DateTimeKind.Utc);
    }

    /// <summary>
    /// Compares two timestamps at KDBX4 1-second UTC granularity while honoring KeePass 1.x
    /// unknown-time sentinels when <paramref name="unknownIsPast"/> is true.
    /// </summary>
    public static int CompareUtcSeconds(DateTime dtA, DateTime dtB, bool unknownIsPast)
    {
      DateTime utcA = TimeUtil.ToUtc(dtA, true);
      DateTime utcB = TimeUtil.ToUtc(dtB, true);

      if (unknownIsPast)
      {
        bool invA = utcA >= UnknownMinUtc && utcA <= UnknownMaxUtc && utcA.Minute == 59 && utcA.Second == 59;
        bool invB = utcB >= UnknownMinUtc && utcB <= UnknownMaxUtc && utcB.Minute == 59 && utcB.Second == 59;

        if (invA) return invB ? 0 : -1;
        if (invB) return 1;
      }

      long secA = utcA.Ticks / TimeSpan.TicksPerSecond;
      long secB = utcB.Ticks / TimeSpan.TicksPerSecond;
      return secA.CompareTo(secB);
    }

    /// <summary>
    /// Compares two entries' canonical content (matching <c>kpwm-entry-digest-v1</c>: ignoring
    /// parent group, creation/modification/access times, usage count, history, ExpiryTime when
    /// Expires is false, Protection flags, volatile Desktop CustomData keys <c>_LAST_MODIFIED</c>
    /// and <c>KPXC_RANDOM_SLUG</c>, and per-item CustomData modification timestamps).
    /// Never calls <see cref="ProtectedString.ReadString"/> so protected values stay encrypted.
    /// </summary>
    public static bool EqualsContentAtSecondPrecision(PwEntry a, PwEntry b)
    {
      if (ReferenceEquals(a, b)) return true;
      if (a == null || b == null) return false;

      if (!a.Uuid.Equals(b.Uuid)) return false;
      if (!ProtectedStringDictionariesEqual(a.Strings, b.Strings)) return false;
      if (!ProtectedBinaryDictionariesEqual(a.Binaries, b.Binaries)) return false;
      if (!CanonicalTagsEqual(a.Tags, b.Tags)) return false;

      if (!PlainXmlTextEquals(a.OverrideUrl, b.OverrideUrl)) return false;

      if (a.Expires != b.Expires) return false;
      if (a.Expires && CompareUtcSeconds(a.ExpiryTime, b.ExpiryTime, false) != 0) return false;

      bool hasCustomIconA = HasCustomIcon(a.CustomIconUuid);
      bool hasCustomIconB = HasCustomIcon(b.CustomIconUuid);
      if (hasCustomIconA != hasCustomIconB) return false;
      if (hasCustomIconA)
      {
        if (!a.CustomIconUuid.Equals(b.CustomIconUuid)) return false;
      }
      else if (a.IconId != b.IconId)
      {
        return false;
      }

      if (!string.Equals(NormalizeColorHex(a.ForegroundColor), NormalizeColorHex(b.ForegroundColor), StringComparison.Ordinal))
        return false;
      if (!string.Equals(NormalizeColorHex(a.BackgroundColor), NormalizeColorHex(b.BackgroundColor), StringComparison.Ordinal))
        return false;

      if (!AutoTypeEqualsCanonical(a.AutoType, b.AutoType)) return false;
      if (!CustomDataEqualsCanonical(a.CustomData, b.CustomData)) return false;

      return true;
    }

    public static bool HasBackupWithContent(
        PwEntry entry,
        PwEntry candidate,
        bool requireSameSecond,
        bool allowEarlierSecond = false)
    {
      if (entry == null || candidate == null)
        return false;

      foreach (PwEntry hist in entry.History)
      {
        if (requireSameSecond)
        {
          int cmp = CompareUtcSeconds(hist.LastModificationTime, candidate.LastModificationTime, true);
          if (allowEarlierSecond ? cmp > 0 : cmp != 0)
            continue;
        }
        if (EqualsContentAtSecondPrecision(hist, candidate))
          return true;
      }

      return false;
    }

    /// <summary>
    /// Returns true if <paramref name="entry"/>'s history already contains any snapshot with the
    /// exact canonical content digest <paramref name="candidateDigest"/>, regardless of timestamp.
    /// </summary>
    public static bool HasBackupWithContentDigest(PwEntry entry, byte[] candidateDigest)
    {
      if (entry == null || candidateDigest == null)
        return false;

      foreach (PwEntry hist in entry.History)
      {
        byte[] histDigest = ComputeContentDigest(hist);
        if (CryptographicOperations.FixedTimeEquals(histDigest, candidateDigest))
          return true;
      }

      return false;
    }

    public static bool HasBackupWithContentDigest(PwEntry entry, PwEntry candidate)
    {
      if (entry == null || candidate == null)
        return false;

      return HasBackupWithContentDigest(entry, ComputeContentDigest(candidate));
    }

    /// <summary>
    /// Computes the shared cross-platform <c>kpwm-entry-digest-v1</c> SHA-256 digest of an
    /// entry's canonical content so Android and Desktop always pick the exact same winner on
    /// same-second conflicts. Never demotes <see cref="ProtectedString"/> to plaintext strings.
    /// </summary>
    public static byte[] ComputeContentDigest(PwEntry entry)
    {
      if (entry == null) throw new ArgumentNullException(nameof(entry));

      using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

      // Domain separator: ASCII "kpwm-entry-digest-v1\0" (21 bytes)
      hash.AppendData(CanonicalDigestDomainSeparator);

      // 1. UUID: 16 raw UUID bytes
      AppendRawUuid(hash, entry.Uuid);

      // 2. Strings: ensure all 5 standard keys present (default ""), sorted by raw UTF-8 bytes
      var stringEntries = new List<(byte[] KeyUtf8, ProtectedString Value)>();
      var seenStandard = new HashSet<string>(StringComparer.Ordinal);
      foreach (KeyValuePair<string, ProtectedString> kvp in entry.Strings)
      {
        if (PwDefs.IsStandardField(kvp.Key))
          seenStandard.Add(kvp.Key);
        stringEntries.Add((Encoding.UTF8.GetBytes(kvp.Key), kvp.Value ?? ProtectedString.Empty));
      }
      foreach (string stdKey in StandardStringFields)
      {
        if (!seenStandard.Contains(stdKey))
          stringEntries.Add((Encoding.UTF8.GetBytes(stdKey), ProtectedString.Empty));
      }
      stringEntries.Sort((x, y) => CompareBytesUnsigned(x.KeyUtf8, y.KeyUtf8));

      AppendUInt32(hash, (uint)stringEntries.Count);
      foreach (var item in stringEntries)
      {
        AppendBytes(hash, item.KeyUtf8);

        byte[] rawUtf8 = null;
        byte[] canonUtf8 = null;
        try
        {
          rawUtf8 = item.Value.ReadUtf8();
          canonUtf8 = rawUtf8.Length > 0 ? new byte[rawUtf8.Length] : Array.Empty<byte>();
          int canonLen = CanonicalizeUtf8Into(rawUtf8, canonUtf8);
          AppendBytes(hash, canonUtf8, canonLen);
        }
        finally
        {
          if (rawUtf8 != null)
            MemUtil.ZeroByteArray(rawUtf8);
          if (canonUtf8 != null)
            MemUtil.ZeroByteArray(canonUtf8);
        }
      }

      // 3. Binaries: sorted lexicographically by raw UTF-8 bytes of name
      var binaryEntries = new List<(byte[] NameUtf8, ProtectedBinary Value)>();
      foreach (KeyValuePair<string, ProtectedBinary> kvp in entry.Binaries)
        binaryEntries.Add((Encoding.UTF8.GetBytes(kvp.Key), kvp.Value));
      binaryEntries.Sort((x, y) => CompareBytesUnsigned(x.NameUtf8, y.NameUtf8));

      AppendUInt32(hash, (uint)binaryEntries.Count);
      foreach (var item in binaryEntries)
      {
        AppendBytes(hash, item.NameUtf8);
        byte[] data = null;
        try
        {
          data = item.Value != null ? item.Value.ReadData() : Array.Empty<byte>();
          AppendBytes(hash, data);
        }
        finally
        {
          if (data != null)
            MemUtil.ZeroByteArray(data);
        }
      }

      // 4. Tags: trim leading/trailing ASCII whitespace, drop empty, deduplicate, sort by raw UTF-8 bytes
      List<byte[]> tagsUtf8 = GetCanonicalTagsUtf8(entry.Tags);
      AppendUInt32(hash, (uint)tagsUtf8.Count);
      foreach (byte[] tagUtf8 in tagsUtf8)
        AppendBytes(hash, tagUtf8);

      // 5. OverrideUrl
      AppendCanonicalString(hash, entry.OverrideUrl ?? string.Empty);

      // 6. Expiry: u8(expires ? 1 : 0) || i64(expires ? unixEpochSecondsUtc(expiryTime) : 0)
      AppendBool(hash, entry.Expires);
      AppendInt64(hash, entry.Expires ? ToUnixEpochSecondsUtc(entry.ExpiryTime) : 0L);

      // 7. Icon: u32(effectiveIconId) || 16 raw bytes of CustomIconUuid
      bool hasCustomIcon = HasCustomIcon(entry.CustomIconUuid);
      AppendUInt32(hash, hasCustomIcon ? 0u : (uint)entry.IconId);
      AppendRawUuid(hash, hasCustomIcon ? entry.CustomIconUuid : PwUuid.Zero);

      // 8. Colors: normalized lowercase #rrggbb or ""
      AppendCanonicalString(hash, NormalizeColorHex(entry.ForegroundColor));
      AppendCanonicalString(hash, NormalizeColorHex(entry.BackgroundColor));

      // 9. AutoType: enabled, obfuscationOptions, defaultSequence, associations sorted by (win_utf8, seq_utf8)
      AutoTypeConfig autoType = entry.AutoType;
      AppendBool(hash, autoType != null && autoType.Enabled);
      AppendUInt32(hash, autoType != null ? (uint)autoType.ObfuscationOptions : 0u);
      AppendCanonicalString(hash, autoType?.DefaultSequence ?? string.Empty);

      List<(byte[] WindowUtf8, byte[] SequenceUtf8)> assocs = GetCanonicalAutoTypeAssociationsUtf8(autoType);
      AppendUInt32(hash, (uint)assocs.Count);
      foreach (var assoc in assocs)
      {
        AppendBytes(hash, assoc.WindowUtf8);
        AppendBytes(hash, assoc.SequenceUtf8);
      }

      // 10. CustomData: exclude _LAST_MODIFIED and KPXC_RANDOM_SLUG, sorted by raw UTF-8 key bytes
      var customDataEntries = new List<(byte[] KeyUtf8, string Value)>();
      if (entry.CustomData != null)
      {
        foreach (KeyValuePair<string, string> kvp in entry.CustomData)
        {
          if (IsVolatileCustomDataKey(kvp.Key))
            continue;
          customDataEntries.Add((Encoding.UTF8.GetBytes(kvp.Key), kvp.Value ?? string.Empty));
        }
      }
      customDataEntries.Sort((x, y) => CompareBytesUnsigned(x.KeyUtf8, y.KeyUtf8));

      AppendUInt32(hash, (uint)customDataEntries.Count);
      foreach (var item in customDataEntries)
      {
        AppendBytes(hash, item.KeyUtf8);
        AppendCanonicalString(hash, item.Value);
      }

      return hash.GetHashAndReset();
    }

    /// <summary>
    /// Computes the shared cross-platform <c>kpwm-entry-size-v1</c> canonical byte count
    /// (<c>rules/merge.md</c> Section 4) over the exact canonical fields hashed by
    /// <see cref="ComputeContentDigest"/>, excluding nested history, volatile CustomData,
    /// and fixed platform memory-layout overhead. Never demotes <see cref="ProtectedString"/>
    /// secrets to managed plaintext strings.
    /// </summary>
    public static ulong ComputeCanonicalSize(PwEntry entry)
    {
      if (entry == null) throw new ArgumentNullException(nameof(entry));

      ulong total = 0;

      // 1. Canonical Strings: all 5 standard keys (default "") + custom keys
      var seenStandard = new HashSet<string>(StringComparer.Ordinal);
      foreach (KeyValuePair<string, ProtectedString> kvp in entry.Strings)
      {
        if (PwDefs.IsStandardField(kvp.Key))
          seenStandard.Add(kvp.Key);

        total = checked(total + (ulong)Encoding.UTF8.GetByteCount(kvp.Key));
        total = checked(total + ComputeCanonicalProtectedStringUtf8Length(kvp.Value));
      }
      foreach (string stdKey in StandardStringFields)
      {
        if (!seenStandard.Contains(stdKey))
          total = checked(total + (ulong)Encoding.UTF8.GetByteCount(stdKey));
      }

      // 2. Binaries (attachments)
      foreach (KeyValuePair<string, ProtectedBinary> kvp in entry.Binaries)
      {
        total = checked(total + (ulong)Encoding.UTF8.GetByteCount(kvp.Key));
        if (kvp.Value != null)
          total = checked(total + kvp.Value.Length);
      }

      // 3. Canonical deduplicated Tags
      foreach (byte[] tagUtf8 in GetCanonicalTagsUtf8(entry.Tags))
        total = checked(total + (ulong)tagUtf8.Length);

      // 4. OverrideUrl
      total = checked(total + ComputeCanonicalPlainStringUtf8Length(entry.OverrideUrl));

      // 5. Auto-Type default sequence + associations (multiset)
      AutoTypeConfig autoType = entry.AutoType;
      if (autoType != null)
      {
        total = checked(total + ComputeCanonicalPlainStringUtf8Length(autoType.DefaultSequence));
        foreach (AutoTypeAssociation assoc in autoType.Associations)
        {
          total = checked(total + ComputeCanonicalPlainStringUtf8Length(assoc.WindowName));
          total = checked(total + ComputeCanonicalPlainStringUtf8Length(assoc.Sequence));
        }
      }

      // 6. Non-volatile CustomData
      if (entry.CustomData != null)
      {
        foreach (KeyValuePair<string, string> kvp in entry.CustomData)
        {
          if (IsVolatileCustomDataKey(kvp.Key))
            continue;
          total = checked(total + (ulong)Encoding.UTF8.GetByteCount(kvp.Key));
          total = checked(total + ComputeCanonicalPlainStringUtf8Length(kvp.Value));
        }
      }

      return total;
    }

    private sealed class MaxDigestDescendingComparer : IComparer<byte[]>
    {
      internal static readonly MaxDigestDescendingComparer Instance = new MaxDigestDescendingComparer();

      public int Compare(byte[]? x, byte[]? y)
      {
        if (ReferenceEquals(x, y)) return 0;
        if (x == null) return 1;
        if (y == null) return -1;
        // PriorityQueue<TElement, TPriority> is a min-heap, so invert unsigned comparison
        // so the highest digest is dequeued first.
        return CompareBytesUnsigned(y, x);
      }
    }

    private sealed class SyncHistoryCandidate
    {
      public required PwEntry Entry;
      public required byte[] Digest;
      public long EffectiveTimeSec;
      public int SideRank;
      public int KindRank;
      public int HistoryIndex;
      public bool NeedsClone;
      public ulong? CachedSize;

      public ulong GetCanonicalSize()
      {
        if (!CachedSize.HasValue)
          CachedSize = ComputeCanonicalSize(Entry);
        return CachedSize.Value;
      }
    }

    /// <summary>
    /// Plans the merged history of an entry according to <c>rules/merge.md</c> Section 6.3
    /// (Steps 2-4): fast path for <c>maxItems == 0</c>, clamping all candidate timestamps
    /// strictly below <paramref name="winnerLastModTime"/> (rejecting <see cref="MinUnixTimeSeconds"/>
    /// underflow), deduplicating by canonical digest keeping max effective time, and running the
    /// downward Integrated Max-Digest Heap Sweep with greedy-skip <c>history_max_size</c> pruning.
    /// Does not mutate any input entry so callers can apply atomically after planning succeeds.
    /// </summary>
    public static List<(long AssignedTimeSec, PwEntry Entry)> PlanSyncEntryHistory(
        DateTime winnerLastModTime,
        PwObjectList<PwEntry>? localHistory,
        PwObjectList<PwEntry>? remoteHistory,
        PwEntry? loserCandidate,
        byte[]? loserDigest,
        bool loserFromRemote,
        int effectiveMaxItems,
        long effectiveMaxSize)
    {
      int maxItems = NormalizeHistoryLimit(effectiveMaxItems);
      long maxSize = NormalizeHistoryLimit(effectiveMaxSize);

      // Step 2: Fast path for max_items == 0 (returns before clamping, matching Case 34).
      if (maxItems == 0)
        return new List<(long AssignedTimeSec, PwEntry Entry)>();

      bool hasAny = (localHistory != null && localHistory.UCount > 0)
          || (remoteHistory != null && remoteHistory.UCount > 0)
          || loserCandidate != null;
      if (!hasAny)
        return new List<(long AssignedTimeSec, PwEntry Entry)>();

      long winnerTimeSec = ToUnixEpochSecondsUtc(winnerLastModTime);

      // Step 3: Pool candidates, clamp strictly below winnerTimeSec, and deduplicate by digest.
      var uniqueByDigest = new Dictionary<string, SyncHistoryCandidate>(StringComparer.Ordinal);

      void ConsiderCandidate(
          PwEntry raw,
          byte[]? precomputedDigest,
          bool needsClone,
          int sideRank,
          int kindRank,
          int historyIndex)
      {
        long rawSec = ToUnixEpochSecondsUtc(raw.LastModificationTime);
        long effectiveSec;
        if (rawSec >= winnerTimeSec)
        {
          if (winnerTimeSec <= MinUnixTimeSeconds)
          {
            throw new InvalidOperationException(
                "Cannot clamp history revision strictly below MIN_TIME when HistoryMaxItems != 0.");
          }
          effectiveSec = winnerTimeSec - 1;
        }
        else
        {
          effectiveSec = rawSec;
        }

        byte[] digest = precomputedDigest ?? ComputeContentDigest(raw);
        string digestKey = Convert.ToHexString(digest);

        if (uniqueByDigest.TryGetValue(digestKey, out SyncHistoryCandidate? existing))
        {
          int timeCmp = effectiveSec.CompareTo(existing.EffectiveTimeSec);
          bool replace;
          if (timeCmp != 0)
            replace = timeCmp > 0;
          else if (sideRank != existing.SideRank)
            replace = sideRank < existing.SideRank;
          else if (kindRank != existing.KindRank)
            replace = kindRank < existing.KindRank;
          else
            replace = historyIndex < existing.HistoryIndex;

          if (!replace)
            return;
        }

        uniqueByDigest[digestKey] = new SyncHistoryCandidate
        {
          Entry = raw,
          Digest = digest,
          EffectiveTimeSec = effectiveSec,
          SideRank = sideRank,
          KindRank = kindRank,
          HistoryIndex = historyIndex,
          NeedsClone = needsClone,
        };
      }

      if (localHistory != null)
      {
        for (int i = 0; i < (int)localHistory.UCount; ++i)
          ConsiderCandidate(localHistory.GetAt((uint)i), null, needsClone: false, sideRank: 0, kindRank: 1, historyIndex: i);
      }
      if (remoteHistory != null)
      {
        for (int i = 0; i < (int)remoteHistory.UCount; ++i)
          ConsiderCandidate(remoteHistory.GetAt((uint)i), null, needsClone: true, sideRank: 1, kindRank: 1, historyIndex: i);
      }
      if (loserCandidate != null)
      {
        ConsiderCandidate(
            loserCandidate,
            loserDigest,
            needsClone: false, // Already cloned by CreateBackupCopyAt
            sideRank: loserFromRemote ? 1 : 0,
            kindRank: 0,
            historyIndex: 0);
      }

      // Step 4: Downward Max-Digest Heap Sweep with Greedy-Skip history_max_size pruning.
      var candidates = new List<SyncHistoryCandidate>(uniqueByDigest.Values);
      candidates.Sort((x, y) => y.EffectiveTimeSec.CompareTo(x.EffectiveTimeSec));

      var heap = new PriorityQueue<SyncHistoryCandidate, byte[]>(MaxDigestDescendingComparer.Instance);
      var kept = new List<(long AssignedTimeSec, SyncHistoryCandidate Candidate)>();
      ulong usedSize = 0;
      long? cursorTime = null;
      bool slotsExhausted = false;
      int idx = 0;

      while (maxItems < 0 || kept.Count < maxItems)
      {
        if (heap.Count == 0)
        {
          if (idx >= candidates.Count)
            break;
          if (!slotsExhausted)
          {
            long bTime = candidates[idx].EffectiveTimeSec;
            if (!cursorTime.HasValue || bTime < cursorTime.Value)
              cursorTime = bTime;
          }
        }

        while (idx < candidates.Count && (slotsExhausted || candidates[idx].EffectiveTimeSec >= cursorTime!.Value))
        {
          SyncHistoryCandidate c = candidates[idx++];
          heap.Enqueue(c, c.Digest);
        }

        if (heap.Count == 0)
          break;

        SyncHistoryCandidate cand = heap.Dequeue();

        if (maxSize >= 0)
        {
          ulong budget = (ulong)maxSize;
          ulong candSize = cand.GetCanonicalSize();
          if (candSize > budget || usedSize > budget - candSize)
            continue;
        }

        if (slotsExhausted)
        {
          throw new InvalidOperationException(
              "Cannot place history revision: no free UTC second >= MIN_TIME remains.");
        }

        long assignedSec = cursorTime!.Value;
        kept.Add((assignedSec, cand));
        if (maxSize >= 0)
          usedSize += cand.GetCanonicalSize();

        if (assignedSec == MinUnixTimeSeconds)
          slotsExhausted = true;
        else
          cursorTime = assignedSec - 1;
      }

      // Reverse kept so output history is ascending by AssignedTimeSec (oldest first, matching KDBX).
      var result = new List<(long AssignedTimeSec, PwEntry Entry)>(kept.Count);
      for (int i = kept.Count - 1; i >= 0; --i)
      {
        SyncHistoryCandidate cand = kept[i].Candidate;
        PwEntry entry = cand.NeedsClone ? cand.Entry.CloneDeep() : cand.Entry;
        result.Add((kept[i].AssignedTimeSec, entry));
      }
      return result;
    }

    /// <summary>
    /// Applies a history plan produced by <see cref="PlanSyncEntryHistory"/> to
    /// <paramref name="targetEntry"/> in ascending timestamp order.
    /// </summary>
    public static void ApplySyncEntryHistory(
        PwEntry targetEntry,
        List<(long AssignedTimeSec, PwEntry Entry)>? plannedHistory)
    {
      if (targetEntry == null) throw new ArgumentNullException(nameof(targetEntry));

      targetEntry.History.Clear();
      if (plannedHistory == null || plannedHistory.Count == 0)
        return;

      foreach (var item in plannedHistory)
      {
        PwEntry histEntry = item.Entry;
        histEntry.Uuid = targetEntry.Uuid;
        if (histEntry.History.UCount > 0)
          histEntry.History.Clear();
        histEntry.LastModificationTime = DateTimeOffset.FromUnixTimeSeconds(item.AssignedTimeSec).UtcDateTime;
        targetEntry.History.Add(histEntry);
      }
    }

    /// <summary>
    /// Prunes an entry's history list newest-first against <c>history_max_items</c> and
    /// greedy-skip <c>history_max_size</c> using canonical <see cref="ComputeCanonicalSize"/>
    /// (<c>kpwm-entry-size-v1</c>), keeping history maintenance during KDBX save/load and local
    /// edits consistent with sync merges.
    /// </summary>
    public static bool PruneHistoryByCanonicalLimits(
        PwObjectList<PwEntry>? history,
        int maxItemsLimit,
        long maxSizeLimit)
    {
      if (history == null || history.UCount == 0)
        return false;

      int maxItems = NormalizeHistoryLimit(maxItemsLimit);
      long maxSize = NormalizeHistoryLimit(maxSizeLimit);

      if (maxItems < 0 && maxSize < 0)
        return false;

      if (maxItems == 0)
      {
        history.Clear();
        return true;
      }

      int count = (int)history.UCount;
      if (maxSize < 0 && count <= maxItems)
        return false;

      var items = new (int Index, long Sec, PwEntry Entry)[count];
      for (int i = 0; i < count; ++i)
      {
        PwEntry pe = history.GetAt((uint)i);
        items[i] = (i, ToUnixEpochSecondsUtc(pe.LastModificationTime), pe);
      }

      var cachedDigests = new byte[]?[count];
      byte[] GetCachedDigest(int index, PwEntry entry)
      {
        byte[]? digest = cachedDigests[index];
        if (digest == null)
        {
          digest = ComputeContentDigest(entry);
          cachedDigests[index] = digest;
        }
        return digest;
      }

      Array.Sort(items, (x, y) =>
      {
        int secCmp = y.Sec.CompareTo(x.Sec);
        if (secCmp != 0)
          return secCmp;
        int digestCmp = CompareBytesUnsigned(
            GetCachedDigest(y.Index, y.Entry),
            GetCachedDigest(x.Index, x.Entry));
        return digestCmp != 0 ? digestCmp : y.Index.CompareTo(x.Index);
      });

      var keep = new bool[count];
      int keptCount = 0;
      ulong usedSize = 0;
      ulong budget = maxSize >= 0 ? (ulong)maxSize : 0UL;

      for (int i = 0; i < count; ++i)
      {
        if (maxItems >= 0 && keptCount >= maxItems)
          break;

        if (maxSize >= 0)
        {
          ulong itemSize = ComputeCanonicalSize(items[i].Entry);
          if (itemSize > budget || usedSize > budget - itemSize)
            continue;
          usedSize += itemSize;
        }

        keep[items[i].Index] = true;
        keptCount++;
      }

      if (keptCount == count)
        return false;

      for (int i = count - 1; i >= 0; --i)
      {
        if (!keep[i])
          history.RemoveAt((uint)i);
      }

      return true;
    }

    /// <summary>
    /// Computes a 32-byte SHA-256 fingerprint of an entry's rendered state (content, protection
    /// flags, parent group UUID, LastModificationTime, and History; excluding LastAccessTime
    /// and UsageCount) for detecting in-place mutations without retaining secret copies in RAM.
    /// </summary>
    public static byte[] ComputeRenderFingerprint(PwEntry entry)
    {
      if (entry == null) throw new ArgumentNullException(nameof(entry));

      using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
      AppendRenderEntryContent(hash, entry);

      bool hasParent = entry.ParentGroup != null;
      AppendBool(hash, hasParent);
      if (hasParent)
        AppendBytes(hash, entry.ParentGroup.Uuid.UuidBytes);

      AppendInt64(hash, TimeUtil.ToUtc(entry.LastModificationTime, true).Ticks);

      AppendInt32(hash, (int)entry.History.UCount);
      foreach (PwEntry hist in entry.History)
      {
        AppendInt64(hash, TimeUtil.ToUtc(hist.LastModificationTime, true).Ticks);
        AppendRenderEntryContent(hash, hist);
      }

      return hash.GetHashAndReset();
    }

    public static int CompareDigestsUnsigned(byte[] a, byte[] b)
    {
      return CompareBytesUnsigned(a, b);
    }

    /// <summary>
    /// Finds a deterministic UTC whole-second timestamp for a conflict backup copy that does not
    /// collide with any existing history item in either <paramref name="historyA"/> or
    /// <paramref name="historyB"/>. When <paramref name="allowExactSecond"/> is false (same-second
    /// tie), starts one second earlier so later edits to the winning entry cannot collide with the
    /// preserved tie-break backup in timestamp-keyed history maps.
    /// </summary>
    public static DateTime FindDistinctBackupTime(
        DateTime targetTime,
        PwObjectList<PwEntry> historyA,
        PwObjectList<PwEntry> historyB,
        bool allowExactSecond)
    {
      var occupiedSeconds = new HashSet<long>();
      if (historyA != null)
      {
        foreach (PwEntry h in historyA)
          occupiedSeconds.Add(ToUtcSeconds(h.LastModificationTime));
      }
      if (historyB != null)
      {
        foreach (PwEntry h in historyB)
          occupiedSeconds.Add(ToUtcSeconds(h.LastModificationTime));
      }

      return FindDistinctBackupTime(targetTime, occupiedSeconds, allowExactSecond);
    }

    public static DateTime FindDistinctBackupTime(
        DateTime targetTime,
        HashSet<long> occupiedSeconds,
        bool allowExactSecond)
    {
      DateTime candidate = TruncateToUtcSeconds(targetTime);
      if (!allowExactSecond && candidate > DateTime.MinValue.AddSeconds(1))
        candidate = candidate.AddSeconds(-1);

      while (occupiedSeconds != null && occupiedSeconds.Contains(ToUtcSeconds(candidate)) && candidate > DateTime.MinValue.AddSeconds(1))
      {
        candidate = candidate.AddSeconds(-1);
      }

      return candidate;
    }

    public static PwEntry CreateBackupCopyAt(PwEntry source, DateTime lastModificationTimeUtc)
    {
      PwEntry copy = source.CloneDeep();
      copy.History.Clear();
      copy.LastModificationTime = lastModificationTimeUtc;
      return copy;
    }

    private static ulong ComputeCanonicalProtectedStringUtf8Length(ProtectedString value)
    {
      if (value == null || value.IsEmpty)
        return 0UL;

      byte[] rawUtf8 = null;
      try
      {
        rawUtf8 = value.ReadUtf8();
        return (ulong)CanonicalizeUtf8Length(rawUtf8);
      }
      finally
      {
        if (rawUtf8 != null)
          MemUtil.ZeroByteArray(rawUtf8);
      }
    }

    private static ulong ComputeCanonicalPlainStringUtf8Length(string value)
    {
      if (string.IsNullOrEmpty(value))
        return 0UL;

      return (ulong)Encoding.UTF8.GetByteCount(CanonicalizePlainText(value));
    }

    private static int CompareBytesUnsigned(byte[] a, byte[] b)
    {
      return a.AsSpan().SequenceCompareTo(b);
    }

    private static bool HasCustomIcon(PwUuid customIconUuid)
    {
      return customIconUuid != null && !customIconUuid.Equals(PwUuid.Zero);
    }

    private static string NormalizeColorHex(Color color)
    {
      string html = StrUtil.ColorToUnnamedHtml(color, true);
      return string.IsNullOrEmpty(html) ? string.Empty : html.ToLowerInvariant();
    }

    internal static string CanonicalizePlainText(string value)
    {
      if (string.IsNullOrEmpty(value))
        return string.Empty;
      return StrUtil.NormalizeNewLines(StrUtil.SafeXmlString(value), false);
    }

    private static bool IsXmlWhitespaceOnly(string value)
    {
      if (string.IsNullOrEmpty(value))
        return true;
      for (int i = 0; i < value.Length; ++i)
      {
        char c = value[i];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
          return false;
      }
      return true;
    }

    private static bool IsXmlWhitespaceOnly(ReadOnlySpan<byte> bytes)
    {
      for (int i = 0; i < bytes.Length; ++i)
      {
        byte b = bytes[i];
        if (b != (byte)' ' && b != (byte)'\t' && b != (byte)'\n' && b != (byte)'\r')
          return false;
      }
      return true;
    }

    private static bool PlainXmlTextEquals(string a, string b)
    {
      string ca = CanonicalizePlainText(a);
      string cb = CanonicalizePlainText(b);
      if (IsXmlWhitespaceOnly(ca)) ca = string.Empty;
      if (IsXmlWhitespaceOnly(cb)) cb = string.Empty;
      return string.Equals(ca, cb, StringComparison.Ordinal);
    }

    private static List<byte[]> GetCanonicalTagsUtf8(List<string> tags)
    {
      var result = new List<byte[]>();
      if (tags == null || tags.Count == 0)
        return result;

      foreach (string rawTag in tags)
      {
        string canonical = CanonicalizePlainText(rawTag).Trim(AsciiWhitespaceChars);
        if (canonical.Length > 0)
          result.Add(Encoding.UTF8.GetBytes(canonical));
      }

      if (result.Count <= 1)
        return result;

      result.Sort(CompareBytesUnsigned);

      int write = 1;
      for (int read = 1; read < result.Count; ++read)
      {
        if (!result[read].AsSpan().SequenceEqual(result[write - 1]))
          result[write++] = result[read];
      }
      if (write < result.Count)
        result.RemoveRange(write, result.Count - write);

      return result;
    }

    private static bool CanonicalTagsEqual(List<string> a, List<string> b)
    {
      List<byte[]> tagsA = GetCanonicalTagsUtf8(a);
      List<byte[]> tagsB = GetCanonicalTagsUtf8(b);
      if (tagsA.Count != tagsB.Count)
        return false;
      for (int i = 0; i < tagsA.Count; ++i)
      {
        if (!tagsA[i].AsSpan().SequenceEqual(tagsB[i]))
          return false;
      }
      return true;
    }

    private static List<(byte[] WindowUtf8, byte[] SequenceUtf8)> GetCanonicalAutoTypeAssociationsUtf8(AutoTypeConfig autoType)
    {
      var result = new List<(byte[] WindowUtf8, byte[] SequenceUtf8)>();
      if (autoType == null || autoType.AssociationsCount == 0)
        return result;

      foreach (AutoTypeAssociation assoc in autoType.Associations)
      {
        byte[] win = Encoding.UTF8.GetBytes(CanonicalizePlainText(assoc.WindowName));
        byte[] seq = Encoding.UTF8.GetBytes(CanonicalizePlainText(assoc.Sequence));
        result.Add((win, seq));
      }

      result.Sort((x, y) =>
      {
        int cmp = CompareBytesUnsigned(x.WindowUtf8, y.WindowUtf8);
        return cmp != 0 ? cmp : CompareBytesUnsigned(x.SequenceUtf8, y.SequenceUtf8);
      });

      return result;
    }

    private static bool AutoTypeEqualsCanonical(AutoTypeConfig a, AutoTypeConfig b)
    {
      if (ReferenceEquals(a, b))
        return true;
      if (a == null || b == null)
        return false;
      if (a.Enabled != b.Enabled)
        return false;
      if (a.ObfuscationOptions != b.ObfuscationOptions)
        return false;
      if (!PlainXmlTextEquals(a.DefaultSequence, b.DefaultSequence))
        return false;
      if (a.AssociationsCount != b.AssociationsCount)
        return false;

      var assocsA = GetCanonicalAutoTypeAssociationsUtf8(a);
      var assocsB = GetCanonicalAutoTypeAssociationsUtf8(b);
      for (int i = 0; i < assocsA.Count; ++i)
      {
        if (!assocsA[i].WindowUtf8.AsSpan().SequenceEqual(assocsB[i].WindowUtf8))
          return false;
        if (!assocsA[i].SequenceUtf8.AsSpan().SequenceEqual(assocsB[i].SequenceUtf8))
          return false;
      }
      return true;
    }

    private static bool CustomDataEqualsCanonical(StringDictionaryEx a, StringDictionaryEx b)
    {
      if (ReferenceEquals(a, b))
        return true;

      int countA = 0;
      if (a != null)
      {
        foreach (KeyValuePair<string, string> kvp in a)
        {
          if (IsVolatileCustomDataKey(kvp.Key))
            continue;
          countA++;
          if (b == null || !b.Exists(kvp.Key))
            return false;
          if (!PlainXmlTextEquals(kvp.Value, b.Get(kvp.Key)))
            return false;
        }
      }

      int countB = 0;
      if (b != null)
      {
        foreach (KeyValuePair<string, string> kvp in b)
        {
          if (IsVolatileCustomDataKey(kvp.Key))
            continue;
          countB++;
        }
      }

      return countA == countB;
    }

    // Normalizes CRLF/CR to LF and strips XML 1.0 invalid characters (matching
    // StrUtil.SafeXmlString + XML EOL normalization, including CR + <ctrl> + LF) directly
    // on UTF-8 bytes so ProtectedString secrets are never demoted to managed strings.
    private static int CanonicalizeUtf8Into(byte[] src, byte[] dst)
    {
      return CanonicalizeUtf8Core(src, dst, write: true);
    }

    private static int CanonicalizeUtf8Length(ReadOnlySpan<byte> src)
    {
      return CanonicalizeUtf8Core(src, Span<byte>.Empty, write: false);
    }

    private static int CanonicalizeUtf8Core(ReadOnlySpan<byte> src, Span<byte> dst, bool write)
    {
      int outLen = 0;
      bool pendingCr = false;
      for (int i = 0; i < src.Length; ++i)
      {
        byte b = src[i];
        if (b == (byte)'\r')
        {
          if (pendingCr)
          {
            if (write) dst[outLen] = (byte)'\n';
            outLen++;
          }
          pendingCr = true;
          continue;
        }
        if (b < 0x20 && b != (byte)'\t' && b != (byte)'\n')
          continue;
        if (b == 0xEF && i + 2 < src.Length && src[i + 1] == 0xBF
            && (src[i + 2] == 0xBE || src[i + 2] == 0xBF))
        {
          i += 2;
          continue;
        }
        if (b == (byte)'\n')
        {
          pendingCr = false;
          if (write) dst[outLen] = (byte)'\n';
          outLen++;
          continue;
        }
        if (pendingCr)
        {
          if (write) dst[outLen] = (byte)'\n';
          outLen++;
          pendingCr = false;
        }
        if (write) dst[outLen] = b;
        outLen++;
      }
      if (pendingCr)
      {
        if (write) dst[outLen] = (byte)'\n';
        outLen++;
      }
      return outLen;
    }

    private static bool ProtectedStringDictionariesEqual(ProtectedStringDictionary a, ProtectedStringDictionary b)
    {
      foreach (KeyValuePair<string, ProtectedString> kvp in a)
      {
        bool isStd = PwDefs.IsStandardField(kvp.Key);
        ProtectedString other = b.Get(kvp.Key);
        if (other == null && isStd)
          other = ProtectedString.Empty;
        if (other == null)
          return false;
        if (!ProtectedStringsEqual(kvp.Value, other))
          return false;
      }

      foreach (KeyValuePair<string, ProtectedString> kvp in b)
      {
        if (a.Exists(kvp.Key))
          continue;
        if (!PwDefs.IsStandardField(kvp.Key))
          return false;
        if (!ProtectedStringsEqual(kvp.Value, ProtectedString.Empty))
          return false;
      }

      return true;
    }

    private static bool ProtectedStringsEqual(ProtectedString a, ProtectedString b)
    {
      if (ReferenceEquals(a, b))
        return true;

      ProtectedString safeA = a ?? ProtectedString.Empty;
      ProtectedString safeB = b ?? ProtectedString.Empty;
      bool bothUnprotected = !safeA.IsProtected && !safeB.IsProtected;

      byte[] bytesA = null;
      byte[] bytesB = null;
      byte[] canonA = null;
      byte[] canonB = null;
      try
      {
        bytesA = safeA.ReadUtf8();
        bytesB = safeB.ReadUtf8();
        canonA = bytesA.Length > 0 ? new byte[bytesA.Length] : Array.Empty<byte>();
        canonB = bytesB.Length > 0 ? new byte[bytesB.Length] : Array.Empty<byte>();

        int lenA = CanonicalizeUtf8Into(bytesA, canonA);
        int lenB = CanonicalizeUtf8Into(bytesB, canonB);

        // XmlUtilEx.CreateXmlReaderSettings sets IgnoreWhitespace = true, so unprotected XML
        // fields containing only XML whitespace load back empty. Protected values are Base64
        // encoded in XML and retain whitespace verbatim.
        if (bothUnprotected)
        {
          if (IsXmlWhitespaceOnly(canonA.AsSpan(0, lenA)))
            lenA = 0;
          if (IsXmlWhitespaceOnly(canonB.AsSpan(0, lenB)))
            lenB = 0;
        }

        return CryptographicOperations.FixedTimeEquals(canonA.AsSpan(0, lenA), canonB.AsSpan(0, lenB));
      }
      finally
      {
        if (bytesA != null) MemUtil.ZeroByteArray(bytesA);
        if (bytesB != null) MemUtil.ZeroByteArray(bytesB);
        if (canonA != null) MemUtil.ZeroByteArray(canonA);
        if (canonB != null) MemUtil.ZeroByteArray(canonB);
      }
    }

    private static bool ProtectedBinaryDictionariesEqual(ProtectedBinaryDictionary a, ProtectedBinaryDictionary b)
    {
      if (a.UCount != b.UCount)
        return false;

      foreach (KeyValuePair<string, ProtectedBinary> kvp in a)
      {
        ProtectedBinary other = b.Get(kvp.Key);
        if (other == null)
          return false;
        if (!ProtectedBinariesEqual(kvp.Value, other))
          return false;
      }

      return true;
    }

    private static bool ProtectedBinariesEqual(ProtectedBinary a, ProtectedBinary b)
    {
      if (ReferenceEquals(a, b))
        return true;
      if (a == null || b == null)
        return false;
      if (a.Length != b.Length)
        return false;

      byte[] bytesA = null;
      byte[] bytesB = null;
      try
      {
        bytesA = a.ReadData();
        bytesB = b.ReadData();
        return CryptographicOperations.FixedTimeEquals(bytesA, bytesB);
      }
      finally
      {
        if (bytesA != null) MemUtil.ZeroByteArray(bytesA);
        if (bytesB != null) MemUtil.ZeroByteArray(bytesB);
      }
    }

    private static void AppendRenderEntryContent(IncrementalHash hash, PwEntry entry)
    {
      AppendBytes(hash, entry.Uuid.UuidBytes);

      var stringEntries = new List<KeyValuePair<string, ProtectedString>>();
      foreach (KeyValuePair<string, ProtectedString> kvp in entry.Strings)
        stringEntries.Add(kvp);
      stringEntries.Sort((x, y) => StringComparer.Ordinal.Compare(x.Key, y.Key));

      AppendInt32(hash, stringEntries.Count);
      foreach (KeyValuePair<string, ProtectedString> kvp in stringEntries)
      {
        AppendString(hash, kvp.Key);
        AppendBool(hash, kvp.Value.IsProtected);
        byte[] utf8 = null;
        try
        {
          utf8 = kvp.Value.ReadUtf8();
          AppendBytes(hash, utf8);
        }
        finally
        {
          if (utf8 != null)
            MemUtil.ZeroByteArray(utf8);
        }
      }

      var binaryEntries = new List<KeyValuePair<string, ProtectedBinary>>();
      foreach (KeyValuePair<string, ProtectedBinary> kvp in entry.Binaries)
        binaryEntries.Add(kvp);
      binaryEntries.Sort((x, y) => StringComparer.Ordinal.Compare(x.Key, y.Key));

      AppendInt32(hash, binaryEntries.Count);
      foreach (KeyValuePair<string, ProtectedBinary> kvp in binaryEntries)
      {
        AppendString(hash, kvp.Key);
        AppendBool(hash, kvp.Value.IsProtected);
        byte[] data = null;
        try
        {
          data = kvp.Value.ReadData();
          AppendBytes(hash, data);
        }
        finally
        {
          if (data != null)
            MemUtil.ZeroByteArray(data);
        }
      }

      AppendBool(hash, entry.AutoType.Enabled);
      AppendInt32(hash, (int)entry.AutoType.ObfuscationOptions);
      AppendString(hash, entry.AutoType.DefaultSequence ?? string.Empty);
      AppendInt32(hash, entry.AutoType.AssociationsCount);
      foreach (AutoTypeAssociation assoc in entry.AutoType.Associations)
      {
        AppendString(hash, assoc.WindowName ?? string.Empty);
        AppendString(hash, assoc.Sequence ?? string.Empty);
      }

      AppendInt32(hash, (int)entry.IconId);
      AppendBytes(hash, entry.CustomIconUuid.UuidBytes);
      AppendInt32(hash, entry.ForegroundColor.ToArgb());
      AppendInt32(hash, entry.BackgroundColor.ToArgb());

      AppendInt64(hash, ToUtcSeconds(entry.CreationTime));
      AppendBool(hash, entry.Expires);
      AppendInt64(hash, ToUtcSeconds(entry.ExpiryTime));

      AppendString(hash, entry.OverrideUrl ?? string.Empty);
      AppendBool(hash, entry.QualityCheck);

      List<string> tags = entry.Tags;
      AppendInt32(hash, tags.Count);
      foreach (string tag in tags)
        AppendString(hash, tag ?? string.Empty);

      var customDataEntries = new List<KeyValuePair<string, string>>();
      foreach (KeyValuePair<string, string> kvp in entry.CustomData)
        customDataEntries.Add(kvp);
      customDataEntries.Sort((x, y) => StringComparer.Ordinal.Compare(x.Key, y.Key));

      AppendInt32(hash, customDataEntries.Count);
      foreach (KeyValuePair<string, string> kvp in customDataEntries)
      {
        AppendString(hash, kvp.Key);
        AppendString(hash, kvp.Value ?? string.Empty);
      }
    }

    private static void AppendRawUuid(IncrementalHash hash, PwUuid uuid)
    {
      byte[] raw = uuid?.UuidBytes;
      if (raw != null && raw.Length == PwUuid.UuidSize)
        hash.AppendData(raw);
      else
        hash.AppendData(ZeroUuidBytes);
    }

    private static void AppendBool(IncrementalHash hash, bool value)
    {
      Span<byte> buf = stackalloc byte[1];
      buf[0] = value ? (byte)1 : (byte)0;
      hash.AppendData(buf);
    }

    private static void AppendInt32(IncrementalHash hash, int value)
    {
      Span<byte> buf = stackalloc byte[4];
      BinaryPrimitives.WriteInt32BigEndian(buf, value);
      hash.AppendData(buf);
    }

    private static void AppendUInt32(IncrementalHash hash, uint value)
    {
      Span<byte> buf = stackalloc byte[4];
      BinaryPrimitives.WriteUInt32BigEndian(buf, value);
      hash.AppendData(buf);
    }

    private static void AppendInt64(IncrementalHash hash, long value)
    {
      Span<byte> buf = stackalloc byte[8];
      BinaryPrimitives.WriteInt64BigEndian(buf, value);
      hash.AppendData(buf);
    }

    private static void AppendBytes(IncrementalHash hash, byte[] bytes)
    {
      AppendBytes(hash, bytes, bytes?.Length ?? 0);
    }

    private static void AppendBytes(IncrementalHash hash, byte[] bytes, int length)
    {
      if (bytes == null)
      {
        AppendInt32(hash, -1);
        return;
      }

      AppendUInt32(hash, (uint)length);
      if (length > 0)
        hash.AppendData(bytes.AsSpan(0, length));
    }

    private static void AppendCanonicalString(IncrementalHash hash, string value)
    {
      byte[] utf8 = Encoding.UTF8.GetBytes(CanonicalizePlainText(value));
      AppendBytes(hash, utf8);
    }

    private static void AppendString(IncrementalHash hash, string value)
    {
      if (value == null)
      {
        AppendInt32(hash, -1);
        return;
      }

      byte[] utf8 = Encoding.UTF8.GetBytes(value);
      AppendBytes(hash, utf8);
    }
  }
}
