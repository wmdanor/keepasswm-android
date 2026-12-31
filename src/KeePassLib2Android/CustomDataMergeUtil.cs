// This file is part of Keepass2Android, Copyright 2026 Keepass2Android Modern UI Contributors.
//
//   Keepass2Android is free software: you can redistribute it and/or modify
//   it under the terms of the GNU General Public License as published by
//   the Free Software Foundation; either version 3 of the License, or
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
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using KeePassLib.Collections;
using KeePassLib.Utility;

namespace KeePassLib
{
  /// <summary>
  /// Helpers for per-key last-write-wins merging and explicit deletion tombstones on
  /// database-level <see cref="PwDatabase.CustomData"/>, plus deterministic tie-breaking
  /// for synchronized database metadata fields.
  /// </summary>
  public static class CustomDataMergeUtil
  {
    /// <summary>
    /// Reserved <see cref="PwDatabase.CustomData"/> key storing compact JSON tombstones
    /// mapping deleted non-volatile keys to UTC Unix epoch whole seconds.
    /// </summary>
    public const string DeletedCustomDataKey = "KEEPASSWM_DELETED_CUSTOM_DATA";

    /// <summary>
    /// Minimum valid UTC Unix whole seconds (<c>0001-01-01T00:00:00Z</c>, matching <c>KpwmMinTime</c>).
    /// </summary>
    public const long MinUnixSeconds = PwEntryMergeUtil.MinUnixTimeSeconds;

    /// <summary>
    /// Maximum valid UTC Unix whole seconds (<c>9999-12-31T23:59:59Z</c>).
    /// </summary>
    public const long MaxUnixSeconds = PwEntryMergeUtil.MaxUnixTimeSeconds;

    private static readonly byte[] SettingsDigestDomainSeparator =
        Encoding.ASCII.GetBytes("kpwm-settings-digest-v1\0");

    private static readonly byte[] IconDigestDomainSeparator =
        Encoding.ASCII.GetBytes("kpwm-icon-digest-v1\0");

    private static readonly byte[] ZeroUuidBytes = new byte[PwUuid.UuidSize];

    private static readonly UTF8Encoding StrictUtf8 =
        new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly struct LiveEntryState
    {
      public readonly string Value;
      public readonly bool HasValidTime;
      public readonly long UtcSeconds;

      public LiveEntryState(string value, bool hasValidTime, long utcSeconds)
      {
        Value = value;
        HasValidTime = hasValidTime;
        UtcSeconds = utcSeconds;
      }

      public bool Matches(in LiveEntryState other)
      {
        return string.Equals(Value, other.Value, StringComparison.Ordinal)
            && HasValidTime == other.HasValidTime
            && (!HasValidTime || UtcSeconds == other.UtcSeconds);
      }
    }

    private sealed class MergePlan
    {
      public readonly SortedDictionary<string, LiveEntryState> LiveEntries =
          new SortedDictionary<string, LiveEntryState>(StringComparer.Ordinal);
      public readonly SortedDictionary<string, long> Tombstones =
          new SortedDictionary<string, long>(StringComparer.Ordinal);
      public readonly List<string> KeysToRemove = new List<string>();
      public readonly string? SerializedTombstones;
      public readonly bool Changed;

      public MergePlan(string? serializedTombstones, bool changed)
      {
        SerializedTombstones = serializedTombstones;
        Changed = changed;
      }
    }

    /// <summary>
    /// Returns true for volatile or internal metadata keys that are excluded from payload
    /// synchronization and never recorded as deletion tombstones.
    /// </summary>
    public static bool IsVolatileKey(string key)
    {
      return PwEntryMergeUtil.IsVolatileCustomDataKey(key)
          || string.Equals(key, DeletedCustomDataKey, StringComparison.Ordinal);
    }

    /// <summary>
    /// Parses <c>KEEPASSWM_DELETED_CUSTOM_DATA</c> JSON into an ordinal-sorted tombstone map.
    /// Invalid JSON or entries (non-object roots, non-integer numbers, non-numeric types,
    /// out-of-range timestamps, or volatile keys) are ignored safely.
    /// </summary>
    public static SortedDictionary<string, long> ParseTombstones(string? json)
    {
      var result = new SortedDictionary<string, long>(StringComparer.Ordinal);
      if (string.IsNullOrEmpty(json))
        return result;

      try
      {
        using JsonDocument doc = JsonDocument.Parse(json, new JsonDocumentOptions
        {
          AllowTrailingCommas = false,
          CommentHandling = JsonCommentHandling.Disallow,
        });

        if (doc.RootElement.ValueKind != JsonValueKind.Object)
          return result;

        foreach (JsonProperty prop in doc.RootElement.EnumerateObject())
        {
          string key;
          try
          {
            key = prop.Name;
          }
          catch (InvalidOperationException)
          {
            continue;
          }

          if (IsVolatileKey(key))
            continue;

          if (prop.Value.ValueKind != JsonValueKind.Number || !prop.Value.TryGetInt64(out long sec))
            continue;

          if (sec < MinUnixSeconds || sec > MaxUnixSeconds)
            continue;

          if (!result.TryGetValue(key, out long existing) || sec > existing)
            result[key] = sec;
        }
      }
      catch (JsonException)
      {
        return new SortedDictionary<string, long>(StringComparer.Ordinal);
      }
      catch (ArgumentException)
      {
        return new SortedDictionary<string, long>(StringComparer.Ordinal);
      }

      return result;
    }

    /// <summary>
    /// Serializes a tombstone map into compact JSON sorted in ordinal (UTF-16 code unit) order,
    /// or returns <c>null</c> when no valid non-volatile entries remain.
    /// </summary>
    public static string? SerializeTombstones(SortedDictionary<string, long> tombstones)
    {
      if (tombstones == null || tombstones.Count == 0)
        return null;

      var canonical = new SortedDictionary<string, long>(StringComparer.Ordinal);
      foreach (KeyValuePair<string, long> kvp in tombstones)
      {
        if (IsVolatileKey(kvp.Key))
          continue;
        if (kvp.Value < MinUnixSeconds || kvp.Value > MaxUnixSeconds)
          continue;
        try
        {
          _ = StrictUtf8.GetByteCount(kvp.Key);
        }
        catch (EncoderFallbackException)
        {
          continue;
        }
        canonical[kvp.Key] = kvp.Value;
      }

      if (canonical.Count == 0)
        return null;

      using var ms = new MemoryStream();
      using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = false }))
      {
        writer.WriteStartObject();
        foreach (KeyValuePair<string, long> kvp in canonical)
          writer.WriteNumber(kvp.Key, kvp.Value);
        writer.WriteEndObject();
      }

      return Encoding.UTF8.GetString(ms.ToArray());
    }

    /// <summary>
    /// Removes an existing non-volatile key from <paramref name="dict"/> and records a monotonic
    /// UTC whole-second tombstone in <see cref="DeletedCustomDataKey"/>.
    /// </summary>
    public static bool RecordDeletion(StringDictionaryEx dict, string key, DateTime? nowUtc = null)
    {
      if (dict == null || key == null || IsVolatileKey(key) || !dict.Exists(key))
        return false;

      long delSec = ClampUnixSeconds(ToUtcSeconds(nowUtc ?? DateTime.UtcNow));

      if (TryGetValidLastModSeconds(dict, key, out long itemSec) && itemSec >= delSec)
        delSec = BumpSecond(itemSec);

      SortedDictionary<string, long> tombstones = ParseTombstones(dict.Get(DeletedCustomDataKey));
      if (tombstones.TryGetValue(key, out long prevDel) && prevDel >= delSec)
        delSec = BumpSecond(prevDel);

      dict.Remove(key);
      tombstones[key] = delSec;

      string? serialized = SerializeTombstones(tombstones);
      if (serialized != null)
        dict.Set(DeletedCustomDataKey, serialized, null);
      else
        dict.Remove(DeletedCustomDataKey);

      return true;
    }

    /// <summary>
    /// Sets a key in <paramref name="dict"/> with a UTC whole-second modification time.
    /// For non-volatile keys, clears any existing tombstone for <paramref name="key"/> and bumps
    /// the modification time strictly past the cleared tombstone when needed.
    /// </summary>
    public static void SetAndClearTombstone(StringDictionaryEx dict, string key, string value, DateTime? nowUtc = null)
    {
      if (dict == null) throw new ArgumentNullException(nameof(dict));
      if (key == null) throw new ArgumentNullException(nameof(key));
      if (value == null) throw new ArgumentNullException(nameof(value));

      if (IsVolatileKey(key))
      {
        dict.Set(key, value, null);
        return;
      }

      long itemSec = ClampUnixSeconds(ToUtcSeconds(nowUtc ?? DateTime.UtcNow));

      SortedDictionary<string, long> tombstones = ParseTombstones(dict.Get(DeletedCustomDataKey));
      if (tombstones.TryGetValue(key, out long prevDel))
      {
        if (itemSec <= prevDel)
          itemSec = BumpSecond(prevDel);

        tombstones.Remove(key);
        string? serialized = SerializeTombstones(tombstones);
        if (serialized != null)
          dict.Set(DeletedCustomDataKey, serialized, null);
        else
          dict.Remove(DeletedCustomDataKey);
      }

      dict.Set(key, value, FromUtcSeconds(itemSec));
    }

    /// <summary>
    /// Merges <paramref name="source"/> into <paramref name="target"/> using per-key LWW and
    /// explicit tombstones (applied when <paramref name="mm"/> is <see cref="PwMergeMethod.Synchronize"/>).
    /// Returns true if and only if <paramref name="target"/>'s non-volatile live entries or
    /// canonical tombstones changed.
    /// </summary>
    public static bool MergeInto(StringDictionaryEx target, StringDictionaryEx source, PwMergeMethod mm)
    {
      if (target == null || source == null || ReferenceEquals(target, source))
        return false;
      if (mm == PwMergeMethod.KeepExisting || mm == PwMergeMethod.None)
        return false;

      MergePlan plan = BuildMergePlan(target, source, mm);
      if (!plan.Changed)
        return false;

      foreach (string key in plan.KeysToRemove)
        target.Remove(key);

      foreach (KeyValuePair<string, LiveEntryState> kvp in plan.LiveEntries)
      {
        LiveEntryState desired = kvp.Value;
        if (!TryReadLiveEntry(target, kvp.Key, out LiveEntryState current) || !current.Matches(desired))
        {
          target.Set(kvp.Key, desired.Value, desired.HasValidTime ? FromUtcSeconds(desired.UtcSeconds) : null);
        }
      }

      if (plan.SerializedTombstones != null)
        target.Set(DeletedCustomDataKey, plan.SerializedTombstones, null);
      else
        target.Remove(DeletedCustomDataKey);

      return true;
    }

    /// <summary>
    /// Read-only predicate returning true if and only if
    /// <see cref="MergeInto(StringDictionaryEx, StringDictionaryEx, PwMergeMethod)"/>
    /// in <see cref="PwMergeMethod.Synchronize"/> mode would change <paramref name="target"/>'s
    /// non-volatile live keys or canonical tombstones.
    /// </summary>
    public static bool WouldMergeChangeTarget(StringDictionaryEx target, StringDictionaryEx source)
    {
      if (target == null || source == null || ReferenceEquals(target, source))
        return false;

      return BuildMergePlan(target, source, PwMergeMethod.Synchronize).Changed;
    }

    /// <summary>
    /// Deterministic SHA-256 tie-break for differing string values sharing the same UTC second.
    /// Returns true when <paramref name="sourceValue"/> has a strictly higher unsigned SHA-256 digest.
    /// </summary>
    public static bool ShouldSourceWinStringTie(string? targetValue, string? sourceValue)
    {
      string t = targetValue ?? string.Empty;
      string s = sourceValue ?? string.Empty;
      if (string.Equals(t, s, StringComparison.Ordinal))
        return false;

      return CompareUtf8Sha256(s, t) > 0;
    }

    /// <summary>
    /// Computes the cross-platform <c>kpwm-settings-digest-v1</c> SHA-256 digest over database
    /// color and memory-protection flags for deterministic same-second tie-breaking.
    /// </summary>
    public static byte[] ComputeSettingsDigest(Color color, MemoryProtectionConfig? memoryProtection)
    {
      string normalizedColor = (color.IsEmpty || color.A != 255)
          ? string.Empty
          : $"#{color.R:x2}{color.G:x2}{color.B:x2}";

      bool pTitle = memoryProtection != null && memoryProtection.ProtectTitle;
      bool pUser = memoryProtection != null && memoryProtection.ProtectUserName;
      bool pPass = memoryProtection == null || memoryProtection.ProtectPassword;
      bool pUrl = memoryProtection != null && memoryProtection.ProtectUrl;
      bool pNotes = memoryProtection != null && memoryProtection.ProtectNotes;

      using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
      hash.AppendData(SettingsDigestDomainSeparator);
      AppendBytes(hash, Encoding.ASCII.GetBytes(normalizedColor));
      AppendBool(hash, pTitle);
      AppendBool(hash, pUser);
      AppendBool(hash, pPass);
      AppendBool(hash, pUrl);
      AppendBool(hash, pNotes);
      return hash.GetHashAndReset();
    }

    /// <summary>
    /// Deterministic SHA-256 tie-break (<c>kpwm-settings-digest-v1</c>) for differing database
    /// color / memory-protection settings sharing the same UTC second.
    /// </summary>
    public static bool ShouldSourceWinSettingsTie(
        Color targetColor,
        MemoryProtectionConfig? targetMemoryProtection,
        Color sourceColor,
        MemoryProtectionConfig? sourceMemoryProtection)
    {
      byte[] targetDigest = ComputeSettingsDigest(targetColor, targetMemoryProtection);
      byte[] sourceDigest = ComputeSettingsDigest(sourceColor, sourceMemoryProtection);
      return PwEntryMergeUtil.CompareDigestsUnsigned(sourceDigest, targetDigest) > 0;
    }

    /// <summary>
    /// Computes the cross-platform <c>kpwm-icon-digest-v1</c> SHA-256 digest over a custom icon's
    /// UUID, canonicalized UTF-8 name, and raw PNG bytes for deterministic same-second tie-breaking.
    /// </summary>
    public static byte[] ComputeIconDigest(PwCustomIcon icon)
    {
      if (icon == null) throw new ArgumentNullException(nameof(icon));

      using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
      hash.AppendData(IconDigestDomainSeparator);

      byte[]? uuidBytes = icon.Uuid?.UuidBytes;
      if (uuidBytes != null && uuidBytes.Length == PwUuid.UuidSize)
        hash.AppendData(uuidBytes);
      else
        hash.AppendData(ZeroUuidBytes);

      string normName = PwEntryMergeUtil.CanonicalizePlainText(icon.Name ?? string.Empty);
      AppendBytes(hash, Encoding.UTF8.GetBytes(normName));
      AppendBytes(hash, icon.ImageDataPng ?? Array.Empty<byte>());
      return hash.GetHashAndReset();
    }

    /// <summary>
    /// Deterministic SHA-256 tie-break (<c>kpwm-icon-digest-v1</c>) for differing custom icons
    /// sharing the same UTC second (or both missing a modification timestamp).
    /// </summary>
    public static bool ShouldSourceWinIconTie(PwCustomIcon? targetIcon, PwCustomIcon? sourceIcon)
    {
      if (targetIcon == null || sourceIcon == null)
        return false;

      byte[] targetDigest = ComputeIconDigest(targetIcon);
      byte[] sourceDigest = ComputeIconDigest(sourceIcon);
      return PwEntryMergeUtil.CompareDigestsUnsigned(sourceDigest, targetDigest) > 0;
    }

    internal static void CopyMemoryProtection(MemoryProtectionConfig target, MemoryProtectionConfig? source)
    {
      target.ProtectTitle = source != null && source.ProtectTitle;
      target.ProtectUserName = source != null && source.ProtectUserName;
      target.ProtectPassword = source == null || source.ProtectPassword;
      target.ProtectUrl = source != null && source.ProtectUrl;
      target.ProtectNotes = source != null && source.ProtectNotes;
    }

    private static void AppendBool(IncrementalHash hash, bool value)
    {
      Span<byte> buf = stackalloc byte[1];
      buf[0] = value ? (byte)1 : (byte)0;
      hash.AppendData(buf);
    }

    private static void AppendBytes(IncrementalHash hash, byte[] bytes)
    {
      Span<byte> lenBuf = stackalloc byte[4];
      BinaryPrimitives.WriteUInt32BigEndian(lenBuf, (uint)bytes.Length);
      hash.AppendData(lenBuf);
      if (bytes.Length > 0)
        hash.AppendData(bytes);
    }

    private static MergePlan BuildMergePlan(StringDictionaryEx target, StringDictionaryEx source, PwMergeMethod mm)
    {
      var targetLive = ReadNonVolatileEntries(target);
      var sourceLive = ReadNonVolatileEntries(source);

      SortedDictionary<string, long> delTarget = ParseTombstones(target.Get(DeletedCustomDataKey));
      SortedDictionary<string, long> delSource = ParseTombstones(source.Get(DeletedCustomDataKey));
      string? targetCanonicalTombstones = SerializeTombstones(delTarget);

      var mergedLive = new SortedDictionary<string, LiveEntryState>(StringComparer.Ordinal);
      var mergedDel = new SortedDictionary<string, long>(StringComparer.Ordinal);

      if (mm == PwMergeMethod.OverwriteExisting)
      {
        foreach (KeyValuePair<string, LiveEntryState> kvp in targetLive)
          mergedLive[kvp.Key] = kvp.Value;

        foreach (KeyValuePair<string, LiveEntryState> kvp in sourceLive)
          mergedLive[kvp.Key] = kvp.Value;

        foreach (KeyValuePair<string, long> kvp in delSource)
        {
          if (!mergedLive.ContainsKey(kvp.Key))
            mergedDel[kvp.Key] = kvp.Value;
        }
      }
      else
      {
        bool applyDeletions = (mm == PwMergeMethod.Synchronize);

        foreach (KeyValuePair<string, long> kvp in delTarget)
          mergedDel[kvp.Key] = kvp.Value;

        if (applyDeletions)
        {
          foreach (KeyValuePair<string, long> kvp in delSource)
          {
            if (!mergedDel.TryGetValue(kvp.Key, out long existing) || kvp.Value > existing)
              mergedDel[kvp.Key] = kvp.Value;
          }
        }

        var allKeys = new SortedSet<string>(targetLive.Keys, StringComparer.Ordinal);
        allKeys.UnionWith(sourceLive.Keys);

        foreach (string key in allKeys)
        {
          bool inTarget = targetLive.TryGetValue(key, out LiveEntryState tState);
          bool inSource = sourceLive.TryGetValue(key, out LiveEntryState sState);

          LiveEntryState winner;
          if (inTarget && !inSource)
            winner = tState;
          else if (!inTarget && inSource)
            winner = sState;
          else
            winner = SelectWinningEntry(tState, sState);

          if (mergedDel.TryGetValue(key, out long delSec))
          {
            if (applyDeletions && (!winner.HasValidTime || winner.UtcSeconds < delSec))
              continue;

            mergedDel.Remove(key);
          }

          mergedLive[key] = winner;
        }
      }

      string? finalTombstones = SerializeTombstones(mergedDel);
      bool changed = !string.Equals(targetCanonicalTombstones, finalTombstones, StringComparison.Ordinal);

      var keysToRemove = new List<string>();
      foreach (KeyValuePair<string, LiveEntryState> kvp in targetLive)
      {
        if (!mergedLive.ContainsKey(kvp.Key))
        {
          keysToRemove.Add(kvp.Key);
          changed = true;
        }
      }

      if (!changed)
      {
        if (mergedLive.Count != targetLive.Count)
        {
          changed = true;
        }
        else
        {
          foreach (KeyValuePair<string, LiveEntryState> kvp in mergedLive)
          {
            if (!targetLive.TryGetValue(kvp.Key, out LiveEntryState current) || !current.Matches(kvp.Value))
            {
              changed = true;
              break;
            }
          }
        }
      }

      var plan = new MergePlan(finalTombstones, changed);
      foreach (KeyValuePair<string, LiveEntryState> kvp in mergedLive)
        plan.LiveEntries[kvp.Key] = kvp.Value;
      foreach (KeyValuePair<string, long> kvp in mergedDel)
        plan.Tombstones[kvp.Key] = kvp.Value;
      plan.KeysToRemove.AddRange(keysToRemove);
      return plan;
    }

    private static LiveEntryState SelectWinningEntry(in LiveEntryState target, in LiveEntryState source)
    {
      if (string.Equals(target.Value, source.Value, StringComparison.Ordinal))
      {
        if (target.HasValidTime && source.HasValidTime)
          return new LiveEntryState(target.Value, true, Math.Max(target.UtcSeconds, source.UtcSeconds));
        if (target.HasValidTime)
          return target;
        if (source.HasValidTime)
          return source;
        return target;
      }

      if (target.HasValidTime && !source.HasValidTime)
        return target;
      if (!target.HasValidTime && source.HasValidTime)
        return source;

      if (target.HasValidTime && source.HasValidTime && target.UtcSeconds != source.UtcSeconds)
        return source.UtcSeconds > target.UtcSeconds ? source : target;

      return CompareUtf8Sha256(source.Value, target.Value) > 0 ? source : target;
    }

    private static int CompareUtf8Sha256(string a, string b)
    {
      byte[] hashA = SHA256.HashData(Encoding.UTF8.GetBytes(a));
      byte[] hashB = SHA256.HashData(Encoding.UTF8.GetBytes(b));
      return PwEntryMergeUtil.CompareDigestsUnsigned(hashA, hashB);
    }

    private static SortedDictionary<string, LiveEntryState> ReadNonVolatileEntries(StringDictionaryEx dict)
    {
      var entries = new SortedDictionary<string, LiveEntryState>(StringComparer.Ordinal);
      foreach (KeyValuePair<string, string> kvp in dict)
      {
        if (IsVolatileKey(kvp.Key))
          continue;

        bool hasValidTime = TryGetValidLastModSeconds(dict, kvp.Key, out long utcSec);
        entries[kvp.Key] = new LiveEntryState(kvp.Value ?? string.Empty, hasValidTime, utcSec);
      }
      return entries;
    }

    private static bool TryReadLiveEntry(StringDictionaryEx dict, string key, out LiveEntryState state)
    {
      if (!dict.Exists(key))
      {
        state = default;
        return false;
      }

      bool hasValidTime = TryGetValidLastModSeconds(dict, key, out long utcSec);
      state = new LiveEntryState(dict.Get(key) ?? string.Empty, hasValidTime, utcSec);
      return true;
    }

    private static bool TryGetValidLastModSeconds(StringDictionaryEx dict, string key, out long utcSec)
    {
      DateTime? odt = dict.GetLastModificationTime(key);
      if (!odt.HasValue)
      {
        utcSec = 0;
        return false;
      }

      long sec = ToUtcSeconds(odt.Value);
      if (sec < MinUnixSeconds || sec > MaxUnixSeconds)
      {
        utcSec = 0;
        return false;
      }

      utcSec = sec;
      return true;
    }

    private static long ToUtcSeconds(DateTime dt)
    {
      return PwEntryMergeUtil.ToUnixEpochSecondsUtc(dt);
    }

    private static DateTime FromUtcSeconds(long sec)
    {
      return DateTimeOffset.FromUnixTimeSeconds(ClampUnixSeconds(sec)).UtcDateTime;
    }

    private static long ClampUnixSeconds(long sec)
    {
      if (sec < MinUnixSeconds) return MinUnixSeconds;
      if (sec > MaxUnixSeconds) return MaxUnixSeconds;
      return sec;
    }

    private static long BumpSecond(long sec)
    {
      return sec < MaxUnixSeconds ? sec + 1 : MaxUnixSeconds;
    }
  }
}
