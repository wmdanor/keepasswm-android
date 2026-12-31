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

#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace keepass2android.modern.Core
{
  public sealed class SyncTrackerRecordSnapshot
  {
    public bool IsSyncing { get; init; }
    public string? ObservedServerHash { get; init; }
    public bool ObservedServerChanged { get; init; }
    public SyncErrorKind ErrorKind { get; init; }
    public string? LastMessage { get; init; }
    public DateTime? LastUpdatedLocal { get; init; }
    public DateTime? LastSyncedLocal { get; init; }
    public long? LastSyncAttemptElapsedMs { get; init; }
    public SyncChangeSummary? LastChangeSummary { get; init; }
  }

  /// <summary>
  /// Pure, thread-safe in-memory store for Modern sync status metadata.
  /// Keys entries by SHA-256 hash of the storage path (never retaining raw remote URLs as
  /// static keys) and enforces a monotonic scrub generation counter so in-flight sync or save
  /// callbacks finishing after vault lock or database close can never repopulate scrubbed
  /// titles, hashes, or status messages.
  /// </summary>
  public sealed class SyncStatusTrackerStore
  {
    private sealed class Entry
    {
      public bool IsSyncing;
      public bool SyncStartedAfterLastScrub;
      public bool SuppressNextResumeAutoSync;
      public long ScrubSequence;
      public string? ObservedServerHash;
      public bool ObservedServerChanged;
      public SyncErrorKind ErrorKind;
      public string? LastMessage;
      public DateTime? LastUpdatedLocal;
      public DateTime? LastSyncedLocal;
      public long? LastSyncAttemptElapsedMs;
      public SyncChangeSummary? LastChangeSummary;
    }

    private readonly object _syncLock = new object();
    private readonly Dictionary<string, Entry> _entries = new Dictionary<string, Entry>(StringComparer.Ordinal);
    private long _scrubSequence;
    private long _globalScrubSequence;

    public static string? ComputeKeyHash(string? rawPath)
    {
      if (string.IsNullOrEmpty(rawPath))
        return null;

      byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(rawPath));
      return Convert.ToHexString(hash);
    }

    public IReadOnlyCollection<string> GetStoredKeysForTesting()
    {
      lock (_syncLock)
      {
        return new List<string>(_entries.Keys);
      }
    }

    public void ScrubSensitiveState(string? rawPath = null)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      lock (_syncLock)
      {
        long seq = ++_scrubSequence;
        if (!string.IsNullOrEmpty(hashedKey))
        {
          if (_entries.TryGetValue(hashedKey!, out var entry))
          {
            ClearSensitiveFieldsLocked(entry);
            entry.IsSyncing = false;
            entry.SyncStartedAfterLastScrub = false;
            entry.ScrubSequence = seq;
          }
          else
          {
            // Record the scrub sequence even if no entry existed yet so a raced callback
            // carrying an older start token cannot populate sensitive state.
            _entries[hashedKey!] = new Entry { ScrubSequence = seq };
          }
        }
        else
        {
          _globalScrubSequence = seq;
          foreach (var entry in _entries.Values)
          {
            ClearSensitiveFieldsLocked(entry);
            entry.IsSyncing = false;
            entry.SyncStartedAfterLastScrub = false;
            entry.ScrubSequence = seq;
          }
        }
      }
    }

    public void SuppressNextResumeAutoSync(string? rawPath)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      if (string.IsNullOrEmpty(hashedKey))
        return;

      lock (_syncLock)
      {
        Entry entry = GetOrCreateEntryLocked(hashedKey!);
        entry.SuppressNextResumeAutoSync = true;
      }
    }

    public bool ConsumeSuppressNextResumeAutoSync(string? rawPath)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      if (string.IsNullOrEmpty(hashedKey))
        return false;

      lock (_syncLock)
      {
        if (!_entries.TryGetValue(hashedKey!, out var entry) || !entry.SuppressNextResumeAutoSync)
          return false;

        entry.SuppressNextResumeAutoSync = false;
        return true;
      }
    }

    public long? GetLastSyncAttemptElapsedMs(string? rawPath)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      if (string.IsNullOrEmpty(hashedKey))
        return null;

      lock (_syncLock)
      {
        return _entries.TryGetValue(hashedKey!, out var entry) ? entry.LastSyncAttemptElapsedMs : null;
      }
    }

    public bool IsSyncing(string? rawPath)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      if (string.IsNullOrEmpty(hashedKey))
        return false;

      lock (_syncLock)
      {
        return _entries.TryGetValue(hashedKey!, out var entry) && entry.IsSyncing;
      }
    }

    public SyncTrackerRecordSnapshot? GetRecordSnapshot(string? rawPath)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      if (string.IsNullOrEmpty(hashedKey))
        return null;

      lock (_syncLock)
      {
        if (!_entries.TryGetValue(hashedKey!, out var existing))
          return null;

        return new SyncTrackerRecordSnapshot
        {
          IsSyncing = existing.IsSyncing,
          ObservedServerHash = existing.ObservedServerHash,
          ObservedServerChanged = existing.ObservedServerChanged,
          ErrorKind = existing.ErrorKind,
          LastMessage = existing.LastMessage,
          LastUpdatedLocal = existing.LastUpdatedLocal,
          LastSyncedLocal = existing.LastSyncedLocal,
          LastSyncAttemptElapsedMs = existing.LastSyncAttemptElapsedMs,
          LastChangeSummary = existing.LastChangeSummary
        };
      }
    }

    public long ReportSyncStarted(string? rawPath, long nowElapsedMs)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      if (string.IsNullOrEmpty(hashedKey))
        return 0;

      lock (_syncLock)
      {
        Entry entry = GetOrCreateEntryLocked(hashedKey!);
        entry.IsSyncing = true;
        entry.SyncStartedAfterLastScrub = true;
        entry.LastSyncAttemptElapsedMs = nowElapsedMs;
        return EffectiveScrubSequenceLocked(entry);
      }
    }

    public bool ReportSyncFinished(
        string? rawPath,
        Func<bool> isWriteAllowed,
        long? startScrubToken,
        bool success,
        string? message,
        Exception? exception,
        string? observedRemoteHash,
        bool remoteFileMissing,
        SyncChangeSummary? changeSummary,
        DateTime nowLocal,
        long nowElapsedMs)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      if (string.IsNullOrEmpty(hashedKey))
        return false;

      string sanitizedMessage = SyncStatusEvaluator.SanitizeStatusMessage(message);
      SyncErrorKind errorKind = SyncErrorKind.None;
      if (!success)
      {
        errorKind = remoteFileMissing
            ? SyncErrorKind.ServerFileMissing
            : SyncStatusEvaluator.ClassifyError(exception, message);
        if (errorKind == SyncErrorKind.None)
          errorKind = SyncErrorKind.Other;
      }

      lock (_syncLock)
      {
        bool allowed = isWriteAllowed();
        bool existed = _entries.TryGetValue(hashedKey!, out var entry);
        if (!existed && !allowed)
          return false;

        entry ??= GetOrCreateEntryLocked(hashedKey!);
        long currentScrubSeq = EffectiveScrubSequenceLocked(entry);
        bool scrubbedSinceStart = startScrubToken.HasValue && startScrubToken.Value != currentScrubSeq;
        if (scrubbedSinceStart && entry.SyncStartedAfterLastScrub)
        {
          // A newer sync started after the scrub; ignore this stale pre-scrub completion completely.
          return false;
        }

        bool wasSyncing = entry.IsSyncing;
        entry.IsSyncing = false;

        if (!allowed || scrubbedSinceStart)
        {
          // Never repopulate titles, hashes, or messages after vault lock/close or scrub.
          ClearSensitiveFieldsLocked(entry);
          return wasSyncing;
        }

        entry.LastUpdatedLocal = nowLocal;
        entry.LastSyncAttemptElapsedMs = nowElapsedMs;

        if (!string.IsNullOrWhiteSpace(observedRemoteHash))
        {
          entry.ObservedServerHash = observedRemoteHash.Trim();
        }

        if (success)
        {
          entry.ErrorKind = SyncErrorKind.None;
          entry.ObservedServerChanged = false;
          entry.LastSyncedLocal = nowLocal;
          entry.LastMessage = string.IsNullOrEmpty(sanitizedMessage) ? null : sanitizedMessage;
          if (changeSummary != null && changeSummary.HasChanges)
          {
            entry.LastChangeSummary = changeSummary;
          }
        }
        else
        {
          entry.ErrorKind = errorKind;
          entry.LastMessage = string.IsNullOrEmpty(sanitizedMessage) ? null : sanitizedMessage;
        }

        return true;
      }
    }

    public bool ReportSyncCanceled(string? rawPath, DateTime nowLocal)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      if (string.IsNullOrEmpty(hashedKey))
        return false;

      lock (_syncLock)
      {
        if (!_entries.TryGetValue(hashedKey!, out var entry))
          return false;

        bool wasSyncing = entry.IsSyncing;
        entry.IsSyncing = false;
        entry.LastUpdatedLocal = nowLocal;
        return wasSyncing;
      }
    }

    public bool ReportAllSyncsCanceled(DateTime nowLocal)
    {
      lock (_syncLock)
      {
        bool anyChanged = false;
        foreach (var entry in _entries.Values)
        {
          if (entry.IsSyncing)
          {
            entry.IsSyncing = false;
            entry.LastUpdatedLocal = nowLocal;
            anyChanged = true;
          }
        }
        return anyChanged;
      }
    }

    public SyncErrorKind GetRecordedErrorKind(string? rawPath)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      if (string.IsNullOrEmpty(hashedKey))
        return SyncErrorKind.None;

      lock (_syncLock)
      {
        return _entries.TryGetValue(hashedKey!, out var entry) ? entry.ErrorKind : SyncErrorKind.None;
      }
    }

    public bool ReportPending(
        string? rawPath,
        Func<bool> isWriteAllowed,
        string? message,
        DateTime nowLocal,
        long? startScrubToken = null)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      if (string.IsNullOrEmpty(hashedKey))
        return false;

      string sanitized = SyncStatusEvaluator.SanitizeStatusMessage(message);
      lock (_syncLock)
      {
        bool allowed = isWriteAllowed();
        bool existed = _entries.TryGetValue(hashedKey!, out var entry);
        if (!existed && !allowed)
          return false;

        entry ??= GetOrCreateEntryLocked(hashedKey!);
        bool scrubbedSinceStart = startScrubToken.HasValue && startScrubToken.Value != EffectiveScrubSequenceLocked(entry);
        if (scrubbedSinceStart && entry.SyncStartedAfterLastScrub)
          return false;

        bool wasSyncing = entry.IsSyncing;
        entry.IsSyncing = false;
        if (!allowed || scrubbedSinceStart)
        {
          ClearSensitiveFieldsLocked(entry);
          return wasSyncing;
        }

        if (!string.IsNullOrEmpty(sanitized))
          entry.LastMessage = sanitized;
        entry.LastUpdatedLocal = nowLocal;
        return true;
      }
    }

    public bool ReportError(
        string? rawPath,
        Func<bool> isWriteAllowed,
        string? message,
        Exception? exception,
        DateTime nowLocal,
        long? startScrubToken = null)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      if (string.IsNullOrEmpty(hashedKey))
        return false;

      SyncErrorKind errorKind = SyncStatusEvaluator.ClassifyError(exception, message);
      if (errorKind == SyncErrorKind.None)
        errorKind = SyncErrorKind.Other;

      string sanitized = SyncStatusEvaluator.SanitizeStatusMessage(message);
      lock (_syncLock)
      {
        bool allowed = isWriteAllowed();
        bool existed = _entries.TryGetValue(hashedKey!, out var entry);
        if (!existed && !allowed)
          return false;

        entry ??= GetOrCreateEntryLocked(hashedKey!);
        bool scrubbedSinceStart = startScrubToken.HasValue && startScrubToken.Value != EffectiveScrubSequenceLocked(entry);
        if (scrubbedSinceStart && entry.SyncStartedAfterLastScrub)
          return false;

        bool wasSyncing = entry.IsSyncing;
        entry.IsSyncing = false;
        if (!allowed || scrubbedSinceStart)
        {
          ClearSensitiveFieldsLocked(entry);
          return wasSyncing;
        }

        entry.ErrorKind = errorKind;
        entry.LastMessage = string.IsNullOrEmpty(sanitized) ? null : sanitized;
        entry.LastUpdatedLocal = nowLocal;
        return true;
      }
    }

    public bool ReportSynced(
        string? rawPath,
        Func<bool> isWriteAllowed,
        string? message,
        string? syncedBaseHash,
        DateTime nowLocal,
        long nowElapsedMs,
        long? startScrubToken = null)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      if (string.IsNullOrEmpty(hashedKey))
        return false;

      string sanitized = SyncStatusEvaluator.SanitizeStatusMessage(message);
      lock (_syncLock)
      {
        bool allowed = isWriteAllowed();
        bool existed = _entries.TryGetValue(hashedKey!, out var entry);
        if (!existed && !allowed)
          return false;

        entry ??= GetOrCreateEntryLocked(hashedKey!);
        bool scrubbedSinceStart = startScrubToken.HasValue && startScrubToken.Value != EffectiveScrubSequenceLocked(entry);
        if (scrubbedSinceStart && entry.SyncStartedAfterLastScrub)
          return false;

        bool wasSyncing = entry.IsSyncing;
        entry.IsSyncing = false;
        if (!allowed || scrubbedSinceStart)
        {
          ClearSensitiveFieldsLocked(entry);
          return wasSyncing;
        }

        entry.ErrorKind = SyncErrorKind.None;
        entry.ObservedServerChanged = false;
        if (!string.IsNullOrWhiteSpace(syncedBaseHash))
          entry.ObservedServerHash = syncedBaseHash.Trim();
        entry.LastMessage = string.IsNullOrEmpty(sanitized) ? null : sanitized;
        entry.LastUpdatedLocal = nowLocal;
        entry.LastSyncedLocal = nowLocal;
        entry.LastSyncAttemptElapsedMs = nowElapsedMs;
        return true;
      }
    }

    public bool ReportOutOfSync(
        string? rawPath,
        Func<bool> isWriteAllowed,
        string? message,
        string? observedServerHash,
        bool observedServerChanged,
        DateTime nowLocal,
        long? startScrubToken = null)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      if (string.IsNullOrEmpty(hashedKey))
        return false;

      string sanitized = SyncStatusEvaluator.SanitizeStatusMessage(message);
      lock (_syncLock)
      {
        bool allowed = isWriteAllowed();
        bool existed = _entries.TryGetValue(hashedKey!, out var entry);
        if (!existed && !allowed)
          return false;

        entry ??= GetOrCreateEntryLocked(hashedKey!);
        bool scrubbedSinceStart = startScrubToken.HasValue && startScrubToken.Value != EffectiveScrubSequenceLocked(entry);
        if (scrubbedSinceStart && entry.SyncStartedAfterLastScrub)
          return false;

        bool wasSyncing = entry.IsSyncing;
        entry.IsSyncing = false;
        if (!allowed || scrubbedSinceStart)
        {
          ClearSensitiveFieldsLocked(entry);
          return wasSyncing;
        }

        entry.ErrorKind = SyncErrorKind.None;
        if (!string.IsNullOrWhiteSpace(observedServerHash))
          entry.ObservedServerHash = observedServerHash.Trim();
        if (observedServerChanged)
          entry.ObservedServerChanged = true;
        entry.LastMessage = string.IsNullOrEmpty(sanitized) ? null : sanitized;
        entry.LastUpdatedLocal = nowLocal;
        return true;
      }
    }

    public bool ClearErrorOnPushRecovered(
        string? rawPath,
        Func<bool> isWriteAllowed,
        string? observedServerHash,
        DateTime nowLocal)
    {
      string? hashedKey = ComputeKeyHash(rawPath);
      if (string.IsNullOrEmpty(hashedKey))
        return false;

      lock (_syncLock)
      {
        if (!isWriteAllowed())
          return false;

        if (!_entries.TryGetValue(hashedKey!, out var entry) || entry.IsSyncing || entry.ErrorKind == SyncErrorKind.None)
          return false;

        entry.ErrorKind = SyncErrorKind.None;
        entry.ObservedServerChanged = false;
        entry.LastMessage = null;
        if (!string.IsNullOrWhiteSpace(observedServerHash))
          entry.ObservedServerHash = observedServerHash.Trim();
        entry.LastUpdatedLocal = nowLocal;
        return true;
      }
    }

    private long EffectiveScrubSequenceLocked(Entry entry)
    {
      return Math.Max(_globalScrubSequence, entry.ScrubSequence);
    }

    private static void ClearSensitiveFieldsLocked(Entry entry)
    {
      entry.LastChangeSummary = null;
      entry.ObservedServerHash = null;
      entry.ObservedServerChanged = false;
      entry.ErrorKind = SyncErrorKind.None;
      entry.LastMessage = null;
      entry.SuppressNextResumeAutoSync = false;
    }

    private Entry GetOrCreateEntryLocked(string hashedKey)
    {
      if (!_entries.TryGetValue(hashedKey, out var entry))
      {
        entry = new Entry { ScrubSequence = _globalScrubSequence };
        _entries[hashedKey] = entry;
      }
      return entry;
    }
  }
}
