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
using Android.OS;
using KeePassLib.Serialization;
using keepass2android.Io;
using keepass2android.modern.Core;

namespace keepass2android.modern
{
  public enum ModernSyncState
  {
    Idle = 0,
    Syncing = 1,
    Synced = 2,
    OutOfSync = 3,
    Error = 4
  }

  public sealed class ModernSyncSnapshot
  {
    public ModernSyncState State { get; init; }
    public DetailedSyncStatus DetailedStatus { get; init; }
    public string DetailedStatusTitle { get; init; } = string.Empty;
    public bool LocalChanged { get; init; }
    public bool ServerChanged { get; init; }
    public SyncErrorKind ErrorKind { get; init; }
    public string? LastMessage { get; init; }
    public DateTime? LastUpdatedLocal { get; init; }
    public DateTime? LastSyncedLocal { get; init; }
    public SyncChangeSummary? LastChangeSummary { get; init; }
    public bool HasLocalChanges { get; init; }
    public bool IsSaving { get; init; }
    public bool SaveFailed { get; init; }
    public bool SaveChangesLost { get; init; }
    public string? LostChangesMessage { get; init; }
  }

  /// <summary>
  /// Thread-safe tracker for vault sync status in Modern UI so sync progress, detailed 4-state
  /// hash-based out-of-sync status, reachability/auth errors, and in-memory last-sync change
  /// summaries are surfaced cleanly without blocking bottom snackbars or leaking secrets on lock.
  /// </summary>
  public static class ModernSyncStatusTracker
  {
    private sealed class Entry
    {
      public bool IsSyncing;
      public string? ObservedServerHash;
      public bool ObservedServerChanged;
      public SyncErrorKind ErrorKind;
      public string? LastMessage;
      public DateTime? LastUpdatedLocal;
      public DateTime? LastSyncedLocal;
      public long? LastSyncAttemptElapsedMs;
      public SyncChangeSummary? LastChangeSummary;
    }

    private static readonly object SyncLock = new object();
    private static readonly Dictionary<string, Entry> Entries = new Dictionary<string, Entry>(StringComparer.Ordinal);

    public static event EventHandler? StatusChanged;

    private static string? GetKey(IOConnectionInfo? ioc) => ioc?.Path;

    public static void NotifySaveStateChanged()
    {
      NotifyChanged();
    }

    /// <summary>
    /// Clears sensitive in-memory sync metadata (entry titles in the last-sync change summary,
    /// sanitized messages, and observed server hashes) on vault lock or database close.
    /// </summary>
    public static void ScrubSensitiveState(IOConnectionInfo? ioc = null)
    {
      string? targetKey = GetKey(ioc);
      lock (SyncLock)
      {
        if (!string.IsNullOrEmpty(targetKey))
        {
          if (Entries.TryGetValue(targetKey!, out var entry))
          {
            entry.LastChangeSummary = null;
            entry.ObservedServerHash = null;
            entry.ObservedServerChanged = false;
            entry.LastMessage = null;
          }
        }
        else
        {
          foreach (var entry in Entries.Values)
          {
            entry.LastChangeSummary = null;
            entry.ObservedServerHash = null;
            entry.ObservedServerChanged = false;
            entry.LastMessage = null;
          }
        }
      }
    }

    public static long? GetLastSyncAttemptElapsedMs(Database? db)
    {
      string? key = GetKey(db?.Ioc);
      if (string.IsNullOrEmpty(key))
        return null;

      lock (SyncLock)
      {
        return Entries.TryGetValue(key!, out var entry) ? entry.LastSyncAttemptElapsedMs : null;
      }
    }

    public static void ReportSyncStarted(Database? db)
    {
      if (db == null)
        return;

      string? key = GetKey(db.Ioc);
      if (string.IsNullOrEmpty(key))
        return;

      long nowElapsed = SystemClock.ElapsedRealtime();
      lock (SyncLock)
      {
        Entry entry = GetOrCreateEntryLocked(key!);
        entry.IsSyncing = true;
        entry.LastSyncAttemptElapsedMs = nowElapsed;
      }

      NotifyChanged();
    }

    public static void ReportSyncFinished(
        Database? db,
        bool success,
        string? message,
        Exception? exception = null,
        string? observedRemoteHash = null,
        bool remoteFileMissing = false,
        SyncChangeSummary? changeSummary = null)
    {
      if (db == null)
        return;

      string? key = GetKey(db.Ioc);
      if (string.IsNullOrEmpty(key))
        return;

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

      DateTime nowLocal = DateTime.Now;
      long nowElapsed = SystemClock.ElapsedRealtime();

      lock (SyncLock)
      {
        Entry entry = GetOrCreateEntryLocked(key!);
        entry.IsSyncing = false;
        entry.LastUpdatedLocal = nowLocal;
        entry.LastSyncAttemptElapsedMs = nowElapsed;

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
      }

      NotifyChanged();
    }

    public static void ReportSyncCanceled(Database? db)
    {
      if (db == null)
        return;

      string? key = GetKey(db.Ioc);
      if (string.IsNullOrEmpty(key))
        return;

      lock (SyncLock)
      {
        Entry entry = GetOrCreateEntryLocked(key!);
        entry.IsSyncing = false;
        entry.LastUpdatedLocal = DateTime.Now;
      }

      NotifyChanged();
    }

    public static void ReportPending(Database? db, string? message)
    {
      if (db == null)
        return;

      string? key = GetKey(db.Ioc);
      if (string.IsNullOrEmpty(key))
        return;

      string sanitized = SyncStatusEvaluator.SanitizeStatusMessage(message);
      lock (SyncLock)
      {
        Entry entry = GetOrCreateEntryLocked(key!);
        entry.IsSyncing = false;
        if (!string.IsNullOrEmpty(sanitized))
          entry.LastMessage = sanitized;
        entry.LastUpdatedLocal = DateTime.Now;
      }

      NotifyChanged();
    }

    public static void ReportError(IOConnectionInfo? ioc, string? message, Exception? exception = null)
    {
      string? key = GetKey(ioc);
      if (string.IsNullOrEmpty(key))
        return;

      SyncErrorKind errorKind = SyncStatusEvaluator.ClassifyError(exception, message);
      if (errorKind == SyncErrorKind.None)
        errorKind = SyncErrorKind.Other;

      string sanitized = SyncStatusEvaluator.SanitizeStatusMessage(message);
      lock (SyncLock)
      {
        Entry entry = GetOrCreateEntryLocked(key!);
        entry.IsSyncing = false;
        entry.ErrorKind = errorKind;
        entry.LastMessage = string.IsNullOrEmpty(sanitized) ? null : sanitized;
        entry.LastUpdatedLocal = DateTime.Now;
      }

      NotifyChanged();
    }

    public static void ReportSynced(IOConnectionInfo? ioc, string? message, string? syncedBaseHash = null)
    {
      string? key = GetKey(ioc);
      if (string.IsNullOrEmpty(key))
        return;

      string sanitized = SyncStatusEvaluator.SanitizeStatusMessage(message);
      DateTime nowLocal = DateTime.Now;
      long nowElapsed = SystemClock.ElapsedRealtime();
      lock (SyncLock)
      {
        Entry entry = GetOrCreateEntryLocked(key!);
        entry.IsSyncing = false;
        entry.ErrorKind = SyncErrorKind.None;
        entry.ObservedServerChanged = false;
        if (!string.IsNullOrWhiteSpace(syncedBaseHash))
          entry.ObservedServerHash = syncedBaseHash.Trim();
        entry.LastMessage = string.IsNullOrEmpty(sanitized) ? null : sanitized;
        entry.LastUpdatedLocal = nowLocal;
        entry.LastSyncedLocal = nowLocal;
        entry.LastSyncAttemptElapsedMs = nowElapsed;
      }

      NotifyChanged();
    }

    public static void ReportOutOfSync(
        IOConnectionInfo? ioc,
        string? message,
        string? observedServerHash = null,
        bool observedServerChanged = false)
    {
      string? key = GetKey(ioc);
      if (string.IsNullOrEmpty(key))
        return;

      string sanitized = SyncStatusEvaluator.SanitizeStatusMessage(message);
      lock (SyncLock)
      {
        Entry entry = GetOrCreateEntryLocked(key!);
        entry.IsSyncing = false;
        entry.ErrorKind = SyncErrorKind.None;
        if (!string.IsNullOrWhiteSpace(observedServerHash))
          entry.ObservedServerHash = observedServerHash.Trim();
        if (observedServerChanged)
          entry.ObservedServerChanged = true;
        entry.LastMessage = string.IsNullOrEmpty(sanitized) ? null : sanitized;
        entry.LastUpdatedLocal = DateTime.Now;
      }

      NotifyChanged();
    }

    public static bool IsSyncing(Database? db)
    {
      if (db == null)
        return false;
      if (App.Kp2a.SaveCoordinator.HasPendingSave(db.Ioc))
        return true;
      if (db.SynchronizationRunning)
        return true;

      string? key = GetKey(db.Ioc);
      if (string.IsNullOrEmpty(key))
        return false;

      lock (SyncLock)
      {
        return Entries.TryGetValue(key!, out var entry) && entry.IsSyncing;
      }
    }

    public static ModernSyncSnapshot GetEffectiveSnapshot(Database? db)
    {
      if (db == null)
      {
        return new ModernSyncSnapshot
        {
          State = ModernSyncState.Idle,
          DetailedStatus = DetailedSyncStatus.NeverSynced,
          DetailedStatusTitle = SyncStatusEvaluator.StatusTitle(DetailedSyncStatus.NeverSynced)
        };
      }

      var saveStatus = App.Kp2a.SaveCoordinator.GetStatus(db.Ioc);

      string? localHash = null;
      string? baseHash = null;
      bool hasLocalChanges = false;
      bool hasUnmergedCopies = false;
      bool isCachedStorage = false;
      try
      {
        if (db.Ioc != null && App.Kp2a.GetFileStorage(db.Ioc) is CachingFileStorage cachingStorage)
        {
          isCachedStorage = true;
          if (cachingStorage.TryGetVersionHashes(db.Ioc, out string? lh, out string? bh))
          {
            localHash = lh;
            baseHash = bh;
          }
          hasLocalChanges = cachingStorage.HasLocalChanges(db.Ioc);
          hasUnmergedCopies = cachingStorage.HasUnmergedCopies(db.Ioc);
        }
      }
      catch
      {
      }

      Entry? recorded = null;
      string? key = GetKey(db.Ioc);
      if (!string.IsNullOrEmpty(key))
      {
        lock (SyncLock)
        {
          if (Entries.TryGetValue(key!, out var existing))
          {
            recorded = new Entry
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
      }

      bool isActivelySyncing = db.SynchronizationRunning
          || (recorded?.IsSyncing == true && !isCachedStorage);
      DateTime? lastSyncedLocal = recorded?.LastSyncedLocal
          ?? (db.LastSyncTime != DateTime.MaxValue ? db.LastSyncTime : null);
      bool hasSyncBaseline = lastSyncedLocal.HasValue || !string.IsNullOrWhiteSpace(baseHash);

      SyncStatusEvaluation evaluation = SyncStatusEvaluator.Evaluate(new SyncStatusInput
      {
        HasSyncBaseline = hasSyncBaseline,
        BaseVersionHash = baseHash,
        LocalVersionHash = localHash,
        ObservedServerHash = recorded?.ObservedServerHash,
        HasLocalChanges = hasLocalChanges,
        HasPendingOrFailedUpload = db.SynchronizationPending,
        HasUnmergedCopies = hasUnmergedCopies,
        ObservedServerChanged = recorded?.ObservedServerChanged == true,
        CanCheckServer = true,
        IsSyncing = isActivelySyncing,
        IsSaving = saveStatus.IsSaving,
        SaveFailed = saveStatus.HasFailedSave,
        SaveChangesLost = saveStatus.ChangesLost,
        ErrorKind = recorded?.ErrorKind ?? SyncErrorKind.None
      });

      ModernSyncState indicatorState = MapIndicatorState(evaluation.Status);
      string? effectiveMessage = saveStatus.HasFailedSave
          ? SyncStatusEvaluator.SanitizeStatusMessage(saveStatus.ErrorMessage)
          : (saveStatus.ChangesLost
              ? SyncStatusEvaluator.SanitizeStatusMessage(saveStatus.LostChangesError)
              : recorded?.LastMessage);
      if (string.IsNullOrWhiteSpace(effectiveMessage))
        effectiveMessage = null;

      string? lostChangesMsg = string.IsNullOrWhiteSpace(saveStatus.LostChangesError)
          ? null
          : SyncStatusEvaluator.SanitizeStatusMessage(saveStatus.LostChangesError);

      return new ModernSyncSnapshot
      {
        State = indicatorState,
        DetailedStatus = evaluation.Status,
        DetailedStatusTitle = evaluation.Title,
        LocalChanged = evaluation.LocalChanged,
        ServerChanged = evaluation.ServerChanged,
        ErrorKind = recorded?.ErrorKind ?? SyncErrorKind.None,
        LastMessage = effectiveMessage,
        LastUpdatedLocal = recorded?.LastUpdatedLocal ?? lastSyncedLocal,
        LastSyncedLocal = lastSyncedLocal,
        LastChangeSummary = recorded?.LastChangeSummary,
        HasLocalChanges = evaluation.LocalChanged,
        IsSaving = saveStatus.IsSaving,
        SaveFailed = saveStatus.HasFailedSave,
        SaveChangesLost = saveStatus.ChangesLost,
        LostChangesMessage = lostChangesMsg
      };
    }

    private static ModernSyncState MapIndicatorState(DetailedSyncStatus status)
    {
      return status switch
      {
        DetailedSyncStatus.Syncing => ModernSyncState.Syncing,
        DetailedSyncStatus.Synced => ModernSyncState.Synced,
        DetailedSyncStatus.LocalChanged
            or DetailedSyncStatus.ServerChanged
            or DetailedSyncStatus.BothChanged => ModernSyncState.OutOfSync,
        DetailedSyncStatus.ServerUnreachable
            or DetailedSyncStatus.ServerFileMissing
            or DetailedSyncStatus.SignInRefused
            or DetailedSyncStatus.SaveFailed
            or DetailedSyncStatus.SaveChangesLost
            or DetailedSyncStatus.Error => ModernSyncState.Error,
        _ => ModernSyncState.Idle
      };
    }

    private static Entry GetOrCreateEntryLocked(string key)
    {
      if (!Entries.TryGetValue(key, out var entry))
      {
        entry = new Entry();
        Entries[key] = entry;
      }
      return entry;
    }

    private static void NotifyChanged()
    {
      var handler = StatusChanged;
      if (handler == null)
        return;

      try
      {
        App.Kp2a.UiThreadHandler.Post(() =>
        {
          try
          {
            StatusChanged?.Invoke(null, EventArgs.Empty);
          }
          catch (Exception ex)
          {
            Kp2aLog.LogUnexpectedError(ex);
          }
        });
      }
      catch (Exception ex)
      {
        Kp2aLog.LogUnexpectedError(ex);
      }
    }
  }
}
