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
using System.Linq;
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
    private static readonly SyncStatusTrackerStore Store = new SyncStatusTrackerStore();

    public static event EventHandler? StatusChanged;

    private static string? GetKey(IOConnectionInfo? ioc) => ioc?.Path;

    private static bool IsDatabaseOpenAndUnlocked(IOConnectionInfo? ioc)
    {
      if (ioc == null || !App.Kp2a.DatabaseIsUnlocked || App.Kp2a.QuickLocked)
        return false;

      return App.Kp2a.OpenDatabases.Any(d => d?.Ioc != null && d.Ioc.IsSameFileAs(ioc));
    }

    private static bool CanRecordStatus(IOConnectionInfo? ioc, bool allowDuringLoad)
    {
      if (ioc == null || App.Kp2a.QuickLocked)
        return false;
      if (allowDuringLoad)
        return true;
      return IsDatabaseOpenAndUnlocked(ioc);
    }

    public static void NotifySaveStateChanged()
    {
      NotifyChanged();
    }

    /// <summary>
    /// Clears sensitive in-memory sync metadata (entry titles in the last-sync change summary,
    /// sanitized messages, and observed server hashes) on vault lock or database close and
    /// advances the scrub generation so raced background callbacks cannot repopulate them.
    /// </summary>
    public static void ScrubSensitiveState(IOConnectionInfo? ioc = null)
    {
      Store.ScrubSensitiveState(GetKey(ioc));
    }

    public static void SuppressNextResumeAutoSync(IOConnectionInfo? ioc)
    {
      Store.SuppressNextResumeAutoSync(GetKey(ioc));
    }

    public static bool ConsumeSuppressNextResumeAutoSync(IOConnectionInfo? ioc)
    {
      return Store.ConsumeSuppressNextResumeAutoSync(GetKey(ioc));
    }

    public static long? GetLastSyncAttemptElapsedMs(Database? db)
    {
      return Store.GetLastSyncAttemptElapsedMs(GetKey(db?.Ioc));
    }

    public static long ReportSyncStarted(Database? db)
    {
      if (db == null)
        return 0;

      string? key = GetKey(db.Ioc);
      if (string.IsNullOrEmpty(key))
        return 0;

      long token = Store.ReportSyncStarted(key, SystemClock.ElapsedRealtime());
      NotifyChanged();
      return token;
    }

    public static void ReportSyncFinished(
        Database? db,
        bool success,
        string? message,
        Exception? exception = null,
        string? observedRemoteHash = null,
        bool remoteFileMissing = false,
        SyncChangeSummary? changeSummary = null,
        long? startScrubToken = null)
    {
      if (db == null)
        return;

      string? key = GetKey(db.Ioc);
      if (string.IsNullOrEmpty(key))
        return;

      bool changed = Store.ReportSyncFinished(
          key,
          isWriteAllowed: () => IsDatabaseOpenAndUnlocked(db.Ioc),
          startScrubToken: startScrubToken,
          success: success,
          message: message,
          exception: exception,
          observedRemoteHash: observedRemoteHash,
          remoteFileMissing: remoteFileMissing,
          changeSummary: changeSummary,
          nowLocal: DateTime.Now,
          nowElapsedMs: SystemClock.ElapsedRealtime());

      if (changed)
        NotifyChanged();
    }

    public static void ReportSyncCanceled(Database? db)
    {
      if (db == null)
        return;

      if (Store.ReportSyncCanceled(GetKey(db.Ioc), DateTime.Now))
        NotifyChanged();
    }

    public static void ReportAllSyncsCanceled()
    {
      if (Store.ReportAllSyncsCanceled(DateTime.Now))
        NotifyChanged();
    }

    public static SyncErrorKind GetRecordedErrorKind(Database? db)
    {
      return Store.GetRecordedErrorKind(GetKey(db?.Ioc));
    }

    public static void ReportPending(Database? db, string? message, long? startScrubToken = null)
    {
      if (db == null)
        return;

      if (Store.ReportPending(GetKey(db.Ioc), () => IsDatabaseOpenAndUnlocked(db.Ioc), message, DateTime.Now, startScrubToken))
        NotifyChanged();
    }

    public static void ReportError(
        IOConnectionInfo? ioc,
        string? message,
        Exception? exception = null,
        bool allowDuringLoad = false,
        long? startScrubToken = null)
    {
      if (Store.ReportError(GetKey(ioc), () => CanRecordStatus(ioc, allowDuringLoad), message, exception, DateTime.Now, startScrubToken))
        NotifyChanged();
    }

    public static void ReportSynced(
        IOConnectionInfo? ioc,
        string? message,
        string? syncedBaseHash = null,
        bool allowDuringLoad = false,
        long? startScrubToken = null)
    {
      if (Store.ReportSynced(
          GetKey(ioc),
          () => CanRecordStatus(ioc, allowDuringLoad),
          message,
          syncedBaseHash,
          DateTime.Now,
          SystemClock.ElapsedRealtime(),
          startScrubToken))
      {
        NotifyChanged();
      }
    }

    public static void ReportOutOfSync(
        IOConnectionInfo? ioc,
        string? message,
        string? observedServerHash = null,
        bool observedServerChanged = false,
        bool allowDuringLoad = false,
        long? startScrubToken = null)
    {
      if (Store.ReportOutOfSync(
          GetKey(ioc),
          () => CanRecordStatus(ioc, allowDuringLoad),
          message,
          observedServerHash,
          observedServerChanged,
          DateTime.Now,
          startScrubToken))
      {
        NotifyChanged();
      }
    }

    public static void ClearErrorOnPushRecovered(IOConnectionInfo? ioc, string? observedServerHash)
    {
      if (Store.ClearErrorOnPushRecovered(
          GetKey(ioc),
          () => IsDatabaseOpenAndUnlocked(ioc),
          observedServerHash,
          DateTime.Now))
      {
        NotifyChanged();
      }
    }

    public static bool IsSyncing(Database? db)
    {
      if (db == null)
        return false;
      if (App.Kp2a.SaveCoordinator.HasPendingSave(db.Ioc))
        return true;
      if (db.SynchronizationRunning)
        return true;

      bool isCachedStorage = false;
      try
      {
        isCachedStorage = db.Ioc != null && App.Kp2a.GetFileStorage(db.Ioc) is CachingFileStorage;
      }
      catch
      {
      }

      return !isCachedStorage && Store.IsSyncing(GetKey(db.Ioc));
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
          if (cachingStorage.TryGetVersionHashes(db.Ioc, out string lh, out string bh))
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

      SyncTrackerRecordSnapshot? recorded = Store.GetRecordSnapshot(GetKey(db.Ioc));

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
