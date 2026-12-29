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

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using KeePassLib.KeepasswmCore;
using KeePassLib.Serialization;
using keepass2android.Io;
using keepass2android.modern.Core;

namespace keepass2android.modern
{
  /// <summary>
  /// Foreground-only <c>kpwm-sync-v1</c> push subscription controller owned by
  /// <see cref="ModernVaultActivity"/>. Connects strictly while resumed and unlocked,
  /// uses <c>allowInteractivePrompt = false</c> (cleanly rejecting unknown host keys),
  /// triggers <see cref="SyncUtil.StartSynchronizeDatabase"/> on remote SHA-256 changes,
  /// and tears down the underlying SSH session immediately on pause, destroy, or lock.
  /// </summary>
  public sealed class ModernSyncPushController : IDisposable
  {
    private static readonly object ActiveControllersLock = new object();
    private static readonly HashSet<ModernSyncPushController> ActiveControllers = new HashSet<ModernSyncPushController>();

    /// <summary>
    /// Immediately stops every active foreground push controller (invoked synchronously from
    /// <c>App.Kp2a.Lock()</c> on both full lock and QuickLock).
    /// </summary>
    public static void StopAll()
    {
      ModernSyncPushController[] snapshot;
      lock (ActiveControllersLock)
      {
        snapshot = ActiveControllers.ToArray();
      }
      foreach (ModernSyncPushController controller in snapshot)
      {
        try { controller.Stop(); } catch { }
      }
    }

    private readonly object _gate = new object();
    private CancellationTokenSource? _cts;
    private string? _activePath;
    private bool _disposed;
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
    private Keepass2android.Javafilestorage.SshExecSession? _activeSession;
    private Keepass2android.Javafilestorage.SshExecCancelToken? _activeConnectCancel;
#endif

    public ModernSyncPushController()
    {
      lock (ActiveControllersLock)
      {
        ActiveControllers.Add(this);
      }
    }

    public void StartIfEligible(
        LifecycleAwareActivity activity,
        Database? db,
        Func<bool> isActivityResumed,
        Func<bool> isNetworkAllowed)
    {
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
      if (activity == null || db == null || db.Ioc == null
          || !App.Kp2a.DatabaseIsUnlocked
          || App.Kp2a.QuickLocked
          || App.Kp2a.OfflineMode
          || !isActivityResumed()
          || !isNetworkAllowed()
          || !KpwmSyncUriHelper.TryIsKpwmSyncPath(db.Ioc.Path))
      {
        Stop();
        return;
      }

      string targetPath = db.Ioc.Path;
      CancellationTokenSource newCts;
      lock (_gate)
      {
        if (_disposed)
          return;
        if (_cts != null && !_cts.IsCancellationRequested && string.Equals(_activePath, targetPath, StringComparison.Ordinal))
          return;

        StopLocked();
        newCts = new CancellationTokenSource();
        _cts = newCts;
        _activePath = targetPath;
      }

      IOConnectionInfo iocSnapshot = db.Ioc.CloneDeep();
      _ = Task.Run(() => RunPushLoopAsync(activity, db, iocSnapshot, isActivityResumed, isNetworkAllowed, newCts));
#else
      Stop();
#endif
    }

    public void Stop()
    {
      lock (_gate)
      {
        StopLocked();
      }
    }

    public void Dispose()
    {
      lock (_gate)
      {
        _disposed = true;
        StopLocked();
      }
      lock (ActiveControllersLock)
      {
        ActiveControllers.Remove(this);
      }
    }

    private void StopLocked()
    {
      _activePath = null;
      CancellationTokenSource? cts = _cts;
      _cts = null;
      if (cts != null)
      {
        try { cts.Cancel(); } catch { }
      }
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
      Keepass2android.Javafilestorage.SshExecCancelToken? connectCancel = _activeConnectCancel;
      _activeConnectCancel = null;
      if (connectCancel != null)
      {
        try { connectCancel.Cancel(); } catch { }
      }
      Keepass2android.Javafilestorage.SshExecSession? session = _activeSession;
      _activeSession = null;
      if (session != null)
      {
        try { session.Close(); } catch { }
      }
#endif
    }

#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
    private async Task RunPushLoopAsync(
        LifecycleAwareActivity activity,
        Database db,
        IOConnectionInfo ioc,
        Func<bool> isActivityResumed,
        Func<bool> isNetworkAllowed,
        CancellationTokenSource loopCts)
    {
      CancellationToken ct = loopCts.Token;
      int backoffAttempt = 0;

      try
      {
        if (!KpwmSyncUriHelper.TryExtractVaultName(ioc.Path, out string vaultName, out _))
          return;

        while (!ct.IsCancellationRequested)
        {
          if (!IsStillEligible(db, ioc, isActivityResumed, isNetworkAllowed))
            break;

          SftpFileStorage? sftpStorage = App.Kp2a.FileStorages.OfType<SftpFileStorage>().FirstOrDefault();
          if (sftpStorage == null)
            break;

          Keepass2android.Javafilestorage.SshExecCancelToken? connectCancel = null;
          Keepass2android.Javafilestorage.SshExecSession? session = null;
          try
          {
            connectCancel = new Keepass2android.Javafilestorage.SshExecCancelToken();
            if (!TrySetActiveConnectCancelIfCurrent(loopCts, connectCancel))
              break;

            session = sftpStorage.OpenSyncExecSession(ioc, allowInteractivePrompt: false, connectCancel);
            ClearActiveConnectCancelIfMatches(connectCancel);
            SetActiveSessionIfCurrent(loopCts, session);

            if (ct.IsCancellationRequested || !IsStillEligible(db, ioc, isActivityResumed, isNetworkAllowed))
            {
              session.Close();
              break;
            }

            using var client = new KpwmSyncClient(
                session.InputStream!,
                session.OutputStream!,
                onAbortClose: () => session.Close(),
                leaveOpen: true);

            await client.SubscribeAsync(
                vaultName,
                onInitialStat: stat =>
                {
                  backoffAttempt = 0;
                  HandleRemoteStat(activity, db, ioc, stat, isInitialStat: true, isActivityResumed, isNetworkAllowed);
                  return Task.CompletedTask;
                },
                onChanged: stat =>
                {
                  backoffAttempt = 0;
                  HandleRemoteStat(activity, db, ioc, stat, isInitialStat: false, isActivityResumed, isNetworkAllowed);
                  return Task.CompletedTask;
                },
                onHeartbeat: () =>
                {
                  backoffAttempt = 0;
                  return Task.CompletedTask;
                },
                heartbeatTimeout: KpwmSyncClient.DefaultHeartbeatTimeout,
                ct: ct).ConfigureAwait(false);
          }
          catch (OperationCanceledException) when (ct.IsCancellationRequested)
          {
            break;
          }
          catch (Exception ex)
          {
            if (ct.IsCancellationRequested || !IsStillEligible(db, ioc, isActivityResumed, isNetworkAllowed))
              break;

            Kp2aLog.Log($"kpwm-sync-v1 push stream stopped: {ex.GetType().Name}");

            if (SyncPushBackoffPolicy.IsTerminalPushError(ex))
            {
              ModernSyncStatusTracker.ReportError(
                  ioc,
                  SyncStatusEvaluator.SanitizeStatusMessage(ex.Message),
                  ex);
              break;
            }

            if (backoffAttempt >= 2)
            {
              ModernSyncStatusTracker.ReportError(
                  ioc,
                  SyncStatusEvaluator.SanitizeStatusMessage(ex.Message),
                  ex);
            }

            int delayMs = SyncPushBackoffPolicy.ComputeSecureJitteredDelayMs(backoffAttempt);
            backoffAttempt++;
            try
            {
              await Task.Delay(delayMs, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
              break;
            }
          }
          finally
          {
            ClearActiveConnectCancelIfMatches(connectCancel);
            if (connectCancel != null)
            {
              try { connectCancel.Cancel(); } catch { }
              try { connectCancel.Dispose(); } catch { }
            }
            ClearActiveSessionIfMatches(session);
            if (session != null)
            {
              try { session.Close(); } catch { }
              try { session.Dispose(); } catch { }
            }
          }
        }
      }
      catch (Exception ex)
      {
        Kp2aLog.Log($"kpwm-sync-v1 push loop exited: {ex.GetType().Name}");
      }
      finally
      {
        ClearLoopIfCurrent(loopCts);
      }
    }

    private void HandleRemoteStat(
        LifecycleAwareActivity activity,
        Database db,
        IOConnectionInfo ioc,
        SyncVaultStat stat,
        bool isInitialStat,
        Func<bool> isActivityResumed,
        Func<bool> isNetworkAllowed)
    {
      if (!IsStillEligible(db, ioc, isActivityResumed, isNetworkAllowed))
        return;

      string? baseVersionHash = TryGetCachedBaseVersionHash(ioc);
      bool isSyncing = ModernSyncStatusTracker.IsSyncing(db);
      bool shouldTrigger = SyncPushBackoffPolicy.ShouldTriggerSyncOnRemoteStat(
          stat.Exists,
          stat.Sha256HexUpper,
          baseVersionHash,
          isSyncing);

      if (!stat.Exists)
      {
        if (!isInitialStat && shouldTrigger)
        {
          TriggerForegroundSync(activity, db, ioc, isActivityResumed, isNetworkAllowed);
        }
        return;
      }

      if (shouldTrigger)
      {
        ModernSyncStatusTracker.ReportOutOfSync(
            ioc,
            message: null,
            observedServerHash: stat.Sha256HexUpper,
            observedServerChanged: true);
        TriggerForegroundSync(activity, db, ioc, isActivityResumed, isNetworkAllowed);
      }
    }

    private static void TriggerForegroundSync(
        LifecycleAwareActivity activity,
        Database db,
        IOConnectionInfo ioc,
        Func<bool> isActivityResumed,
        Func<bool> isNetworkAllowed)
    {
      App.Kp2a.UiThreadHandler.Post(() =>
      {
        try
        {
          if (!IsStillEligible(db, ioc, isActivityResumed, isNetworkAllowed))
            return;
          if (activity.IsFinishing || activity.IsDestroyed)
            return;
          if (ModernSyncStatusTracker.IsSyncing(db))
            return;

          new SyncUtil(activity).StartSynchronizeDatabase(db, forceSynchronization: false);
        }
        catch (Exception ex)
        {
          Kp2aLog.LogUnexpectedError(ex);
        }
      });
    }

    private static string? TryGetCachedBaseVersionHash(IOConnectionInfo ioc)
    {
      try
      {
        if (App.Kp2a.GetFileStorage(ioc) is CachingFileStorage cfs
            && cfs.TryGetVersionHashes(ioc, out _, out string baseHash))
        {
          return baseHash;
        }
      }
      catch
      {
      }
      return null;
    }

    private static bool IsStillEligible(
        Database db,
        IOConnectionInfo ioc,
        Func<bool> isActivityResumed,
        Func<bool> isNetworkAllowed)
    {
      return App.Kp2a.DatabaseIsUnlocked
          && !App.Kp2a.QuickLocked
          && !App.Kp2a.OfflineMode
          && App.Kp2a.CurrentDb != null
          && App.Kp2a.CurrentDb.Ioc != null
          && App.Kp2a.CurrentDb.Ioc.IsSameFileAs(ioc)
          && isActivityResumed()
          && isNetworkAllowed();
    }

    private bool TrySetActiveConnectCancelIfCurrent(
        CancellationTokenSource loopCts,
        Keepass2android.Javafilestorage.SshExecCancelToken connectCancel)
    {
      lock (_gate)
      {
        if (_disposed || !ReferenceEquals(_cts, loopCts) || loopCts.IsCancellationRequested)
          return false;

        _activeConnectCancel = connectCancel;
        return true;
      }
    }

    private void ClearActiveConnectCancelIfMatches(Keepass2android.Javafilestorage.SshExecCancelToken? connectCancel)
    {
      if (connectCancel == null)
        return;

      lock (_gate)
      {
        if (ReferenceEquals(_activeConnectCancel, connectCancel))
          _activeConnectCancel = null;
      }
    }

    private void SetActiveSessionIfCurrent(
        CancellationTokenSource loopCts,
        Keepass2android.Javafilestorage.SshExecSession session)
    {
      bool shouldCloseImmediately = false;
      lock (_gate)
      {
        if (_disposed || !ReferenceEquals(_cts, loopCts) || loopCts.IsCancellationRequested)
        {
          shouldCloseImmediately = true;
        }
        else
        {
          _activeSession = session;
        }
      }

      if (shouldCloseImmediately)
      {
        try { session.Close(); } catch { }
      }
    }

    private void ClearActiveSessionIfMatches(Keepass2android.Javafilestorage.SshExecSession? session)
    {
      if (session == null)
        return;

      lock (_gate)
      {
        if (ReferenceEquals(_activeSession, session))
          _activeSession = null;
      }
    }

    private void ClearLoopIfCurrent(CancellationTokenSource loopCts)
    {
      lock (_gate)
      {
        if (ReferenceEquals(_cts, loopCts))
        {
          _cts = null;
          _activePath = null;
        }
      }
      try { loopCts.Dispose(); } catch { }
    }
#endif
  }
}
