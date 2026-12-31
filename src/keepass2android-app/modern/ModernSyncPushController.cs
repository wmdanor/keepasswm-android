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
    private sealed class PushAttemptHandle
    {
      private readonly object _lock = new object();
      private Keepass2android.Javafilestorage.SshExecCancelToken? _connectCancel;
      private Keepass2android.Javafilestorage.SshExecSession? _session;
      private bool _aborted;
      private bool _disposed;

      public PushAttemptHandle(Keepass2android.Javafilestorage.SshExecCancelToken connectCancel)
      {
        _connectCancel = connectCancel;
      }

      public bool TryAttachSession(Keepass2android.Javafilestorage.SshExecSession session)
      {
        bool closeNow = false;
        lock (_lock)
        {
          if (_aborted || _disposed)
          {
            closeNow = true;
          }
          else
          {
            _session = session;
          }
        }
        if (closeNow)
        {
          try { session.Close(); } catch { }
          try { session.Dispose(); } catch { }
          return false;
        }
        return true;
      }

      /// <summary>
      /// Safely cancels an in-flight connect and/or closes the live session off the UI thread.
      /// Synchronized against <see cref="CloseAndDispose"/> so JNI objects are never disposed
      /// while teardown is invoking Java methods on them.
      /// </summary>
      public void AbortOffThread()
      {
        lock (_lock)
        {
          _aborted = true;
          if (_disposed)
            return;

          if (_connectCancel != null)
          {
            try { _connectCancel.Cancel(); } catch { }
          }
          if (_session != null)
          {
            try { _session.Close(); } catch { }
          }
        }
      }

      /// <summary>
      /// Invoked strictly from <see cref="RunPushLoopAsync"/>'s background finally block once the
      /// attempt finishes, closing and releasing JNI handles safely.
      /// </summary>
      public void CloseAndDispose()
      {
        lock (_lock)
        {
          _aborted = true;
          if (_disposed)
            return;
          _disposed = true;

          Keepass2android.Javafilestorage.SshExecCancelToken? cancel = _connectCancel;
          Keepass2android.Javafilestorage.SshExecSession? session = _session;
          _connectCancel = null;
          _session = null;

          if (cancel != null)
          {
            try { cancel.Cancel(); } catch { }
            try { cancel.Dispose(); } catch { }
          }
          if (session != null)
          {
            try { session.Close(); } catch { }
            try { session.Dispose(); } catch { }
          }
        }
      }
    }

    private PushAttemptHandle? _activeHandle;

    private sealed class ActivePushContext
    {
      public ActivePushContext(
          LifecycleAwareActivity activity,
          IOConnectionInfo ioc,
          Func<bool> isActivityResumed,
          Func<bool> isNetworkAllowed)
      {
        Activity = activity;
        Ioc = ioc;
        IsActivityResumed = isActivityResumed;
        IsNetworkAllowed = isNetworkAllowed;
      }

      public LifecycleAwareActivity Activity { get; }
      public IOConnectionInfo Ioc { get; }
      public Func<bool> IsActivityResumed { get; }
      public Func<bool> IsNetworkAllowed { get; }
    }

    private readonly DeferredPushStatTracker _deferredStat = new DeferredPushStatTracker();
    private ActivePushContext? _activeContext;
#endif

    public ModernSyncPushController()
    {
      lock (ActiveControllersLock)
      {
        ActiveControllers.Add(this);
      }
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
      ModernSyncStatusTracker.StatusChanged += OnSyncStatusChanged;
#endif
    }

    /// <summary>
    /// Clears any deferred remote change notification remembered during an in-flight sync
    /// (for example when the user explicitly taps Cancel).
    /// </summary>
    public void ClearPendingDeferredPush()
    {
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
      _deferredStat.Clear();
#endif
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
      IOConnectionInfo iocSnapshot = db.Ioc.CloneDeep();
      CancellationTokenSource? prevCts = null;
      PushAttemptHandle? prevHandle = null;
      CancellationTokenSource newCts;
      lock (_gate)
      {
        if (_disposed)
          return;
        if (_cts != null && !_cts.IsCancellationRequested && string.Equals(_activePath, targetPath, StringComparison.Ordinal))
        {
          _activeContext = new ActivePushContext(activity, iocSnapshot, isActivityResumed, isNetworkAllowed);
          return;
        }

        DetachLocked(out prevCts, out prevHandle);
        newCts = new CancellationTokenSource();
        _cts = newCts;
        _activePath = targetPath;
        _activeContext = new ActivePushContext(activity, iocSnapshot, isActivityResumed, isNetworkAllowed);
      }

      DispatchTeardownOffUiThread(prevCts, prevHandle);

      _ = Task.Run(() => RunPushLoopAsync(activity, iocSnapshot, isActivityResumed, isNetworkAllowed, newCts));
#else
      Stop();
#endif
    }

    public void Stop()
    {
      CancellationTokenSource? cts;
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
      PushAttemptHandle? handle;
      lock (_gate)
      {
        DetachLocked(out cts, out handle);
      }
      DispatchTeardownOffUiThread(cts, handle);
#else
      lock (_gate)
      {
        DetachLocked(out cts);
      }
      DispatchTeardownOffUiThread(cts);
#endif
    }

    public void Dispose()
    {
      CancellationTokenSource? cts;
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
      ModernSyncStatusTracker.StatusChanged -= OnSyncStatusChanged;
      PushAttemptHandle? handle;
      lock (_gate)
      {
        _disposed = true;
        DetachLocked(out cts, out handle);
      }
      DispatchTeardownOffUiThread(cts, handle);
#else
      lock (_gate)
      {
        _disposed = true;
        DetachLocked(out cts);
      }
      DispatchTeardownOffUiThread(cts);
#endif
      lock (ActiveControllersLock)
      {
        ActiveControllers.Remove(this);
      }
    }

#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
    private void DetachLocked(out CancellationTokenSource? cts, out PushAttemptHandle? handle)
    {
      _activePath = null;
      _activeContext = null;
      _deferredStat.Clear();
      cts = _cts;
      _cts = null;
      handle = _activeHandle;
      _activeHandle = null;
    }

    private static void DispatchTeardownOffUiThread(CancellationTokenSource? cts, PushAttemptHandle? handle)
    {
      if (cts == null && handle == null)
        return;

      // Always run socket/JSch close and CancellationToken callbacks off the Android UI thread
      // so App.Kp2a.Lock() / OnPause() / OnDestroy() never trigger main-thread network I/O or ANR.
      ThreadPool.QueueUserWorkItem(_ =>
      {
        if (handle != null)
        {
          try { handle.AbortOffThread(); } catch { }
        }
        if (cts != null)
        {
          try { cts.Cancel(); } catch { }
        }
      });
    }
#else
    private void DetachLocked(out CancellationTokenSource? cts)
    {
      _activePath = null;
      cts = _cts;
      _cts = null;
    }

    private static void DispatchTeardownOffUiThread(CancellationTokenSource? cts)
    {
      if (cts == null)
        return;

      ThreadPool.QueueUserWorkItem(_ =>
      {
        try { cts.Cancel(); } catch { }
      });
    }
#endif

#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
    private async Task RunPushLoopAsync(
        LifecycleAwareActivity activity,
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
          if (!TryGetEligibleLiveDb(ioc, isActivityResumed, isNetworkAllowed, out _))
            break;

          SftpFileStorage? sftpStorage = App.Kp2a.FileStorages.OfType<SftpFileStorage>().FirstOrDefault();
          if (sftpStorage == null)
            break;

          PushAttemptHandle? handle = null;
          Keepass2android.Javafilestorage.SshExecSession? session = null;
          try
          {
            var connectCancel = new Keepass2android.Javafilestorage.SshExecCancelToken();
            handle = new PushAttemptHandle(connectCancel);
            if (!TrySetActiveHandleIfCurrent(loopCts, handle))
              break;

            session = sftpStorage.OpenSyncExecSession(ioc, allowInteractivePrompt: false, connectCancel);
            if (!handle.TryAttachSession(session))
              break;

            if (ct.IsCancellationRequested || !TryGetEligibleLiveDb(ioc, isActivityResumed, isNetworkAllowed, out _))
            {
              handle.AbortOffThread();
              break;
            }

            using System.IO.Stream? inputStream = session.InputStream;
            using System.IO.Stream? outputStream = session.OutputStream;
            if (inputStream == null || outputStream == null)
              throw new System.IO.IOException("Failed to open SSH exec sync streams.");

            PushAttemptHandle attemptHandle = handle;
            using var client = new KpwmSyncClient(
                inputStream,
                outputStream,
                onAbortClose: () => attemptHandle.AbortOffThread(),
                leaveOpen: true);

            await client.SubscribeAsync(
                vaultName,
                onInitialStat: stat =>
                {
                  backoffAttempt = 0;
                  HandleRemoteStat(activity, ioc, stat, isInitialStat: true, isActivityResumed, isNetworkAllowed);
                  return Task.CompletedTask;
                },
                onChanged: stat =>
                {
                  backoffAttempt = 0;
                  HandleRemoteStat(activity, ioc, stat, isInitialStat: false, isActivityResumed, isNetworkAllowed);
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
            if (ct.IsCancellationRequested || !TryGetEligibleLiveDb(ioc, isActivityResumed, isNetworkAllowed, out _))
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
            ClearActiveHandleIfMatches(handle);
            if (handle != null)
            {
              handle.CloseAndDispose();
            }
            else if (session != null)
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
        IOConnectionInfo ioc,
        SyncVaultStat stat,
        bool isInitialStat,
        Func<bool> isActivityResumed,
        Func<bool> isNetworkAllowed)
    {
      if (!TryGetEligibleLiveDb(ioc, isActivityResumed, isNetworkAllowed, out Database? liveDb) || liveDb == null)
        return;

      if (ModernSyncStatusTracker.IsSyncing(liveDb))
      {
        _deferredStat.RecordIgnoredWhileSyncing(stat.Exists, stat.Sha256HexUpper, isInitialStat);
        // Re-check after recording so a sync finishing in the narrow window before recording
        // cannot strand the deferred event.
        if (TryGetEligibleLiveDb(ioc, isActivityResumed, isNetworkAllowed, out Database? postRecordDb)
            && postRecordDb != null
            && !ModernSyncStatusTracker.IsSyncing(postRecordDb))
        {
          TryDrainDeferredStat();
        }
        return;
      }

      string? baseVersionHash = TryGetCachedBaseVersionHash(ioc);
      bool shouldTrigger = SyncPushBackoffPolicy.ShouldTriggerSyncOnRemoteStat(
          stat.Exists,
          stat.Sha256HexUpper,
          baseVersionHash,
          isSyncing: false);

      if (!stat.Exists)
      {
        if (!isInitialStat && shouldTrigger)
        {
          _deferredStat.Clear();
          TriggerForegroundSync(
              activity,
              ioc,
              isActivityResumed,
              isNetworkAllowed,
              new PendingRemoteStat(exists: false, sha256Hex: null));
        }
        return;
      }

      if (shouldTrigger)
      {
        _deferredStat.Clear();
        ModernSyncStatusTracker.ReportOutOfSync(
            ioc,
            message: null,
            observedServerHash: stat.Sha256HexUpper,
            observedServerChanged: true);
        TriggerForegroundSync(
            activity,
            ioc,
            isActivityResumed,
            isNetworkAllowed,
            new PendingRemoteStat(exists: true, sha256Hex: stat.Sha256HexUpper));
      }
      else if (isInitialStat)
      {
        ModernSyncStatusTracker.ClearErrorOnPushRecovered(
            ioc,
            stat.Exists ? stat.Sha256HexUpper : null);
      }
    }

    private void OnSyncStatusChanged(object? sender, EventArgs e)
    {
      TryDrainDeferredStat();
    }

    private void TryDrainDeferredStat()
    {
      ActivePushContext? ctx;
      lock (_gate)
      {
        if (_disposed)
          return;
        ctx = _activeContext;
      }

      if (ctx == null)
        return;

      if (!TryGetEligibleLiveDb(ctx.Ioc, ctx.IsActivityResumed, ctx.IsNetworkAllowed, out Database? liveDb) || liveDb == null)
      {
        _deferredStat.Clear();
        return;
      }

      if (ModernSyncStatusTracker.IsSyncing(liveDb))
        return;

      SyncErrorKind lastError = ModernSyncStatusTracker.GetRecordedErrorKind(liveDb);
      if (lastError == SyncErrorKind.SignInRefused || lastError == SyncErrorKind.ServerFileMissing)
      {
        _deferredStat.Clear();
        return;
      }

      string? baseVersionHash = TryGetCachedBaseVersionHash(ctx.Ioc);
      if (!_deferredStat.TryConsumeFollowUp(baseVersionHash, isSyncing: false, out PendingRemoteStat pending))
        return;

      if (pending.Exists)
      {
        ModernSyncStatusTracker.ReportOutOfSync(
            ctx.Ioc,
            message: null,
            observedServerHash: pending.Sha256Hex,
            observedServerChanged: true);
      }

      TriggerForegroundSync(ctx.Activity, ctx.Ioc, ctx.IsActivityResumed, ctx.IsNetworkAllowed, pending);
    }

    private void TriggerForegroundSync(
        LifecycleAwareActivity activity,
        IOConnectionInfo ioc,
        Func<bool> isActivityResumed,
        Func<bool> isNetworkAllowed,
        PendingRemoteStat observedStat)
    {
      App.Kp2a.UiThreadHandler.Post(() =>
      {
        try
        {
          if (activity.IsFinishing || activity.IsDestroyed)
            return;
          if (!TryGetEligibleLiveDb(ioc, isActivityResumed, isNetworkAllowed, out Database? liveDb) || liveDb == null)
            return;
          if (ModernSyncStatusTracker.IsSyncing(liveDb))
          {
            _deferredStat.RecordIgnoredWhileSyncing(observedStat.Exists, observedStat.Sha256Hex, isInitialStat: false);
            if (TryGetEligibleLiveDb(ioc, isActivityResumed, isNetworkAllowed, out Database? postRecordDb)
                && postRecordDb != null
                && !ModernSyncStatusTracker.IsSyncing(postRecordDb))
            {
              TryDrainDeferredStat();
            }
            return;
          }

          new SyncUtil(activity).StartSynchronizeDatabase(liveDb, forceSynchronization: false);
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

    private static bool TryGetEligibleLiveDb(
        IOConnectionInfo ioc,
        Func<bool> isActivityResumed,
        Func<bool> isNetworkAllowed,
        out Database? liveDb)
    {
      liveDb = null;
      if (!App.Kp2a.DatabaseIsUnlocked
          || App.Kp2a.QuickLocked
          || App.Kp2a.OfflineMode
          || !isActivityResumed()
          || !isNetworkAllowed())
      {
        return false;
      }

      Database? current = App.Kp2a.CurrentDb;
      if (current == null
          || current.Ioc == null
          || !current.Ioc.IsSameFileAs(ioc)
          || !App.Kp2a.OpenDatabases.Contains(current))
      {
        return false;
      }

      liveDb = current;
      return true;
    }

    private bool TrySetActiveHandleIfCurrent(
        CancellationTokenSource loopCts,
        PushAttemptHandle handle)
    {
      lock (_gate)
      {
        if (_disposed || !ReferenceEquals(_cts, loopCts) || loopCts.IsCancellationRequested)
          return false;

        _activeHandle = handle;
        return true;
      }
    }

    private void ClearActiveHandleIfMatches(PushAttemptHandle? handle)
    {
      if (handle == null)
        return;

      lock (_gate)
      {
        if (ReferenceEquals(_activeHandle, handle))
          _activeHandle = null;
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
          _activeContext = null;
          _deferredStat.Clear();
        }
      }
      try { loopCts.Dispose(); } catch { }
    }
#endif
  }
}
