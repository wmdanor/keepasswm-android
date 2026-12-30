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

namespace keepass2android.modern.Core
{
  public enum AutoSyncTriggerReason
  {
    Resume = 0,
    NetworkRestored = 1,
    QuickUnlock = 2
  }

  public enum AutoSyncAction
  {
    None = 0,
    RetryFailedSave = 1,
    StartBackgroundSync = 2
  }

  public sealed class AutoSyncTriggerInput
  {
    public AutoSyncTriggerReason Reason { get; init; }
    public bool IsDatabaseUnlocked { get; init; }
    public bool IsEditingOrDialogOpen { get; init; }
    public bool IsSaving { get; init; }
    public bool HasFailedSave { get; init; }
    public bool IsSyncing { get; init; }
    public bool IsCachedRemoteStorage { get; init; }
    public bool IsOfflineMode { get; init; }
    public bool SyncInBackgroundEnabled { get; init; } = true;
    public bool WifiOnlyEnabled { get; init; }
    public bool IsAllowedNetwork { get; init; } = true;
    public bool HasNetworkConnectivity { get; init; } = true;
    public bool HasLocalChanges { get; init; }
    public bool HasUnmergedCopies { get; init; }
    public bool HasPendingSync { get; init; }
    public bool HasDeferredOfflineSync { get; init; }
    public bool LastSyncFailedDueToNetwork { get; init; }
    public SyncErrorKind LastErrorKind { get; init; } = SyncErrorKind.None;
    public bool SyncAfterQuickUnlockEnabled { get; init; } = true;
    public long? LastSyncAttemptElapsedMs { get; init; }
    public long NowElapsedMs { get; init; }
    public long ResumeCooldownMs { get; init; } = AutoSyncTriggerPolicy.DefaultResumeCooldownMs;
    public long NetworkRestoreDebounceMs { get; init; } = AutoSyncTriggerPolicy.DefaultNetworkRestoreDebounceMs;
  }

  public sealed class AutoSyncTriggerDecision
  {
    public AutoSyncAction Action { get; init; }
    public bool ShouldDeferUntilNetworkReturns { get; init; }
  }

  /// <summary>
  /// Pure, deterministic trigger policy for automatic unlock, resume, and network-return syncs.
  /// Enforces lock-state isolation, immediate recovery of pending local edits (bypassing cooldown),
  /// debounced remote pulls on resume, Wi-Fi-only / offline-mode / background-sync respect,
  /// user-action error suppression (SignInRefused / ServerFileMissing), and non-interruption of dialogs.
  /// </summary>
  public static class AutoSyncTriggerPolicy
  {
    public const long DefaultResumeCooldownMs = 15_000;
    public const long DefaultNetworkRestoreDebounceMs = 3_000;

    public static AutoSyncTriggerDecision Evaluate(AutoSyncTriggerInput input)
    {
      if (input == null)
        throw new ArgumentNullException(nameof(input));

      // Hard safety guards: never sync while locked, editing/in dialog, or racing active work.
      if (!input.IsDatabaseUnlocked || input.IsEditingOrDialogOpen || input.IsSaving || input.IsSyncing)
      {
        return new AutoSyncTriggerDecision { Action = AutoSyncAction.None };
      }

      // Recover a failed local cache save immediately (even offline, local cache recovery can proceed).
      if (input.HasFailedSave)
      {
        return new AutoSyncTriggerDecision { Action = AutoSyncAction.RetryFailedSave };
      }

      bool hasPendingLocalWork = input.HasLocalChanges || input.HasUnmergedCopies || input.HasPendingSync;

      // Local-only non-cached databases do not have a remote server to pull on resume unless explicitly pending.
      if (!input.IsCachedRemoteStorage && !input.HasPendingSync)
      {
        return new AutoSyncTriggerDecision { Action = AutoSyncAction.None };
      }

      // Respect explicit offline mode completely.
      if (input.IsOfflineMode)
      {
        return new AutoSyncTriggerDecision { Action = AutoSyncAction.None };
      }

      // Respect explicit user opt-out of background sync on Resume and NetworkRestored
      // (QuickUnlock has its own dedicated SyncAfterQuickUnlock preference).
      if (!input.SyncInBackgroundEnabled && input.Reason != AutoSyncTriggerReason.QuickUnlock)
      {
        return new AutoSyncTriggerDecision { Action = AutoSyncAction.None };
      }

      // Do not loop automatic background retries after auth refusals (risking fail2ban/lockouts)
      // or missing remote files (repeating restore prompts); wait for manual Sync or user fix.
      bool lastErrorRequiresUserAction = input.LastErrorKind == SyncErrorKind.SignInRefused
          || input.LastErrorKind == SyncErrorKind.ServerFileMissing;
      if (lastErrorRequiresUserAction && input.Reason != AutoSyncTriggerReason.QuickUnlock)
      {
        return new AutoSyncTriggerDecision { Action = AutoSyncAction.None };
      }

      // If connectivity or Wi-Fi policy currently blocks sync, defer cleanly so network return picks it up.
      if (!input.HasNetworkConnectivity || (input.WifiOnlyEnabled && !input.IsAllowedNetwork))
      {
        bool wantsSync = hasPendingLocalWork
            || input.Reason == AutoSyncTriggerReason.Resume
            || input.Reason == AutoSyncTriggerReason.QuickUnlock;
        return new AutoSyncTriggerDecision
        {
          Action = AutoSyncAction.None,
          ShouldDeferUntilNetworkReturns = wantsSync
        };
      }

      if (input.Reason == AutoSyncTriggerReason.QuickUnlock)
      {
        if (input.SyncAfterQuickUnlockEnabled || hasPendingLocalWork)
        {
          return new AutoSyncTriggerDecision { Action = AutoSyncAction.StartBackgroundSync };
        }
        return new AutoSyncTriggerDecision { Action = AutoSyncAction.None };
      }

      bool lastSyncFailedDueToNetwork = input.LastSyncFailedDueToNetwork
          || input.LastErrorKind == SyncErrorKind.ServerUnreachable;

      if (input.Reason == AutoSyncTriggerReason.NetworkRestored)
      {
        bool needsRecovery = hasPendingLocalWork
            || input.HasDeferredOfflineSync
            || lastSyncFailedDueToNetwork;
        if (!needsRecovery)
        {
          return new AutoSyncTriggerDecision { Action = AutoSyncAction.None };
        }

        // Anti-flap debounce when Android delivers back-to-back network callbacks while switching interfaces.
        if (input.LastSyncAttemptElapsedMs.HasValue)
        {
          long elapsed = input.NowElapsedMs - input.LastSyncAttemptElapsedMs.Value;
          if (elapsed >= 0 && elapsed < input.NetworkRestoreDebounceMs)
          {
            return new AutoSyncTriggerDecision
            {
              Action = AutoSyncAction.None,
              ShouldDeferUntilNetworkReturns = true
            };
          }
        }

        return new AutoSyncTriggerDecision { Action = AutoSyncAction.StartBackgroundSync };
      }

      // AutoSyncTriggerReason.Resume:
      // Pending local changes (e.g., after edit + lock + unlock) sync immediately with zero cooldown.
      if (hasPendingLocalWork)
      {
        return new AutoSyncTriggerDecision { Action = AutoSyncAction.StartBackgroundSync };
      }

      // Otherwise apply debounced cooldown so quick app switches do not hammer remote storage.
      if (!input.LastSyncAttemptElapsedMs.HasValue)
      {
        return new AutoSyncTriggerDecision { Action = AutoSyncAction.StartBackgroundSync };
      }

      long sinceLastAttempt = input.NowElapsedMs - input.LastSyncAttemptElapsedMs.Value;
      if (sinceLastAttempt < 0 || sinceLastAttempt >= input.ResumeCooldownMs)
      {
        return new AutoSyncTriggerDecision { Action = AutoSyncAction.StartBackgroundSync };
      }

      return new AutoSyncTriggerDecision { Action = AutoSyncAction.None };
    }
  }

  /// <summary>
  /// Tracks active network transitions (offline -> online, or default network handle switch)
  /// so routine RSSI/bandwidth capability callbacks on the same already-online network never
  /// trigger repeated background sync retries against an unreachable server.
  /// </summary>
  public sealed class NetworkTransitionTracker
  {
    private readonly object _lock = new object();
    private bool _isUsable;
    private long? _activeHandle;

    public NetworkTransitionTracker(bool initiallyUsable, long? initialHandle)
    {
      _isUsable = initiallyUsable;
      _activeHandle = initiallyUsable ? initialHandle : null;
    }

    /// <summary>
    /// Records an observed network availability or capability update. Returns <c>true</c> only
    /// when connectivity actually transitioned from unavailable to usable or switched to a
    /// different active network handle (e.g. cellular -> Wi-Fi or VPN connected).
    /// </summary>
    public bool OnNetworkState(long networkHandle, bool hasUsableInternet)
    {
      lock (_lock)
      {
        if (!hasUsableInternet)
        {
          if (_activeHandle == networkHandle)
          {
            _isUsable = false;
          }
          return false;
        }

        bool transitioned = !_isUsable || _activeHandle != networkHandle;
        _isUsable = true;
        _activeHandle = networkHandle;
        return transitioned;
      }
    }

    /// <summary>
    /// Records that a specific network handle was lost. Ignores losses for stale handles when a
    /// newer active handle is already tracked.
    /// </summary>
    public void OnNetworkLost(long networkHandle)
    {
      lock (_lock)
      {
        if (!_activeHandle.HasValue || _activeHandle.Value == networkHandle)
        {
          _isUsable = false;
          _activeHandle = null;
        }
      }
    }

    public void OnNetworkUnavailable()
    {
      lock (_lock)
      {
        _isUsable = false;
        _activeHandle = null;
      }
    }
  }
}
