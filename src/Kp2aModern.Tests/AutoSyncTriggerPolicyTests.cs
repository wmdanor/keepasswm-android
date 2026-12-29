using System.Collections.Generic;
using keepass2android;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public sealed class AutoSyncTriggerPolicyTests
  {
    [Fact]
    public void LockedOrDialogOrInFlightOperations_NeverTriggerAutoSync()
    {
      var locked = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = false,
        IsCachedRemoteStorage = true,
        HasLocalChanges = true,
        HasFailedSave = true
      });
      Assert.Equal(AutoSyncAction.None, locked.Action);
      Assert.False(locked.ShouldDeferUntilNetworkReturns);

      var dialogOpen = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsEditingOrDialogOpen = true,
        IsCachedRemoteStorage = true,
        HasLocalChanges = true
      });
      Assert.Equal(AutoSyncAction.None, dialogOpen.Action);

      var saving = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsSaving = true,
        IsCachedRemoteStorage = true,
        HasLocalChanges = true
      });
      Assert.Equal(AutoSyncAction.None, saving.Action);

      var syncing = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsSyncing = true,
        IsCachedRemoteStorage = true,
        HasLocalChanges = true
      });
      Assert.Equal(AutoSyncAction.None, syncing.Action);
    }

    [Fact]
    public void FailedSave_RetriesImmediatelyEvenWhenOfflineOrNonCached()
    {
      var decision = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        HasFailedSave = true,
        IsCachedRemoteStorage = false,
        IsOfflineMode = true,
        HasNetworkConnectivity = false
      });

      Assert.Equal(AutoSyncAction.RetryFailedSave, decision.Action);
      Assert.False(decision.ShouldDeferUntilNetworkReturns);
    }

    [Fact]
    public void Resume_PendingLocalChangesBypassCooldownForEditLockUnlockRecovery()
    {
      // User edited, locked, and unlocked 2 seconds after a previous sync attempt.
      var decision = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        HasLocalChanges = true,
        LastSyncAttemptElapsedMs = 10_000,
        NowElapsedMs = 12_000
      });

      Assert.Equal(AutoSyncAction.StartBackgroundSync, decision.Action);

      // Same for unmerged copies and SynchronizationPending.
      var unmerged = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        HasUnmergedCopies = true,
        LastSyncAttemptElapsedMs = 10_000,
        NowElapsedMs = 11_000
      });
      Assert.Equal(AutoSyncAction.StartBackgroundSync, unmerged.Action);

      var pending = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = false,
        HasPendingSync = true,
        LastSyncAttemptElapsedMs = 10_000,
        NowElapsedMs = 10_500
      });
      Assert.Equal(AutoSyncAction.StartBackgroundSync, pending.Action);
    }

    [Fact]
    public void Resume_WithoutPendingChanges_Respects15SecondCooldown()
    {
      // First resume since unlock (no prior attempt recorded) triggers immediately.
      var first = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        LastSyncAttemptElapsedMs = null,
        NowElapsedMs = 5_000
      });
      Assert.Equal(AutoSyncAction.StartBackgroundSync, first.Action);

      // Quick app switch 5 seconds later skips.
      var tooSoon = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        LastSyncAttemptElapsedMs = 5_000,
        NowElapsedMs = 10_000
      });
      Assert.Equal(AutoSyncAction.None, tooSoon.Action);

      // Returning after 15 seconds triggers sync.
      var afterCooldown = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        LastSyncAttemptElapsedMs = 5_000,
        NowElapsedMs = 20_000
      });
      Assert.Equal(AutoSyncAction.StartBackgroundSync, afterCooldown.Action);
    }

    [Fact]
    public void OfflineModeAndWifiOnlyAndNoNetwork_RespectPolicyAndDeferCleanly()
    {
      var offlineMode = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        IsOfflineMode = true,
        HasLocalChanges = true
      });
      Assert.Equal(AutoSyncAction.None, offlineMode.Action);
      Assert.False(offlineMode.ShouldDeferUntilNetworkReturns);

      var noNetwork = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        HasNetworkConnectivity = false
      });
      Assert.Equal(AutoSyncAction.None, noNetwork.Action);
      Assert.True(noNetwork.ShouldDeferUntilNetworkReturns);

      var wifiOnlyBlocked = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        HasNetworkConnectivity = true,
        WifiOnlyEnabled = true,
        IsAllowedNetwork = false
      });
      Assert.Equal(AutoSyncAction.None, wifiOnlyBlocked.Action);
      Assert.True(wifiOnlyBlocked.ShouldDeferUntilNetworkReturns);
    }

    [Fact]
    public void NetworkRestored_RunsDeferredOrFailedSyncWithAntiFlapDebounce_AndIgnoresSpuriousCallback()
    {
      // Spurious initial OnAvailable when nothing is deferred, pending, or failed -> do nothing.
      var spurious = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.NetworkRestored,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        HasDeferredOfflineSync = false,
        LastSyncFailedDueToNetwork = false,
        HasLocalChanges = false,
        LastSyncAttemptElapsedMs = 1_000,
        NowElapsedMs = 60_000
      });
      Assert.Equal(AutoSyncAction.None, spurious.Action);
      Assert.False(spurious.ShouldDeferUntilNetworkReturns);

      // Deferred sync while offline -> network returns within 3s anti-flap window -> stays deferred.
      var flapping = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.NetworkRestored,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        HasDeferredOfflineSync = true,
        LastSyncAttemptElapsedMs = 10_000,
        NowElapsedMs = 11_500
      });
      Assert.Equal(AutoSyncAction.None, flapping.Action);
      Assert.True(flapping.ShouldDeferUntilNetworkReturns);

      // After 3s debounce -> runs background sync.
      var recovered = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.NetworkRestored,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        HasDeferredOfflineSync = true,
        LastSyncAttemptElapsedMs = 10_000,
        NowElapsedMs = 13_000
      });
      Assert.Equal(AutoSyncAction.StartBackgroundSync, recovered.Action);
      Assert.False(recovered.ShouldDeferUntilNetworkReturns);

      // Also recovers when previous sync failed due to network error.
      var retryAfterNetworkError = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.NetworkRestored,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        LastSyncFailedDueToNetwork = true,
        LastSyncAttemptElapsedMs = 10_000,
        NowElapsedMs = 15_000
      });
      Assert.Equal(AutoSyncAction.StartBackgroundSync, retryAfterNetworkError.Action);
    }

    [Fact]
    public void SyncAfterQuickUnlock_DefaultsToTrueAndRespectsExplicitOverride()
    {
      Assert.True(SyncPreferencesPolicy.DefaultSyncAfterQuickUnlock);
      Assert.True(SyncPreferencesPolicy.ResolveSyncAfterQuickUnlock(null));
      Assert.False(SyncPreferencesPolicy.ResolveSyncAfterQuickUnlock(false));
      Assert.True(SyncPreferencesPolicy.ResolveSyncAfterQuickUnlock(true));

      var prefs = new Dictionary<string, bool>();
      Assert.True(SyncPreferencesPolicy.ReadSyncAfterQuickUnlock(
          (k, d) => prefs.TryGetValue(k, out bool v) ? v : d,
          "SyncAfterQuickUnlock_key"));

      prefs["SyncAfterQuickUnlock_key"] = false;
      Assert.False(SyncPreferencesPolicy.ReadSyncAfterQuickUnlock(
          (k, d) => prefs.TryGetValue(k, out bool v) ? v : d,
          "SyncAfterQuickUnlock_key"));

      // QuickUnlock triggers sync by default, and still recovers pending local changes even if pref is false.
      var defaultQuickUnlock = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.QuickUnlock,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        SyncAfterQuickUnlockEnabled = true
      });
      Assert.Equal(AutoSyncAction.StartBackgroundSync, defaultQuickUnlock.Action);

      var disabledNoLocal = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.QuickUnlock,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        SyncAfterQuickUnlockEnabled = false,
        HasLocalChanges = false
      });
      Assert.Equal(AutoSyncAction.None, disabledNoLocal.Action);

      var disabledWithLocal = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.QuickUnlock,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        SyncAfterQuickUnlockEnabled = false,
        HasLocalChanges = true
      });
      Assert.Equal(AutoSyncAction.StartBackgroundSync, disabledWithLocal.Action);
    }

    [Fact]
    public void SyncInBackgroundDisabled_SuppressesResumeAndNetworkRestoredWhileKeepingFailedSaveAndQuickUnlock()
    {
      var resume = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        SyncInBackgroundEnabled = false,
        HasLocalChanges = true
      });
      Assert.Equal(AutoSyncAction.None, resume.Action);
      Assert.False(resume.ShouldDeferUntilNetworkReturns);

      var networkReturn = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.NetworkRestored,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        SyncInBackgroundEnabled = false,
        HasDeferredOfflineSync = true,
        LastSyncFailedDueToNetwork = true
      });
      Assert.Equal(AutoSyncAction.None, networkReturn.Action);

      // Failed local cache save recovery still proceeds even when background sync is disabled.
      var failedSave = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        SyncInBackgroundEnabled = false,
        HasFailedSave = true
      });
      Assert.Equal(AutoSyncAction.RetryFailedSave, failedSave.Action);

      // QuickUnlock has its own dedicated preference and still enforces Wi-Fi-only policy.
      var quickUnlockWifiBlocked = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.QuickUnlock,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        SyncInBackgroundEnabled = false,
        SyncAfterQuickUnlockEnabled = true,
        WifiOnlyEnabled = true,
        IsAllowedNetwork = false
      });
      Assert.Equal(AutoSyncAction.None, quickUnlockWifiBlocked.Action);
      Assert.True(quickUnlockWifiBlocked.ShouldDeferUntilNetworkReturns);
    }

    [Fact]
    public void UserActionErrors_SuppressAutomaticResumeAndNetworkRetries()
    {
      var authRefused = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        HasLocalChanges = true,
        LastErrorKind = SyncErrorKind.SignInRefused,
        LastSyncAttemptElapsedMs = 1_000,
        NowElapsedMs = 60_000
      });
      Assert.Equal(AutoSyncAction.None, authRefused.Action);

      var fileMissing = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.Resume,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        LastErrorKind = SyncErrorKind.ServerFileMissing,
        LastSyncAttemptElapsedMs = 1_000,
        NowElapsedMs = 60_000
      });
      Assert.Equal(AutoSyncAction.None, fileMissing.Action);

      var unreachableNetworkReturn = AutoSyncTriggerPolicy.Evaluate(new AutoSyncTriggerInput
      {
        Reason = AutoSyncTriggerReason.NetworkRestored,
        IsDatabaseUnlocked = true,
        IsCachedRemoteStorage = true,
        LastErrorKind = SyncErrorKind.ServerUnreachable,
        LastSyncAttemptElapsedMs = 1_000,
        NowElapsedMs = 10_000
      });
      Assert.Equal(AutoSyncAction.StartBackgroundSync, unreachableNetworkReturn.Action);
    }

    [Fact]
    public void NetworkTransitionTracker_IgnoresSteadyStateCapabilityNoiseAndFiresOnlyOnRealTransitions()
    {
      // Already online on network handle 100 when callback is registered.
      var tracker = new NetworkTransitionTracker(initiallyUsable: true, initialHandle: 100);

      // Initial Android callback & repeated RSSI/bandwidth capability updates on handle 100 must NOT trigger retries.
      Assert.False(tracker.OnNetworkState(100, hasUsableInternet: true));
      Assert.False(tracker.OnNetworkState(100, hasUsableInternet: true));
      Assert.False(tracker.OnNetworkState(100, hasUsableInternet: true));

      // Switching to a new network handle (e.g. cellular -> Wi-Fi or VPN connected) triggers exactly once.
      Assert.True(tracker.OnNetworkState(200, hasUsableInternet: true));
      Assert.False(tracker.OnNetworkState(200, hasUsableInternet: true));

      // Losing the old stale handle 100 while on 200 does not mark 200 as lost.
      tracker.OnNetworkLost(100);
      Assert.False(tracker.OnNetworkState(200, hasUsableInternet: true));

      // Losing the active handle 200 and regaining connectivity triggers once.
      tracker.OnNetworkLost(200);
      Assert.True(tracker.OnNetworkState(200, hasUsableInternet: true));
      Assert.False(tracker.OnNetworkState(200, hasUsableInternet: true));

      // Dropping Internet capability on handle 200 then regaining it triggers once.
      Assert.False(tracker.OnNetworkState(200, hasUsableInternet: false));
      Assert.True(tracker.OnNetworkState(200, hasUsableInternet: true));
      Assert.False(tracker.OnNetworkState(200, hasUsableInternet: true));

      // OnNetworkUnavailable resets state so the next usable network triggers once.
      tracker.OnNetworkUnavailable();
      Assert.True(tracker.OnNetworkState(300, hasUsableInternet: true));
      Assert.False(tracker.OnNetworkState(300, hasUsableInternet: true));
    }
  }
}
