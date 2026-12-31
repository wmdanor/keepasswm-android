using System;
using System.Collections.Generic;
using keepass2android;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public sealed class SyncStatusTrackerStoreTests
  {
    private static SyncChangeSummary CreateSampleSummary()
    {
      return new SyncChangeSummary(
          DateTimeOffset.UtcNow,
          new List<SyncChangeItem>
          {
            new SyncChangeItem("e1", SyncChangeAction.Added, SyncChangeDirection.Received, isGroup: false, safeLabel: "Secret Bank Account")
          });
    }

    [Fact]
    public void ScrubSensitiveState_PreventsRacedInFlightSyncFromRepopulatingSensitiveFields()
    {
      var store = new SyncStatusTrackerStore();
      string vaultUrl = "sftp://alice:s3cr3t@vault.example.test:2222/srv/vault.kdbx";

      long syncStartToken = store.ReportSyncStarted(vaultUrl, nowElapsedMs: 1_000);
      Assert.True(store.IsSyncing(vaultUrl));

      // Vault locks/scrubs while sync is still in flight (then even if user re-unlocks before callback runs).
      store.ScrubSensitiveState();
      Assert.False(store.IsSyncing(vaultUrl));

      bool changed = store.ReportSyncFinished(
          vaultUrl,
          isWriteAllowed: () => true,
          startScrubToken: syncStartToken,
          success: true,
          message: "Synchronized",
          exception: null,
          observedRemoteHash: "abc123remote",
          remoteFileMissing: false,
          changeSummary: CreateSampleSummary(),
          nowLocal: DateTime.Now,
          nowElapsedMs: 2_000);

      Assert.False(changed); // IsSyncing was already cleared by ScrubSensitiveState
      Assert.False(store.IsSyncing(vaultUrl));

      SyncTrackerRecordSnapshot? snap = store.GetRecordSnapshot(vaultUrl);
      Assert.NotNull(snap);
      Assert.Null(snap!.LastChangeSummary);
      Assert.Null(snap.ObservedServerHash);
      Assert.False(snap.ObservedServerChanged);
      Assert.Null(snap.LastMessage);
    }

    [Fact]
    public void ScrubSensitiveState_PerDatabase_IsolatesOtherOpenDatabases()
    {
      var store = new SyncStatusTrackerStore();
      string dbA = "sftp://host/dbA.kdbx";
      string dbB = "sftp://host/dbB.kdbx";

      long tokenA = store.ReportSyncStarted(dbA, 1_000);
      long tokenB = store.ReportSyncStarted(dbB, 1_000);

      // Closing dbA scrubs only dbA, not dbB.
      store.ScrubSensitiveState(dbA);

      store.ReportSyncFinished(dbA, () => true, tokenA, true, "Synced A", null, "hashA", false, CreateSampleSummary(), DateTime.Now, 2_000);
      store.ReportSyncFinished(dbB, () => true, tokenB, true, "Synced B", null, "hashB", false, CreateSampleSummary(), DateTime.Now, 2_000);

      SyncTrackerRecordSnapshot? snapA = store.GetRecordSnapshot(dbA);
      SyncTrackerRecordSnapshot? snapB = store.GetRecordSnapshot(dbB);

      Assert.NotNull(snapA);
      Assert.Null(snapA!.LastChangeSummary);
      Assert.Null(snapA.ObservedServerHash);
      Assert.Null(snapA.LastMessage);

      Assert.NotNull(snapB);
      Assert.NotNull(snapB!.LastChangeSummary);
      Assert.Equal("hashB", snapB.ObservedServerHash);
      Assert.Equal("Synced B", snapB.LastMessage);
    }

    [Fact]
    public void LockedOrClosedCallbacks_DropSensitiveWritesAndStillClearSyncingFlag()
    {
      var store = new SyncStatusTrackerStore();
      string dbUrl = "sftp://user:pw@vault.example.test/db.kdbx";

      store.ReportSyncStarted(dbUrl, 1_000);
      Assert.True(store.IsSyncing(dbUrl));

      // Vault is now locked/closed: none of the report methods may store sensitive fields.
      store.ReportError(dbUrl, () => false, "Auth fail for sftp://user:pw@vault.example.test/db.kdbx", null, DateTime.Now);
      store.ReportSynced(dbUrl, () => false, "Synced", "hash123", DateTime.Now, 2_000);
      store.ReportOutOfSync(dbUrl, () => false, "Conflict", "hash456", observedServerChanged: true, DateTime.Now);
      store.ReportPending(dbUrl, () => false, "Pending", DateTime.Now);
      store.ReportSyncFinished(dbUrl, () => false, startScrubToken: null, true, "Done", null, "hash789", false, CreateSampleSummary(), DateTime.Now, 3_000);

      Assert.False(store.IsSyncing(dbUrl));
      SyncTrackerRecordSnapshot? snap = store.GetRecordSnapshot(dbUrl);
      Assert.NotNull(snap);
      Assert.Null(snap!.LastChangeSummary);
      Assert.Null(snap.ObservedServerHash);
      Assert.False(snap.ObservedServerChanged);
      Assert.Null(snap.LastMessage);
      Assert.Equal(SyncErrorKind.None, snap.ErrorKind);

      // Static keys must be SHA-256 hashes, never raw remote URLs or credentials.
      foreach (string storedKey in store.GetStoredKeysForTesting())
      {
        Assert.DoesNotContain("sftp://", storedKey, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("vault.example.test", storedKey, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("user:pw", storedKey, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(64, storedKey.Length);
      }
    }

    [Fact]
    public void SecondaryReportMethods_EnforceStartScrubTokenAndExposeRecordedErrorKind()
    {
      var store = new SyncStatusTrackerStore();
      string dbUrl = "sftp://host/vault.kdbx";

      long tokenBeforeLock = store.ReportSyncStarted(dbUrl, 1_000);
      store.ScrubSensitiveState();

      // Even after re-unlock (isWriteAllowed == true), stale startScrubToken is rejected on all secondary writers.
      store.ReportError(dbUrl, () => true, "Permission denied (publickey)", null, DateTime.Now, startScrubToken: tokenBeforeLock);
      store.ReportSynced(dbUrl, () => true, "Synced", "hash1", DateTime.Now, 2_000, startScrubToken: tokenBeforeLock);
      store.ReportOutOfSync(dbUrl, () => true, "Out of sync", "hash2", observedServerChanged: true, DateTime.Now, startScrubToken: tokenBeforeLock);
      store.ReportPending(dbUrl, () => true, "Pending", DateTime.Now, startScrubToken: tokenBeforeLock);

      Assert.Equal(SyncErrorKind.None, store.GetRecordedErrorKind(dbUrl));
      SyncTrackerRecordSnapshot? snap = store.GetRecordSnapshot(dbUrl);
      Assert.NotNull(snap);
      Assert.Null(snap!.LastMessage);
      Assert.Null(snap.ObservedServerHash);
      Assert.False(snap.ObservedServerChanged);

      // Fresh error without stale token is recorded and readable via GetRecordedErrorKind.
      store.ReportError(dbUrl, () => true, "Permission denied (publickey)", null, DateTime.Now);
      Assert.Equal(SyncErrorKind.SignInRefused, store.GetRecordedErrorKind(dbUrl));

      // ScrubSensitiveState clears ErrorKind so a subsequent session starts fresh.
      store.ScrubSensitiveState();
      Assert.Equal(SyncErrorKind.None, store.GetRecordedErrorKind(dbUrl));
    }

    [Fact]
    public void StalePreScrubSyncCallback_DoesNotClearNewerPostScrubSyncState()
    {
      var store = new SyncStatusTrackerStore();
      string dbUrl = "sftp://host/vault.kdbx";

      long firstSyncToken = store.ReportSyncStarted(dbUrl, 1_000);
      store.ScrubSensitiveState();

      // User re-unlocks and starts a fresh sync before the pre-scrub sync callback returns.
      long secondSyncToken = store.ReportSyncStarted(dbUrl, 2_000);
      Assert.True(store.IsSyncing(dbUrl));

      bool staleChanged = store.ReportSyncFinished(
          dbUrl,
          isWriteAllowed: () => true,
          startScrubToken: firstSyncToken,
          success: false,
          message: "Stale error",
          exception: null,
          observedRemoteHash: "staleHash",
          remoteFileMissing: false,
          changeSummary: CreateSampleSummary(),
          nowLocal: DateTime.Now,
          nowElapsedMs: 2_500);

      Assert.False(staleChanged);
      Assert.True(store.IsSyncing(dbUrl));
      Assert.Equal(SyncErrorKind.None, store.GetRecordedErrorKind(dbUrl));

      // The newer post-scrub sync completes normally.
      bool freshChanged = store.ReportSyncFinished(
          dbUrl,
          isWriteAllowed: () => true,
          startScrubToken: secondSyncToken,
          success: true,
          message: "Fresh sync complete",
          exception: null,
          observedRemoteHash: "freshHash",
          remoteFileMissing: false,
          changeSummary: null,
          nowLocal: DateTime.Now,
          nowElapsedMs: 3_000);

      Assert.True(freshChanged);
      Assert.False(store.IsSyncing(dbUrl));
      Assert.Equal("freshHash", store.GetRecordSnapshot(dbUrl)?.ObservedServerHash);
    }

    [Fact]
    public void SuppressNextResumeAutoSync_IsOneShotAndClearedOnScrub()
    {
      var store = new SyncStatusTrackerStore();
      string dbUrl = "sftp://host/vault.kdbx";

      Assert.False(store.ConsumeSuppressNextResumeAutoSync(dbUrl));

      store.SuppressNextResumeAutoSync(dbUrl);
      Assert.True(store.ConsumeSuppressNextResumeAutoSync(dbUrl));
      Assert.False(store.ConsumeSuppressNextResumeAutoSync(dbUrl));

      store.SuppressNextResumeAutoSync(dbUrl);
      store.ScrubSensitiveState(dbUrl);
      Assert.False(store.ConsumeSuppressNextResumeAutoSync(dbUrl));
    }

    [Fact]
    public void ScrubSensitiveState_And_ReportAllSyncsCanceled_ClearStuckSyncingState()
    {
      var store = new SyncStatusTrackerStore();
      string dbA = "sftp://host/dbA.kdbx";
      string dbB = "sftp://host/dbB.kdbx";

      // Per-path scrub clears IsSyncing only for the scrubbed database.
      store.ReportSyncStarted(dbA, 1_000);
      store.ReportSyncStarted(dbB, 1_000);
      store.ScrubSensitiveState(dbA);
      Assert.False(store.IsSyncing(dbA));
      Assert.True(store.IsSyncing(dbB));

      // ReportAllSyncsCanceled clears any remaining active syncing flags (e.g. OperationRunner.CancelAll).
      Assert.True(store.ReportAllSyncsCanceled(DateTime.Now));
      Assert.False(store.IsSyncing(dbB));
      Assert.False(store.ReportAllSyncsCanceled(DateTime.Now));

      // Global scrub also clears IsSyncing when an interrupted sync never calls ReportSyncFinished.
      store.ReportSyncStarted(dbA, 2_000);
      store.ReportSyncStarted(dbB, 2_000);
      store.ScrubSensitiveState();
      Assert.False(store.IsSyncing(dbA));
      Assert.False(store.IsSyncing(dbB));
    }

    [Fact]
    public void ClearErrorOnPushRecovered_ClearsStaleErrorWithoutTouchingLastSyncedLocalAndNoOpsWhenCleanOrLocked()
    {
      var store = new SyncStatusTrackerStore();
      string dbUrl = "sftp://host/vault.kdbx";
      var tSynced = new DateTime(2026, 12, 31, 10, 0, 0, DateTimeKind.Local);
      var tError = tSynced.AddMinutes(5);
      var tRecovered = tSynced.AddMinutes(10);

      // No-op when entry does not exist yet
      Assert.False(store.ClearErrorOnPushRecovered(dbUrl, () => true, "hash1", tRecovered));

      // Establish LastSyncedLocal baseline
      Assert.True(store.ReportSynced(dbUrl, () => true, "Synced", "hash1", tSynced, 1_000));
      // No-op when no error is recorded
      Assert.False(store.ClearErrorOnPushRecovered(dbUrl, () => true, "hash2", tRecovered));
      Assert.Equal("hash1", store.GetRecordSnapshot(dbUrl)?.ObservedServerHash);

      // Record stale push error and stale ObservedServerChanged flag
      Assert.True(store.ReportOutOfSync(dbUrl, () => true, null, "hash1", observedServerChanged: true, tError));
      Assert.True(store.ReportError(dbUrl, () => true, "channel is not opened", null, tError));
      Assert.Equal(SyncErrorKind.ServerUnreachable, store.GetRecordedErrorKind(dbUrl));
      Assert.True(store.GetRecordSnapshot(dbUrl)?.ObservedServerChanged);

      // Locked / write disallowed must be a no-op
      Assert.False(store.ClearErrorOnPushRecovered(dbUrl, () => false, "hash2", tRecovered));
      Assert.Equal(SyncErrorKind.ServerUnreachable, store.GetRecordedErrorKind(dbUrl));

      // Active in-flight sync must be a no-op
      store.ReportSyncStarted(dbUrl, 2_000);
      Assert.False(store.ClearErrorOnPushRecovered(dbUrl, () => true, "hash2", tRecovered));
      Assert.Equal(SyncErrorKind.ServerUnreachable, store.GetRecordedErrorKind(dbUrl));
      Assert.True(store.ReportSyncCanceled(dbUrl, tError));

      // Push recovery clears error, message, and ObservedServerChanged; updates hash and LastUpdatedLocal; preserves LastSyncedLocal
      Assert.True(store.ClearErrorOnPushRecovered(dbUrl, () => true, "  hash2  ", tRecovered));
      SyncTrackerRecordSnapshot? snap = store.GetRecordSnapshot(dbUrl);
      Assert.NotNull(snap);
      Assert.Equal(SyncErrorKind.None, snap!.ErrorKind);
      Assert.False(snap.ObservedServerChanged);
      Assert.Null(snap.LastMessage);
      Assert.Equal("hash2", snap.ObservedServerHash);
      Assert.Equal(tRecovered, snap.LastUpdatedLocal);
      Assert.Equal(tSynced, snap.LastSyncedLocal);

      // Blank hash leaves existing ObservedServerHash intact
      Assert.True(store.ReportError(dbUrl, () => true, "unexpected end of stream", null, tRecovered.AddMinutes(1)));
      Assert.True(store.ClearErrorOnPushRecovered(dbUrl, () => true, "   ", tRecovered.AddMinutes(2)));
      Assert.Equal("hash2", store.GetRecordSnapshot(dbUrl)?.ObservedServerHash);
      Assert.Equal(tSynced, store.GetRecordSnapshot(dbUrl)?.LastSyncedLocal);

      // Calling again when clean is a no-op
      Assert.False(store.ClearErrorOnPushRecovered(dbUrl, () => true, "hash3", tRecovered.AddMinutes(3)));
    }
  }
}
