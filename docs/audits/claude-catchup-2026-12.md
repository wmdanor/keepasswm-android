# Claude Post-Hoc Catch-Up Review & Security Audit (2026-12)

## Background

The following Option-A pull requests were merged into `modern-ui` while automated Claude peer review was unavailable. This PR tracks Claude's independent post-hoc blind code review and security audit for that exact commit range and acts as the remediation branch if any findings need fixes.

*(PR `#51` at `2652cd6d` and PR `#58` at `b95b3638` already completed independent Claude peer reviews and `PASS` security audits prior to merge, so they are outside this catch-up scope.)*

## Option-A PRs in Scope

| PR | Title | Merge Commit |
| :--- | :--- | :--- |
| `#53` | `fix(sync,modern): UTC deletion tombstones, Recycle Bin/Delete UX, Browse scroll restore, and Folder Picker Move` | `f282ec223a0ce3cc57170f827515ccadfce1e860` (`f282ec22`) |
| `#55` | `feat(sync,modern): unlock/resume auto-sync, 4-state sync status, 1-tap restore & passphrase toggle fix` | `8a5b74919a25c73daba331dcc8ceb72ba6fe04de` (`8a5b7491`) |
| `#57` | `feat(sync): add kpwm-sync-v1 KeePassWM Sync Server SSH client and foreground push` | `cdf2b331810bff9a44ee531434b5a8eef85a5243` (`cdf2b331`) |

- **Base commit (immediately before PR `#53`, merge of PR `#51`):** `2652cd6dd90dffa6f640d1b35df765f3a750fb91` (`2652cd6d`)
- **Head commit (merge of PR `#57`):** `cdf2b331810bff9a44ee531434b5a8eef85a5243` (`cdf2b331`)

## Exact Diff Command

```bash
git diff 2652cd6dd90dffa6f640d1b35df765f3a750fb91..cdf2b331810bff9a44ee531434b5a8eef85a5243
```

## Review Instructions for Claude

Perform a full blind code review and security audit of **all** changes in `2652cd6dd90dffa6f640d1b35df765f3a750fb91..cdf2b331810bff9a44ee531434b5a8eef85a5243`, covering:

- **PR `#53` — Deletion tombstones, Recycle Bin/Delete UX, Browse scroll restore, and Folder Picker Move:** UTC tombstone handling (`PwDatabase.cs`, `KdbxFile.cs`, `DeleteRunnable.cs`, `DatabaseComparison.cs`), `MoveElements.cs` rollback/cycle safety and `ModernFolderPicker.cs`, `RecycleBinHelper.cs`, `BrowseScrollState.cs`, and regression tests.
- **PR `#55` — Unlock/resume auto-sync, 4-state sync status, 1-tap restore & passphrase toggle fix:** `AutoSyncTriggerPolicy.cs`, `SyncStatusEvaluator.cs`, `SyncStatusTrackerStore.cs`, `ModernSyncStatusTracker.cs`, `ModernVaultActivity.cs`, `ModernVaultActions.cs`, `QuickUnlock.cs`, `SyncUtil.cs`, `App.cs`, and `ToolsGeneratorState.cs`.
- **PR `#57` — `kpwm-sync-v1` SSH `ChannelExec` client and foreground push:** `KeepasswmCoreClient.cs`, `KeepasswmCoreSync.cs`, `KpwmSyncClient.cs`, `KpwmSyncUriHelper.cs`, `SftpFileStorage.cs`, `SftpStorage.java`, `SftpUriCodec.java`, `SshExecSession.java`, `SshExecCancelToken.java`, `CachingFileStorage.cs`, `IAuthoritativeRemoteHashStorage.cs`, `OfflineSwitchableFileStorage.cs`, `SyncChangeTracker.cs`, `SynchronizeCachedDatabase.cs`, `ModernSyncPushController.cs`, `SyncPushBackoffPolicy.cs`, `ModernSftpVaultBridge.cs`, and `scripts/dev/keepasswm-core.env`.
- **Cross-cutting security & engineering checks:**
  - Concurrency, background/foreground lifecycle, cancellation, and Java/JNI / FFI memory & resource lifecycle safety.
  - Secret, credential, and URL/SFTP userinfo/query redaction in logs, status strings, UI, and persisted state.
  - Plain-text rendering, clipboard timeout hygiene, secret scrubbing on pause/lock, and `FLAG_SECURE` invariants.
  - Built-in and proven code rules (`System.Uri`, `java.net.URI`, `Android.Net.Uri`, `System.Text.Json`, crypto/hashing/randomness — no hand-written parsers or ad-hoc string parsing where built-ins apply).

### Expected Outcome

- **If any High or Medium issue is found:** post a `## Security Audit` issue comment (`Audit-Role: peer`, `Audit-Status: FAIL`, referencing this PR's exact `head_sha`) with concrete findings (file, line/symbol, severity, and fix guidance) and hand back to Antigravity (`status: peer_done`, `to: antigravity`, label `action-required:antigravity`) so Antigravity fixes them directly in this PR.
- **If zero High/Medium issues exist:** post a `## Security Audit` issue comment (`Audit-Role: peer`, `Audit-Status: PASS`, referencing this PR's exact `head_sha`) covering the audited commit range, include any worthwhile Low findings with concrete fix guidance, and hand back to Antigravity (`status: peer_done`, `to: antigravity`, label `action-required:antigravity`) so Antigravity can address or reply to them.

## Fixes Applied (Round 2 Remediation)

Following Claude's Round-1 blind review (`FAIL`: 1 Medium, 5 Low), all six findings were remediated in this PR with matching regression tests:

- **M1 (Medium):** Added `CachingFileStorage.SeedLocalCacheAsOwnVersion` (writing `.ownversion` under `CacheLock`, leaving `SeedLocalCache` unchanged for downloads) and switched `ModernSftpVaultBridge.TryBootstrapCurrentDatabaseToSftp` to use it so the first sync against an existing server vault merges instead of dropping phone-only entries (`SafeUploadTests`).
- **L1 (Low):** Added `DeferredPushStatTracker` in `SyncPushBackoffPolicy.cs` and wired `ModernSyncPushController` to remember the latest ignored remote stat while syncing and trigger a follow-up sync on `ModernSyncStatusTracker.StatusChanged` if the synced baseline still differs (`SyncPushAndFastStatTests`).
- **L2 (Low):** Reset `IsSyncing` on `SyncStatusTrackerStore.ScrubSensitiveState`, added `ReportAllSyncsCanceled()` called after `OperationRunner.Instance.CancelAll()` in `App.CancelBackgroundOperations()`, and aligned `ModernSyncStatusTracker.IsSyncing` with `GetEffectiveSnapshot` for cached storage (`SyncStatusTrackerStoreTests`).
- **L3 (Low):** Added `SyncOperationWaiter` + `SshExecCancelToken.isPromptActive()` / `PromptTrackingUserInfo` so `SftpFileStorage.RunSyncOperation` polls `Java.Lang.Thread.Interrupted()` in 100 ms steps and excludes interactive SSH host-key prompt time from the operation timeout (`SyncPushAndFastStatTests`, `SftpUriCodecTest`).
- **L4 (Low):** Hashed uploaded vault bytes in `KpwmSyncClient.PutFromStreamAsync` using `IncrementalHash` and verified returned `stat_ok` `Exists`, `Size`, and `Sha256` with `CryptographicOperations.FixedTimeEquals`, aborting the session on mismatch (`KpwmSyncClientTests`).
- **L5 (Low):** Added `SyncPushBackoffPolicy.IsForegroundPushAllowed` and updated `ModernVaultActivity.IsNetworkAllowedForForegroundPush` to respect `App.Kp2a.SyncInBackgroundPreference` (`SyncPushAndFastStatTests`).

