using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Android.Content;
using keepass2android;
using keepass2android.Io;
using keepass2android.modern.Core;
using KeePassLib.Serialization;
using Xunit;

namespace Kp2aModern.Tests
{
  [Collection("MergeShadowStats")]
  public sealed class SyncPushAndFastStatTests : IDisposable
  {
    private readonly string _folder = Directory.CreateTempSubdirectory("kp2a-faststat").FullName;

    public void Dispose()
    {
      Java.Lang.Thread.OnSleep = () => { };
      Java.Lang.Thread.OnSleepMs = null;
      Java.Lang.Thread.OnInterruptedCheck = () => { };
      try { Directory.Delete(_folder, true); } catch { }
    }

    [Fact]
    public void BackoffSchedule_Follows1sTo30sWithBoundedJitter()
    {
      // Midpoint jitter (0.5) => exact base delays: 1s, 2s, 4s, 8s, 16s, 30s, 30s
      Assert.Equal(1_000, SyncPushBackoffPolicy.ComputeDelayMs(0, 0.5));
      Assert.Equal(2_000, SyncPushBackoffPolicy.ComputeDelayMs(1, 0.5));
      Assert.Equal(4_000, SyncPushBackoffPolicy.ComputeDelayMs(2, 0.5));
      Assert.Equal(8_000, SyncPushBackoffPolicy.ComputeDelayMs(3, 0.5));
      Assert.Equal(16_000, SyncPushBackoffPolicy.ComputeDelayMs(4, 0.5));
      Assert.Equal(30_000, SyncPushBackoffPolicy.ComputeDelayMs(5, 0.5));
      Assert.Equal(30_000, SyncPushBackoffPolicy.ComputeDelayMs(10, 0.5));

      // +/-20% jitter bounds
      Assert.Equal(800, SyncPushBackoffPolicy.ComputeDelayMs(0, 0.0));
      Assert.Equal(1_200, SyncPushBackoffPolicy.ComputeDelayMs(0, 1.0));
      Assert.Equal(24_000, SyncPushBackoffPolicy.ComputeDelayMs(5, 0.0));
      Assert.Equal(36_000, SyncPushBackoffPolicy.ComputeDelayMs(5, 1.0));
    }

    [Fact]
    public void TerminalErrorClassification_HaltsOnAuthAndHostKeyFailuresButRetriesNetworkDrops()
    {
      Assert.True(SyncPushBackoffPolicy.IsTerminalPushError(new Exception("UnknownHostKey: nas.local")));
      Assert.True(SyncPushBackoffPolicy.IsTerminalPushError(new Exception("HostKey has been changed: nas.local")));
      Assert.True(SyncPushBackoffPolicy.IsTerminalPushError(new Exception("Auth fail for methods 'publickey'")));
      Assert.True(SyncPushBackoffPolicy.IsTerminalPushError(new Exception("Vault SSH key unavailable. Unlock the database.")));
      Assert.True(SyncPushBackoffPolicy.IsTerminalPushError(new Exception("Unsupported SFTP transport option.")));
      Assert.True(SyncPushBackoffPolicy.IsTerminalPushError(new KpwmSyncProtocolException("unsupported_version", "Unsupported sync protocol version: 2.")));
      Assert.True(SyncPushBackoffPolicy.IsTerminalPushError(new KpwmSyncProtocolException("invalid_vault_name", "Invalid vault name.")));

      Assert.False(SyncPushBackoffPolicy.IsTerminalPushError(new KpwmSyncProtocolException("unexpected_message", "Transient desync.")));
      Assert.False(SyncPushBackoffPolicy.IsTerminalPushError(new IOException("Connection reset by peer")));
      Assert.False(SyncPushBackoffPolicy.IsTerminalPushError(new TimeoutException("Sync server heartbeat liveness watchdog expired.")));
    }

    private sealed class KpwmSyncProtocolException : Exception
    {
      public string? ProtocolErrorSlug { get; }
      public KpwmSyncProtocolException(string? slug, string message) : base(message)
      {
        ProtocolErrorSlug = slug;
      }
    }

    [Fact]
    public void ShouldTriggerSyncOnRemoteStat_GatesCorrectly()
    {
      const string hashA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
      const string hashB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

      // Matching hash -> no sync
      Assert.False(SyncPushBackoffPolicy.ShouldTriggerSyncOnRemoteStat(true, hashA, hashA.ToLowerInvariant(), isSyncing: false));
      // Different hash -> trigger sync
      Assert.True(SyncPushBackoffPolicy.ShouldTriggerSyncOnRemoteStat(true, hashB, hashA, isSyncing: false));
      // Already syncing -> skip duplicate trigger
      Assert.False(SyncPushBackoffPolicy.ShouldTriggerSyncOnRemoteStat(true, hashB, hashA, isSyncing: true));
      // Missing remote when baseline existed -> trigger sync (so missing-file flow surfaces)
      Assert.True(SyncPushBackoffPolicy.ShouldTriggerSyncOnRemoteStat(false, null, hashA, isSyncing: false));
      // Missing remote with no baseline -> do not spam
      Assert.False(SyncPushBackoffPolicy.ShouldTriggerSyncOnRemoteStat(false, null, null, isSyncing: false));
    }

    [Fact]
    public void DeferredPushStatTracker_RemembersLatestIgnoredHashAndTriggersFollowUpAfterSync()
    {
      const string hashA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
      const string hashB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
      const string hashC = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

      var tracker = new DeferredPushStatTracker();

      // Two remote changes arrive while an older sync is still running; latest hash wins.
      tracker.RecordIgnoredWhileSyncing(remoteExists: true, hashB, isInitialStat: false);
      tracker.RecordIgnoredWhileSyncing(remoteExists: true, hashC, isInitialStat: false);

      // Still syncing -> do not consume yet.
      Assert.False(tracker.TryConsumeFollowUp(hashA, isSyncing: true, out _));

      // Active sync finished on older baseline hashA -> follow-up triggers for hashC and clears state.
      Assert.True(tracker.TryConsumeFollowUp(hashA, isSyncing: false, out PendingRemoteStat pending));
      Assert.True(pending.Exists);
      Assert.Equal(hashC, pending.Sha256Hex);

      // Consumed once -> no duplicate follow-up.
      Assert.False(tracker.TryConsumeFollowUp(hashA, isSyncing: false, out _));

      // If the active sync already pulled hashC, no follow-up is needed.
      tracker.RecordIgnoredWhileSyncing(remoteExists: true, hashC, isInitialStat: false);
      Assert.False(tracker.TryConsumeFollowUp(hashC.ToLowerInvariant(), isSyncing: false, out _));

      // Remote deletion arriving mid-sync (non-initial) triggers follow-up when baseline exists.
      tracker.RecordIgnoredWhileSyncing(remoteExists: false, null, isInitialStat: true);
      Assert.False(tracker.TryConsumeFollowUp(hashC, isSyncing: false, out _));

      tracker.RecordIgnoredWhileSyncing(remoteExists: false, null, isInitialStat: false);
      Assert.True(tracker.TryConsumeFollowUp(hashC, isSyncing: false, out PendingRemoteStat deleted));
      Assert.False(deleted.Exists);
      Assert.Null(deleted.Sha256Hex);

      // Explicit Clear() (e.g. manual user sync Cancel or Stop) suppresses any deferred follow-up.
      tracker.RecordIgnoredWhileSyncing(remoteExists: true, hashB, isInitialStat: false);
      tracker.Clear();
      Assert.False(tracker.TryConsumeFollowUp(hashA, isSyncing: false, out _));
    }

    [Fact]
    public void IsForegroundPushAllowed_RespectsSyncInBackgroundOfflineConnectivityAndWifiOnly()
    {
      Assert.True(SyncPushBackoffPolicy.IsForegroundPushAllowed(
          isOfflineMode: false, syncInBackgroundEnabled: true, hasNetworkConnectivity: true, wifiOnlyEnabled: false, isAllowedNetwork: false));
      Assert.False(SyncPushBackoffPolicy.IsForegroundPushAllowed(
          isOfflineMode: false, syncInBackgroundEnabled: false, hasNetworkConnectivity: true, wifiOnlyEnabled: false, isAllowedNetwork: true));
      Assert.False(SyncPushBackoffPolicy.IsForegroundPushAllowed(
          isOfflineMode: true, syncInBackgroundEnabled: true, hasNetworkConnectivity: true, wifiOnlyEnabled: false, isAllowedNetwork: true));
      Assert.False(SyncPushBackoffPolicy.IsForegroundPushAllowed(
          isOfflineMode: false, syncInBackgroundEnabled: true, hasNetworkConnectivity: false, wifiOnlyEnabled: false, isAllowedNetwork: true));
      Assert.False(SyncPushBackoffPolicy.IsForegroundPushAllowed(
          isOfflineMode: false, syncInBackgroundEnabled: true, hasNetworkConnectivity: true, wifiOnlyEnabled: true, isAllowedNetwork: false));
      Assert.True(SyncPushBackoffPolicy.IsForegroundPushAllowed(
          isOfflineMode: false, syncInBackgroundEnabled: true, hasNetworkConnectivity: true, wifiOnlyEnabled: true, isAllowedNetwork: true));
    }

    [Fact]
    public void SyncOperationWaiter_RespectsThreadInterruptAndExcludesInteractivePromptTime()
    {
      // 1. Thread interrupt cancels promptly before timeout.
      using (var neverDone = new ManualResetEventSlim(false))
      {
        int polls = 0;
        bool canceled = false;
        long fakeClock = 0;
        SyncWaitOutcome outcome = SyncOperationWaiter.Wait(
            neverDone,
            TimeSpan.FromSeconds(30),
            consumeThreadInterrupt: () => ++polls >= 2,
            isInteractivePromptActive: () => false,
            onCancel: () => canceled = true,
            getMonotonicMs: () => fakeClock += 100,
            pollIntervalMs: 5);

        Assert.Equal(SyncWaitOutcome.Interrupted, outcome);
        Assert.True(canceled);
      }

      // 2. Host-key prompt active for 45s (longer than 30s timeout) does NOT time out; completes after prompt ends.
      using (var done = new ManualResetEventSlim(false))
      {
        int clockCalls = 0;
        bool canceled = false;
        bool promptActive = true;
        SyncWaitOutcome outcome = SyncOperationWaiter.Wait(
            done,
            TimeSpan.FromSeconds(30),
            consumeThreadInterrupt: () => false,
            isInteractivePromptActive: () => promptActive,
            onCancel: () => canceled = true,
            getMonotonicMs: () =>
            {
              clockCalls++;
              if (clockCalls == 5)
              {
                // 45 seconds spent reviewing host-key fingerprint -> user accepts and op finishes!
                promptActive = false;
                done.Set();
              }
              return clockCalls * 15_000L;
            },
            pollIntervalMs: 5);

        Assert.Equal(SyncWaitOutcome.Completed, outcome);
        Assert.False(canceled);
      }

      // 3. Stalled server without interactive prompt times out and cancels.
      using (var stalled = new ManualResetEventSlim(false))
      {
        long fakeClock = 0;
        bool canceled = false;
        SyncWaitOutcome outcome = SyncOperationWaiter.Wait(
            stalled,
            TimeSpan.FromSeconds(30),
            consumeThreadInterrupt: () => false,
            isInteractivePromptActive: () => false,
            onCancel: () => canceled = true,
            getMonotonicMs: () => fakeClock += 15_000L,
            pollIntervalMs: 5);

        Assert.Equal(SyncWaitOutcome.TimedOut, outcome);
        Assert.True(canceled);
      }
    }

    [Fact]
    public void SynchronizeCachedDatabase_FastStatMatchesBaseHash_SkipsFullDownload()
    {
      var server = FastStatServer.Create();
      server.Content = Encoding.UTF8.GetBytes("shared-v1");
      var app = new FastStatApp(_folder, server);

      // Seed cache by opening once
      using (var s = app.Storage().OpenFileForRead(app.Database.Ioc)) { }
      app.Database.Lines = new SortedSet<string> { "shared-v1" };
      server.ReadCount = 0;
      server.StatCount = 0;

      // Sync when unchanged -> fast stat matches baseVersionHash => 0 OpenFileForRead downloads!
      var syncTask = RunSync(app);
      Assert.True(syncTask.Success);
      Assert.Equal(1, server.StatCount);
      Assert.Equal(0, server.ReadCount);

      // Remote changes -> fast stat detects mismatch => downloads new file!
      server.Content = Encoding.UTF8.GetBytes("shared-v1\nfrom-desktop");
      var syncTask2 = RunSync(app);
      Assert.True(syncTask2.Success);
      Assert.Equal(2, server.StatCount);
      Assert.Equal(1, server.ReadCount);
      Assert.Contains("from-desktop", app.Database.Lines);
    }

    [Fact]
    public void SynchronizeCachedDatabase_FastStatReportsMissing_TriggersMissingFlowWithoutDownload()
    {
      var server = FastStatServer.Create();
      server.Content = Encoding.UTF8.GetBytes("shared-v1");
      var app = new FastStatApp(_folder, server);

      using (var s = app.Storage().OpenFileForRead(app.Database.Ioc)) { }
      app.Database.Lines = new SortedSet<string> { "shared-v1" };
      server.ReadCount = 0;
      server.StatCount = 0;

      // Remove remote file -> fast stat reports exists=false => asks to restore without OpenFileForRead
      server.Content = null;
      bool askedRestore = false;
      app.OnAskRestore = () =>
      {
        askedRestore = true;
        return false; // Decline restore
      };

      var result = RunSync(app);
      Assert.False(result.Success);
      Assert.True(askedRestore);
      Assert.Equal(1, server.StatCount);
      Assert.Equal(0, server.ReadCount);
    }

    private static (bool Success, string Message) RunSync(FastStatApp app)
    {
      using var done = new ManualResetEventSlim();
      (bool, string) result = default;
      new SynchronizeCachedDatabase(app, app.Database, new ActionOnOperationFinished(app, (success, message, _) =>
      {
        result = (success, message);
        done.Set();
      }), new BackgroundDatabaseModificationLocker(app)).Run();
      Assert.True(done.Wait(TimeSpan.FromSeconds(10)), "Synchronization did not finish in time.");
      return result;
    }

    public interface IFastStatServerStorage : IFileStorage, IConditionalReplace, IAuthoritativeRemoteHashStorage { }

    public class FastStatServer : DispatchProxy
    {
      public byte[]? Content { get; set; }
      public int ReadCount { get; set; }
      public int StatCount { get; set; }

      public static FastStatServer Create() => (FastStatServer)(object)Create<IFastStatServerStorage, FastStatServer>();

      protected override object? Invoke(MethodInfo? method, object?[]? args)
      {
        switch (method!.Name)
        {
          case nameof(IAuthoritativeRemoteHashStorage.SupportsAuthoritativeRemoteHash):
            return true;
          case nameof(IAuthoritativeRemoteHashStorage.TryGetAuthoritativeRemoteSha256):
            StatCount++;
            if (Content == null)
            {
              args![1] = null;
              args[2] = false;
            }
            else
            {
              args![1] = Convert.ToHexString(SHA256.HashData(Content));
              args[2] = true;
            }
            return true;
          case nameof(IFileStorage.OpenFileForRead):
            ReadCount++;
            byte[] data = Content ?? throw new FileNotFoundException();
            return new MemoryStream(data);
          case nameof(IFileStorage.GetFileExtension):
            return "kdbx";
          case nameof(IFileStorage.GetDisplayName):
            return "sync-server";
          case "get_" + nameof(IConditionalReplace.SupportsConditionalReplace):
            return true;
          case nameof(IConditionalReplace.ReplaceIfUnchanged):
            string current = Content == null ? IConditionalReplace.NoFile : Convert.ToHexString(SHA256.HashData(Content));
            if (!string.Equals(current, (string)args![2]!, StringComparison.OrdinalIgnoreCase))
              return false;
            Content = (byte[])args[1]!;
            return true;
          default:
            throw new NotSupportedException(method.Name);
        }
      }
    }

    private sealed class FastStatApp : IKp2aApp, ICacheSupervisor
    {
      private readonly Context _context;
      private readonly IFileStorage _server;

      public Database Database { get; private set; }
      public Func<bool> OnAskRestore { get; set; } = () => false;

      public FastStatApp(string folder, FastStatServer server)
      {
        string cacheDir = Path.Combine(folder, "cache");
        Directory.CreateDirectory(cacheDir);
        _context = new Context { CacheDir = new Java.IO.File(cacheDir), FilesDir = new Java.IO.File(folder) };
        _server = (IFileStorage)(object)server;
        Database = new Database { Ioc = new IOConnectionInfo { Path = "sftp://sync@nas.local/personal.kdbx?key=vault%3Aauto&transport=kpwm-sync-v1" } };
      }

      public CachingFileStorage Storage() => new CachingFileStorage(_server, _context, this);
      public IFileStorage GetFileStorage(IOConnectionInfo ioc) => Storage();
      public IEnumerable<Database> OpenDatabases => new[] { Database };
      public bool SyncInBackgroundPreference => true;
      public bool GetBooleanPreference(PreferenceKey key) => false;
      public string GetResourceString(UiStringKey key) => key.ToString();
      public void MarkAllGroupsAsDirty() { }
      public void StoreOpenedFileAsRecent(IOConnectionInfo ioc, string keyfile, bool updateTimestamp) { }
      public void CloseDatabase(Database database) { }
      public ReaderWriterLockSlim DatabasesBackgroundModificationLock { get; } =
          new ReaderWriterLockSlim(LockRecursionPolicy.SupportsRecursion);
      public object LiveDatabaseEditLock { get; } = new object();
      public void WaitForPendingSaves(IOConnectionInfo? ioc = null, bool interruptible = false) { }
      public bool HasPendingOrFailedSave(IOConnectionInfo ioc) => false;
      public void MarkExternalSaveSucceeded(Database db) { }

      public void AskYesNoCancel(
          UiStringKey titleKey,
          UiStringKey messageKey,
          UiStringKey yesKey,
          UiStringKey noKey,
          EventHandler<DialogClickEventArgs> yesHandler,
          EventHandler<DialogClickEventArgs>? noHandler,
          EventHandler<DialogClickEventArgs>? cancelHandler,
          string messageSuffix = "")
      {
        if (OnAskRestore())
          yesHandler?.Invoke(this, new DialogClickEventArgs());
        else
          (noHandler ?? cancelHandler)?.Invoke(this, new DialogClickEventArgs());
      }

      public Database LoadDatabase(
          IOConnectionInfo ioConnectionInfo,
          MemoryStream memoryStream,
          KeePassLib.Keys.CompositeKey compositeKey,
          IKp2aStatusLogger statusLogger,
          IDatabaseFormat databaseFormat,
          bool makeCurrent,
          IDatabaseModificationWatcher modificationWatcher,
          bool replaceOnly = false,
          KeePassLib.PwDatabase? preloadedDatabase = null)
      {
        modificationWatcher?.BeforeModifyDatabases();
        try
        {
          if (preloadedDatabase is Database preloaded)
          {
            preloaded.Ioc = ioConnectionInfo;
            Database = preloaded;
            return Database;
          }
          string text = Encoding.UTF8.GetString(memoryStream.ToArray());
          Database.Lines = new SortedSet<string>(text.Split('\n', StringSplitOptions.RemoveEmptyEntries));
          return Database;
        }
        finally
        {
          modificationWatcher?.AfterModifyDatabases();
        }
      }

      public void CouldntSaveToRemote(IOConnectionInfo ioc, Exception ex) { }
      public void CouldntOpenFromRemote(IOConnectionInfo ioc, Exception ex) { }
      public void UpdatedCachedFileOnLoad(IOConnectionInfo ioc) { }
      public void UpdatedRemoteFileOnLoad(IOConnectionInfo ioc) { }
      public void NotifyOpenFromLocalDueToConflict(IOConnectionInfo ioc) { }
      public void LoadedFromRemoteInSync(IOConnectionInfo ioc) { }
    }
  }
}
