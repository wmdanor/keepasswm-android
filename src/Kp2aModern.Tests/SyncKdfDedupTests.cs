using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using Android.Content;
using keepass2android;
using keepass2android.database.edit;
using keepass2android.Io;
using KeePassLib;
using KeePassLib.Keys;
using KeePassLib.Serialization;
using Xunit;

namespace Kp2aModern.Tests
{
  [Collection("MergeShadowStats")]
  public class SyncKdfDedupTests : IDisposable
  {
    private readonly string _tempDir;
    private readonly Context _context;
    private readonly IOConnectionInfo _ioc = new IOConnectionInfo { Path = "remote://vault.kdbx" };
    private readonly InMemoryConditionalRemote _remote = new InMemoryConditionalRemote();
    private readonly DedupTestApp _app;

    public SyncKdfDedupTests()
    {
      _tempDir = Path.Combine(Path.GetTempPath(), "kp2a-kdf-dedup-" + Guid.NewGuid().ToString("N"));
      Directory.CreateDirectory(_tempDir);
      _context = new Context
      {
        CacheDir = new Java.IO.File(Path.Combine(_tempDir, "cache")),
        FilesDir = new Java.IO.File(_tempDir)
      };
      _app = new DedupTestApp(_remote, _context, _ioc);
      Database.OnStreamOpen = null;
      Database.OnPreloadedClosed = null;
      Java.Lang.Thread.OnSleep = () => { };
      Java.Lang.Thread.OnSleepMs = null;
      Java.Lang.Thread.OnInterruptedCheck = () => { };
    }

    public void Dispose()
    {
      Database.OnStreamOpen = null;
      Database.OnPreloadedClosed = null;
      try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private void SeedInitialVault(params string[] entries)
    {
      _remote.WriteRaw(_ioc.Path, string.Join('\n', entries));
      var storage = _app.Storage();
      using var s = storage.OpenFileForRead(_ioc);
      var opened = Database.Open(s, _app.Database.MasterKey);
      _app.Database.Lines = opened.Lines;
      _app.Database.DeletedLines = opened.DeletedLines;
    }

    private (bool Success, string? Message) RunSync()
    {
      bool success = false;
      string? message = null;
      var sync = new SynchronizeCachedDatabase(
          _app,
          _app.Database,
          new ActionOnOperationFinished(_app, (ok, msg, _) =>
          {
            success = ok;
            message = msg;
          }),
          new NullDatabaseModificationWatcher())
      {
        RetryBackoffDelayMsProvider = () => 0
      };
      sync.Run();
      return (success, message);
    }

    [Fact]
    public void FastForwardPull_DecryptsRemoteOnceAndAdoptsPreloadedDatabase()
    {
      SeedInitialVault("a=Alpha|1", "b=Beta|1");

      // Another device adds entry c (pure fast-forward pull: no local changes)
      _remote.WriteRaw(_ioc.Path, "a=Alpha|1\nb=Beta|1\nc=Gamma|2");

      int decryptCount = 0;
      var closedPreloaded = new List<PwDatabase>();
      Database.OnStreamOpen = () => decryptCount++;
      Database.OnPreloadedClosed = db => closedPreloaded.Add(db);

      var (success, _) = RunSync();

      Assert.True(success);
      Assert.Equal(1, decryptCount); // Decrypted ONCE in NeedsMergeWith, NOT twice in LoadDb!
      Assert.Equal(1, _app.PreloadedAdoptCount);
      Assert.Equal(0, _app.StreamLoadCount);
      Assert.False(_app.Database.IsClosed);
      Assert.DoesNotContain(_app.Database, closedPreloaded);
      Assert.Equal(new[] { "a=Alpha|1", "b=Beta|1", "c=Gamma|2" }, _app.Database.Lines.ToArray());
    }

    [Fact]
    public void ConflictMerge_DecryptsRemoteOnceAndClosesPreloadedAfterMerge()
    {
      SeedInitialVault("a=Alpha|1", "b=Beta|1");

      // Local edit (cached offline) + deletion tombstone
      _app.Database.Lines.Add("local=Phone|2");
      _app.Database.Lines.Remove("b=Beta|1");
      _app.Database.DeletedLines.Add("b=Beta|1");
      var offline = _app.Storage();
      offline.IsOffline = true;
      _app.Database.SaveData(offline);

      // Remote concurrent edit
      _remote.WriteRaw(_ioc.Path, "a=Alpha|1\nb=Beta|1\nremote=Desktop|2");

      int decryptCount = 0;
      var closedPreloaded = new List<PwDatabase>();
      Database.OnStreamOpen = () => decryptCount++;
      Database.OnPreloadedClosed = db => closedPreloaded.Add(db);

      var (success, _) = RunSync();

      Assert.True(success);
      Assert.Equal(1, decryptCount); // Decrypted ONCE in NeedsMergeWith, reused directly by SaveDb!
      Assert.Equal(0, _app.PreloadedAdoptCount);
      Assert.Equal(0, _app.StreamLoadCount);
      Assert.Single(closedPreloaded);
      Assert.True(closedPreloaded[0].IsClosed);
      Assert.Equal(new[] { "a=Alpha|1", "local=Phone|2", "remote=Desktop|2" }, _app.Database.Lines.ToArray());
      Assert.Contains("b=Beta|1", _app.Database.DeletedLines);
    }

    [Fact]
    public void MergeRetryAfterOrigFileChanged_DecryptsFreshRemoteAndNeverReusesStalePreloaded()
    {
      SeedInitialVault("a=Alpha|1");

      // Local offline edit
      _app.Database.Lines.Add("local=Phone|2");
      var offline = _app.Storage();
      offline.IsOffline = true;
      _app.Database.SaveData(offline);

      // First remote version
      _remote.WriteRaw(_ioc.Path, "a=Alpha|1\nremote1=Desktop1|2");

      // Inject a concurrent third-device write right before the first conditional upload
      bool injectedRace = false;
      _remote.BeforeConditionalReplace = () =>
      {
        if (!injectedRace)
        {
          injectedRace = true;
          _remote.WriteRaw(_ioc.Path, "a=Alpha|1\nremote1=Desktop1|2\nremote2=Desktop2|3");
        }
      };

      int decryptCount = 0;
      var closedPreloaded = new List<PwDatabase>();
      Database.OnStreamOpen = () => decryptCount++;
      Database.OnPreloadedClosed = db => closedPreloaded.Add(db);

      var (success, _) = RunSync();

      Assert.True(success);
      Assert.True(injectedRace);
      Assert.Equal(2, decryptCount); // Once per sync attempt (fresh remote on retry), never 2x per attempt!
      Assert.Equal(2, closedPreloaded.Count);
      Assert.All(closedPreloaded, db => Assert.True(db.IsClosed));
      Assert.Equal(
          new[] { "a=Alpha|1", "local=Phone|2", "remote1=Desktop1|2", "remote2=Desktop2|3" },
          _app.Database.Lines.ToArray());
    }

    [Fact]
    public void FastForwardPull_ConcurrentLocalSave_AbortsAdoptionClosesPreloadedAndMergesCleanly()
    {
      SeedInitialVault("a=Alpha|1");
      _remote.WriteRaw(_ioc.Path, "a=Alpha|1\nremote=Desktop|2");

      bool simulatedConcurrentSave = false;
      _app.BeforeReplacingDatabase = () =>
      {
        if (!simulatedConcurrentSave)
        {
          simulatedConcurrentSave = true;
          _app.Database.Lines.Add("local=ConcurrentSave|2");
          var offline = _app.Storage();
          offline.IsOffline = true;
          _app.Database.SaveData(offline);
        }
      };

      int decryptCount = 0;
      var closedPreloaded = new List<PwDatabase>();
      Database.OnStreamOpen = () => decryptCount++;
      Database.OnPreloadedClosed = db => closedPreloaded.Add(db);

      var (success, _) = RunSync();

      Assert.True(success);
      Assert.True(simulatedConcurrentSave);
      Assert.Equal(0, _app.PreloadedAdoptCount);
      Assert.Equal(0, _app.StreamLoadCount);
      Assert.Equal(2, decryptCount); // Attempt 1 (fast-forward aborted) + Attempt 2 (merge)
      Assert.Equal(2, closedPreloaded.Count); // Both preloaded remote DBs cleanly closed
      Assert.Equal(
          new[] { "a=Alpha|1", "local=ConcurrentSave|2", "remote=Desktop|2" },
          _app.Database.Lines.ToArray());
    }

    [Fact]
    public void FastForwardPull_VaultLockedConcurrently_AbortsWithoutReopeningAndClosesPreloaded()
    {
      SeedInitialVault("a=Alpha|1");
      _remote.WriteRaw(_ioc.Path, "a=Alpha|1\nremote=Desktop|2");

      _app.BeforeReplacingDatabase = () => { _app.IsLocked = true; };

      int decryptCount = 0;
      var closedPreloaded = new List<PwDatabase>();
      Database.OnStreamOpen = () => decryptCount++;
      Database.OnPreloadedClosed = db => closedPreloaded.Add(db);

      var (success, message) = RunSync();

      Assert.False(success);
      Assert.Equal("", message);
      Assert.True(_app.IsLocked);
      Assert.Empty(_app.OpenDatabases);
      Assert.Equal(1, decryptCount);
      Assert.Equal(0, _app.PreloadedAdoptCount);
      Assert.Single(closedPreloaded);
      Assert.True(closedPreloaded[0].IsClosed);
    }

    private sealed class InMemoryConditionalRemote : IFileStorage, IConditionalReplace
    {
      private readonly Dictionary<string, byte[]> _files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
      public Action? BeforeConditionalReplace { get; set; }

      public void WriteRaw(string path, string content) => _files[path] = Encoding.UTF8.GetBytes(content);

      public IEnumerable<string> SupportedProtocols => new[] { "remote" };
      public bool UserShouldBackup => false;
      public bool SupportsConditionalReplace => true;
      public void Delete(IOConnectionInfo ioc) => _files.Remove(ioc.Path);
      public bool CheckForFileChangeFast(IOConnectionInfo ioc, string previousFileVersion) => false;
      public string GetCurrentFileVersionFast(IOConnectionInfo ioc) => "";
      public bool RequiresCredentials(IOConnectionInfo ioc) => false;
      public void CreateDirectory(IOConnectionInfo ioc, string newDirName) => throw new NotSupportedException();
      public IEnumerable<FileDescription> ListContents(IOConnectionInfo ioc) => throw new NotSupportedException();
      public FileDescription GetFileDescription(IOConnectionInfo ioc) => throw new NotSupportedException();
      public bool RequiresSetup(IOConnectionInfo ioConnection) => false;
      public string IocToPath(IOConnectionInfo ioc) => ioc.Path;
      public string GetFilenameWithoutPathAndExt(IOConnectionInfo ioc) => Path.GetFileNameWithoutExtension(ioc.Path);
      public string GetFileExtension(IOConnectionInfo ioc) => Path.GetExtension(ioc.Path).TrimStart('.');
      public void StartSelectFile(IFileStorageSetupInitiatorActivity activity, bool isForSave, int requestCode, string protocolId) => throw new NotSupportedException();
      public void PrepareFileUsage(IFileStorageSetupInitiatorActivity activity, IOConnectionInfo ioc, int requestCode, bool alwaysReturnSuccess) => throw new NotSupportedException();
      public void PrepareFileUsage(Context ctx, IOConnectionInfo ioc) { }
      public void OnCreate(IFileStorageSetupActivity activity, Android.OS.Bundle savedInstanceState) { }
      public void OnResume(IFileStorageSetupActivity activity) { }
      public void OnStart(IFileStorageSetupActivity activity) { }
      public void OnActivityResult(IFileStorageSetupActivity activity, int requestCode, int resultCode, Intent data) { }
      public string GetDisplayName(IOConnectionInfo ioc) => ioc.Path;
      public string CreateFilePath(string parent, string newFilename) => parent + "/" + newFilename;
      public IOConnectionInfo GetParentPath(IOConnectionInfo ioc) => ioc;
      public IOConnectionInfo GetFilePath(IOConnectionInfo folderPath, string filename) => folderPath;
      public bool IsPermanentLocation(IOConnectionInfo ioc) => true;
      public bool IsReadOnly(IOConnectionInfo ioc, OptionalOut<UiStringKey>? reason = null) => false;

      public bool ReplaceIfUnchanged(IOConnectionInfo ioc, byte[] data, string expectedHash)
      {
        BeforeConditionalReplace?.Invoke();
        string currentHash = _files.TryGetValue(ioc.Path, out byte[]? existing)
            ? Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(existing))
            : IConditionalReplace.NoFile;
        if (!string.Equals(currentHash, expectedHash, StringComparison.OrdinalIgnoreCase))
          return false;
        _files[ioc.Path] = (byte[])data.Clone();
        return true;
      }

      public Stream OpenFileForRead(IOConnectionInfo ioc)
      {
        if (!_files.TryGetValue(ioc.Path, out byte[]? data))
          throw new FileNotFoundException(ioc.Path);
        return new MemoryStream(data, writable: false);
      }

      public IWriteTransaction OpenWriteTransaction(IOConnectionInfo ioc, bool useFileTransaction) =>
          new WriteTx(this, ioc.Path);

      private sealed class WriteTx : IWriteTransaction
      {
        private readonly InMemoryConditionalRemote _owner;
        private readonly string _path;
        private readonly MemoryStream _buf = new MemoryStream();

        public WriteTx(InMemoryConditionalRemote owner, string path)
        {
          _owner = owner;
          _path = path;
        }

        public Stream OpenFile() => _buf;

        public void CommitWrite()
        {
          _owner._files[_path] = _buf.ToArray();
        }

        public void Dispose() => _buf.Dispose();
      }
    }

    private sealed class DedupTestApp : IKp2aApp, ICacheSupervisor
    {
      private readonly InMemoryConditionalRemote _remote;
      private readonly Context _context;

      public DedupTestApp(InMemoryConditionalRemote remote, Context context, IOConnectionInfo ioc)
      {
        _remote = remote;
        _context = context;
        Database = new Database { Ioc = ioc };
      }

      public Database Database { get; private set; }
      public bool IsLocked { get; set; }
      public int StreamLoadCount { get; private set; }
      public int PreloadedAdoptCount { get; private set; }
      public Action? BeforeReplacingDatabase { get; set; }

      public bool SyncInBackgroundPreference => false;
      public IEnumerable<Database> OpenDatabases => IsLocked ? Array.Empty<Database>() : new[] { Database };
      public ReaderWriterLockSlim DatabasesBackgroundModificationLock { get; } = new ReaderWriterLockSlim(LockRecursionPolicy.SupportsRecursion);
      public object LiveDatabaseEditLock { get; } = new object();
      public CachingFileStorage Storage() => new CachingFileStorage(_remote, _context, this);
      public IFileStorage GetFileStorage(IOConnectionInfo ioc) => Storage();
      public string GetResourceString(UiStringKey key) => key.ToString();
      public bool GetBooleanPreference(PreferenceKey key) => true;
      public void MarkAllGroupsAsDirty() { }
      public void StoreOpenedFileAsRecent(IOConnectionInfo ioc, string keyfile, bool updateTimestamp) { }
      public void CloseDatabase(Database database) => IsLocked = true;
      public bool HasPendingOrFailedSave(IOConnectionInfo ioc) => false;
      public void WaitForPendingSaves(IOConnectionInfo? ioc = null, bool interruptible = false) { }
      public void MarkExternalSaveSucceeded(Database db) { }
      public void AskYesNoCancel(UiStringKey titleKey, UiStringKey messageKey, UiStringKey yesString, UiStringKey noString,
        EventHandler<DialogClickEventArgs> yesHandler, EventHandler<DialogClickEventArgs> noHandler,
        EventHandler<DialogClickEventArgs>? cancelHandler, string messageSuffix = "")
      {
        cancelHandler?.Invoke(this, new DialogClickEventArgs());
      }

      public Database LoadDatabase(IOConnectionInfo ioc, MemoryStream data, CompositeKey key, IKp2aStatusLogger logger,
        IDatabaseFormat format, bool makeCurrent, IDatabaseModificationWatcher watcher, bool replaceOnly = false,
        PwDatabase? preloadedDatabase = null)
      {
        Database candidate;
        if (preloadedDatabase is Database preloaded)
        {
          preloaded.Ioc = ioc;
          preloaded.DatabaseFormat = format;
          candidate = preloaded;
        }
        else
        {
          StreamLoadCount++;
          var opened = Database.Open(data, key);
          candidate = new Database
          {
            Ioc = ioc,
            DatabaseFormat = format,
            Lines = opened.Lines,
            DeletedLines = opened.DeletedLines,
            MasterKey = key,
            MasterKeyChanged = opened.MasterKeyChanged,
          };
        }
        BeforeReplacingDatabase?.Invoke();
        watcher.BeforeModifyDatabases();
        try
        {
          if (replaceOnly && IsLocked)
            throw new InvalidOperationException("The database was closed while it was loaded again.");
          if (preloadedDatabase != null)
            PreloadedAdoptCount++;
          return Database = candidate;
        }
        finally
        {
          watcher.AfterModifyDatabases();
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
