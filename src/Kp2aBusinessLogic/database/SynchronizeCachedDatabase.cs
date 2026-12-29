// This file is part of Keepass2Android, Copyright 2025 Philipp Crocoll.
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

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Android.App;
using Android.Content;
using Android.OS;
using KeePassLib.Serialization;
using keepass2android.Io;
using KeePass.Util;
using Group.Pals.Android.Lib.UI.Filechooser.Utils;
using KeePassLib;
using KeePassLib.Keys;

namespace keepass2android
{
  public class SynchronizeCachedDatabase : OperationWithFinishHandler
  {
    private sealed class SyncGate
    {
      public readonly SemaphoreSlim Semaphore = new SemaphoreSlim(1, 1);
      public int ActiveUsers;
    }

    private static readonly object SyncGatesLock = new object();
    private static readonly Dictionary<string, SyncGate> SyncGates = new Dictionary<string, SyncGate>(StringComparer.Ordinal);

    private readonly IKp2aApp _app;
    private IDatabaseModificationWatcher _modificationWatcher;
    private readonly Database _database;
    private long _syncToken;

    //how often we start again if another device changes the source file while we are synchronizing
    private const int MaxRetries = 5;
    internal const int RetryBackoffMinMs = 150;
    internal const int RetryBackoffMaxExclusiveMs = 600;
    //a device which can't replace the file in one step makes it disappear for a moment
    private static readonly TimeSpan MissingFileRetryDelay = TimeSpan.FromSeconds(3);

    // Injectable randomized backoff delay (in ms) before retrying after a remote SourceFileChangedException
    // collision so concurrent Android + Desktop SFTP uploads break lockstep races cleanly.
    internal Func<int> RetryBackoffDelayMsProvider { get; set; } = DefaultRetryBackoffDelayMs;

    /// <summary>
    /// Latest SHA-256 hex hash observed on the remote server during this sync run (or synced base hash on success).
    /// </summary>
    public string ObservedRemoteHash { get; private set; }

    /// <summary>
    /// True if the remote server reported the file missing during this sync run.
    /// </summary>
    public bool RemoteFileMissing { get; private set; }

    /// <summary>
    /// Exception caught during this sync run (if it failed due to an exception).
    /// </summary>
    public Exception LastSyncException { get; private set; }

    /// <summary>
    /// Safe, non-secret in-memory summary of entries/groups changed during this sync (null if no changes or unavailable).
    /// </summary>
    public SyncChangeSummary LastChangeSummary { get; private set; }

    internal static int DefaultRetryBackoffDelayMs() =>
        RandomNumberGenerator.GetInt32(RetryBackoffMinMs, RetryBackoffMaxExclusiveMs);

    public SynchronizeCachedDatabase(IKp2aApp app, Database database, OnOperationFinishedHandler operationFinishedHandler, IDatabaseModificationWatcher modificationWatcher)
        : base(app, operationFinishedHandler)
    {
      _app = app;
      _database = database;
      _modificationWatcher = modificationWatcher;
    }

    public override void Run()
    {
      string iocKey = _database?.Ioc?.Path ?? string.Empty;
      EnsureSyncStarted();

      SyncGate gate = null;
      try
      {
        gate = AcquireSyncGate(iocKey);
        Run(MaxRetries);
      }
      catch (Java.Lang.InterruptedException e)
      {
        OnInterrupted();
        Kp2aLog.LogUnexpectedError(e);
        //no Finish()
      }
      catch (Java.IO.InterruptedIOException e)
      {
        OnInterrupted();
        Kp2aLog.LogUnexpectedError(e);
        //no Finish()
      }
      catch (Exception e)
      {
        LastSyncException = e;
        EndSyncRunning();
        Kp2aLog.LogUnexpectedError(e);
        Finish(false, ExceptionUtil.GetErrorMessage(e), exception: e);
      }
      finally
      {
        if (gate != null)
          ReleaseSyncGate(iocKey, gate);
      }
    }

    private static SyncGate AcquireSyncGate(string iocKey)
    {
      SyncGate gate;
      lock (SyncGatesLock)
      {
        if (!SyncGates.TryGetValue(iocKey, out gate))
        {
          gate = new SyncGate();
          SyncGates[iocKey] = gate;
        }
        gate.ActiveUsers++;
      }

      bool acquired = false;
      try
      {
        while (true)
        {
          ThrowIfInterrupted();
          if (gate.Semaphore.Wait(TimeSpan.FromMilliseconds(100)))
          {
            acquired = true;
            ThrowIfInterrupted();
            return gate;
          }
        }
      }
      catch
      {
        if (acquired)
          gate.Semaphore.Release();
        DecrementGateUsers(iocKey, gate);
        throw;
      }
    }

    private static void ReleaseSyncGate(string iocKey, SyncGate gate)
    {
      gate.Semaphore.Release();
      DecrementGateUsers(iocKey, gate);
    }

    private static void DecrementGateUsers(string iocKey, SyncGate gate)
    {
      bool shouldDispose = false;
      lock (SyncGatesLock)
      {
        gate.ActiveUsers--;
        if (gate.ActiveUsers <= 0)
        {
          if (SyncGates.TryGetValue(iocKey, out var current) && ReferenceEquals(current, gate))
            SyncGates.Remove(iocKey);
          shouldDispose = true;
        }
      }

      if (shouldDispose)
        gate.Semaphore.Dispose();
    }

    private static void ThrowIfInterrupted()
    {
      if (Java.Lang.Thread.Interrupted())
        throw new Java.Lang.InterruptedException();
    }

    private void EnsureSyncStarted()
    {
      if (_syncToken == 0)
        _syncToken = _database.BeginSynchronization();
    }

    private void EndSyncRunning()
    {
      if (_syncToken != 0)
        _database.EndSynchronization(_syncToken);
    }

    private void CompleteSyncSuccess(Database reloaded = null)
    {
      DateTime now = DateTime.Now;
      if (reloaded != null && !ReferenceEquals(reloaded, _database))
      {
        reloaded.LastSyncTime = now;
        EndSyncRunning();
      }
      else
      {
        _database.CompleteSynchronization(_syncToken, now);
      }
    }

    protected override void Finish(bool result, string message, bool importantMessage = false, Exception exception = null)
    {
      if (exception != null)
        LastSyncException = exception;
      ForgetThatKeyWasEntered();
      base.Finish(result, message, importantMessage, exception);
    }

    /// <summary>
    /// Another operation interrupted this one. It ends without calling Finish() then.
    /// </summary>
    private void OnInterrupted()
    {
      EndSyncRunning();
      ForgetThatKeyWasEntered();
    }

    /// <summary>
    /// What the user entered was for the versions which this synchronization has seen
    /// </summary>
    private void ForgetThatKeyWasEntered()
    {
      OtherVersionState state = _database.OtherVersion;
      //if it ended before it could try the key, the next question must not say that the password was wrong
      if (state.IsMasterKeyEntered && state.Unreadable == UnreadableVersion.None)
        state.Answered = null;
      state.RememberMasterKey(state.MasterKey);
    }

    /// <summary>
    /// Passes everything on, and notices if the operation that waits for the lock is interrupted
    /// </summary>
    /// <param name="afterLocking">Runs while the lock is held. If it fails, the lock is released again and nothing
    /// is modified.</param>
    private class ModificationWatcher(IDatabaseModificationWatcher inner, Action onInterrupted, Action afterLocking = null)
        : IDatabaseModificationWatcher
    {
      public void BeforeModifyDatabases()
      {
        try
        {
          inner?.BeforeModifyDatabases();
        }
        catch (Java.Lang.InterruptedException)
        {
          onInterrupted();
          throw;
        }

        try
        {
          afterLocking?.Invoke();
        }
        catch
        {
          inner?.AfterModifyDatabases();
          throw;
        }
      }

      public void AfterModifyDatabases()
      {
        inner?.AfterModifyDatabases();
      }
    }

    private static SyncDiffSnapshot TryCaptureSnapshot(Database db)
    {
      try
      {
        return db?.CaptureSyncDiffSnapshot();
      }
      catch
      {
        return null;
      }
    }

    private static SyncDiffSnapshot TryCaptureSnapshotFromBytes(Database db, byte[] bytes)
    {
      if (db == null || bytes == null || bytes.Length == 0)
        return null;

      try
      {
        return db.CaptureSyncDiffSnapshotFromStream(new MemoryStream(bytes), ownKeyWinsTie: false);
      }
      catch
      {
        return null;
      }
    }

    private static SyncChangeSummary TryComputeSingleDirectionSummary(
        SyncDiffSnapshot before,
        SyncDiffSnapshot after,
        SyncChangeDirection direction)
    {
      if (before == null || after == null)
        return null;
      try
      {
        var summary = SyncDiffEngine.ComputeSingleDirection(before, after, direction, DateTimeOffset.UtcNow);
        return summary.HasChanges ? summary : null;
      }
      catch
      {
        return null;
      }
    }

    private static SyncChangeSummary TryComputeMergedSummary(
        SyncDiffSnapshot beforeLocal,
        SyncDiffSnapshot beforeRemote,
        SyncDiffSnapshot afterMerged)
    {
      if (beforeLocal == null || beforeRemote == null || afterMerged == null)
        return null;
      try
      {
        var summary = SyncDiffEngine.ComputeMerged(beforeLocal, beforeRemote, afterMerged, DateTimeOffset.UtcNow);
        return summary.HasChanges ? summary : null;
      }
      catch
      {
        return null;
      }
    }

    private void UpdateObservedHashFromBase(CachingFileStorage cachingFileStorage, IOConnectionInfo ioc)
    {
      try
      {
        if (cachingFileStorage.TryGetVersionHashes(ioc, out _, out string syncedBase) && !string.IsNullOrEmpty(syncedBase))
          ObservedRemoteHash = syncedBase;
      }
      catch
      {
      }
    }

    private void Run(int retriesLeft)
    {
      try
      {
        EnsureSyncStarted();
        ThrowIfInterrupted();

        IOConnectionInfo ioc = _database.Ioc;
        IFileStorage fileStorage = _app.GetFileStorage(ioc);
        if (!(fileStorage is CachingFileStorage))
        {
          throw new Exception("Cannot sync a non-cached database!");
        }

        StatusLogger.UpdateMessage(UiStringKey.SynchronizingCachedDatabase);
        CachingFileStorage cachingFileStorage = (CachingFileStorage)fileStorage;

        // Wait (interruptibly) for any in-flight non-blocking local save on this database so we
        // compare and upload the latest cached state rather than racing with an unfinished write.
        _app.WaitForPendingSaves(ioc, interruptible: true);
        ThrowIfInterrupted();

        _database.OtherVersion.Unreadable = UnreadableVersion.None;
        MergeUnmergedCopies(cachingFileStorage, ioc);
        ThrowIfInterrupted();

        // Fast path for storages providing an authoritative remote SHA-256 (e.g. kpwm-sync-v1):
        // skip downloading the full encrypted .kdbx when remoteStat.Sha256 == baseVersionHash && !HasLocalChanges.
        if (!cachingFileStorage.HasLocalChanges(ioc)
            && !_app.HasPendingOrFailedSave(ioc)
            && cachingFileStorage.TryGetRemoteSha256Fast(ioc, out string fastRemoteHash, out bool remoteExists))
        {
          ThrowIfInterrupted();
          if (!remoteExists)
          {
            RemoteFileMissing = true;
            LastSyncException = new FileNotFoundException("Remote vault not found.");
            Kp2aLog.Log("Checking for file change (fast stat): file not found");
            AskToRestoreRemoteFile(cachingFileStorage, ioc, retriesLeft);
            return;
          }

          RemoteFileMissing = false;
          ObservedRemoteHash = fastRemoteHash;
          string fastBaseVersionHash = cachingFileStorage.GetBaseVersionHash(ioc);
          Kp2aLog.Log("Checking for file change (fast stat). Current hash = " + fastRemoteHash + ", baseVersionHash = " + fastBaseVersionHash);
          if (!string.IsNullOrEmpty(fastRemoteHash)
              && string.Equals(fastBaseVersionHash, fastRemoteHash, StringComparison.OrdinalIgnoreCase)
              && !cachingFileStorage.HasLocalChanges(ioc)
              && !_app.HasPendingOrFailedSave(ioc))
          {
            ForgetAnswerIfAllIsReadable();
            CompleteSyncSuccess();
            Finish(true, _app.GetResourceString(UiStringKey.FilesInSync));
            return;
          }
        }

        //download file from remote location and calculate hash:
        StatusLogger.UpdateSubMessage(_app.GetResourceString(UiStringKey.DownloadingRemoteFile));
        string hash;

        MemoryStream remoteData;
        try
        {
          remoteData = GetRemoteDataAndHash(cachingFileStorage, ioc, out hash);
          RemoteFileMissing = false;
          ObservedRemoteHash = hash;
          Kp2aLog.Log("Checking for file change. Current hash = " + hash);
        }
        catch (FileNotFoundException e)
        {
          RemoteFileMissing = true;
          LastSyncException = e;
          Kp2aLog.Log("Checking for file change: file not found");
          AskToRestoreRemoteFile(cachingFileStorage, ioc, retriesLeft);
          return;
        }

        ThrowIfInterrupted();

        //check if remote file was modified:
        var baseVersionHash = cachingFileStorage.GetBaseVersionHash(ioc);
        Kp2aLog.Log("Checking for file change. baseVersionHash = " + baseVersionHash);
        if (baseVersionHash != hash)
        {
          //remote file is modified
          byte[] remoteBytes = remoteData.ToArray();
          bool needsMerge;
          SyncDiffSnapshot beforeRemoteSnap;
          PwDatabase? preloadedRemoteDb = null;
          try
          {
            needsMerge = _database.NeedsMergeWith(
                new MemoryStream(remoteBytes),
                cachingFileStorage.HasOwnVersion(ioc),
                out beforeRemoteSnap,
                out preloadedRemoteDb);
          }
          catch (InvalidCompositeKeyException)
          {
            //the app asks for the password afterwards and synchronizes again
            _database.OtherVersion.Unreadable = UnreadableVersion.SourceFile;
            EndSyncRunning();
            Finish(false, _app.GetResourceString(UiStringKey.master_password_changed_not_synchronized));
            return;
          }

          bool retryWithBackoff = false;
          bool retryWithoutBackoff = false;
          try
          {
            ForgetAnswerIfAllIsReadable();
            if (cachingFileStorage.HasLocalChanges(ioc) || _app.HasPendingOrFailedSave(ioc) || needsMerge)
            {
              ThrowIfInterrupted();
              SyncDiffSnapshot beforeLocalSnap = TryCaptureSnapshot(_database);

              //conflict! need to merge
              //This includes that another device replaced our last upload without having seen it.
              bool origFileChanged = false;
              SaveDb _saveDb = null;
              _saveDb = new SaveDb(_app, new ActionOnOperationFinished(_app,
                  (success, result, activity) =>
                  {
                    if (!success)
                    {
                      EndSyncRunning();
                      Finish(false, result);
                    }
                    else if (_saveDb.OrigFileChangedDuringSave)
                    {
                      origFileChanged = true;
                    }
                    else if (_saveDb.RemoteSaveException is Java.Lang.InterruptedException
                             || _saveDb.RemoteSaveException is Java.IO.InterruptedIOException)
                    {
                      // Local cache persisted the merged DB cleanly, and uploading was interrupted.
                      _app.MarkExternalSaveSucceeded(_database);
                      OnInterrupted();
                    }
                    else if (_saveDb.RemoteSaveException != null)
                    {
                      // Local cache persisted the merged DB cleanly, but uploading to remote failed.
                      LastSyncException = _saveDb.RemoteSaveException;
                      _app.MarkExternalSaveSucceeded(_database);
                      EndSyncRunning();
                      Finish(false, ExceptionUtil.GetErrorMessage(_saveDb.RemoteSaveException), exception: _saveDb.RemoteSaveException);
                    }
                    else
                    {
                      SyncDiffSnapshot afterMergedSnap = TryCaptureSnapshot(_database);
                      LastChangeSummary = TryComputeMergedSummary(beforeLocalSnap, beforeRemoteSnap, afterMergedSnap);
                      UpdateObservedHashFromBase(cachingFileStorage, ioc);
                      CompleteSyncSuccess();
                      _app.MarkExternalSaveSucceeded(_database);
                      Finish(true, _app.GetResourceString(UiStringKey.SynchronizedDatabaseSuccessfully));
                    }
                  }), _database, false, remoteData, new ModificationWatcher(_modificationWatcher, OnInterrupted), preloadedRemoteDb);
              _saveDb.SetStatusLogger(StatusLogger);
              _saveDb.DoNotSetStatusLoggerMessage = true; //Keep "sync db" as main message
              _saveDb.SyncInBackground = false;
              //a synchronization merges without a question, so this returns when it has finished
              _saveDb.Run();

              if (_saveDb.WasInterrupted)
              {
                OnInterrupted();
                return;
              }

              _database.UpdateGlobals();

              _app.MarkAllGroupsAsDirty();

              if (origFileChanged)
              {
                retryWithBackoff = true;
              }
            }
            else
            {
              //only the remote file was modified -> adopt already-decrypted remote database.
              SyncDiffSnapshot beforeLocalSnap = TryCaptureSnapshot(_database);
              bool savedInTheMeantime = false;
              bool closedInTheMeantime = false;
              //Replace the cache and the open database together, but only if nothing was saved since we compared them
              var watcher = new ModificationWatcher(_modificationWatcher, OnInterrupted, () =>
              {
                //loading would open it again without a password
                closedInTheMeantime = !_app.OpenDatabases.Any(db => db.Ioc.IsSameFileAs(ioc));
                if (closedInTheMeantime)
                  throw new InvalidOperationException("The database was closed while it was loaded again.");
                savedInTheMeantime = _app.HasPendingOrFailedSave(ioc)
                    || !cachingFileStorage.SeedLocalCacheIfUnchanged(ioc, remoteBytes, baseVersionHash);
                if (savedInTheMeantime)
                  throw new InvalidOperationException("The database was saved while it was loaded again.");
              });
              var onFinished = new ActionOnOperationFinished(_app, (success, result, activity) =>
              {
                if (savedInTheMeantime)
                  return;
                if (!success)
                {
                  // A full lock can also occur right after SeedLocalCacheIfUnchanged; LoadDatabase
                  // with ReplaceOpenDatabaseOnly refuses to re-add the closed database.
                  closedInTheMeantime |= !_app.OpenDatabases.Any(db => db.Ioc.IsSameFileAs(ioc));
                  EndSyncRunning();
                  Finish(false, closedInTheMeantime ? "" : result);
                }
                else
                {
                  Database reloaded = _app.OpenDatabases.FirstOrDefault(db => db.Ioc.IsSameFileAs(ioc));
                  if (reloaded != null)
                  {
                    reloaded.OtherVersion = _database.OtherVersion;
                    var shadowResult = _database.RunReadOnlyShadowCheck(reloaded, ownKeyWinsTie: false);
                    KeePassLib.KeepasswmCore.MergeShadowStatsService.Record(shadowResult);
                    SyncDiffSnapshot afterReloadSnap = TryCaptureSnapshot(reloaded);
                    LastChangeSummary = TryComputeSingleDirectionSummary(beforeLocalSnap, afterReloadSnap, SyncChangeDirection.Received);
                  }

                  UpdateObservedHashFromBase(cachingFileStorage, ioc);
                  CompleteSyncSuccess(reloaded);

                  new Handler(Looper.MainLooper).Post(() =>
                              {
                                (reloaded ?? _database).UpdateGlobals();

                                _app.MarkAllGroupsAsDirty();
                                Finish(true, _app.GetResourceString(UiStringKey.SynchronizedDatabaseSuccessfully));
                              });
                }
              });
              //remoteData comes from the source file, so no further sync is required afterwards
              var _loadDb = new LoadDb(_app, ioc,
                  Task.FromResult(new PreloadedDatabaseData
                  {
                    Data = remoteData,
                    RequiresSubsequentSync = false,
                    PreloadedDatabase = preloadedRemoteDb,
                    PreloadedFormat = _database.DatabaseFormat
                  }),
                  _database.KpDatabase.MasterKey, null, onFinished, true, false, watcher);
              _loadDb.ReplaceOpenDatabaseOnly = true;
              _loadDb.SetStatusLogger(StatusLogger);
              _loadDb.DoNotSetStatusLoggerMessage = true; //Keep "sync db" as main message
              _loadDb.Run();

              //the open database is still the one with the new change, so merge it
              if (savedInTheMeantime)
              {
                retryWithoutBackoff = true;
              }
            }
          }
          finally
          {
            if (preloadedRemoteDb != null
                && !_app.OpenDatabases.Any(db => ReferenceEquals(db.KpDatabase, preloadedRemoteDb)))
            {
              preloadedRemoteDb.Close();
            }
            preloadedRemoteDb = null;
          }

          // Retry outside the finally block so the previous decrypted PwDatabase is closed
          // before downloading and decrypting the fresher remote version.
          if (retryWithBackoff)
          {
            ThrowIfInterrupted();
            Retry(retriesLeft);
          }
          else if (retryWithoutBackoff)
          {
            ThrowIfInterrupted();
            Retry(retriesLeft, backoffBeforeRetry: false);
          }
        }
        else
        {
          //remote file is unmodified
          ForgetAnswerIfAllIsReadable();

          if (cachingFileStorage.HasLocalChanges(ioc))
          {
            ThrowIfInterrupted();
            byte[] remoteBytes = remoteData.ToArray();
            //but we have local changes -> upload:
            StatusLogger.UpdateSubMessage(_app.GetResourceString(UiStringKey.UploadingFile));
            try
            {
              cachingFileStorage.UpdateRemoteFile(ioc,
                  _app.GetBooleanPreference(PreferenceKey.UseFileTransactions), hash);
            }
            catch (SourceFileChangedException)
            {
              ThrowIfInterrupted();
              Retry(retriesLeft);
              return;
            }
            StatusLogger.UpdateSubMessage("");
            var shadowResult = _database.RunReadOnlyShadowCheck(
                new MemoryStream(remoteBytes),
                ownKeyWinsTie: false,
                out var beforeRemoteSnap);
            KeePassLib.KeepasswmCore.MergeShadowStatsService.Record(shadowResult);
            beforeRemoteSnap ??= TryCaptureSnapshotFromBytes(_database, remoteBytes);
            SyncDiffSnapshot afterLocalSnap = TryCaptureSnapshot(_database);
            LastChangeSummary = TryComputeSingleDirectionSummary(beforeRemoteSnap, afterLocalSnap, SyncChangeDirection.Sent);
            UpdateObservedHashFromBase(cachingFileStorage, ioc);
            CompleteSyncSuccess();
            Finish(true, _app.GetResourceString(UiStringKey.SynchronizedDatabaseSuccessfully));
          }
          else
          {
            CompleteSyncSuccess();
            //files are in sync: just set the result
            Finish(true, _app.GetResourceString(UiStringKey.FilesInSync));
          }
        }
      }
      catch (Java.Lang.InterruptedException e)
      {
        OnInterrupted();
        Kp2aLog.LogUnexpectedError(e);
        //no Finish()
      }
      catch (Java.IO.InterruptedIOException e)
      {
        OnInterrupted();
        Kp2aLog.LogUnexpectedError(e);
        //no Finish()
      }
      catch (Exception e)
      {
        LastSyncException = e;
        EndSyncRunning();
        Kp2aLog.LogUnexpectedError(e);
        Finish(false, ExceptionUtil.GetErrorMessage(e), exception: e);
      }

    }

    /// <summary>
    /// Merges all readable copies of this device which were set aside when the database was opened
    /// with a master password changed on another device, or when the app was locked before they
    /// were saved, then saves once to cache and deletes only the merged copies after saving succeeds.
    /// Any copy that cannot be opened is kept and flagged without blocking the others.
    /// </summary>
    private void MergeUnmergedCopies(CachingFileStorage cachingFileStorage, IOConnectionInfo ioc)
    {
      string[] unmergedCopies = cachingFileStorage.GetUnmergedCopies(ioc);
      if (unmergedCopies.Length == 0)
        return;

      var mergedPaths = new List<string>();
      var shadowResults = new List<KeePassLib.KeepasswmCore.ShadowComparisonResult>();
      _modificationWatcher?.BeforeModifyDatabases();
      try
      {
        foreach (string path in unmergedCopies)
        {
          try
          {
            _database.MergeOtherVersion(new MemoryStream(File.ReadAllBytes(path)), true, out var shadowResult);
            mergedPaths.Add(path);
            if (shadowResult != null)
              shadowResults.Add(shadowResult);
          }
          catch (Exception e)
          {
            Kp2aLog.Log("Could not open the unmerged copy: " + e.Message);
            _database.OtherVersion.Unreadable = UnreadableVersion.UnmergedCopy;
          }
        }
      }
      finally
      {
        _modificationWatcher?.AfterModifyDatabases();
      }

      if (mergedPaths.Count == 0)
        return;

      // Only to the cache, like a change which was made offline. The synchronization uploads or merges it.
      var offlineStorage = (CachingFileStorage)_app.GetFileStorage(ioc);
      offlineStorage.IsOffline = true;
      offlineStorage.WarnWhenSaveToRemoteFails = false;
      _database.SaveData(offlineStorage);
      _app.MarkExternalSaveSucceeded(_database);

      foreach (string path in mergedPaths)
      {
        File.Delete(path);
      }

      foreach (var shadowResult in shadowResults)
      {
        KeePassLib.KeepasswmCore.MergeShadowStatsService.Record(shadowResult);
      }

      // An entered password was right for at least one copy, even if another copy needs a different one.
      _database.OtherVersion.Answered = null;
      new Handler(Looper.MainLooper).Post(() =>
      {
        _database.UpdateGlobals();
        _app.MarkAllGroupsAsDirty();
      });
    }

    /// <summary>
    /// The next version with another master key is a new question
    /// </summary>
    private void ForgetAnswerIfAllIsReadable()
    {
      if (_database.OtherVersion.Unreadable == UnreadableVersion.None)
        _database.OtherVersion.Answered = null;
    }

    private static MemoryStream GetRemoteDataAndHash(CachingFileStorage cachingFileStorage, IOConnectionInfo ioc, out string hash)
    {
      try
      {
        return cachingFileStorage.GetRemoteDataAndHash(ioc, out hash);
      }
      catch (FileNotFoundException)
      {
        Kp2aLog.Log("Source file not found, checking again.");
        Java.Lang.Thread.Sleep((long)MissingFileRetryDelay.TotalMilliseconds);
        return cachingFileStorage.GetRemoteDataAndHash(ioc, out hash);
      }
    }

    /// <summary>
    /// Starts again after the source file or the cache was changed. Nothing was uploaded then.
    /// </summary>
    private void Retry(int retriesLeft, bool backoffBeforeRetry = true)
    {
      Kp2aLog.Log("Source file or cache changed during synchronization. Retries left: " + retriesLeft);
      if (retriesLeft > 0)
      {
        if (backoffBeforeRetry)
        {
          ThrowIfInterrupted();
          int delayMs = RetryBackoffDelayMsProvider != null
              ? RetryBackoffDelayMsProvider()
              : DefaultRetryBackoffDelayMs();
          if (delayMs > 0)
          {
            Java.Lang.Thread.Sleep(delayMs);
            ThrowIfInterrupted();
          }
        }
        Run(retriesLeft - 1);
        return;
      }
      EndSyncRunning();
      Finish(false, _app.GetResourceString(UiStringKey.source_file_keeps_changing));
    }

    private void AskToRestoreRemoteFile(CachingFileStorage cachingFileStorage, IOConnectionInfo ioc, int retriesLeft)
    {
      if (!_app.OpenDatabases.Any(db => db.Ioc.IsSameFileAs(ioc)))
      {
        //locked in the meantime
        EndSyncRunning();
        Finish(false, _app.GetResourceString(UiStringKey.source_file_missing_not_restored));
        return;
      }
      string iocKey = ioc?.Path ?? string.Empty;
      _app.AskYesNoCancel(UiStringKey.source_file_missing_title, UiStringKey.source_file_missing_message,
          UiStringKey.source_file_missing_restore,
          UiStringKey.no,
          (sender, args) => RunInWorkerThread(() =>
          {
            SyncGate gate = null;
            try
            {
              gate = AcquireSyncGate(iocKey);
              ThrowIfInterrupted();
              StatusLogger.UpdateSubMessage(_app.GetResourceString(UiStringKey.RestoringRemoteFile));
              try
              {
                cachingFileStorage.UpdateRemoteFile(ioc,
                    _app.GetBooleanPreference(PreferenceKey.UseFileTransactions), IConditionalReplace.NoFile);
              }
              catch (SourceFileChangedException)
              {
                //the file is back
                ThrowIfInterrupted();
                Retry(retriesLeft);
                return;
              }
              RemoteFileMissing = false;
              UpdateObservedHashFromBase(cachingFileStorage, ioc);
              CompleteSyncSuccess();
              Finish(true, _app.GetResourceString(UiStringKey.SynchronizedDatabaseSuccessfully));
            }
            catch (Java.Lang.InterruptedException e)
            {
              OnInterrupted();
              Kp2aLog.LogUnexpectedError(e);
            }
            catch (Java.IO.InterruptedIOException e)
            {
              OnInterrupted();
              Kp2aLog.LogUnexpectedError(e);
            }
            finally
            {
              if (gate != null)
                ReleaseSyncGate(iocKey, gate);
            }
          }),
          null,
          //also called if the app is locked before the user answers
          (sender, args) =>
          {
            EndSyncRunning();
            Finish(false, _app.GetResourceString(UiStringKey.source_file_missing_not_restored));
          });
    }

    private void RunInWorkerThread(Action action)
    {
      new Java.Lang.Thread(() =>
      {
        try
        {
          action();
        }
        catch (Exception e)
        {
          LastSyncException = e;
          EndSyncRunning();
          Kp2aLog.LogUnexpectedError(e);
          Finish(false, ExceptionUtil.GetErrorMessage(e), exception: e);
        }
      }).Start();
    }

  }
}
