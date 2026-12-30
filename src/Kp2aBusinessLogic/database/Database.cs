/*
This file is part of Keepass2Android, Copyright 2013 Philipp Crocoll. This file is based on Keepassdroid, Copyright Brian Pellin.

  Keepass2Android is free software: you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation, either version 2 of the License, or
  (at your option) any later version.

  Keepass2Android is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.
  */

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Security.Cryptography;
using System.Text;
using Java.Lang;
using KeePassLib;
using KeePassLib.Keys;
using KeePassLib.Serialization;
using keepass2android.Io;
using KeePassLib.Interfaces;
using KeePassLib.Utility;
using Exception = System.Exception;
using String = System.String;

namespace keepass2android
{

  public class Database
  {
    public HashSet<IStructureItem> Elements = new HashSet<IStructureItem>();
    public Dictionary<PwUuid, PwGroup> GroupsById = new Dictionary<PwUuid, PwGroup>(new PwUuidEqualityComparer());
    public Dictionary<PwUuid, PwEntry> EntriesById = new Dictionary<PwUuid, PwEntry>(new PwUuidEqualityComparer());
    public PwGroup Root;
    public PwDatabase KpDatabase;
    public IOConnectionInfo Ioc
    {
      get
      {

        return KpDatabase?.IOConnectionInfo;

      }
    }

    /// <summary>
    /// if an OTP key was used, this property tells the location of the OTP auxiliary file.
    /// Must be set after loading.
    /// </summary>
    public IOConnectionInfo OtpAuxFileIoc { get; set; }

    public string LastFileVersion;
    public SearchDbHelper SearchHelper;

    public IDrawableFactory DrawableFactory;

    readonly IKp2aApp _app;

    private readonly object _syncStateLock = new object();
    private long _syncGeneration;
    private long _activeSyncGeneration;

    /// <summary>
    /// Time when this database was last loaded/synchronized
    /// </summary>
    private DateTime lastSyncTime_ = DateTime.MaxValue;
    public DateTime LastSyncTime
    {
      get
      {
        lock (_syncStateLock)
          return lastSyncTime_;
      }
      set
      {
        lock (_syncStateLock)
        {
          lastSyncTime_ = value;
          SynchronizationPending = false;
          _activeSyncGeneration = 0;
        }
      }
    }

    /// <summary>
    /// If true, background synchronization was requested but not performed e.g. due to network connectivity
    /// </summary>
    public bool SynchronizationPending { get; set; } = false;

    /// <summary>
    /// True while a synchronization is running
    /// </summary>
    public bool SynchronizationRunning
    {
      get
      {
        lock (_syncStateLock)
          return _activeSyncGeneration != 0;
      }
      set
      {
        lock (_syncStateLock)
        {
          if (value)
          {
            if (_activeSyncGeneration == 0)
              _activeSyncGeneration = ++_syncGeneration;
          }
          else
          {
            _activeSyncGeneration = 0;
          }
        }
      }
    }

    /// <summary>
    /// Marks a synchronization run as active and returns its unique ownership token so an
    /// interrupted earlier sync cannot clear <see cref="SynchronizationRunning"/> for a newer sync.
    /// </summary>
    public long BeginSynchronization()
    {
      lock (_syncStateLock)
      {
        _activeSyncGeneration = ++_syncGeneration;
        return _activeSyncGeneration;
      }
    }

    /// <summary>
    /// Clears <see cref="SynchronizationRunning"/> only if <paramref name="generation"/> is still
    /// the active synchronization token.
    /// </summary>
    public void EndSynchronization(long generation)
    {
      if (generation == 0)
        return;

      lock (_syncStateLock)
      {
        if (_activeSyncGeneration == generation)
          _activeSyncGeneration = 0;
      }
    }

    /// <summary>
    /// Records a successful sync timestamp and clears <see cref="SynchronizationRunning"/> only if
    /// <paramref name="generation"/> is still the active synchronization token.
    /// </summary>
    public void CompleteSynchronization(long generation, DateTime syncTime)
    {
      lock (_syncStateLock)
      {
        lastSyncTime_ = syncTime;
        SynchronizationPending = false;
        if (_activeSyncGeneration == generation)
          _activeSyncGeneration = 0;
      }
    }

    public Database(IDrawableFactory drawableFactory, IKp2aApp app)
    {
      DrawableFactory = drawableFactory;
      _app = app;
      CanWrite = true; //default
    }

    private IDatabaseFormat _databaseFormat = new KdbxDatabaseFormat(KdbxFormat.Default);
    private bool? _hasTotpEntries;

    public bool ReloadRequested { get; set; }

    public bool DidOpenFileChange()
    {
      return _app.GetFileStorage(Ioc).CheckForFileChangeFast(Ioc, LastFileVersion);
    }


    /// <summary>
    /// Do not call this method directly. Call App.Kp2a.LoadDatabase instead.
    /// </summary>
    public void LoadData(IKp2aApp app, IOConnectionInfo iocInfo, MemoryStream databaseData, CompositeKey compositeKey, IKp2aStatusLogger status, IDatabaseFormat databaseFormat)
    {
      PwDatabase pwDatabase = new PwDatabase();

      IFileStorage fileStorage = _app.GetFileStorage(iocInfo);
      Kp2aLog.Log("LoadData: Retrieving stream");
      Stream s = databaseData ?? fileStorage.OpenFileForRead(iocInfo);
      Kp2aLog.Log("LoadData: GetCurrentFileVersion");
      var fileVersion = _app.GetFileStorage(iocInfo).GetCurrentFileVersionFast(iocInfo);
      Kp2aLog.Log("LoadData: PopulateDatabaseFromStream");
      PopulateDatabaseFromStream(pwDatabase, s, iocInfo, compositeKey, status, databaseFormat);
      LastFileVersion = fileVersion;

      status.UpdateSubMessage("");

      Root = pwDatabase.RootGroup;
      PopulateGlobals(Root);


      KpDatabase = pwDatabase;
      SearchHelper = new SearchDbHelper(app);

      _databaseFormat = databaseFormat;
      _hasTotpEntries = null;

      CanWrite = databaseFormat.CanWrite && !fileStorage.IsReadOnly(iocInfo);
    }

    /// <summary>
    /// Adopts an already-decrypted <see cref="PwDatabase"/> (for example, produced by
    /// <see cref="NeedsMergeWith"/> during a fast-forward sync pull) without running KDF decryption
    /// a second time. Mirrors <see cref="LoadData"/> post-load initialization.
    /// </summary>
    public void LoadPreloadedData(IKp2aApp app, IOConnectionInfo iocInfo, PwDatabase preloadedDatabase, CompositeKey compositeKey, IKp2aStatusLogger status, IDatabaseFormat databaseFormat)
    {
      if (preloadedDatabase == null)
        throw new ArgumentNullException(nameof(preloadedDatabase));
      if (!preloadedDatabase.IsOpen || preloadedDatabase.RootGroup == null)
        throw new InvalidOperationException("Preloaded database is not open.");
      if (compositeKey != null && !ReferenceEquals(preloadedDatabase.MasterKey, compositeKey))
        throw new InvalidOperationException("Preloaded database master key does not match requested key.");

      IFileStorage fileStorage = _app.GetFileStorage(iocInfo);
      Kp2aLog.Log("LoadPreloadedData: GetCurrentFileVersion");
      var fileVersion = fileStorage.GetCurrentFileVersionFast(iocInfo);

      if (preloadedDatabase.IOConnectionInfo == null || !preloadedDatabase.IOConnectionInfo.IsSameFileAs(iocInfo))
        throw new InvalidOperationException("Preloaded database IOConnectionInfo does not match target IOC.");
      preloadedDatabase.Modified = false;
      LastFileVersion = fileVersion;

      status.UpdateSubMessage("");

      Root = preloadedDatabase.RootGroup;
      PopulateGlobals(Root);

      KpDatabase = preloadedDatabase;
      SearchHelper = new SearchDbHelper(app);

      _databaseFormat = databaseFormat;
      _hasTotpEntries = null;

      CanWrite = databaseFormat.CanWrite && !fileStorage.IsReadOnly(iocInfo);
    }

    /// <summary>
    /// Indicates whether it is possible to make changes to this database
    /// </summary>
    public bool CanWrite { get; set; }

    /// <summary>
    /// True when this database can be saved in the background (excludes seed-based hardware keys).
    /// </summary>
    public bool CanSaveInBackground => KpDatabase?.CanSaveInBackground == true;

    public IDatabaseFormat DatabaseFormat
    {
      get { return _databaseFormat; }
      set { _databaseFormat = value; }
    }

    public string IocAsHexString()
    {
      return IoUtil.IocAsHexString(Ioc);
    }

    public static string GetFingerprintPrefKey(IOConnectionInfo ioc)
    {
      var iocAsHexString = IoUtil.IocAsHexString(ioc);

      return "kp2a_ioc_" + iocAsHexString;
    }


    public static string GetFingerprintModePrefKey(IOConnectionInfo ioc)
    {
      return GetFingerprintPrefKey(ioc) + "_mode";
    }

    public string CurrentFingerprintPrefKey
    {
      get { return GetFingerprintPrefKey(Ioc); }
    }

    public string CurrentFingerprintModePrefKey
    {
      get { return GetFingerprintModePrefKey(Ioc); }
    }

    protected virtual void PopulateDatabaseFromStream(PwDatabase pwDatabase, Stream s, IOConnectionInfo iocInfo, CompositeKey compositeKey, IKp2aStatusLogger status, IDatabaseFormat databaseFormat)
    {
      IFileStorage fileStorage = _app.GetFileStorage(iocInfo);
      var filename = fileStorage.GetFilenameWithoutPathAndExt(iocInfo);
      pwDatabase.Open(s, filename, iocInfo, compositeKey, status, databaseFormat);
    }


    public PwGroup SearchForText(String str)
    {
      PwGroup group = SearchHelper.SearchForText(this, str);

      return group;

    }

    public PwGroup Search(SearchParameters searchParams, IDictionary<PwUuid, KeyValuePair<string, string>> resultContexts)
    {
      if (SearchHelper == null)
        throw new Exception("SearchHelper is null");
      return SearchHelper.Search(this, searchParams, resultContexts);
    }


    /// <summary>
    /// Returns the entries which are linked to the given website or app, closest matches first.
    /// </summary>
    public PwGroup SearchForUrl(String url)
    {
      return SearchHelper.SearchForUrl(this, url);
    }

    /// <summary>
    /// Returns the entries which may already contain a login for the given website or app. Not for suggesting logins.
    /// </summary>
    public List<PwEntry> FindEntriesOfSameSite(string url)
    {
      return SearchHelper.FindEntriesOfSameSite(this, url);
    }

    public PwGroup SearchForUuid(String uuid)
    {
      PwGroup group = SearchHelper.SearchForUuid(this, uuid);

      return group;

    }

    /// <summary>
    /// Returns all entries whose <c>KPEX_PASSKEY_RELYING_PARTY</c> extra field
    /// exactly matches <paramref name="relyingParty"/> (case-insensitive).
    /// </summary>
    public PwGroup SearchForRelyingParty(string relyingParty)
    {
      return SearchHelper.SearchForRelyingParty(this, relyingParty);
    }


    /// <summary>
    /// What is known about versions of this database with another master key
    /// </summary>
    public OtherVersionState OtherVersion { get; set; } = new OtherVersionState();

    /// <summary>
    /// Opens another version of this database, using the same master key or OtherVersion.MasterKey
    /// </summary>
    /// <param name="ownKeyWinsTie">see MasterKeyUtil.Merge</param>
    public PwDatabase OpenOtherVersion(Stream stream, bool ownKeyWinsTie = false)
    {
      var data = new MemoryStream();
      stream.CopyTo(data);
      try
      {
        return OpenOtherVersion(data.ToArray(), KpDatabase.MasterKey);
      }
      catch (InvalidCompositeKeyException) when (OtherVersion.MasterKey != null)
      {
        PwDatabase other = OpenOtherVersion(data.ToArray(), OtherVersion.MasterKey);
        //the user has to confirm by entering it that this key is used again
        if (!OtherVersion.IsMasterKeyEntered && MasterKeyUtil.UsesKeyOf(KpDatabase, other, ownKeyWinsTie))
        {
          other.Close();
          throw;
        }
        return other;
      }
    }

    private PwDatabase OpenOtherVersion(byte[] data, CompositeKey masterKey)
    {
      PwDatabase other = new PwDatabase();
      string filename = _app.GetFileStorage(Ioc).GetFilenameWithoutPathAndExt(Ioc);
      IDatabaseFormat format = DatabaseFormat is KdbxDatabaseFormat kdbxFormat
          ? new KdbxDatabaseFormat(kdbxFormat.Format)
          : DatabaseFormat;
      other.Open(new MemoryStream(data), filename, Ioc.CloneDeep(), masterKey, null, format);
      return other;
    }

    /// <summary>
    /// False if another version of this database can simply be used instead of this one
    /// </summary>
    /// <param name="hasOwnVersion">True if this device wrote a version which the other one may not contain</param>
    public bool NeedsMergeWith(Stream otherVersion, bool hasOwnVersion)
    {
      return NeedsMergeWith(otherVersion, hasOwnVersion, out _);
    }

    public bool NeedsMergeWith(Stream otherVersion, bool hasOwnVersion, out SyncDiffSnapshot remoteSnapshot)
    {
      PwDatabase? preloadedRemoteDb = null;
      try
      {
        return NeedsMergeWith(otherVersion, hasOwnVersion, out remoteSnapshot, out preloadedRemoteDb);
      }
      finally
      {
        preloadedRemoteDb?.Close();
      }
    }

    /// <summary>
    /// Decrypts <paramref name="otherVersion"/> once, checks whether a merge is required, captures
    /// the diff snapshot, and returns the already-decrypted <paramref name="preloadedRemoteDb"/> so
    /// callers can adopt it (fast-forward pull) or merge directly from it without running KDF twice.
    /// Caller owns <paramref name="preloadedRemoteDb"/> and must close it unless adopted.
    /// </summary>
    public bool NeedsMergeWith(
        Stream otherVersion,
        bool hasOwnVersion,
        out SyncDiffSnapshot remoteSnapshot,
        out PwDatabase? preloadedRemoteDb)
    {
      preloadedRemoteDb = null;
      PwDatabase? other = null;
      try
      {
        other = OpenOtherVersion(otherVersion);
        bool localProtectTitle = KpDatabase?.MemoryProtection?.ProtectTitle == true;
        remoteSnapshot = CaptureSyncDiffSnapshot(other, forceProtectTitle: localProtectTitle);
        bool needsMerge = other.MasterKey != KpDatabase.MasterKey
            || (hasOwnVersion && !DatabaseComparison.ContainsAllChanges(other, KpDatabase));
        preloadedRemoteDb = other;
        other = null;
        return needsMerge;
      }
      finally
      {
        other?.Close();
      }
    }

    /// <summary>
    /// Merges another version of this database into this one, and takes over its master key if that was changed later.
    /// Does not run a shadow check (use the 3-argument overload when recording shadow-check diagnostics,
    /// so secondary live-database replays under write locks do not duplicate shadow work).
    /// </summary>
    public void MergeOtherVersion(Stream otherVersion, bool ownKeyWinsTie = false)
    {
      PwDatabase? other = null;
      try
      {
        other = OpenOtherVersion(otherVersion, ownKeyWinsTie);
        MergeOtherVersion(other, ownKeyWinsTie);
      }
      finally
      {
        other?.Close();
      }
    }

    public void MergeOtherVersion(PwDatabase other, bool ownKeyWinsTie = false)
    {
      if (other == null)
        throw new ArgumentNullException(nameof(other));

      CompositeKey ownKey = KpDatabase.MasterKey;
      MasterKeyUtil.Merge(KpDatabase, other, ownKeyWinsTie);
      if (KpDatabase.MasterKey != ownKey)
        OtherVersion.RememberMasterKey(ownKey);
    }

    /// <summary>
    /// Merges another version of this database into this one while running a read-only
    /// side-by-side shadow check against Rust <c>keepasswm_core</c> <c>merge.plan</c> (v1).
    /// C# <see cref="MasterKeyUtil.Merge"/> remains 100% authoritative; any shadow error is
    /// caught cleanly and never alters or fails the real merge.
    /// </summary>
    public void MergeOtherVersion(
        Stream otherVersion,
        bool ownKeyWinsTie,
        out KeePassLib.KeepasswmCore.ShadowComparisonResult? shadowResult)
    {
      PwDatabase? other = null;
      try
      {
        other = OpenOtherVersion(otherVersion, ownKeyWinsTie);
        MergeOtherVersion(other, ownKeyWinsTie, out shadowResult);
      }
      finally
      {
        other?.Close();
      }
    }

    public void MergeOtherVersion(
        PwDatabase other,
        bool ownKeyWinsTie,
        out KeePassLib.KeepasswmCore.ShadowComparisonResult? shadowResult)
    {
      if (other == null)
        throw new ArgumentNullException(nameof(other));

      shadowResult = null;
      CompositeKey ownKey = KpDatabase.MasterKey;

      KeePassLib.KeepasswmCore.PreMergeSnapshot? pre = null;
      try
      {
        pre = KeePassLib.KeepasswmCore.MergeShadowCheck.CapturePreMerge(KpDatabase, other);
      }
      catch (Exception)
      {
        // Shadow pre-capture must never break or throw out of a real sync merge.
        shadowResult = KeePassLib.KeepasswmCore.ShadowComparisonResult.CreateCoreError();
      }

      MasterKeyUtil.Merge(KpDatabase, other, ownKeyWinsTie);
      if (KpDatabase.MasterKey != ownKey)
        OtherVersion.RememberMasterKey(ownKey);

      if (pre != null)
      {
        try
        {
          shadowResult = KeePassLib.KeepasswmCore.MergeShadowCheck.RunShadowCheck(pre, KpDatabase);
        }
        catch (Exception)
        {
          // Shadow comparison must never break or throw out of a real sync merge.
          shadowResult = KeePassLib.KeepasswmCore.ShadowComparisonResult.CreateCoreError();
        }
      }
    }

    /// <summary>
    /// Runs an isolated, read-only side-by-side shadow check comparing C# <see cref="MasterKeyUtil.Merge"/>
    /// against Rust <c>keepasswm_core</c> <c>merge.plan</c> (v1) for two already-decrypted databases
    /// (e.g. a fast-forward remote pull in <see cref="SynchronizeCachedDatabase"/>). Both databases are
    /// snapshot-cloned before merging so neither live database is mutated, and all errors are isolated.
    /// </summary>
    public KeePassLib.KeepasswmCore.ShadowComparisonResult RunReadOnlyShadowCheck(
        Database otherDatabase,
        bool ownKeyWinsTie = false)
    {
      if (otherDatabase == null)
        return KeePassLib.KeepasswmCore.ShadowComparisonResult.CreateSkipped();

      PwDatabase? localClone = null;
      PwDatabase? remoteClone = null;
      try
      {
        var rwLock = _app?.DatabasesBackgroundModificationLock;
        bool acquired = false;
        if (rwLock != null && !rwLock.IsReadLockHeld && !rwLock.IsWriteLockHeld)
        {
          rwLock.EnterReadLock();
          acquired = true;
        }
        try
        {
          if (KpDatabase == null || !KpDatabase.IsOpen || KpDatabase.RootGroup == null
              || otherDatabase.KpDatabase == null || !otherDatabase.KpDatabase.IsOpen || otherDatabase.KpDatabase.RootGroup == null)
          {
            return KeePassLib.KeepasswmCore.ShadowComparisonResult.CreateSkipped();
          }
          localClone = KpDatabase.CreateSaveSnapshot();
          remoteClone = otherDatabase.KpDatabase.CreateSaveSnapshot();
        }
        finally
        {
          if (acquired)
            rwLock!.ExitReadLock();
        }

        return RunReadOnlyShadowCheckOnClones(localClone, remoteClone, ownKeyWinsTie);
      }
      catch (Exception)
      {
        return KeePassLib.KeepasswmCore.ShadowComparisonResult.CreateCoreError();
      }
      finally
      {
        localClone?.Close();
        remoteClone?.Close();
      }
    }

    /// <summary>
    /// Runs an isolated, read-only side-by-side shadow check comparing C# <see cref="MasterKeyUtil.Merge"/>
    /// against Rust <c>keepasswm_core</c> <c>merge.plan</c> (v1) between a snapshot of this database
    /// and a serialized KDBX <paramref name="otherVersion"/> stream (e.g. a clean local upload in
    /// <see cref="SynchronizeCachedDatabase"/>). Never mutates this database, skips cleanly if the
    /// database was closed concurrently or if <paramref name="otherVersion"/> uses an unknown master key
    /// (such as after a local master-password change), and catches all errors cleanly.
    /// </summary>
    public KeePassLib.KeepasswmCore.ShadowComparisonResult RunReadOnlyShadowCheck(
        Stream otherVersion,
        bool ownKeyWinsTie = false)
    {
      return RunReadOnlyShadowCheck(otherVersion, ownKeyWinsTie, out _);
    }

    public KeePassLib.KeepasswmCore.ShadowComparisonResult RunReadOnlyShadowCheck(
        Stream otherVersion,
        bool ownKeyWinsTie,
        out SyncDiffSnapshot? remoteSnapshot)
    {
      remoteSnapshot = null;
      if (otherVersion == null)
        return KeePassLib.KeepasswmCore.ShadowComparisonResult.CreateSkipped();

      PwDatabase? localClone = null;
      PwDatabase? remoteClone = null;
      try
      {
        CompositeKey? fallbackKey;
        var rwLock = _app?.DatabasesBackgroundModificationLock;
        bool acquired = false;
        if (rwLock != null && !rwLock.IsReadLockHeld && !rwLock.IsWriteLockHeld)
        {
          rwLock.EnterReadLock();
          acquired = true;
        }
        try
        {
          if (KpDatabase == null || !KpDatabase.IsOpen || KpDatabase.RootGroup == null || KpDatabase.MasterKey == null)
            return KeePassLib.KeepasswmCore.ShadowComparisonResult.CreateSkipped();
          localClone = KpDatabase.CreateSaveSnapshot();
          fallbackKey = OtherVersion?.MasterKey;
        }
        finally
        {
          if (acquired)
            rwLock!.ExitReadLock();
        }

        using var data = new MemoryStream();
        otherVersion.CopyTo(data);
        byte[] remoteBytes = data.ToArray();

        try
        {
          remoteClone = OpenDetachedVersion(remoteBytes, localClone, localClone.MasterKey);
        }
        catch (InvalidCompositeKeyException) when (fallbackKey != null)
        {
          try
          {
            remoteClone = OpenDetachedVersion(remoteBytes, localClone, fallbackKey);
          }
          catch (InvalidCompositeKeyException)
          {
            return KeePassLib.KeepasswmCore.ShadowComparisonResult.CreateSkipped();
          }
        }
        catch (InvalidCompositeKeyException)
        {
          return KeePassLib.KeepasswmCore.ShadowComparisonResult.CreateSkipped();
        }

        remoteSnapshot = CaptureSyncDiffSnapshot(
            remoteClone,
            forceProtectTitle: localClone.MemoryProtection?.ProtectTitle == true);
        return RunReadOnlyShadowCheckOnClones(localClone, remoteClone, ownKeyWinsTie);
      }
      catch (Exception)
      {
        return KeePassLib.KeepasswmCore.ShadowComparisonResult.CreateCoreError();
      }
      finally
      {
        localClone?.Close();
        remoteClone?.Close();
      }
    }

    private PwDatabase OpenDetachedVersion(byte[] data, PwDatabase referenceSnapshot, CompositeKey masterKey)
    {
      PwDatabase other = new PwDatabase();
      string fileName = _app.GetFileStorage(referenceSnapshot.IOConnectionInfo)
          .GetFilenameWithoutPathAndExt(referenceSnapshot.IOConnectionInfo);
      other.New(new IOConnectionInfo(), masterKey, fileName);
      other.MemoryProtection = referenceSnapshot.MemoryProtection.CloneDeep();
      other.MasterKey = masterKey;
      DatabaseFormat.PopulateDatabaseFromStream(other, new MemoryStream(data), null);
      return other;
    }

    private static KeePassLib.KeepasswmCore.ShadowComparisonResult RunReadOnlyShadowCheckOnClones(
        PwDatabase localClone,
        PwDatabase remoteClone,
        bool ownKeyWinsTie)
    {
      KeePassLib.KeepasswmCore.PreMergeSnapshot pre =
          KeePassLib.KeepasswmCore.MergeShadowCheck.CapturePreMerge(localClone, remoteClone);
      if (pre.Skipped)
        return KeePassLib.KeepasswmCore.ShadowComparisonResult.CreateSkipped();

      MasterKeyUtil.Merge(localClone, remoteClone, ownKeyWinsTie);
      return KeePassLib.KeepasswmCore.MergeShadowCheck.RunShadowCheck(pre, localClone);
    }

    public void SaveData(IFileStorage fileStorage)
    {

      using (IWriteTransaction trans = fileStorage.OpenWriteTransaction(Ioc, _app.GetBooleanPreference(PreferenceKey.UseFileTransactions)))
      {
        DatabaseFormat.Save(KpDatabase, trans.OpenFile());

        trans.CommitWrite();
      }
      _hasTotpEntries = null;

    }

    /// <summary>
    /// Creates an isolated Database snapshot whose underlying PwDatabase is cloned for background
    /// encryption and writing without racing with subsequent UI edits.
    /// </summary>
    public Database CreateSaveSnapshot()
    {
      PwDatabase kpSnapshot = KpDatabase.CreateSaveSnapshot();
      return new Database(DrawableFactory, _app)
      {
        KpDatabase = kpSnapshot,
        Root = kpSnapshot.RootGroup,
        DatabaseFormat = DatabaseFormat,
        LastFileVersion = LastFileVersion,
        CanWrite = CanWrite,
        OtherVersion = OtherVersion?.Clone() ?? new OtherVersionState()
      };
    }

    /// <summary>
    /// Releases cloned object graphs held by a temporary save snapshot.
    /// </summary>
    public void CloseSnapshot()
    {
      KpDatabase?.Close();
    }

    /// <summary>
    /// Copies the on-disk hash and fast file version produced by a completed snapshot save back onto this database.
    /// </summary>
    public void ApplySavedStateFrom(Database snapshot)
    {
      if (snapshot?.KpDatabase == null || KpDatabase == null)
        return;

      if (snapshot.KpDatabase.HashOfFileOnDisk != null)
      {
        byte[] hashCopy = (byte[])snapshot.KpDatabase.HashOfFileOnDisk.Clone();
        KpDatabase.HashOfFileOnDisk = hashCopy;
        KpDatabase.HashOfLastIO = (byte[])hashCopy.Clone();
      }
      if (snapshot.LastFileVersion != null)
      {
        LastFileVersion = snapshot.LastFileVersion;
      }
    }

    /// <summary>
    /// Updates a queued snapshot's expected on-disk hash/version after an earlier background save
    /// wrote to the same target file, preventing false conflict detection on coalesced saves.
    /// </summary>
    public void ApplyLastWrittenFileState(byte[] hashOfFileOnDisk, string lastFileVersion)
    {
      if (KpDatabase != null && hashOfFileOnDisk != null)
      {
        byte[] hashCopy = (byte[])hashOfFileOnDisk.Clone();
        KpDatabase.HashOfFileOnDisk = hashCopy;
        KpDatabase.HashOfLastIO = (byte[])hashCopy.Clone();
      }
      if (lastFileVersion != null)
      {
        LastFileVersion = lastFileVersion;
      }
    }

    public bool HasTotpEntries
    {
      get
      {
        if (_hasTotpEntries == null)
        {
          _hasTotpEntries = true;
        }
        return _hasTotpEntries.Value;
      }
    }

    private void PopulateGlobals(PwGroup currentGroup, bool checkForDuplicateUuids)
    {

      var childGroups = currentGroup.Groups;
      var childEntries = currentGroup.Entries;

      foreach (PwEntry e in childEntries)
      {
        if (checkForDuplicateUuids)
        {
          if (EntriesById.ContainsKey(e.Uuid))
          {
            throw new DuplicateUuidsException("Same UUID for entries '" + EntriesById[e.Uuid].Strings.ReadSafe(PwDefs.TitleField) + "' and '" + e.Strings.ReadSafe(PwDefs.TitleField) + "'.");
          }

        }
        EntriesById[e.Uuid] = e;
        Elements.Add(e);
      }

      GroupsById[currentGroup.Uuid] = currentGroup;
      Elements.Add(currentGroup);
      foreach (PwGroup g in childGroups)
      {
        if (checkForDuplicateUuids)
        {
          /*Disable check. Annoying for users, no problem for KP2A.
          if (Groups.ContainsKey(g.Uuid))
          {
              throw new DuplicateUuidsException();
          }
           * */
        }
        PopulateGlobals(g);
      }
    }
    private void PopulateGlobals(PwGroup currentGroup)
    {
      PopulateGlobals(currentGroup, _app.CheckForDuplicateUuids);
    }


    public void UpdateGlobals()
    {
      EntriesById.Clear();
      GroupsById.Clear();
      Elements.Clear();
      PopulateGlobals(Root);
    }

    /// <summary>
    /// Captures a lightweight, strictly non-secret snapshot (entry titles, group names, UUIDs,
    /// UTC-second timestamps, and Recycle Bin membership) for computing the in-memory last-sync
    /// change summary. Never reads passwords, usernames, notes, URLs, or protected title fields.
    /// </summary>
    public SyncDiffSnapshot CaptureSyncDiffSnapshot()
    {
      var rwLock = _app?.DatabasesBackgroundModificationLock;
      bool acquired = false;
      if (rwLock != null && !rwLock.IsReadLockHeld && !rwLock.IsWriteLockHeld)
      {
        rwLock.EnterReadLock();
        acquired = true;
      }
      try
      {
        object? editLock = _app?.LiveDatabaseEditLock;
        if (editLock != null)
        {
          lock (editLock)
          {
            return CaptureSyncDiffSnapshot(KpDatabase);
          }
        }
        return CaptureSyncDiffSnapshot(KpDatabase);
      }
      finally
      {
        if (acquired)
          rwLock!.ExitReadLock();
      }
    }

    /// <summary>
    /// Opens another version of this database from <paramref name="otherVersion"/> and captures
    /// its lightweight non-secret snapshot for sync change diffing.
    /// </summary>
    public SyncDiffSnapshot CaptureSyncDiffSnapshotFromStream(Stream otherVersion, bool ownKeyWinsTie = false)
    {
      if (otherVersion == null)
        return SyncDiffSnapshot.Empty;

      PwDatabase? other = null;
      try
      {
        other = OpenOtherVersion(otherVersion, ownKeyWinsTie);
        bool localProtectTitle = KpDatabase?.MemoryProtection?.ProtectTitle == true;
        return CaptureSyncDiffSnapshot(other, forceProtectTitle: localProtectTitle);
      }
      finally
      {
        other?.Close();
      }
    }

    public static SyncDiffSnapshot CaptureSyncDiffSnapshot(PwDatabase? pwDb, bool forceProtectTitle = false)
    {
      if (pwDb?.RootGroup == null)
        return SyncDiffSnapshot.Empty;

      var items = new Dictionary<string, SyncDiffItemSnapshot>(StringComparer.OrdinalIgnoreCase);
      PwUuid? recycleBinUuid = pwDb.RecycleBinEnabled && pwDb.RecycleBinUuid != null && !pwDb.RecycleBinUuid.Equals(PwUuid.Zero)
          ? pwDb.RecycleBinUuid
          : null;
      bool protectTitle = forceProtectTitle || pwDb.MemoryProtection?.ProtectTitle == true;
      var visited = new HashSet<PwGroup>();

      CollectDiffItems(pwDb.RootGroup, isRoot: true, insideRecycleBin: false, recycleBinUuid, protectTitle, visited, items);
      return new SyncDiffSnapshot(items, protectTitle);
    }

    private static void CollectDiffItems(
        PwGroup group,
        bool isRoot,
        bool insideRecycleBin,
        PwUuid? recycleBinUuid,
        bool protectTitle,
        HashSet<PwGroup> visited,
        Dictionary<string, SyncDiffItemSnapshot> items)
    {
      if (group == null || !visited.Add(group))
        return;

      bool isRecycleBinGroup = recycleBinUuid != null && group.Uuid.Equals(recycleBinUuid);
      bool childrenRecycled = insideRecycleBin || isRecycleBinGroup;

      if (!isRoot && !isRecycleBinGroup)
      {
        string uuidHex = group.Uuid.ToHexString();
        string parentHex = group.ParentGroup?.Uuid.ToHexString() ?? string.Empty;
        items[uuidHex] = new SyncDiffItemSnapshot(
            uuidHex,
            isGroup: true,
            safeTitle: group.Name,
            lastModUtcSeconds: ToUtcSeconds(group.LastModificationTime),
            locationChangedUtcSeconds: ToUtcSeconds(group.LocationChanged),
            isRecycled: insideRecycleBin,
            parentUuidHex: parentHex);
      }

      foreach (PwEntry entry in group.Entries)
      {
        if (entry == null)
          continue;

        string uuidHex = entry.Uuid.ToHexString();
        string parentHex = entry.ParentGroup?.Uuid.ToHexString() ?? group.Uuid.ToHexString();
        KeePassLib.Security.ProtectedString? titleField = entry.Strings.Get(PwDefs.TitleField);
        string? safeTitle = (!protectTitle && titleField != null && !titleField.IsProtected)
            ? titleField.ReadString()
            : null;
        items[uuidHex] = new SyncDiffItemSnapshot(
            uuidHex,
            isGroup: false,
            safeTitle: safeTitle,
            lastModUtcSeconds: ToUtcSeconds(entry.LastModificationTime),
            locationChangedUtcSeconds: ToUtcSeconds(entry.LocationChanged),
            isRecycled: childrenRecycled,
            parentUuidHex: parentHex);
      }

      foreach (PwGroup child in group.Groups)
      {
        CollectDiffItems(child, isRoot: false, insideRecycleBin: childrenRecycled, recycleBinUuid, protectTitle, visited, items);
      }
    }

    private static long ToUtcSeconds(DateTime time)
    {
      return TimeUtil.ToUtc(time, true).Ticks / TimeSpan.TicksPerSecond;
    }
  }

  [Serializable]
  public class DuplicateUuidsException : Exception
  {
    public DuplicateUuidsException()
    {
    }

    public DuplicateUuidsException(string message) : base(message)
    {
    }

    protected DuplicateUuidsException(
        SerializationInfo info,
        StreamingContext context) : base(info, context)
    {
    }
  }
}

