/*
This file is part of Keepass2Android, Copyright 2013 Philipp Crocoll. This file is based on Keepassdroid, Copyright Brian Pellin.

  Keepass2Android is free software: you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation, either version 3 of the License, or
  (at your option) any later version.

  Keepass2Android is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.
  */

using System;
using System.Globalization;
using Android.Content;
using Android.Database;
using Android.Database.Sqlite;
using KeePassLib.Serialization;

namespace keepass2android
{
  /// <summary>
  /// Class to store the recent files in a database
  /// </summary>
  public class FileDbHelper
  {

    public const String LastFilename = "lastFile";
    public const String LastKeyfile = "lastKey";

    private const String DatabaseName = "keepass2android";
    private const String FileTable = "files";
    private const int DatabaseVersion = 2;

    private const int MaxFiles = 1000;

    public const String KeyFileId = "_id";
    public const String KeyFileFilename = "fileName";
    public const String KeyFileDisplayname = "displayname";
    public const String KeyFileUsername = "username";
    public const String KeyFilePassword = "password";
    public const String KeyFileCredsavemode = "credSaveMode";
    public const String KeyFileKeyfile = "keyFile";
    public const String KeyFileUpdated = "updated";

    private const String DatabaseCreate =
        "create table " + FileTable + " ( " + KeyFileId + " integer primary key autoincrement, "
            + KeyFileFilename + " text not null, "
            + KeyFileKeyfile + " text, "
            + KeyFileUsername + " text, "
            + KeyFilePassword + " text, "
            + KeyFileCredsavemode + " integer not null,"
            + KeyFileUpdated + " integer not null,"
            + KeyFileDisplayname + " text "
            + ");";

    private readonly Context mCtx;
    private DatabaseHelper mDbHelper;
    private SQLiteDatabase mDb;

    private class DatabaseHelper : SQLiteOpenHelper
    {
      public DatabaseHelper(Context ctx) : base(ctx, FileDbHelper.DatabaseName, null, DatabaseVersion)
      {
      }


      public override void OnCreate(SQLiteDatabase db)
      {
        db.ExecSQL(DatabaseCreate);

      }


      public override void OnUpgrade(SQLiteDatabase db, int oldVersion, int newVersion)
      {
        if (oldVersion == 1)
        {
          db.ExecSQL("alter table " + FileTable + " add column " + KeyFileDisplayname + " text ");
        }

      }

    }

    public FileDbHelper(Context ctx)
    {
      mCtx = ctx;
    }

    public FileDbHelper Open()
    {
      mDbHelper = new DatabaseHelper(mCtx);
      mDb = mDbHelper.WritableDatabase;
      return this;
    }

    public bool IsOpen()
    {
      return mDb.IsOpen;
    }

    public void Close()
    {
      mDb.Close();
    }

    internal static string NormalizeStoredPath(string path)
    {
      return keepass2android.modern.Core.UriCredentialSanitizer.IsSftpUri(path)
          ? keepass2android.modern.Core.UriCredentialSanitizer.StripCredentials(path)
          : path;
    }

    public long CreateFile(IOConnectionInfo ioc, string keyFile, bool updateLastUsageTimestamp, string displayName = "")
    {
      string pathToStore = NormalizeStoredPath(ioc.Path);

      // Check to see if this filename is already used
      ICursor cursor;
      try
      {
        cursor = mDb.Query(true, FileTable, new[] { KeyFileId },
        KeyFileFilename + "=?", new[] { pathToStore }, null, null, null, null);
      }
      catch (Exception)
      {
        return -1;
      }

      IOConnectionInfo iocToStore = ioc.CloneDeep();
      if (ioc.CredSaveMode != IOCredSaveMode.SaveCred)
        iocToStore.Password = "";
      if (ioc.CredSaveMode == IOCredSaveMode.NoSave)
        iocToStore.UserName = "";

      iocToStore.Obfuscate(true);

      long result;
      // If there is an existing entry update it
      if (cursor.Count > 0)
      {
        cursor.MoveToFirst();
        long id = cursor.GetLong(cursor.GetColumnIndexOrThrow(KeyFileId));

        var vals = new ContentValues();
        // Only update the keyfile if explicitly provided. null means "unknown - preserve existing value".
        // An empty string "" is used to intentionally clear the keyfile (e.g. when remember_keyfile is off).
        if (keyFile != null)
          vals.Put(KeyFileKeyfile, keyFile);
        if (updateLastUsageTimestamp)
          vals.Put(KeyFileUpdated, Java.Lang.JavaSystem.CurrentTimeMillis());

        vals.Put(KeyFileUsername, iocToStore.UserName);
        vals.Put(KeyFilePassword, iocToStore.Password);
        vals.Put(KeyFileCredsavemode, (int)iocToStore.CredSaveMode);
        vals.Put(KeyFileDisplayname, displayName);

        result = mDb.Update(FileTable, vals, KeyFileId + " = " + id, null);

        // Otherwise add the new entry
      }
      else
      {
        var vals = new ContentValues();
        vals.Put(KeyFileFilename, pathToStore);
        vals.Put(KeyFileKeyfile, keyFile);
        vals.Put(KeyFileUsername, iocToStore.UserName);
        vals.Put(KeyFilePassword, iocToStore.Password);
        vals.Put(KeyFileCredsavemode, (int)iocToStore.CredSaveMode);
        vals.Put(KeyFileUpdated, updateLastUsageTimestamp ? Java.Lang.JavaSystem.CurrentTimeMillis() : 0);
        vals.Put(KeyFileDisplayname, displayName);

        result = mDb.Insert(FileTable, null, vals);

      }
      // Delete all but the last X records
      try
      {
        DeleteAllBut(MaxFiles);
      }
      catch (Exception ex)
      {
        Android.Util.Log.Error("ex", ex.StackTrace);

      }

      cursor.Close();

      return result;

    }

    private void DeleteAllBut(int limit)
    {
      ICursor cursor = mDb.Query(FileTable, new[] { KeyFileUpdated }, null, null, null, null, KeyFileUpdated);

      if (cursor.Count > limit)
      {
        cursor.MoveToFirst();
        long time = cursor.GetLong(cursor.GetColumnIndexOrThrow(KeyFileUpdated));

        mDb.ExecSQL("DELETE FROM " + FileTable + " WHERE " + KeyFileUpdated + "<" + time + ";");
      }

      cursor.Close();

    }

    public void DeleteAllKeys()
    {
      var vals = new ContentValues();
      vals.Put(KeyFileKeyfile, "");

      mDb.Update(FileTable, vals, null, null);
    }

    public void DeleteFile(String filename)
    {
      string normalized = NormalizeStoredPath(filename);
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
      var removedSftpUris = CollectSftpUrisForRemoval(filename, normalized);
#endif
      mDb.Delete(FileTable, KeyFileFilename + " = ?", new[] { normalized });
      if (!string.Equals(normalized, filename, StringComparison.Ordinal))
        mDb.Delete(FileTable, KeyFileFilename + " = ?", new[] { filename });
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
      PruneUnusedSftpCredentialsBestEffort(removedSftpUris);
#endif
    }

    internal void DeleteExactRawFilename(String rawFilename)
    {
      if (string.IsNullOrEmpty(rawFilename))
        return;
      mDb.Delete(FileTable, KeyFileFilename + " = ?", new[] { rawFilename });
    }

    public void DeleteAll()
    {
      mDb.Delete(FileTable, null, null);
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
      ClearAllSftpCredentialsBestEffort();
#endif
    }

#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
    private System.Collections.Generic.List<string> CollectSftpUrisForRemoval(string rawFilename, string normalizedFilename)
    {
      var removed = new System.Collections.Generic.List<string>();
      if (keepass2android.modern.Core.UriCredentialSanitizer.IsSftpUri(normalizedFilename))
        removed.Add(normalizedFilename);

      try
      {
        string selection = string.Equals(normalizedFilename, rawFilename, StringComparison.Ordinal)
            ? KeyFileFilename + " = ?"
            : KeyFileFilename + " = ? OR " + KeyFileFilename + " = ?";
        string[] args = string.Equals(normalizedFilename, rawFilename, StringComparison.Ordinal)
            ? new[] { normalizedFilename }
            : new[] { normalizedFilename, rawFilename };

        using ICursor cursor = mDb.Query(FileTable, new[] { KeyFileKeyfile }, selection, args, null, null, null);
        if (cursor != null)
        {
          int keyCol = cursor.GetColumnIndexOrThrow(KeyFileKeyfile);
          while (cursor.MoveToNext())
          {
            AddSftpKeyFileUriIfPresent(removed, cursor.GetString(keyCol));
          }
        }
      }
      catch (Exception ex)
      {
        Kp2aLog.Log("Could not inspect SFTP keyfiles before delete: " + ex.Message);
      }

      return removed;
    }

    private void PruneUnusedSftpCredentialsBestEffort(System.Collections.Generic.List<string> removedSftpUris)
    {
      if (removedSftpUris == null || removedSftpUris.Count == 0)
        return;

      try
      {
        var remainingSftpUris = new System.Collections.Generic.List<string>();
        using (ICursor cursor = mDb.Query(FileTable, new[] { KeyFileFilename, KeyFileKeyfile }, null, null, null, null, null))
        {
          if (cursor != null)
          {
            int fileCol = cursor.GetColumnIndexOrThrow(KeyFileFilename);
            int keyCol = cursor.GetColumnIndexOrThrow(KeyFileKeyfile);
            while (cursor.MoveToNext())
            {
              string fn = cursor.GetString(fileCol);
              if (keepass2android.modern.Core.UriCredentialSanitizer.IsSftpUri(fn))
                remainingSftpUris.Add(fn);
              AddSftpKeyFileUriIfPresent(remainingSftpUris, cursor.GetString(keyCol));
            }
          }
        }

        string[] remainingArray = remainingSftpUris.ToArray();
        var sftpStorage = new Keepass2android.Javafilestorage.SftpStorage(mCtx.ApplicationContext ?? mCtx);
        foreach (string removedUri in removedSftpUris)
        {
          sftpStorage.PruneUnusedCredentialsForUri(removedUri, remainingArray);
        }
      }
      catch (Exception ex)
      {
        Kp2aLog.Log("SFTP credential cleanup skipped: " + ex.Message);
      }
    }

    private void ClearAllSftpCredentialsBestEffort()
    {
      try
      {
        var sftpStorage = new Keepass2android.Javafilestorage.SftpStorage(mCtx.ApplicationContext ?? mCtx);
        sftpStorage.ClearAllStoredCredentials();
      }
      catch (Exception ex)
      {
        Kp2aLog.Log("SFTP credential clear skipped: " + ex.Message);
      }
    }

    private static void AddSftpKeyFileUriIfPresent(System.Collections.Generic.List<string> target, string keyFile)
    {
      if (string.IsNullOrEmpty(keyFile))
        return;
      if (keepass2android.modern.Core.UriCredentialSanitizer.IsSftpUri(keyFile))
      {
        target.Add(keyFile);
        return;
      }
      try
      {
        var kfIoc = IOConnectionInfo.UnserializeFromString(keyFile);
        if (keepass2android.modern.Core.UriCredentialSanitizer.IsSftpUri(kfIoc?.Path))
          target.Add(kfIoc.Path);
      }
      catch (Exception)
      {
      }
    }
#endif

    static string[] GetColumnList()
    {
      return new[] {
                KeyFileId,
                KeyFileFilename,
                KeyFileKeyfile,
                KeyFileUsername,
                KeyFilePassword,
                KeyFileCredsavemode,
                KeyFileDisplayname
            };
    }

    public ICursor FetchAllFiles()
    {
      ICursor ret = mDb.Query(FileTable, GetColumnList(),
                              null, null, null, null, KeyFileUpdated + " DESC", MaxFiles.ToString(CultureInfo.InvariantCulture));
      return ret;
    }

    public ICursor FetchFile(long fileId)
    {
      ICursor cursor = mDb.Query(true, FileTable, GetColumnList(),
      KeyFileId + "=" + fileId, null, null, null, null, null);

      if (cursor != null)
      {
        cursor.MoveToFirst();
      }

      return cursor;

    }

    public ICursor FetchFileByName(string fileName)
    {

      ICursor cursor = mDb.Query(true, FileTable, GetColumnList(),
                                 KeyFileFilename + " like " + DatabaseUtils.SqlEscapeString(fileName), null, null, null, null, null);

      if (cursor != null)
      {
        cursor.MoveToFirst();
      }

      return cursor;

    }

    public String GetKeyFileForFile(String name)
    {
      string normalized = NormalizeStoredPath(name);
      string keyfileFilename = QueryKeyFileExact(normalized);
      if (keyfileFilename == null && !string.Equals(normalized, name, StringComparison.Ordinal))
        keyfileFilename = QueryKeyFileExact(name);
      if (string.IsNullOrEmpty(keyfileFilename))
        return null;
      return keyfileFilename;
    }

    private String QueryKeyFileExact(String exactName)
    {
      using ICursor cursor = mDb.Query(true, FileTable, GetColumnList(),
          KeyFileFilename + "= ?", new[] { exactName }, null, null, null, null);
      if (cursor == null || !cursor.MoveToFirst())
        return null;
      return cursor.GetString(cursor.GetColumnIndexOrThrow(KeyFileKeyfile));
    }

    public bool HasRecentFiles()
    {
      return NumberOfRecentFiles() > 0;
    }

    public int NumberOfRecentFiles()
    {
      ICursor cursor = FetchAllFiles();

      int numRecent = cursor.Count;
      cursor.Close();

      return numRecent;
    }

    public IOConnectionInfo CursorToIoc(ICursor cursor)
    {
      if (cursor == null)
        return null;
      var ioc = new IOConnectionInfo
      {
        Path = cursor.GetString(cursor
                                          .GetColumnIndexOrThrow(KeyFileFilename)),
        UserName = cursor.GetString(cursor
                                              .GetColumnIndexOrThrow(KeyFileUsername)),
        Password = cursor.GetString(cursor
                                              .GetColumnIndexOrThrow(KeyFilePassword)),
        CredSaveMode = (IOCredSaveMode)cursor.GetInt(cursor
                                                                .GetColumnIndexOrThrow(KeyFileCredsavemode)),
        CredProtMode = IOCredProtMode.Obf
      };

      ioc.Obfuscate(false);

      return ioc;
    }

    /// <summary>
    /// Runs a one-time path migration across stored database and keyfile locations inside a
    /// transaction. Used to convert pre-encoded legacy SFTP URIs to RFC 3986 percent-encoded URIs
    /// and to externalize embedded SFTP credentials. Returns {@code true} only when the migration
    /// completed and was recorded; returns {@code false} if a retryable storage failure occurred so
    /// the caller leaves its completion marker unset and retries on the next start.
    /// </summary>
    public bool MigrateStoredPaths(
        string migrationName,
        Func<string, string> migrateUri,
        Action<string, string> onPathChanged,
        bool failRetryableOnIOException = false)
    {
      mDb.ExecSQL("CREATE TABLE IF NOT EXISTS migrations (name TEXT PRIMARY KEY);");
      using (ICursor doneCursor = mDb.Query(
          "migrations",
          new[] { "name" },
          "name = ?",
          new[] { migrationName },
          null, null, null))
      {
        if (doneCursor != null && doneCursor.MoveToFirst())
          return true;
      }

      var rows = new System.Collections.Generic.List<keepass2android.modern.Core.ModernSftpVaultKeyHelper.StoredPathRow>();
      using (ICursor cursor = mDb.Query(
          FileTable,
          new[] { KeyFileId, KeyFileFilename, KeyFileKeyfile, KeyFileUpdated },
          null, null, null, null, KeyFileUpdated + " DESC, " + KeyFileId + " DESC"))
      {
        if (cursor != null)
        {
          int idCol = cursor.GetColumnIndexOrThrow(KeyFileId);
          int fileCol = cursor.GetColumnIndexOrThrow(KeyFileFilename);
          int keyCol = cursor.GetColumnIndexOrThrow(KeyFileKeyfile);
          while (cursor.MoveToNext())
          {
            rows.Add(new keepass2android.modern.Core.ModernSftpVaultKeyHelper.StoredPathRow
            {
              Id = cursor.GetLong(idCol),
              FileName = cursor.GetString(fileCol) ?? string.Empty,
              KeyFile = cursor.GetString(keyCol) ?? string.Empty
            });
          }
        }
      }

      bool hadRetryableFailure = false;
      System.Collections.Generic.List<keepass2android.modern.Core.ModernSftpVaultKeyHelper.StoredPathMigrationAction> actions;
      System.Collections.Generic.List<keepass2android.modern.Core.ModernSftpVaultKeyHelper.StoredPathChange> orderedPathChanges;
      if (rows.Count == 0)
      {
        actions = new System.Collections.Generic.List<keepass2android.modern.Core.ModernSftpVaultKeyHelper.StoredPathMigrationAction>();
        orderedPathChanges = new System.Collections.Generic.List<keepass2android.modern.Core.ModernSftpVaultKeyHelper.StoredPathChange>();
      }
      else
      {
        actions = keepass2android.modern.Core.ModernSftpVaultKeyHelper.PlanStoredPathMigrations(
            rows,
            fileName =>
            {
              if (!fileName.StartsWith("sftp://", StringComparison.OrdinalIgnoreCase))
                return fileName;
              try
              {
                string migrated = migrateUri(fileName);
                return !string.IsNullOrEmpty(migrated) ? migrated : fileName;
              }
              catch (Java.IO.IOException ex) when (failRetryableOnIOException && ex is not Java.IO.UnsupportedEncodingException)
              {
                hadRetryableFailure = true;
                Kp2aLog.Log("Deferring SFTP credential migration due to temporary storage error: " + ex.GetType().Name);
                return fileName;
              }
              catch (Exception ex)
              {
                Kp2aLog.Log("Skipping legacy SFTP URI migration for invalid saved entry: " + ex.Message);
                return fileName;
              }
            },
            keyFile =>
            {
              if (string.IsNullOrEmpty(keyFile))
                return (keyFile, null);
              try
              {
                if (keyFile.StartsWith("sftp://", StringComparison.OrdinalIgnoreCase))
                {
                  string migratedKf = migrateUri(keyFile);
                  if (!string.IsNullOrEmpty(migratedKf) && !string.Equals(migratedKf, keyFile, StringComparison.Ordinal))
                  {
                    return (migratedKf, new keepass2android.modern.Core.ModernSftpVaultKeyHelper.StoredPathChange(keyFile, migratedKf));
                  }
                  return (keyFile, null);
                }

                var kfIoc = IOConnectionInfo.UnserializeFromString(keyFile);
                if (kfIoc?.Path != null && kfIoc.Path.StartsWith("sftp://", StringComparison.OrdinalIgnoreCase))
                {
                  string migratedKfPath = migrateUri(kfIoc.Path);
                  if (!string.IsNullOrEmpty(migratedKfPath) && !string.Equals(migratedKfPath, kfIoc.Path, StringComparison.Ordinal))
                  {
                    string oldKfPath = kfIoc.Path;
                    kfIoc.Path = migratedKfPath;
                    return (
                        IOConnectionInfo.SerializeToString(kfIoc),
                        new keepass2android.modern.Core.ModernSftpVaultKeyHelper.StoredPathChange(oldKfPath, migratedKfPath));
                  }
                }
              }
              catch (Java.IO.IOException ex) when (failRetryableOnIOException && ex is not Java.IO.UnsupportedEncodingException)
              {
                hadRetryableFailure = true;
                Kp2aLog.Log("Deferring SFTP keyfile credential migration due to temporary storage error: " + ex.GetType().Name);
              }
              catch (Exception)
              {
                // Non-IOC key provider string or unmigratable keyfile: preserve as-is.
              }
              return (keyFile, null);
            },
            out orderedPathChanges);
      }

      bool committed = false;
      mDb.BeginTransaction();
      try
      {
        foreach (var action in actions)
        {
          if (action.Delete)
          {
            mDb.Delete(FileTable, KeyFileId + " = ?", new[] { action.Id.ToString(CultureInfo.InvariantCulture) });
            continue;
          }

          var vals = new ContentValues();
          if (action.FileChanged)
            vals.Put(KeyFileFilename, action.NewFileName);
          if (action.KeyChanged)
            vals.Put(KeyFileKeyfile, action.NewKeyFile);
          mDb.Update(FileTable, vals, KeyFileId + " = ?", new[] { action.Id.ToString(CultureInfo.InvariantCulture) });
        }

        // Only record completion when no retryable Keystore/storage write failed; otherwise keep
        // failed rows untouched and retry the idempotent migration on next launch.
        if (!hadRetryableFailure)
        {
          var migrationRow = new ContentValues();
          migrationRow.Put("name", migrationName);
          mDb.InsertWithOnConflict("migrations", null, migrationRow, Conflict.Ignore);
        }

        mDb.SetTransactionSuccessful();
        committed = true;
      }
      finally
      {
        mDb.EndTransaction();
      }

      if (committed && onPathChanged != null)
      {
        foreach (var change in orderedPathChanges)
        {
          try
          {
            onPathChanged(change.OldPath, change.NewPath);
          }
          catch (Exception ex)
          {
            Kp2aLog.LogUnexpectedError(ex);
          }
        }
      }

      return committed && !hadRetryableFailure;
    }
  }

}

