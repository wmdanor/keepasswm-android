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

using Android.App;
using Android.Content;
using Android.OS;
using Android.Widget;
using keepass2android.Io;
using KeePassLib.Serialization;
using System;
using AndroidX.Preference;

namespace keepass2android
{
  public class SyncUtil
  {
    private LifecycleAwareActivity _activity;

    public SyncUtil(LifecycleAwareActivity activity)
    {
      _activity = activity;
    }

    public class SyncOtpAuxFile : OperationWithFinishHandler
    {
      private readonly IOConnectionInfo _ioc;

      public SyncOtpAuxFile(Activity activity, IOConnectionInfo ioc)
          : base(App.Kp2a, null)
      {
        _ioc = ioc;
      }

      public override void Run()
      {
        StatusLogger.UpdateMessage(UiStringKey.SynchronizingOtpAuxFile);
        try
        {
          //simply open the file. The file storage does a complete sync.
          using (App.Kp2a.GetOtpAuxFileStorage(_ioc).OpenFileForRead(_ioc))
          {
          }

          Finish(true);
        }
        catch (Exception e)
        {

          Finish(false, Util.GetErrorMessage(e));
        }


      }

    }


    /// <summary>
    /// Starts the sync process for the database 
    /// </summary>
    /// <param name="database">database to sync</param>
    /// <param name="forceSynchronization">If true, sync is always started. If false, we respect the background sync options from preferences.</param>
    public void StartSynchronizeDatabase(Database database, bool forceSynchronization)
    {
      if (database == null || !App.Kp2a.DatabaseIsUnlocked || App.Kp2a.QuickLocked)
        return;

      if (!forceSynchronization)
      {
        ISharedPreferences prefs = PreferenceManager.GetDefaultSharedPreferences(App.Context);
        if (prefs != null
            && prefs.GetBoolean("BackgroundSyncWifiOnly", false)
            && !NetworkUtils.IsAllowedNetwork(App.Context, SSIDManagerActivity.LoadSSIDS(App.Context)))
        {
          // user only wants to sync when in (specific) wifi but is not

          //remember that we should sync as soon as possible (e.g. when wifi is back)
          database.SynchronizationPending = true;
          keepass2android.modern.ModernSyncStatusTracker.ReportPending(database, null);

          Kp2aLog.Log("Not synchronizing because of current network connectivity.");
          return;
        }
      }

      var ioc = database.Ioc;

      var filestorage = App.Kp2a.GetFileStorage(ioc);

      long syncStartToken = keepass2android.modern.ModernSyncStatusTracker.ReportSyncStarted(database);

      OperationWithFinishHandler task = null;
      SynchronizeCachedDatabase cachedSyncTask = null;
      CheckDatabaseForChanges checkChangesTask = null;
      //Deliberately not an ActionInContextInstanceOnOperationFinished: nothing in here needs the
      //activity which started the synchronization. ShowMessage ignores the context and queues the
      //message if no UI is attached, the list refresh applies to whichever group list is on screen,
      //and the OTP aux synchronization needs no context at all. Waiting for one specific activity
      //instance would only postpone all of that - and a sync started while opening the database
      //outlives the activity which triggered it, so it would never run at all.
      OnOperationFinishedHandler onOperationFinishedHandler = new ActionOnOperationFinished(App.Kp2a, (success, message, context) =>
      {
        keepass2android.modern.ModernSyncStatusTracker.ReportSyncFinished(
            database,
            success,
            message,
            exception: cachedSyncTask?.LastSyncException ?? checkChangesTask?.LastSyncException,
            observedRemoteHash: cachedSyncTask?.ObservedRemoteHash,
            remoteFileMissing: cachedSyncTask?.RemoteFileMissing == true,
            changeSummary: cachedSyncTask?.LastChangeSummary,
            startScrubToken: syncStartToken);

        keepass2android.modern.OtherPasswordDialog.ShowIfNeeded(context, database, forceSynchronization);

        App.Kp2a.UiThreadHandler.Post(() =>
              {
                if (!String.IsNullOrEmpty(message) && !keepass2android.modern.UiInterfacePreference.IsModern(App.Context))
                  App.Kp2a.ShowMessage(context, message, success ? MessageSeverity.Info : MessageSeverity.Error);

                // Tell the adapter to refresh it's list
                BaseAdapter adapter = (context as GroupBaseActivity)?.ListAdapter;

                adapter?.NotifyDataSetChanged();
              });

        if (database?.OtpAuxFileIoc != null)
        {
          var task2 = new SyncOtpAuxFile(_activity, database.OtpAuxFileIoc);

          OperationRunner.Instance.Run(App.Kp2a, task2);
        }

      });

      if (filestorage is CachingFileStorage)
      {
        cachedSyncTask = new SynchronizeCachedDatabase(App.Kp2a, database, onOperationFinishedHandler, new BackgroundDatabaseModificationLocker(App.Kp2a));
        task = cachedSyncTask;
      }
      else
      {
        checkChangesTask = new CheckDatabaseForChanges(App.Kp2a, onOperationFinishedHandler);
        task = checkChangesTask;
      }

      OperationRunner.Instance.Run(App.Kp2a, task);

    }

    public void TryStartPendingSyncs(Database excludeDatabase = null)
    {
      if (!App.Kp2a.DatabaseIsUnlocked || App.Kp2a.QuickLocked || App.Kp2a.OfflineMode)
        return;

      var prefs = PreferenceManager.GetDefaultSharedPreferences(_activity);
      bool syncInBackground = App.Kp2a.SyncInBackgroundPreference;
      string periodic_sync_default = _activity.GetString(Resource.String.pref_periodic_background_sync_interval_default);
      foreach (var db in App.Kp2a.OpenDatabases)
      {
        if (db == null || ReferenceEquals(db, excludeDatabase) || db.SynchronizationRunning)
        {
          continue;
        }

        var saveStatus = App.Kp2a.SaveCoordinator.GetStatus(db.Ioc);
        if (saveStatus.IsSaving)
        {
          continue;
        }

        if (saveStatus.HasFailedSave)
        {
          App.Kp2a.RetryBackgroundSave(db);
          continue;
        }

        if (!syncInBackground)
        {
          continue;
        }

        var lastError = keepass2android.modern.ModernSyncStatusTracker.GetRecordedErrorKind(db);
        if (lastError == keepass2android.modern.Core.SyncErrorKind.SignInRefused
            || lastError == keepass2android.modern.Core.SyncErrorKind.ServerFileMissing)
        {
          continue;
        }

        bool hasPendingLocal = db.SynchronizationPending;
        if (!hasPendingLocal && db.Ioc != null)
        {
          try
          {
            if (App.Kp2a.GetFileStorage(db.Ioc) is CachingFileStorage cachingStorage)
            {
              hasPendingLocal = cachingStorage.HasLocalChanges(db.Ioc) || cachingStorage.HasUnmergedCopies(db.Ioc);
            }
          }
          catch
          {
          }
        }

        if (hasPendingLocal || (prefs.GetBoolean("pref_enable_periodic_background_sync", false) &&
                                db.LastSyncTime != DateTime.MaxValue &&
                                db.LastSyncTime.AddMinutes(ParseOrDefault(
                                    prefs.GetString("pref_periodic_background_sync_interval", periodic_sync_default),
                                    int.Parse(periodic_sync_default))) < DateTime.Now))
        {
          Kp2aLog.Log("Triggering sync for " + App.Kp2a.GetFileStorage(db.Ioc).GetDisplayName(db.Ioc));
          StartSynchronizeDatabase(db, false);
        }
      }
    }

    private int ParseOrDefault(string stringToParse, int def)
    {
      int result = def;
      int.TryParse(stringToParse, out result);
      return result;
    }
  }
}