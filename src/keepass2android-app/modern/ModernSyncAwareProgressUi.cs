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
using Android.App;
using keepass2android.modern.Core;
using keepass2android.views;

namespace keepass2android.modern
{
  internal sealed class ModernSyncAwareProgressUi : IProgressUi, IProgressUiWithStartTime
  {
    private readonly SyncProgressSuppressionController _controller;

    public ModernSyncAwareProgressUi(
        Activity activity,
        BackgroundOperationContainer inner,
        Action? onStateChanged = null)
    {
      if (activity == null)
        throw new ArgumentNullException(nameof(activity));
      if (inner == null)
        throw new ArgumentNullException(nameof(inner));

      string activityRequired = activity.GetString(Resource.String.user_interaction_required);
      string appRequired = App.Context.GetString(Resource.String.user_interaction_required);

      _controller = new SyncProgressSuppressionController(
          showInner: inner.Show,
          hideInner: inner.Hide,
          updateMessageInner: inner.UpdateMessage,
          updateSubMessageInner: inner.UpdateSubMessage,
          setOperationStartTimeInner: inner.SetOperationStartTime,
          isSyncing: IsAnyDatabaseSyncing,
          isUserInteractionRequired: sub =>
              !string.IsNullOrEmpty(sub)
              && ((!string.IsNullOrEmpty(activityRequired) && string.Equals(sub, activityRequired, StringComparison.Ordinal))
                  || (!string.IsNullOrEmpty(appRequired) && string.Equals(sub, appRequired, StringComparison.Ordinal))),
          dispatch: action => App.Kp2a.UiThreadHandler.Post(action),
          onStateChanged: onStateChanged == null
              ? null
              : () =>
              {
                if (!activity.IsFinishing && !activity.IsDestroyed)
                  onStateChanged();
              });
    }

    private static bool IsAnyDatabaseSyncing()
    {
      if (ModernSyncStatusTracker.IsSyncing(App.Kp2a.CurrentDb))
        return true;

      foreach (var db in App.Kp2a.OpenDatabases)
      {
        if (ModernSyncStatusTracker.IsSyncing(db))
          return true;
      }

      return false;
    }

    public void SetOperationStartTime(DateTime startTimeUtc) => _controller.SetOperationStartTime(startTimeUtc);
    public void Show() => _controller.Show();
    public void Hide() => _controller.Hide();
    public void UpdateMessage(string message) => _controller.UpdateMessage(message);
    public void UpdateSubMessage(string submessage) => _controller.UpdateSubMessage(submessage);
    public void RefreshSuppression() => _controller.RefreshSuppression();
  }
}
