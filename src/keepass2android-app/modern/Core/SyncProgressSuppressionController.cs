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

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Serializes progress UI transitions onto the UI dispatcher so Show, Hide, UpdateMessage,
  /// UpdateSubMessage, and suppression refreshes execute FIFO and cannot reorder across threads.
  /// Suppresses the legacy progress banner during vault syncs (including when sync status flips
  /// true after Show) unless user interaction is required.
  /// </summary>
  public sealed class SyncProgressSuppressionController
  {
    private readonly Action _showInner;
    private readonly Action _hideInner;
    private readonly Action<string> _updateMessageInner;
    private readonly Action<string> _updateSubMessageInner;
    private readonly Action<DateTime> _setOperationStartTimeInner;
    private readonly Func<bool> _isSyncing;
    private readonly Func<string?, bool> _isUserInteractionRequired;
    private readonly Action<Action> _dispatch;
    private readonly Action? _onStateChanged;

    // All mutable state below is accessed exclusively inside _dispatch.
    private bool _isActive;
    private bool _suppressed;
    private bool _userInteractionRequired;
    private DateTime? _lastStartTimeUtc;
    private string? _lastMessage;

    public SyncProgressSuppressionController(
        Action showInner,
        Action hideInner,
        Action<string> updateMessageInner,
        Action<string> updateSubMessageInner,
        Action<DateTime> setOperationStartTimeInner,
        Func<bool> isSyncing,
        Func<string?, bool> isUserInteractionRequired,
        Action<Action> dispatch,
        Action? onStateChanged = null)
    {
      _showInner = showInner ?? throw new ArgumentNullException(nameof(showInner));
      _hideInner = hideInner ?? throw new ArgumentNullException(nameof(hideInner));
      _updateMessageInner = updateMessageInner ?? throw new ArgumentNullException(nameof(updateMessageInner));
      _updateSubMessageInner = updateSubMessageInner ?? throw new ArgumentNullException(nameof(updateSubMessageInner));
      _setOperationStartTimeInner = setOperationStartTimeInner ?? throw new ArgumentNullException(nameof(setOperationStartTimeInner));
      _isSyncing = isSyncing ?? throw new ArgumentNullException(nameof(isSyncing));
      _isUserInteractionRequired = isUserInteractionRequired ?? throw new ArgumentNullException(nameof(isUserInteractionRequired));
      _dispatch = dispatch ?? throw new ArgumentNullException(nameof(dispatch));
      _onStateChanged = onStateChanged;
    }

    public void SetOperationStartTime(DateTime startTimeUtc)
    {
      _dispatch(() =>
      {
        _lastStartTimeUtc = startTimeUtc;
        _setOperationStartTimeInner(startTimeUtc);
      });
    }

    public void Show()
    {
      bool syncingAtCall = _isSyncing();
      _dispatch(() =>
      {
        bool wasActive = _isActive;
        _isActive = true;
        if (_userInteractionRequired)
        {
          _suppressed = false;
          _showInner();
        }
        else if (syncingAtCall || _isSyncing())
        {
          bool wasShowing = wasActive && !_suppressed;
          _suppressed = true;
          if (wasShowing)
            _hideInner();
        }
        else
        {
          _suppressed = false;
          _showInner();
        }
        _onStateChanged?.Invoke();
      });
    }

    public void Hide()
    {
      _dispatch(() =>
      {
        _isActive = false;
        _suppressed = false;
        _userInteractionRequired = false;
        _lastStartTimeUtc = null;
        _lastMessage = null;
        _hideInner();
        _onStateChanged?.Invoke();
      });
    }

    public void UpdateMessage(string message)
    {
      bool syncingAtCall = _isSyncing();
      _dispatch(() =>
      {
        string safeMessage = message ?? string.Empty;
        _lastMessage = safeMessage;
        if (_isActive && !_userInteractionRequired && (syncingAtCall || _isSyncing()))
        {
          if (!_suppressed)
          {
            _suppressed = true;
            _hideInner();
            _onStateChanged?.Invoke();
          }
          return;
        }
        if (!_suppressed)
          _updateMessageInner(safeMessage);
      });
    }

    public void UpdateSubMessage(string submessage)
    {
      bool syncingAtCall = _isSyncing();
      _dispatch(() =>
      {
        string safeSubmessage = submessage ?? string.Empty;
        if (_isActive && _isUserInteractionRequired(safeSubmessage))
        {
          _userInteractionRequired = true;
          if (_suppressed)
          {
            _suppressed = false;
            if (_lastStartTimeUtc.HasValue)
              _setOperationStartTimeInner(_lastStartTimeUtc.Value);
            _showInner();
            if (!string.IsNullOrEmpty(_lastMessage))
              _updateMessageInner(_lastMessage!);
          }
          _updateSubMessageInner(safeSubmessage);
          return;
        }
        if (_isActive && !_userInteractionRequired && (syncingAtCall || _isSyncing()))
        {
          if (!_suppressed)
          {
            _suppressed = true;
            _hideInner();
            _onStateChanged?.Invoke();
          }
          return;
        }
        if (!_suppressed)
          _updateSubMessageInner(safeSubmessage);
      });
    }

    public void RefreshSuppression()
    {
      bool syncingAtCall = _isSyncing();
      _dispatch(() =>
      {
        if (_isActive && !_suppressed && !_userInteractionRequired && (syncingAtCall || _isSyncing()))
        {
          _suppressed = true;
          _hideInner();
          _onStateChanged?.Invoke();
        }
      });
    }
  }
}
