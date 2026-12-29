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

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Tracks a one-shot <c>LinearLayoutManager</c> scroll position (first visible item index + top offset)
  /// so navigating back from a Browse filter or folder returns to where the user was scrolled.
  /// </summary>
  public sealed class BrowseScrollState
  {
    public int FirstVisiblePosition { get; private set; } = -1;
    public int TopOffsetPx { get; private set; }
    public bool HasSavedPosition => FirstVisiblePosition >= 0;

    public void Save(int firstVisiblePosition, int topOffsetPx)
    {
      if (firstVisiblePosition < 0)
      {
        Clear();
        return;
      }

      FirstVisiblePosition = firstVisiblePosition;
      TopOffsetPx = topOffsetPx;
    }

    public void Clear()
    {
      FirstVisiblePosition = -1;
      TopOffsetPx = 0;
    }

    /// <summary>
    /// Consumes the saved scroll position if one is pending and <paramref name="itemCount"/> is positive,
    /// clamping the target index when items have been removed (for example after emptying the Recycle Bin).
    /// </summary>
    public bool TryConsumeForRestore(int itemCount, out int position, out int topOffsetPx)
    {
      if (!HasSavedPosition)
      {
        position = 0;
        topOffsetPx = 0;
        return false;
      }

      int savedPos = FirstVisiblePosition;
      int savedOffset = TopOffsetPx;
      Clear();

      if (itemCount <= 0)
      {
        position = 0;
        topOffsetPx = 0;
        return false;
      }

      if (savedPos >= itemCount)
      {
        position = itemCount - 1;
        topOffsetPx = 0;
      }
      else
      {
        position = savedPos;
        topOffsetPx = savedOffset;
      }

      return true;
    }
  }
}
