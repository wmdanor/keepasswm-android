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
  /// Pure state model for the Tools tab password/passphrase generator card.
  /// Preserves independent random length and passphrase word count across mode switches
  /// and ignores programmatic slider callbacks (<c>fromUser == false</c>) so switching modes
  /// never clobbers the default 6-word passphrase count.
  /// </summary>
  public sealed class ToolsGeneratorState
  {
    public const int MinPasswordLength = 8;
    public const int MaxPasswordLength = 48;
    public const int DefaultPasswordLength = 20;

    public const int MinWordCount = PassphraseGeneratorEngine.MinWordCount; // 3
    public const int MaxWordCount = PassphraseGeneratorEngine.MaxWordCount; // 12
    public const int DefaultWordCount = 6;

    public bool IsPassphraseMode { get; private set; }
    public int PasswordLength { get; private set; } = DefaultPasswordLength;
    public int WordCount { get; private set; } = DefaultWordCount;

    public bool IsRandomButtonActive => !IsPassphraseMode;
    public bool IsPassphraseButtonActive => IsPassphraseMode;
    public bool ShowSymbolsOption => !IsPassphraseMode;
    public string UpperOptionLabel => IsPassphraseMode ? "Title Case" : "A-Z";
    public string DigitsOptionLabel => IsPassphraseMode ? "Add Number" : "0-9";

    public int SliderMax => IsPassphraseMode
        ? MaxWordCount - MinWordCount
        : MaxPasswordLength - MinPasswordLength;

    public int SliderProgress => IsPassphraseMode
        ? Math.Clamp(WordCount - MinWordCount, 0, MaxWordCount - MinWordCount)
        : Math.Clamp(PasswordLength - MinPasswordLength, 0, MaxPasswordLength - MinPasswordLength);

    public string LengthLabel => IsPassphraseMode
        ? $"{WordCount} words"
        : $"{PasswordLength} chars";

    public void SetMode(bool passphraseMode)
    {
      IsPassphraseMode = passphraseMode;
    }

    /// <summary>
    /// Handles a slider progress event. Programmatic changes (<paramref name="fromUser"/> == false),
    /// such as Android's synchronous clamp when <c>SeekBar.Max</c> changes during a mode switch,
    /// are ignored so the active mode's word count or character length is preserved intact.
    /// </summary>
    /// <returns><c>true</c> if user input changed the value and the preview should regenerate.</returns>
    public bool OnSliderProgressChanged(int progress, bool fromUser)
    {
      if (!fromUser)
        return false;

      if (IsPassphraseMode)
      {
        int nextWords = Math.Clamp(MinWordCount + progress, MinWordCount, MaxWordCount);
        WordCount = nextWords;
      }
      else
      {
        int nextLength = Math.Clamp(MinPasswordLength + progress, MinPasswordLength, MaxPasswordLength);
        PasswordLength = nextLength;
      }

      return true;
    }
  }
}
