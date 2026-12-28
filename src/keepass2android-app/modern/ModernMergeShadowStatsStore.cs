// This file is part of KeePassWM Android, Copyright 2026 KeePassWM Contributors.
//
//   KeePassWM Android is free software: you can redistribute it and/or modify
//   it under the terms of the GNU General Public License as published by
//   the Free Software Foundation, either version 3 of the License, or
//   (at your option) any later version.
//
//   KeePassWM Android is distributed in the hope that it will be useful,
//   but WITHOUT ANY WARRANTY; without even the implied warranty of
//   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//   GNU General Public License for more details.
//
//   You should have received a copy of the GNU General Public License
//   along with KeePassWM Android.  If not, see <http://www.gnu.org/licenses/>.

using System;
using Android.Content;
using KeePassLib.KeepasswmCore;

namespace keepass2android.modern
{
  /// <summary>
  /// Device-local <see cref="ISharedPreferences"/> store for side-by-side merge shadow-check
  /// diagnostics and the <c>losing_edits_trimmed</c> counter.
  /// Stored strictly in a private app-local preferences file (never written to any <c>.kdbx</c>
  /// database and never transmitted over the network; <c>android:allowBackup="false"</c>).
  /// </summary>
  public sealed class ModernMergeShadowStatsStore : IMergeShadowStatsStore
  {
    public const string PrefsName = "keepasswm_merge_shadow_check";
    public const string KeyStatsJson = "stats_json";
    public const string KeyLosingEditsTrimmed = "losing_edits_trimmed";

    private readonly Context _appContext;

    public ModernMergeShadowStatsStore(Context context)
    {
      if (context == null)
        throw new ArgumentNullException(nameof(context));
      _appContext = context.ApplicationContext ?? context;
    }

    public MergeShadowStats Load()
    {
      ISharedPreferences? prefs = _appContext.GetSharedPreferences(PrefsName, FileCreationMode.Private);
      if (prefs == null)
        return new MergeShadowStats();

      string? statsJson = null;
      try
      {
        statsJson = prefs.GetString(KeyStatsJson, null);
      }
      catch (Java.Lang.ClassCastException)
      {
        statsJson = null;
      }

      long losingTrimmed = 0;
      try
      {
        losingTrimmed = prefs.GetLong(KeyLosingEditsTrimmed, 0L);
      }
      catch (Java.Lang.ClassCastException)
      {
        losingTrimmed = 0;
      }

      return MergeShadowStatsCodec.DeserializeStats(statsJson, losingTrimmed);
    }

    public void Save(MergeShadowStats stats)
    {
      if (stats == null)
        throw new ArgumentNullException(nameof(stats));

      ISharedPreferences? prefs = _appContext.GetSharedPreferences(PrefsName, FileCreationMode.Private);
      ISharedPreferencesEditor? editor = prefs?.Edit();
      if (editor == null)
        return;

      string json = MergeShadowStatsCodec.SerializeStatsJson(stats);
      long trimmedClamped = checked((long)Math.Min(stats.LosingEditsTrimmed, MergeShadowStatsCodec.MaxJsonSafeCount));
      editor.PutString(KeyStatsJson, json);
      editor.PutLong(KeyLosingEditsTrimmed, trimmedClamped);
      editor.Apply();
    }

    public void Clear()
    {
      ISharedPreferences? prefs = _appContext.GetSharedPreferences(PrefsName, FileCreationMode.Private);
      ISharedPreferencesEditor? editor = prefs?.Edit();
      if (editor == null)
        return;

      editor.Remove(KeyStatsJson);
      editor.Remove(KeyLosingEditsTrimmed);
      editor.Apply();
    }
  }
}
