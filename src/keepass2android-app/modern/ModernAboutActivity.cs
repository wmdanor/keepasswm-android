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
using Android.Content;
using Android.Content.PM;
using Android.Content.Res;
using Android.Graphics;
using Android.OS;
using Android.Runtime;
using Android.Views;
using Android.Widget;
using AndroidX.Core.Widget;
using KeePassLib.KeepasswmCore;
using keepass2android.modern.Core;

namespace keepass2android.modern
{
  /// <summary>
  /// Cohesive Modern About screen displaying KeePassWM version/build, package edition,
  /// sync/merge core diagnostics, Lucide ISC and upstream Keepass2Android attributions,
  /// and strictly validated HTTPS project links.
  /// </summary>
  [Activity(
      Label = AppNames.AppName,
      ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.ScreenSize | ConfigChanges.SmallestScreenSize
                             | ConfigChanges.ScreenLayout | ConfigChanges.Keyboard | ConfigChanges.KeyboardHidden,
      Theme = "@style/Kp2aTheme_BlueNoActionBar",
      Exported = false)]
  public class ModernAboutActivity : LockingActivity
  {
    private const string UrlAndroidRepo = "https://github.com/wmdanor/keepasswm-android";
    private const string UrlDesktopRepo = "https://github.com/wmdanor/keepasswm-desktop";
    private const string UrlExtensionRepo = "https://github.com/wmdanor/keepasswm-extension";
    private const string UrlUpstreamRepo = "https://github.com/PhilippC/keepass2android";

    private readonly ActivityDesign _activityDesign;

    public ModernAboutActivity()
    {
      _activityDesign = new ActivityDesign(this);
    }

    protected ModernAboutActivity(IntPtr javaReference, JniHandleOwnership transfer)
        : base(javaReference, transfer)
    {
      _activityDesign = new ActivityDesign(this);
    }

    public static void Launch(Activity activity)
    {
      activity.StartActivity(new Intent(activity, typeof(ModernAboutActivity)));
    }

    protected override void OnCreate(Bundle? savedInstanceState)
    {
      _activityDesign.ApplyTheme();
      base.OnCreate(savedInstanceState);
      Util.MakeSecureDisplay(this);

      SetContentView(Resource.Layout.modern_about);

      if (FindViewById(Resource.Id.modern_about_top_bar) is View topBar)
        Util.InsetListener.ForTopElement(topBar).Apply();
      if (FindViewById(Resource.Id.modern_about_scroll) is View scroll)
        Util.InsetListener.ForBottomElement(scroll).Apply();

      FindViewById<ImageButton>(Resource.Id.btn_about_back)!.Click += (s, e) => Finish();

      BindIdentity();
      BindProjectLinks();
    }

    protected override void OnResume()
    {
      base.OnResume();
      _activityDesign.ReapplyTheme();
    }

    private void BindIdentity()
    {
      if (FindViewById<TextView>(Resource.Id.modern_about_app_name) is TextView appNameView)
        appNameView.Text = GetString(AppNames.AppNameResource);

      string versionName = string.Empty;
      long versionCode = 0;
      try
      {
        var pkgInfo = PackageManager?.GetPackageInfo(PackageName!, 0);
        if (pkgInfo != null)
        {
          versionName = pkgInfo.VersionName ?? string.Empty;
          versionCode = Build.VERSION.SdkInt >= BuildVersionCodes.P
              ? pkgInfo.LongVersionCode
              : pkgInfo.VersionCode;
        }
      }
      catch (Exception ex)
      {
        Kp2aLog.LogUnexpectedError(ex);
      }

      if (FindViewById<TextView>(Resource.Id.modern_about_version) is TextView versionView)
        versionView.Text = GetString(Resource.String.modern_about_version_format, versionName, versionCode);

      if (FindViewById<TextView>(Resource.Id.modern_about_edition_pill) is TextView editionView)
      {
#if NoNet
        editionView.Text = GetString(Resource.String.modern_about_edition_nonet);
#else
        editionView.Text = GetString(Resource.String.modern_about_edition_net);
#endif
      }

      if (FindViewById<TextView>(Resource.Id.modern_about_package_id) is TextView pkgView)
        pkgView.Text = PackageName ?? string.Empty;

      if (FindViewById<TextView>(Resource.Id.modern_about_core_info) is TextView coreView)
      {
        string coreBanner;
        try
        {
          coreBanner = KeepasswmCoreClient.VerifyAndGetBanner();
        }
        catch (KeepasswmCoreException ex)
        {
          coreBanner = $"core error ({ex.Status})";
        }
        catch (Exception ex)
        {
          coreBanner = $"core error ({ex.GetType().Name})";
        }

        MergeShadowStats mergeStats = MergeShadowStatsService.Load();
        string mergeLine = MergeShadowStatsCodec.FormatMergeCheckLine(mergeStats);
        coreView.Text = $"{coreBanner}\n{mergeLine}";
      }
    }

    private void BindProjectLinks()
    {
      if (FindViewById<LinearLayout>(Resource.Id.modern_about_links_container) is not LinearLayout container)
        return;

      container.RemoveAllViews();
      var links = new (int LabelResId, string Url)[]
      {
        (Resource.String.modern_about_link_android, UrlAndroidRepo),
        (Resource.String.modern_about_link_desktop, UrlDesktopRepo),
        (Resource.String.modern_about_link_extension, UrlExtensionRepo),
        (Resource.String.modern_about_link_upstream, UrlUpstreamRepo),
      };

      for (int i = 0; i < links.Length; i++)
      {
        var (labelResId, url) = links[i];
        AddLinkRow(container, GetString(labelResId), url, isFirst: i == 0);
      }
    }

    private void AddLinkRow(LinearLayout container, string title, string url, bool isFirst)
    {
      int padH = ModernUiWidgets.Dp(this, 12);
      int padV = ModernUiWidgets.Dp(this, 10);

      var row = new LinearLayout(this)
      {
        Orientation = Android.Widget.Orientation.Horizontal,
        Clickable = true,
        Focusable = true
      };
      row.SetGravity(GravityFlags.CenterVertical);
      row.SetBackgroundResource(Resource.Drawable.modern_btn_outlined_bg);
      row.SetPadding(padH, padV, padH, padV);
      int minH = ModernUiWidgets.Dp(this, 46);
      row.SetMinimumHeight(minH);

      var textCol = new LinearLayout(this) { Orientation = Android.Widget.Orientation.Vertical };
      var titleView = new TextView(this)
      {
        Text = title,
        TextSize = 14f
      };
      titleView.SetTypeface(Typeface.Create("sans-serif-medium", TypefaceStyle.Normal), TypefaceStyle.Normal);
      titleView.SetTextColor(ModernUiWidgets.ColorToken(this, Resource.Color.modern_text_primary));
      textCol.AddView(titleView);

      var urlView = new TextView(this)
      {
        Text = url,
        TextSize = 11.5f
      };
      urlView.SetTextColor(ModernUiWidgets.ColorToken(this, Resource.Color.modern_text_secondary));
      textCol.AddView(urlView, new LinearLayout.LayoutParams(
          ViewGroup.LayoutParams.MatchParent,
          ViewGroup.LayoutParams.WrapContent)
      {
        TopMargin = ModernUiWidgets.Dp(this, 2)
      });

      row.AddView(textCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

      var icon = new ImageView(this)
      {
        ImportantForAccessibility = ImportantForAccessibility.No
      };
      icon.SetImageResource(Resource.Drawable.ic_modern_external_link_24);
      ImageViewCompat.SetImageTintList(
          icon,
          ColorStateList.ValueOf(ModernUiWidgets.ColorToken(this, Resource.Color.modern_accent_primary)));
      int iconSize = ModernUiWidgets.Dp(this, 18);
      row.AddView(icon, new LinearLayout.LayoutParams(iconSize, iconSize)
      {
        MarginStart = ModernUiWidgets.Dp(this, 10)
      });

      row.Click += (s, e) => OpenValidatedHttpsUrl(url);

      container.AddView(row, new LinearLayout.LayoutParams(
          ViewGroup.LayoutParams.MatchParent,
          ViewGroup.LayoutParams.WrapContent)
      {
        TopMargin = isFirst ? 0 : ModernUiWidgets.Dp(this, 8)
      });
    }

    private void OpenValidatedHttpsUrl(string rawUrl)
    {
      if (!EntryUrlPolicy.TryGetStrictHttpsUrl(rawUrl, out string normalized))
      {
        App.Kp2a.ShowMessage(this, Resource.String.modern_url_blocked, MessageSeverity.Warning);
        return;
      }

      Android.Net.Uri? parsedUri = Android.Net.Uri.Parse(normalized);
      if (parsedUri == null
          || !string.Equals(parsedUri.Scheme, "https", StringComparison.OrdinalIgnoreCase)
          || string.IsNullOrWhiteSpace(parsedUri.Host)
          || !string.IsNullOrEmpty(parsedUri.UserInfo))
      {
        App.Kp2a.ShowMessage(this, Resource.String.modern_url_blocked, MessageSeverity.Warning);
        return;
      }

      try
      {
        var intent = new Intent(Intent.ActionView, parsedUri);
        StartActivity(intent);
      }
      catch (ActivityNotFoundException)
      {
        App.Kp2a.ShowMessage(this, Resource.String.no_url_handler, MessageSeverity.Error);
      }
    }
  }
}
