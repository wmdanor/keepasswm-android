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
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Graphics;
using Android.Graphics.Drawables;
using Android.Views;
using Android.Widget;
using AndroidX.RecyclerView.Widget;
using Google.Android.Material.Dialog;
using keepass2android.modern.Core;
using keepass2android.services.Kp2aCredentialProvider;

namespace keepass2android.modern
{
  /// <summary>
  /// Shows an app with its icon, name and package name, and lets the user pick one of the installed apps.
  /// </summary>
  public static class ModernAppPicker
  {
    private const int MaxCachedIcons = 64;
    private const int IconCornerRadiusDp = 8;

    /// <summary>
    /// Clips an app icon to a rounded square so legacy sharp-square icons match adaptive icons
    /// without altering already-rounded or transparent-corner icons.
    /// </summary>
    public static void ApplyRoundedIconOutline(ImageView iconView, float cornerRadiusPx)
    {
      iconView.SetScaleType(ImageView.ScaleType.FitCenter);
      float clampedRadius = float.IsFinite(cornerRadiusPx) ? Math.Max(0f, cornerRadiusPx) : 0f;
      iconView.OutlineProvider = new RoundedIconOutlineProvider(clampedRadius);
      iconView.ClipToOutline = true;
    }

    /// <summary>
    /// Returns true if Android reports a launch intent for <paramref name="packageName"/>.
    /// </summary>
    public static bool CanLaunchApp(Context context, string packageName)
    {
      if (string.IsNullOrWhiteSpace(packageName))
        return false;
      try
      {
        return context.PackageManager?.GetLaunchIntentForPackage(packageName) != null;
      }
      catch (Exception)
      {
        return false;
      }
    }

    /// <summary>
    /// Creates a row for a linked app. Apps which aren't installed only have a package name.
    /// </summary>
    public static LinearLayout CreateAppRow(Context context, string packageName)
    {
      var row = (LinearLayout)LayoutInflater.From(context)!.Inflate(Resource.Layout.modern_app_row, null)!;
      row.SetBackgroundResource(0);
      row.SetPadding(0, row.PaddingTop, 0, row.PaddingBottom);
      string label = AppPickerFilter.SanitizeDisplayLabel(
          PrivilegedAppsAllowlist.GetAppLabel(context, packageName),
          packageName);
      BindText(row, new AppChoice(label, packageName));
      var iconView = row.FindViewById<ImageView>(Resource.Id.app_row_icon)!;
      ApplyRoundedIconOutline(iconView, ModernUiWidgets.Dp(context, IconCornerRadiusDp));
      iconView.SetImageDrawable(LoadIcon(context, packageName));
      return row;
    }

    /// <summary>
    /// Shows the app list. The caller has to dismiss the dialog when its activity is destroyed.
    /// </summary>
    public static Dialog Show(Activity activity, Action<string> onPicked)
    {
      int pad = ModernUiWidgets.Dp(activity, 16);
      int gap = ModernUiWidgets.Dp(activity, 12);
      int listEdgePad = ModernUiWidgets.Dp(activity, 8);
      int dividerHeight = Math.Max(1, ModernUiWidgets.Dp(activity, 1));
      Color dividerColor = ModernUiWidgets.ColorToken(activity, Resource.Color.modern_divider);

      var content = new LinearLayout(activity) { Orientation = Orientation.Vertical };
      content.SetPadding(0, gap, 0, 0);

      var search = ModernUiWidgets.CreateInputBox(
          activity, string.Empty, activity.GetString(Resource.String.modern_app_picker_search));
      search.InputType = Android.Text.InputTypes.ClassText | Android.Text.InputTypes.TextFlagNoSuggestions;
      var searchLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent);
      searchLp.SetMargins(pad, 0, pad, gap);
      content.AddView(search, searchLp);

      content.AddView(CreateHairlineDivider(activity, dividerColor, dividerHeight));

      var status = new TextView(activity) { Text = activity.GetString(Resource.String.modern_app_picker_loading), TextSize = 13f };
      status.SetTextColor(ModernUiWidgets.ColorToken(activity, Resource.Color.modern_text_secondary));
      status.SetPadding(pad, gap, pad, gap);
      content.AddView(status);

      var list = new RecyclerView(activity);
      list.SetLayoutManager(new LinearLayoutManager(activity));
      list.SetPadding(pad, 0, pad, 0);
      list.SetClipToPadding(false);
      list.VerticalFadingEdgeEnabled = true;
      list.SetFadingEdgeLength(ModernUiWidgets.Dp(activity, 16));
      list.AddItemDecoration(new EdgeSpaceDecoration(listEdgePad));
      // Keeps the dialog from jumping while the user types
      list.SetMinimumHeight(ModernUiWidgets.Dp(activity, 240));
      content.AddView(list, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, 0, 1f));

      content.AddView(CreateHairlineDivider(activity, dividerColor, dividerHeight));

      var dialog = new MaterialAlertDialogBuilder(activity)
          .SetTitle(Resource.String.modern_app_picker_title)!
          .SetView(content)!
          .SetNegativeButton(Android.Resource.String.Cancel, (s, e) => { })!
          .Create();

      var adapter = new AppAdapter(activity);
      bool dismissed = false;
      dialog.DismissEvent += (s, e) =>
      {
        dismissed = true;
        adapter.OnDialogDismissed();
      };
      adapter.ItemClick += app =>
      {
        dialog.Dismiss();
        onPicked(app.PackageName);
      };
      list.SetAdapter(adapter);

      List<AppChoice>? apps = null;
      void Refresh()
      {
        if (apps == null)
          return;
        var matches = AppPickerFilter.Filter(apps, search.Text);
        adapter.SubmitList(matches);
        status.Text = activity.GetString(Resource.String.modern_app_picker_none);
        status.Visibility = matches.Count == 0 ? ViewStates.Visible : ViewStates.Gone;
      }
      search.TextChanged += (s, e) =>
      {
        Refresh();
        list.ScrollToPosition(0);
      };

      Util.MakeSecureDialog(dialog, activity);
      dialog.Show();

      // Reading the names of all apps can take a second
      _ = Task.Run(() =>
      {
        var installed = GetLaunchableApps(activity);
        if (Volatile.Read(ref dismissed))
          return;
        activity.RunOnUiThread(() =>
        {
          if (Volatile.Read(ref dismissed) || activity.IsFinishing || activity.IsDestroyed || !dialog.IsShowing)
            return;
          apps = installed;
          Refresh();
        });
      });
      return dialog;
    }

    /// <summary>
    /// Returns all apps with a launcher icon except this one. They are visible through the queries in the manifest,
    /// which don't need the permission to see every installed package.
    /// </summary>
    private static List<AppChoice> GetLaunchableApps(Context context)
    {
      try
      {
        var packageManager = context.PackageManager;
        if (packageManager == null)
          return new List<AppChoice>();
        var intent = new Intent(Intent.ActionMain);
        intent.AddCategory(Intent.CategoryLauncher);
        return packageManager.QueryIntentActivities(intent, (PackageInfoFlags)0)
          .Select(r => r.ActivityInfo?.PackageName)
          .OfType<string>()
          .Where(p => p != context.PackageName)
          .Distinct(StringComparer.Ordinal)
          .Select(p => new AppChoice(
              AppPickerFilter.SanitizeDisplayLabel(PrivilegedAppsAllowlist.GetAppLabel(context, p), p),
              p))
          .ToList();
      }
      catch (Exception e)
      {
        Kp2aLog.Log($"ModernAppPicker: failed to list apps: {e.Message}");
        return new List<AppChoice>(); // A package name can still be typed
      }
    }

    private static Drawable? LoadIcon(Context context, string packageName)
    {
      var packageManager = context.PackageManager;
      if (packageManager == null)
        return null;
      try
      {
        return packageManager.GetApplicationIcon(packageName);
      }
      catch (Exception)
      {
        return packageManager.DefaultActivityIcon;
      }
    }

    private static void BindText(View row, AppChoice app)
    {
      row.FindViewById<TextView>(Resource.Id.app_row_name)!.Text = app.Name;
      var package = row.FindViewById<TextView>(Resource.Id.app_row_package)!;
      package.Text = app.PackageName;
      package.Visibility = app.Name == app.PackageName ? ViewStates.Gone : ViewStates.Visible;
    }

    private sealed class AppAdapter : RecyclerView.Adapter
    {
      private readonly Activity _activity;
      private readonly Dictionary<string, Drawable?> _iconCache = new Dictionary<string, Drawable?>(StringComparer.Ordinal);
      private readonly Queue<string> _iconCacheOrder = new Queue<string>();
      private readonly SemaphoreSlim _iconLoadSlots = new SemaphoreSlim(4, 4);
      private List<AppChoice> _items = new List<AppChoice>();
      private volatile bool _dismissed;

      public event Action<AppChoice>? ItemClick;

      public AppAdapter(Activity activity)
      {
        _activity = activity;
      }

      public void OnDialogDismissed()
      {
        _dismissed = true;
        _iconCache.Clear();
        _iconCacheOrder.Clear();
      }

      public void SubmitList(List<AppChoice> items)
      {
        _items = items;
        NotifyDataSetChanged();
      }

      public override int ItemCount => _items.Count;

      public override RecyclerView.ViewHolder OnCreateViewHolder(ViewGroup parent, int viewType)
      {
        View v = LayoutInflater.From(parent.Context)!.Inflate(Resource.Layout.modern_app_row, parent, false)!;
        var holder = new AppViewHolder(v);
        v.Click += (sender, args) =>
        {
          int pos = holder.BindingAdapterPosition;
          if (pos >= 0 && pos < _items.Count)
            ItemClick?.Invoke(_items[pos]);
        };
        return holder;
      }

      public override void OnBindViewHolder(RecyclerView.ViewHolder rawHolder, int position)
      {
        var holder = (AppViewHolder)rawHolder;
        string packageName = _items[position].PackageName;
        BindText(holder.ItemView, _items[position]);

        holder.PackageName = packageName;
        if (_iconCache.TryGetValue(packageName, out Drawable? cached))
        {
          holder.Icon.SetImageDrawable(cached);
          return;
        }

        holder.Icon.SetImageDrawable(null);
        _ = Task.Run(() =>
        {
          if (_dismissed || holder.PackageName != packageName)
            return;

          _iconLoadSlots.Wait();
          Drawable? icon;
          try
          {
            if (_dismissed || holder.PackageName != packageName)
              return;
            icon = LoadIcon(_activity, packageName);
          }
          finally
          {
            _iconLoadSlots.Release();
          }

          if (_dismissed)
            return;
          _activity.RunOnUiThread(() =>
          {
            if (_dismissed || _activity.IsFinishing || _activity.IsDestroyed)
              return;
            CacheIcon(packageName, icon);
            // The row may show another app by now
            if (holder.PackageName == packageName)
              holder.Icon.SetImageDrawable(icon);
          });
        });
      }

      private void CacheIcon(string packageName, Drawable? icon)
      {
        if (_iconCache.ContainsKey(packageName))
        {
          _iconCache[packageName] = icon;
          return;
        }
        while (_iconCacheOrder.Count >= MaxCachedIcons)
        {
          string oldest = _iconCacheOrder.Dequeue();
          _iconCache.Remove(oldest);
        }
        _iconCache[packageName] = icon;
        _iconCacheOrder.Enqueue(packageName);
      }
    }

    private static View CreateHairlineDivider(Context context, Color color, int heightPx)
    {
      var divider = new View(context)
      {
        LayoutParameters = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, heightPx)
      };
      divider.SetBackgroundColor(color);
      return divider;
    }

    private sealed class RoundedIconOutlineProvider : ViewOutlineProvider
    {
      private readonly float _cornerRadiusPx;

      public RoundedIconOutlineProvider(float cornerRadiusPx)
      {
        _cornerRadiusPx = cornerRadiusPx;
      }

      public override void GetOutline(View? view, Outline? outline)
      {
        if (view == null || outline == null || view.Width <= 0 || view.Height <= 0)
          return;
        float radius = Math.Min(_cornerRadiusPx, Math.Min(view.Width, view.Height) / 2f);
        outline.SetRoundRect(0, 0, view.Width, view.Height, radius);
      }
    }

    private sealed class EdgeSpaceDecoration : RecyclerView.ItemDecoration
    {
      private readonly int _verticalPadPx;

      public EdgeSpaceDecoration(int verticalPadPx)
      {
        _verticalPadPx = verticalPadPx;
      }

      public override void GetItemOffsets(Rect outRect, View view, RecyclerView parent, RecyclerView.State state)
      {
        outRect.SetEmpty();
        int pos = parent.GetChildAdapterPosition(view);
        if (pos == RecyclerView.NoPosition)
          return;
        int count = state.ItemCount;
        outRect.Top = pos == 0 ? _verticalPadPx : 0;
        outRect.Bottom = pos == count - 1 ? _verticalPadPx : 0;
      }
    }

    private sealed class AppViewHolder : RecyclerView.ViewHolder
    {
      private volatile string? _packageName;

      public AppViewHolder(View view) : base(view)
      {
        Icon = view.FindViewById<ImageView>(Resource.Id.app_row_icon)!;
        ApplyRoundedIconOutline(Icon, ModernUiWidgets.Dp(view.Context!, IconCornerRadiusDp));
      }

      public ImageView Icon { get; }
      public string? PackageName
      {
        get => _packageName;
        set => _packageName = value;
      }
    }
  }
}
