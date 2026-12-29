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
using Android.App;
using Android.Content;
using Android.Graphics;
using Android.Views;
using Android.Widget;
using AndroidX.RecyclerView.Widget;
using Google.Android.Material.Dialog;
using KeePassLib;
using keepass2android.modern.Core;

namespace keepass2android.modern
{
  /// <summary>
  /// Native Modern UI searchable, indented folder picker dialog shared across Move Entry, Move Folder,
  /// Restore from Recycle Bin, and Edit Entry folder selection.
  /// Excludes Recycle Bin, Entry Templates group, and any moving folders (preventing cycles).
  /// </summary>
  public static class ModernFolderPicker
  {
    private const int IndentPerLevelDp = 18;
    private const int BaseStartPadDp = 4;

    /// <summary>
    /// Formats a clean plain-text display name for <paramref name="group"/> (falling back to "Vault Root").
    /// </summary>
    public static string FormatFolderLabel(Context context, Database db, PwGroup? group)
    {
      string rootLabel = context.GetString(Resource.String.modern_folder_vault_root);
      if (group == null || group.Equals(db.Root))
        return AppPickerFilter.SanitizeDisplayLabel(db.Root?.Name, rootLabel);

      return AppPickerFilter.SanitizeDisplayLabel(group.Name, rootLabel);
    }

    /// <summary>
    /// Shows the folder picker dialog. The caller should dismiss the returned dialog in <c>OnDestroy</c>.
    /// </summary>
    public static Dialog Show(
        Activity activity,
        Database db,
        int titleResId,
        PwGroup? currentFolder,
        IEnumerable<PwGroup>? excludedSubtreeGroups,
        Action<PwGroup> onPicked)
    {
      int pad = ModernUiWidgets.Dp(activity, 16);
      int gap = ModernUiWidgets.Dp(activity, 12);
      int listEdgePad = ModernUiWidgets.Dp(activity, 6);
      int dividerHeight = Math.Max(1, ModernUiWidgets.Dp(activity, 1));
      Color dividerColor = ModernUiWidgets.ColorToken(activity, Resource.Color.modern_divider);

      var groupById = new Dictionary<string, PwGroup>(StringComparer.OrdinalIgnoreCase);
      var excludedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

      PwGroup? recycleBin = ModernTemplateDbAdapter.GetRecycleBinGroup(db);
      if (recycleBin != null)
        excludedIds.Add(recycleBin.Uuid.ToHexString());

      PwGroup? templatesGroup = ModernTemplateDbAdapter.GetEntryTemplatesGroup(db);
      if (templatesGroup != null)
        excludedIds.Add(templatesGroup.Uuid.ToHexString());

      if (excludedSubtreeGroups != null)
      {
        foreach (var excluded in excludedSubtreeGroups)
        {
          if (excluded != null)
            excludedIds.Add(excluded.Uuid.ToHexString());
        }
      }

      string rootLabel = activity.GetString(Resource.String.modern_folder_vault_root);
      FolderTreeNode rootNode = BuildTreeNode(db.Root, groupById, new HashSet<PwGroup>());
      string? currentId = currentFolder?.Uuid.ToHexString();
      List<FolderChoice> allChoices = FolderPickerModel.BuildChoices(rootNode, excludedIds, currentId, rootLabel);

      var content = new LinearLayout(activity) { Orientation = Orientation.Vertical };
      content.SetPadding(0, gap, 0, 0);

      EditText? search = null;
      if (allChoices.Count > 1)
      {
        search = ModernUiWidgets.CreateInputBox(
            activity, string.Empty, activity.GetString(Resource.String.modern_folder_picker_search));
        search.InputType = Android.Text.InputTypes.ClassText | Android.Text.InputTypes.TextFlagNoSuggestions;
        Util.SetNoPersonalizedLearning(search);
        var searchLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent);
        searchLp.SetMargins(pad, 0, pad, gap);
        content.AddView(search, searchLp);
      }

      content.AddView(CreateHairlineDivider(activity, dividerColor, dividerHeight));

      var emptyView = new TextView(activity)
      {
        Text = activity.GetString(Resource.String.modern_folder_picker_none),
        TextSize = 13f,
        Visibility = allChoices.Count == 0 ? ViewStates.Visible : ViewStates.Gone
      };
      emptyView.SetTextColor(ModernUiWidgets.ColorToken(activity, Resource.Color.modern_text_secondary));
      emptyView.SetPadding(pad, gap, pad, gap);
      content.AddView(emptyView);

      var list = new RecyclerView(activity);
      list.SetLayoutManager(new LinearLayoutManager(activity));
      list.SetPadding(pad, 0, pad, 0);
      list.SetClipToPadding(false);
      list.VerticalFadingEdgeEnabled = true;
      list.SetFadingEdgeLength(ModernUiWidgets.Dp(activity, 16));
      list.AddItemDecoration(new EdgeSpaceDecoration(listEdgePad));
      list.SetMinimumHeight(ModernUiWidgets.Dp(activity, 180));
      content.AddView(list, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, 0, 1f));

      content.AddView(CreateHairlineDivider(activity, dividerColor, dividerHeight));

      var dialog = new MaterialAlertDialogBuilder(activity)
          .SetTitle(titleResId)!
          .SetView(content)!
          .SetNegativeButton(Android.Resource.String.Cancel, (s, e) => { })!
          .Create();

      var adapter = new FolderAdapter(activity, db, groupById);
      bool picked = false;
      adapter.ItemClick += choice =>
      {
        if (picked || choice.IsCurrent)
          return;
        if (groupById.TryGetValue(choice.Id, out PwGroup? group) && group != null)
        {
          picked = true;
          dialog.Dismiss();
          onPicked(group);
        }
      };
      list.SetAdapter(adapter);
      adapter.SubmitList(allChoices, isFiltered: false);

      if (search != null)
      {
        search.TextChanged += (s, e) =>
        {
          string q = search.Text ?? string.Empty;
          bool filtered = !string.IsNullOrWhiteSpace(q);
          List<FolderChoice> matches = FolderPickerModel.FilterChoices(allChoices, q);
          adapter.SubmitList(matches, isFiltered: filtered);
          emptyView.Visibility = matches.Count == 0 ? ViewStates.Visible : ViewStates.Gone;
          list.ScrollToPosition(0);
        };
      }

      Util.MakeSecureDialog(dialog, activity);
      dialog.Show();
      return dialog;
    }

    private static FolderTreeNode BuildTreeNode(
        PwGroup group,
        Dictionary<string, PwGroup> groupById,
        HashSet<PwGroup> visited)
    {
      visited.Add(group);
      string id = group.Uuid.ToHexString();
      groupById.TryAdd(id, group);

      var children = new List<FolderTreeNode>();
      foreach (PwGroup child in group.Groups)
      {
        if (child != null && !visited.Contains(child))
          children.Add(BuildTreeNode(child, groupById, visited));
      }

      return new FolderTreeNode(id, group.Name, children);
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

    private sealed class FolderAdapter : RecyclerView.Adapter
    {
      private readonly Activity _activity;
      private readonly Database _db;
      private readonly Dictionary<string, PwGroup> _groupById;
      private List<FolderChoice> _items = new List<FolderChoice>();
      private bool _isFiltered;

      public event Action<FolderChoice>? ItemClick;

      public FolderAdapter(Activity activity, Database db, Dictionary<string, PwGroup> groupById)
      {
        _activity = activity;
        _db = db;
        _groupById = groupById;
      }

      public void SubmitList(List<FolderChoice> items, bool isFiltered)
      {
        _items = items;
        _isFiltered = isFiltered;
        NotifyDataSetChanged();
      }

      public override int ItemCount => _items.Count;

      public override RecyclerView.ViewHolder OnCreateViewHolder(ViewGroup parent, int viewType)
      {
        View v = LayoutInflater.From(parent.Context)!.Inflate(Resource.Layout.modern_folder_picker_row, parent, false)!;
        var holder = new FolderViewHolder(v);
        v.Click += (sender, args) =>
        {
          int pos = holder.BindingAdapterPosition;
          if (pos >= 0 && pos < _items.Count && !_items[pos].IsCurrent)
            ItemClick?.Invoke(_items[pos]);
        };
        return holder;
      }

      public override void OnBindViewHolder(RecyclerView.ViewHolder rawHolder, int position)
      {
        var holder = (FolderViewHolder)rawHolder;
        FolderChoice item = _items[position];

        int indentLevels = _isFiltered ? 0 : FolderPickerModel.ClampVisualDepth(item.Depth);
        int startPadPx = ModernUiWidgets.Dp(_activity, BaseStartPadDp + indentLevels * IndentPerLevelDp);
        int vertPadPx = ModernUiWidgets.Dp(_activity, 8);
        int endPadPx = ModernUiWidgets.Dp(_activity, 4);
        holder.Root.SetPadding(startPadPx, vertPadPx, endPadPx, vertPadPx);

        holder.Name.Text = item.Name;

        bool showPath = _isFiltered && !item.IsRoot && !string.Equals(item.FullPath, item.Name, StringComparison.Ordinal);
        holder.Path.Visibility = showPath ? ViewStates.Visible : ViewStates.Gone;
        if (showPath)
          holder.Path.Text = item.FullPath;

        holder.CurrentBadge.Visibility = item.IsCurrent ? ViewStates.Visible : ViewStates.Gone;
        holder.Root.Enabled = !item.IsCurrent;
        holder.Root.Clickable = !item.IsCurrent;
        holder.Root.Alpha = item.IsCurrent ? 0.55f : 1.0f;

        if (_groupById.TryGetValue(item.Id, out PwGroup? group) && group != null)
        {
          ModernUiWidgets.AssignVaultIcon(holder.Icon, _activity, _db, group.IconId, group.CustomIconUuid, forGroup: true);
        }
        else
        {
          ModernUiWidgets.AssignVaultIcon(holder.Icon, _activity, _db, PwIcon.Folder, PwUuid.Zero, forGroup: true);
        }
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

    private sealed class FolderViewHolder : RecyclerView.ViewHolder
    {
      public View Root { get; }
      public ImageView Icon { get; }
      public TextView Name { get; }
      public TextView Path { get; }
      public TextView CurrentBadge { get; }

      public FolderViewHolder(View view) : base(view)
      {
        Root = view.FindViewById(Resource.Id.folder_picker_row_root)!;
        Icon = view.FindViewById<ImageView>(Resource.Id.folder_picker_row_icon)!;
        Name = view.FindViewById<TextView>(Resource.Id.folder_picker_row_name)!;
        Path = view.FindViewById<TextView>(Resource.Id.folder_picker_row_path)!;
        CurrentBadge = view.FindViewById<TextView>(Resource.Id.folder_picker_row_current_badge)!;
      }
    }
  }
}
