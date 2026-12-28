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
using System.Globalization;
using System.Linq;

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Lightweight, platform-independent tree node describing a vault folder for folder picker construction.
  /// </summary>
  public sealed class FolderTreeNode
  {
    public FolderTreeNode(string id, string? name, IReadOnlyList<FolderTreeNode>? children = null)
    {
      Id = id ?? throw new ArgumentNullException(nameof(id));
      Name = name ?? string.Empty;
      Children = children ?? Array.Empty<FolderTreeNode>();
    }

    public string Id { get; }
    public string Name { get; }
    public IReadOnlyList<FolderTreeNode> Children { get; }
  }

  /// <summary>
  /// Flattened folder row ready to render inside <c>ModernFolderPicker</c>.
  /// </summary>
  public sealed record FolderChoice(
      string Id,
      string Name,
      string FullPath,
      int Depth,
      bool IsRoot,
      bool IsCurrent);

  /// <summary>
  /// Builds and filters the flat, cycle-safe folder hierarchy used by <c>ModernFolderPicker</c>.
  /// </summary>
  public static class FolderPickerModel
  {
    public const int MaxDisplayIndentDepth = 6;
    public const string DefaultRootLabel = "Vault Root";
    public const string DefaultUnnamedFolderLabel = "(Unnamed Folder)";

    /// <summary>
    /// Flattens <paramref name="root"/> into depth-first choices sorted alphabetically at each level,
    /// pruning every subtree whose ID appears in <paramref name="excludedSubtreeIds"/> (Recycle Bin,
    /// Entry Templates group, and any moving folders so a folder can never be moved into itself or a descendant).
    /// </summary>
    public static List<FolderChoice> BuildChoices(
        FolderTreeNode root,
        IReadOnlySet<string>? excludedSubtreeIds = null,
        string? currentFolderId = null,
        string rootLabel = DefaultRootLabel)
    {
      if (root == null)
        throw new ArgumentNullException(nameof(root));

      var result = new List<FolderChoice>();
      var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

      string fallbackRoot = string.IsNullOrWhiteSpace(rootLabel) ? DefaultRootLabel : rootLabel.Trim();
      AppendNode(root, parentPath: null, depth: 0, isRoot: true, fallbackRoot, excludedSubtreeIds, currentFolderId, visited, result);
      return result;
    }

    /// <summary>
    /// Filters flattened folder choices by whitespace-separated search terms matched case-insensitively
    /// against each folder's name or full path (all terms must match).
    /// </summary>
    public static List<FolderChoice> FilterChoices(IReadOnlyList<FolderChoice> choices, string? query)
    {
      if (choices == null)
        throw new ArgumentNullException(nameof(choices));

      if (string.IsNullOrWhiteSpace(query))
        return choices.ToList();

      string[] terms = query.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
      if (terms.Length == 0)
        return choices.ToList();

      var compareInfo = CultureInfo.CurrentCulture.CompareInfo;
      const CompareOptions options = CompareOptions.IgnoreCase | CompareOptions.IgnoreNonSpace;

      var matches = new List<FolderChoice>();
      foreach (var choice in choices)
      {
        bool allMatch = true;
        foreach (string term in terms)
        {
          if (compareInfo.IndexOf(choice.Name, term, options) < 0
              && compareInfo.IndexOf(choice.FullPath, term, options) < 0)
          {
            allMatch = false;
            break;
          }
        }
        if (allMatch)
          matches.Add(choice);
      }
      return matches;
    }

    /// <summary>
    /// Clamps visual indentation depth so deeply nested folders remain readable on small screens.
    /// </summary>
    public static int ClampVisualDepth(int depth)
    {
      if (depth <= 0)
        return 0;
      return Math.Min(depth, MaxDisplayIndentDepth);
    }

    /// <summary>
    /// Returns the shared parent folder ID if every item has the exact same non-empty parent ID;
    /// otherwise returns <c>null</c> so all folders remain selectable for multi-folder moves.
    /// </summary>
    public static string? ResolveCommonParentId(IEnumerable<string?> parentIds)
    {
      if (parentIds == null)
        return null;

      string? common = null;
      bool sawAny = false;
      foreach (string? parentId in parentIds)
      {
        if (string.IsNullOrWhiteSpace(parentId))
          return null;

        if (!sawAny)
        {
          common = parentId;
          sawAny = true;
        }
        else if (!string.Equals(common, parentId, StringComparison.OrdinalIgnoreCase))
        {
          return null;
        }
      }
      return sawAny ? common : null;
    }

    private static void AppendNode(
        FolderTreeNode node,
        string? parentPath,
        int depth,
        bool isRoot,
        string rootFallback,
        IReadOnlySet<string>? excludedSubtreeIds,
        string? currentFolderId,
        HashSet<string> visited,
        List<FolderChoice> result)
    {
      if (excludedSubtreeIds != null && excludedSubtreeIds.Contains(node.Id))
        return;

      if (!visited.Add(node.Id))
        return;

      string fallback = isRoot ? rootFallback : DefaultUnnamedFolderLabel;
      string displayName = AppPickerFilter.SanitizeDisplayLabel(node.Name, fallback);
      string fullPath = string.IsNullOrEmpty(parentPath) ? displayName : $"{parentPath} / {displayName}";
      bool isCurrent = !string.IsNullOrWhiteSpace(currentFolderId)
          && string.Equals(node.Id, currentFolderId, StringComparison.OrdinalIgnoreCase);

      result.Add(new FolderChoice(node.Id, displayName, fullPath, depth, isRoot, isCurrent));

      if (node.Children.Count == 0)
        return;

      var sortedChildren = node.Children
          .Where(c => c != null)
          .OrderBy(c => AppPickerFilter.SanitizeDisplayLabel(c.Name, DefaultUnnamedFolderLabel), StringComparer.OrdinalIgnoreCase)
          .ThenBy(c => c.Id, StringComparer.OrdinalIgnoreCase);

      foreach (var child in sortedChildren)
      {
        AppendNode(child, fullPath, depth + 1, isRoot: false, rootFallback, excludedSubtreeIds, currentFolderId, visited, result);
      }
    }
  }
}
