using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public sealed class FolderPickerModelTests
  {
    private static FolderTreeNode BuildSampleTree() =>
        new FolderTreeNode(
            "root",
            "My Vault",
            new[]
            {
              new FolderTreeNode("work", "Work", new[]
              {
                new FolderTreeNode("work-prod", "Prod"),
                new FolderTreeNode("work-dev", "Dev", new[]
                {
                  new FolderTreeNode("work-dev-ci", "CI")
                })
              }),
              new FolderTreeNode("personal", "Personal", new[]
              {
                new FolderTreeNode("personal-prod", "Prod")
              }),
              new FolderTreeNode("bin", "Recycle Bin", new[]
              {
                new FolderTreeNode("bin-sub", "Deleted Folder")
              }),
              new FolderTreeNode("tmpl", "Templates", new[]
              {
                new FolderTreeNode("tmpl-sub", "Nested Template Folder")
              })
            });

    [Fact]
    public void BuildChoices_ExcludesRecycleBinAndTemplatesSubtrees_AndSortsAlphabetically()
    {
      var excluded = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "bin", "tmpl" };
      var choices = FolderPickerModel.BuildChoices(BuildSampleTree(), excluded, currentFolderId: "work-dev");

      Assert.Equal(
          new[] { "root", "personal", "personal-prod", "work", "work-dev", "work-dev-ci", "work-prod" },
          choices.Select(c => c.Id).ToArray());

      Assert.Equal(new[] { 0, 1, 2, 1, 2, 3, 2 }, choices.Select(c => c.Depth).ToArray());
      Assert.True(choices[0].IsRoot);
      Assert.All(choices.Skip(1), c => Assert.False(c.IsRoot));

      var current = choices.Single(c => c.IsCurrent);
      Assert.Equal("work-dev", current.Id);
      Assert.Equal("My Vault / Work / Dev", current.FullPath);
    }

    [Fact]
    public void BuildChoices_ExcludesMovingFolderAndAllItsDescendants_PreventingCycles()
    {
      var excluded = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "bin", "tmpl", "work" };
      var choices = FolderPickerModel.BuildChoices(BuildSampleTree(), excluded, currentFolderId: "root");

      Assert.Equal(
          new[] { "root", "personal", "personal-prod" },
          choices.Select(c => c.Id).ToArray());
      Assert.DoesNotContain(choices, c => c.Id.StartsWith("work", StringComparison.OrdinalIgnoreCase));
      Assert.True(choices[0].IsCurrent);
    }

    [Fact]
    public void BuildChoices_SanitizesUntrustedFolderNamesAndAppliesFallbacks()
    {
      var tree = new FolderTreeNode(
          "root",
          "   ",
          new[]
          {
            new FolderTreeNode("evil", "\u202EBank\nLogin\t\r"),
            new FolderTreeNode("blank", "\r\n\t")
          });

      var choices = FolderPickerModel.BuildChoices(tree, rootLabel: "Vault Root");

      Assert.Equal("Vault Root", choices[0].Name);
      Assert.Equal("(Unnamed Folder)", choices[1].Name);
      Assert.Equal("Bank Login", choices[2].Name);
      Assert.Equal("Vault Root / Bank Login", choices[2].FullPath);
    }

    [Fact]
    public void FilterChoices_MatchesMultiTermQueriesAcrossNameAndPath()
    {
      var excluded = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "bin", "tmpl" };
      var all = FolderPickerModel.BuildChoices(BuildSampleTree(), excluded);

      var prodMatches = FolderPickerModel.FilterChoices(all, "prod");
      Assert.Equal(new[] { "personal-prod", "work-prod" }, prodMatches.Select(c => c.Id).ToArray());

      var workProdMatches = FolderPickerModel.FilterChoices(all, "work prod");
      Assert.Equal(new[] { "work-prod" }, workProdMatches.Select(c => c.Id).ToArray());

      var emptyQuery = FolderPickerModel.FilterChoices(all, "   ");
      Assert.Equal(all.Count, emptyQuery.Count);

      var noMatch = FolderPickerModel.FilterChoices(all, "nonexistent");
      Assert.Empty(noMatch);
    }

    [Fact]
    public void ClampVisualDepth_ClampsNegativeAndDeeplyNestedFolders()
    {
      Assert.Equal(0, FolderPickerModel.ClampVisualDepth(-3));
      Assert.Equal(0, FolderPickerModel.ClampVisualDepth(0));
      Assert.Equal(3, FolderPickerModel.ClampVisualDepth(3));
      Assert.Equal(FolderPickerModel.MaxDisplayIndentDepth, FolderPickerModel.ClampVisualDepth(12));
    }

    [Fact]
    public void ResolveCommonParentId_ReturnsParentOnlyWhenAllItemsShareSameParent()
    {
      Assert.Equal("folder-a", FolderPickerModel.ResolveCommonParentId(new[] { "folder-a" }));
      Assert.Equal("folder-a", FolderPickerModel.ResolveCommonParentId(new[] { "folder-a", "FOLDER-A" }));
      Assert.Null(FolderPickerModel.ResolveCommonParentId(new[] { "folder-a", "folder-b" }));
      Assert.Null(FolderPickerModel.ResolveCommonParentId(new string?[] { "folder-a", null }));
      Assert.Null(FolderPickerModel.ResolveCommonParentId(Array.Empty<string?>()));
    }
  }
}
