using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public sealed class RecycleBinHelperTests
  {
    [Theory]
    [InlineData(true, true, false, DeleteActionMode.MoveToRecycleBin)]
    [InlineData(true, true, true, DeleteActionMode.DeletePermanently)]
    [InlineData(true, false, false, DeleteActionMode.DeletePermanently)]
    [InlineData(false, true, false, DeleteActionMode.DeletePermanently)]
    public void ResolveDeleteMode_MatchesRecycleBinPolicy(
        bool formatCanRecycle,
        bool recycleBinEnabled,
        bool alreadyInRecycleBin,
        DeleteActionMode expected)
    {
      Assert.Equal(expected, RecycleBinHelper.ResolveDeleteMode(formatCanRecycle, recycleBinEnabled, alreadyInRecycleBin));
    }

    [Fact]
    public void HasRecycleBinContent_AccountsForBothEntriesAndRecycledFolders()
    {
      Assert.False(RecycleBinHelper.HasRecycleBinContent(0, 0));
      Assert.True(RecycleBinHelper.HasRecycleBinContent(1, 0));
      Assert.True(RecycleBinHelper.HasRecycleBinContent(0, 1));
      Assert.True(RecycleBinHelper.HasRecycleBinContent(3, 2));
    }

    [Fact]
    public void FormatEmptyRecycleBinMessage_HandlesEntriesFoldersAndCombinations()
    {
      Assert.Equal(
          "Permanently delete 1 item in Recycle Bin? This cannot be undone.",
          RecycleBinHelper.FormatEmptyRecycleBinMessage(1, 0));

      Assert.Equal(
          "Permanently delete all 5 items in Recycle Bin? This cannot be undone.",
          RecycleBinHelper.FormatEmptyRecycleBinMessage(5, 0));

      Assert.Equal(
          "Permanently delete 1 folder in Recycle Bin? This cannot be undone.",
          RecycleBinHelper.FormatEmptyRecycleBinMessage(0, 1));

      Assert.Equal(
          "Permanently delete 3 items and 2 folders in Recycle Bin? This cannot be undone.",
          RecycleBinHelper.FormatEmptyRecycleBinMessage(3, 2));

      Assert.Equal(
          "Recycle Bin is already empty.",
          RecycleBinHelper.FormatEmptyRecycleBinMessage(0, 0));
    }

    [Fact]
    public void FormatDeleteConfirmationMessage_ProducesCleanTextWithoutStorageUrls()
    {
      string singleTrash = RecycleBinHelper.FormatDeleteConfirmationMessage(
          DeleteActionMode.MoveToRecycleBin, itemCount: 1, singleItemName: "GitHub");
      Assert.Equal("Move \"GitHub\" to the Recycle Bin?", singleTrash);
      Assert.DoesNotContain("sftp://", singleTrash, StringComparison.OrdinalIgnoreCase);

      string singlePerm = RecycleBinHelper.FormatDeleteConfirmationMessage(
          DeleteActionMode.DeletePermanently, itemCount: 1, singleItemName: "Old Login");
      Assert.Equal("Permanently delete \"Old Login\"? This cannot be undone.", singlePerm);

      string singleFolderUnnamed = RecycleBinHelper.FormatDeleteConfirmationMessage(
          DeleteActionMode.MoveToRecycleBin, itemCount: 1, singleItemName: "   ", isSingleFolder: true);
      Assert.Equal("Move this folder to the Recycle Bin?", singleFolderUnnamed);

      string multiTrash = RecycleBinHelper.FormatDeleteConfirmationMessage(
          DeleteActionMode.MoveToRecycleBin, itemCount: 4, singleItemName: null);
      Assert.Equal("Move 4 selected items to the Recycle Bin?", multiTrash);

      string multiPerm = RecycleBinHelper.FormatDeleteConfirmationMessage(
          DeleteActionMode.DeletePermanently, itemCount: 2, singleItemName: null);
      Assert.Equal("Permanently delete 2 selected items? This cannot be undone.", multiPerm);
    }

    [Theory]
    // Confirmed Move to Trash: only allowed when all items are still live, live mode is still MoveToRecycleBin, and DeleteOp.CanRecycle is true
    [InlineData(DeleteActionMode.MoveToRecycleBin, DeleteActionMode.MoveToRecycleBin, true, true, true)]
    [InlineData(DeleteActionMode.MoveToRecycleBin, DeleteActionMode.DeletePermanently, false, true, false)]
    [InlineData(DeleteActionMode.MoveToRecycleBin, DeleteActionMode.MoveToRecycleBin, false, true, false)]
    [InlineData(DeleteActionMode.MoveToRecycleBin, DeleteActionMode.MoveToRecycleBin, true, false, false)]
    // Confirmed Delete Permanently: allowed as long as all items are still live
    [InlineData(DeleteActionMode.DeletePermanently, DeleteActionMode.DeletePermanently, false, true, true)]
    [InlineData(DeleteActionMode.DeletePermanently, DeleteActionMode.MoveToRecycleBin, true, true, true)]
    [InlineData(DeleteActionMode.DeletePermanently, DeleteActionMode.DeletePermanently, false, false, false)]
    public void CanSafelyExecuteConfirmedDelete_PreventsSilentEscalationAndStaleItemDeletion(
        DeleteActionMode confirmedMode,
        DeleteActionMode liveMode,
        bool liveDeleteOpCanRecycle,
        bool allItemsStillLive,
        bool expected)
    {
      Assert.Equal(
          expected,
          RecycleBinHelper.CanSafelyExecuteConfirmedDelete(
              confirmedMode,
              liveMode,
              liveDeleteOpCanRecycle,
              allItemsStillLive));
    }

    [Fact]
    public void PlanRestore_DirectRestoresWhenAllOriginalFoldersExist_AndFallsBackToPickerOtherwise()
    {
      // Single item with valid original folder -> 1-tap DirectRestore
      RestorePlan single = RecycleBinHelper.PlanRestore(new[]
      {
        new RestoreItemCandidate("e1", "folder-work", true)
      });
      Assert.Equal(RestorePlanKind.DirectRestore, single.Kind);
      Assert.Equal("folder-work", single.SingleTargetFolderId);
      Assert.Equal("folder-work", single.TargetFolderIdsByItemId["e1"]);

      // Multiple items from same folder -> DirectRestore with SingleTargetFolderId
      RestorePlan sameFolder = RecycleBinHelper.PlanRestore(new[]
      {
        new RestoreItemCandidate("e1", "folder-work", true),
        new RestoreItemCandidate("e2", "folder-work", true)
      });
      Assert.Equal(RestorePlanKind.DirectRestore, sameFolder.Kind);
      Assert.Equal("folder-work", sameFolder.SingleTargetFolderId);

      // Multiple items from different folders -> DirectRestore with per-item targets
      RestorePlan mixedFolders = RecycleBinHelper.PlanRestore(new[]
      {
        new RestoreItemCandidate("e1", "folder-work", true),
        new RestoreItemCandidate("e2", "folder-finance", true)
      });
      Assert.Equal(RestorePlanKind.DirectRestore, mixedFolders.Kind);
      Assert.Null(mixedFolders.SingleTargetFolderId);
      Assert.Equal("folder-work", mixedFolders.TargetFolderIdsByItemId["e1"]);
      Assert.Equal("folder-finance", mixedFolders.TargetFolderIdsByItemId["e2"]);

      // Any item missing/deleted/recycled original folder -> NeedsFolderPicker fallback
      RestorePlan missingOne = RecycleBinHelper.PlanRestore(new[]
      {
        new RestoreItemCandidate("e1", "folder-work", true),
        new RestoreItemCandidate("e2", "folder-deleted", false)
      });
      Assert.Equal(RestorePlanKind.NeedsFolderPicker, missingOne.Kind);
      Assert.Empty(missingOne.TargetFolderIdsByItemId);

      // Legacy entry with no PreviousParentGroup -> NeedsFolderPicker fallback
      RestorePlan legacy = RecycleBinHelper.PlanRestore(new[]
      {
        new RestoreItemCandidate("e1", null, false)
      });
      Assert.Equal(RestorePlanKind.NeedsFolderPicker, legacy.Kind);

      // Empty list -> NeedsFolderPicker
      Assert.Equal(RestorePlanKind.NeedsFolderPicker, RecycleBinHelper.PlanRestore(Array.Empty<RestoreItemCandidate>()).Kind);
    }

    [Fact]
    public void FormatRestoredMessage_FormatsSingleSameFolderAndMultiFolderMessages()
    {
      Assert.Equal("Restored to Work", RecycleBinHelper.FormatRestoredMessage(1, "Work"));
      Assert.Equal("Restored 3 items to Work", RecycleBinHelper.FormatRestoredMessage(3, "Work"));
      Assert.Equal("Restored 3 items to their original folders", RecycleBinHelper.FormatRestoredMessage(3, null));
    }
  }
}
