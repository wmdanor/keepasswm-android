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
  }
}
