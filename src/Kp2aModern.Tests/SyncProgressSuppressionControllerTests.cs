using System;
using System.Collections.Generic;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public sealed class SyncProgressSuppressionControllerTests
  {
    private const string UserInteractionPrompt = "User interaction required";

    private sealed class Harness
    {
      public List<string> Events { get; } = new List<string>();
      public Queue<Action> PendingDispatches { get; } = new Queue<Action>();
      public bool IsSyncing { get; set; }
      public bool DeferDispatch { get; set; }
      public int StateChangedCount { get; private set; }
      public SyncProgressSuppressionController Controller { get; }

      public Harness(bool initialSyncing = false, bool deferDispatch = false)
      {
        IsSyncing = initialSyncing;
        DeferDispatch = deferDispatch;
        Controller = new SyncProgressSuppressionController(
            showInner: () => Events.Add("show"),
            hideInner: () => Events.Add("hide"),
            updateMessageInner: msg => Events.Add($"msg:{msg}"),
            updateSubMessageInner: sub => Events.Add($"sub:{sub}"),
            setOperationStartTimeInner: dt => Events.Add($"start:{dt:O}"),
            isSyncing: () => IsSyncing,
            isUserInteractionRequired: sub => string.Equals(sub, UserInteractionPrompt, StringComparison.Ordinal),
            dispatch: action =>
            {
              if (DeferDispatch)
                PendingDispatches.Enqueue(action);
              else
                action();
            },
            onStateChanged: () =>
            {
              StateChangedCount++;
              Events.Add("stateChanged");
            });
      }

      public void DrainDispatchQueue()
      {
        while (PendingDispatches.Count > 0)
        {
          PendingDispatches.Dequeue()();
        }
      }
    }

    [Fact]
    public void DelayedSyncStartAfterShow_SuppressesAndHidesOnUpdateMessage()
    {
      var harness = new Harness(initialSyncing: false);

      harness.Controller.Show();
      Assert.Equal(new[] { "show", "stateChanged" }, harness.Events);

      harness.Events.Clear();
      harness.IsSyncing = true;
      harness.Controller.UpdateMessage("Synchronizing cached database...");

      Assert.Equal(new[] { "hide", "stateChanged" }, harness.Events);
      Assert.Equal(2, harness.StateChangedCount);

      harness.Events.Clear();
      harness.Controller.UpdateMessage("Still syncing...");
      harness.Controller.UpdateSubMessage("Downloading");
      Assert.Empty(harness.Events);
    }

    [Fact]
    public void ShowWhileAlreadySyncing_NeverShowsOrHidesAndSuppressesMessages()
    {
      var harness = new Harness(initialSyncing: true);

      harness.Controller.Show();
      harness.Controller.UpdateMessage("Synchronizing cached database...");
      harness.Controller.UpdateSubMessage("Checking remote");

      Assert.Equal(new[] { "stateChanged" }, harness.Events);
      Assert.DoesNotContain("show", harness.Events);
      Assert.DoesNotContain("hide", harness.Events);
      Assert.DoesNotContain(harness.Events, e => e.StartsWith("msg:", StringComparison.Ordinal));
      Assert.DoesNotContain(harness.Events, e => e.StartsWith("sub:", StringComparison.Ordinal));
    }

    [Fact]
    public void UserInteractionRequiredWhileSuppressed_ReplaysStartTimeShowMessageAndPreventsReSuppression()
    {
      var harness = new Harness(initialSyncing: true);
      var startTime = new DateTime(2026, 12, 31, 12, 34, 56, DateTimeKind.Utc);

      harness.Controller.SetOperationStartTime(startTime);
      harness.Controller.Show();
      harness.Controller.UpdateMessage("Synchronizing cached database...");
      harness.Events.Clear();

      harness.Controller.UpdateSubMessage(UserInteractionPrompt);

      Assert.Equal(
          new[]
          {
            $"start:{startTime:O}",
            "show",
            "msg:Synchronizing cached database...",
            $"sub:{UserInteractionPrompt}"
          },
          harness.Events);

      harness.Events.Clear();
      harness.Controller.UpdateMessage("Waiting for MFA");
      harness.Controller.UpdateSubMessage("Approve prompt");
      harness.Controller.RefreshSuppression();
      Assert.Equal(new[] { "msg:Waiting for MFA", "sub:Approve prompt" }, harness.Events);
    }

    [Fact]
    public void Hide_ResetsActiveSuppressedUserInteractionAndCachedState()
    {
      var harness = new Harness(initialSyncing: true);
      var startTime = new DateTime(2026, 12, 31, 8, 0, 0, DateTimeKind.Utc);

      harness.Controller.SetOperationStartTime(startTime);
      harness.Controller.Show();
      harness.Controller.UpdateMessage("Old sync message");
      harness.Controller.UpdateSubMessage(UserInteractionPrompt);

      harness.Events.Clear();
      harness.Controller.Hide();
      Assert.Equal(new[] { "hide", "stateChanged" }, harness.Events);

      // Next sync starts fresh and must suppress again without replaying stale start time or message.
      harness.Events.Clear();
      harness.Controller.Show();
      harness.Controller.UpdateSubMessage(UserInteractionPrompt);
      Assert.Equal(new[] { "stateChanged", "show", $"sub:{UserInteractionPrompt}" }, harness.Events);
    }

    [Fact]
    public void ChainedNonSyncOperationTransitioningIntoSync_HidesWhenSyncMessageArrives()
    {
      var harness = new Harness(initialSyncing: false);

      harness.Controller.Show();
      harness.Controller.UpdateMessage("Saving entry...");
      Assert.Equal(new[] { "show", "stateChanged", "msg:Saving entry..." }, harness.Events);

      harness.Events.Clear();
      harness.IsSyncing = true;
      harness.Controller.UpdateMessage("Synchronizing cached database...");
      Assert.Equal(new[] { "hide", "stateChanged" }, harness.Events);
    }

    [Fact]
    public void RefreshSuppression_HidesActiveUnsuppressedBannerBeforeUpdateMessage()
    {
      var harness = new Harness(initialSyncing: false);

      harness.Controller.Show();
      harness.Events.Clear();

      harness.IsSyncing = true;
      harness.Controller.RefreshSuppression();
      Assert.Equal(new[] { "hide", "stateChanged" }, harness.Events);

      harness.Events.Clear();
      harness.Controller.RefreshSuppression();
      Assert.Empty(harness.Events);
    }

    [Fact]
    public void DeferredFifoDispatch_CapturesSyncingAtCallTimeEvenIfSyncEndsBeforeDrain()
    {
      var harness = new Harness(initialSyncing: false, deferDispatch: true);

      harness.Controller.Show();
      harness.IsSyncing = true;
      harness.Controller.UpdateMessage("Synchronizing cached database...");
      harness.IsSyncing = false;

      Assert.Empty(harness.Events);

      harness.DrainDispatchQueue();

      Assert.Equal(new[] { "show", "stateChanged", "hide", "stateChanged" }, harness.Events);
      Assert.DoesNotContain(harness.Events, e => e.StartsWith("msg:", StringComparison.Ordinal));
    }

    [Fact]
    public void NormalNonSyncOperation_ForwardsAllCallsNormally()
    {
      var harness = new Harness(initialSyncing: false);
      var startTime = new DateTime(2026, 12, 31, 9, 15, 0, DateTimeKind.Utc);

      harness.Controller.SetOperationStartTime(startTime);
      harness.Controller.Show();
      harness.Controller.UpdateMessage("Loading database...");
      harness.Controller.UpdateSubMessage("Decrypting");
      harness.Controller.RefreshSuppression();
      harness.Controller.Hide();

      Assert.Equal(
          new[]
          {
            $"start:{startTime:O}",
            "show",
            "stateChanged",
            "msg:Loading database...",
            "sub:Decrypting",
            "hide",
            "stateChanged"
          },
          harness.Events);
    }
  }
}
