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

#nullable enable

using System;
using System.Threading;

namespace keepass2android.Io
{
  public enum SyncWaitOutcome
  {
    Completed = 0,
    Interrupted = 1,
    TimedOut = 2
  }

  /// <summary>
  /// Waits for an asynchronous sync operation in short steps so Java thread interrupts
  /// (<c>OperationRunner.CancelAll()</c>) abort promptly and interactive SSH host-key prompt
  /// time does not consume the operation timeout budget.
  /// </summary>
  public static class SyncOperationWaiter
  {
    public const int DefaultPollIntervalMs = 100;

    public static SyncWaitOutcome Wait(
        ManualResetEventSlim completedSignal,
        TimeSpan timeout,
        Func<bool> consumeThreadInterrupt,
        Func<bool> isInteractivePromptActive,
        Action onCancel,
        Func<long>? getMonotonicMs = null,
        int pollIntervalMs = DefaultPollIntervalMs)
    {
      if (completedSignal == null)
        throw new ArgumentNullException(nameof(completedSignal));
      if (consumeThreadInterrupt == null)
        throw new ArgumentNullException(nameof(consumeThreadInterrupt));
      if (isInteractivePromptActive == null)
        throw new ArgumentNullException(nameof(isInteractivePromptActive));
      if (onCancel == null)
        throw new ArgumentNullException(nameof(onCancel));

      Func<long> clock = getMonotonicMs ?? (() => Environment.TickCount64);
      int stepMs = pollIntervalMs > 0 ? pollIntervalMs : DefaultPollIntervalMs;
      long timeoutMs = timeout <= TimeSpan.Zero ? 0 : (long)Math.Ceiling(timeout.TotalMilliseconds);
      long activeElapsedMs = 0;
      long lastTickMs = clock();

      while (true)
      {
        if (consumeThreadInterrupt())
        {
          try { onCancel(); } catch { }
          return SyncWaitOutcome.Interrupted;
        }

        if (completedSignal.IsSet)
          return SyncWaitOutcome.Completed;

        bool promptWasActiveBeforeWait = SafeReadPromptActive(isInteractivePromptActive);
        bool signaled;
        try
        {
          signaled = completedSignal.Wait(stepMs);
        }
        catch (ThreadInterruptedException)
        {
          try { onCancel(); } catch { }
          return SyncWaitOutcome.Interrupted;
        }

        if (signaled)
          return SyncWaitOutcome.Completed;

        if (consumeThreadInterrupt())
        {
          try { onCancel(); } catch { }
          return SyncWaitOutcome.Interrupted;
        }

        long nowMs = clock();
        long deltaMs = Math.Max(0, nowMs - lastTickMs);
        lastTickMs = nowMs;

        bool promptActiveAfterWait = SafeReadPromptActive(isInteractivePromptActive);
        if (!promptWasActiveBeforeWait && !promptActiveAfterWait)
        {
          activeElapsedMs += deltaMs;
          if (activeElapsedMs >= timeoutMs)
          {
            try { onCancel(); } catch { }
            return SyncWaitOutcome.TimedOut;
          }
        }
      }
    }

    private static bool SafeReadPromptActive(Func<bool> isInteractivePromptActive)
    {
      try
      {
        return isInteractivePromptActive();
      }
      catch
      {
        return false;
      }
    }
  }
}
