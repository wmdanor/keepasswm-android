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
using System.Security.Cryptography;

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Pure, platform-independent policy for foreground <c>kpwm-sync-v1</c> push reconnect
  /// exponential backoff, terminal error classification (auth / host-key failures), and
  /// change-event trigger gating.
  /// </summary>
  public static class SyncPushBackoffPolicy
  {
    private static readonly int[] BaseDelaysMs = { 1_000, 2_000, 4_000, 8_000, 16_000, 30_000 };

    public const int MaxBaseDelayMs = 30_000;
    public const double JitterFraction = 0.2;

    /// <summary>
    /// Computes exponential reconnect delay (1s -> 2s -> 4s -> 8s -> 16s -> 30s) with bounded
    /// +/-20% jitter derived from <paramref name="jitterUnit01"/> in [0.0, 1.0].
    /// </summary>
    public static int ComputeDelayMs(int attempt, double jitterUnit01)
    {
      int idx = attempt < 0 ? 0 : Math.Min(attempt, BaseDelaysMs.Length - 1);
      int baseMs = BaseDelaysMs[idx];
      double clamped = double.IsNaN(jitterUnit01) ? 0.5 : Math.Clamp(jitterUnit01, 0.0, 1.0);
      double factor = (1.0 - JitterFraction) + (2.0 * JitterFraction * clamped);
      return Math.Max(200, (int)Math.Round(baseMs * factor));
    }

    public static int ComputeSecureJitteredDelayMs(int attempt)
    {
      uint sample = (uint)RandomNumberGenerator.GetInt32(0, 1_000_001);
      double unit = sample / 1_000_000.0;
      return ComputeDelayMs(attempt, unit);
    }

    /// <summary>
    /// Returns true if an error on the push subscription is terminal (authentication failure,
    /// unknown/changed SSH host key, unsupported protocol version, or invalid vault config)
    /// and the foreground push loop must halt cleanly instead of reconnecting.
    /// </summary>
    public static bool IsTerminalPushError(Exception? ex)
    {
      if (ex == null)
        return false;

      if (SyncStatusEvaluator.ClassifyError(ex) == SyncErrorKind.SignInRefused)
        return true;

      for (Exception? cur = ex; cur != null; cur = cur.InnerException)
      {
        string typeName = cur.GetType().Name;
        if (string.Equals(typeName, "KpwmSyncServerException", StringComparison.Ordinal))
        {
          string msg = cur.Message ?? string.Empty;
          if (msg.Contains("(unsupported_version)", StringComparison.OrdinalIgnoreCase)
              || msg.Contains("(invalid_vault_name)", StringComparison.OrdinalIgnoreCase))
          {
            return true;
          }
        }
        else if (string.Equals(typeName, "KpwmSyncProtocolException", StringComparison.Ordinal))
        {
          string? slug = cur.GetType().GetProperty("ProtocolErrorSlug")?.GetValue(cur) as string;
          if (string.Equals(slug, "unsupported_version", StringComparison.OrdinalIgnoreCase)
              || string.Equals(slug, "invalid_vault_name", StringComparison.OrdinalIgnoreCase))
          {
            return true;
          }
        }

        string m = cur.Message ?? string.Empty;
        if (m.Contains("UnknownHostKey", StringComparison.OrdinalIgnoreCase)
            || m.Contains("HostKey has been changed", StringComparison.OrdinalIgnoreCase)
            || m.Contains("reject HostKey", StringComparison.OrdinalIgnoreCase)
            || m.Contains("Auth fail", StringComparison.OrdinalIgnoreCase)
            || m.Contains("Auth cancel", StringComparison.OrdinalIgnoreCase)
            || m.Contains("USERAUTH fail", StringComparison.OrdinalIgnoreCase)
            || m.Contains("Vault SSH key unavailable", StringComparison.OrdinalIgnoreCase)
            || m.Contains("Vault SSH key is encrypted", StringComparison.OrdinalIgnoreCase)
            || m.Contains("Failed to load vault SSH key", StringComparison.OrdinalIgnoreCase)
            || m.Contains("No valid SSH private key", StringComparison.OrdinalIgnoreCase)
            || m.Contains("Unsupported SFTP transport", StringComparison.OrdinalIgnoreCase))
        {
          return true;
        }
      }

      return false;
    }

    /// <summary>
    /// Determines whether an observed remote vault stat (from initial subscribe <c>StatOk</c>
    /// or a live <c>ChangedEvent</c>) should trigger a vault synchronization.
    /// </summary>
    public static bool ShouldTriggerSyncOnRemoteStat(
        bool remoteExists,
        string? remoteSha256Hex,
        string? baseVersionHash,
        bool isSyncing)
    {
      if (isSyncing)
        return false;

      if (!remoteExists)
        return !string.IsNullOrWhiteSpace(baseVersionHash);

      if (string.IsNullOrWhiteSpace(remoteSha256Hex))
        return false;

      if (string.IsNullOrWhiteSpace(baseVersionHash))
        return true;

      return !string.Equals(
          remoteSha256Hex.Trim(),
          baseVersionHash.Trim(),
          StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Evaluates whether the foreground <c>kpwm-sync-v1</c> push stream is allowed to connect
    /// and trigger automatic syncs given user preferences and current network state.
    /// Respects offline mode, the "Synchronize in background" opt-out (matching
    /// <see cref="AutoSyncTriggerPolicy"/>), active connectivity, and Wi-Fi-only gating.
    /// </summary>
    public static bool IsForegroundPushAllowed(
        bool isOfflineMode,
        bool syncInBackgroundEnabled,
        bool hasNetworkConnectivity,
        bool wifiOnlyEnabled,
        bool isAllowedNetwork)
    {
      if (isOfflineMode || !syncInBackgroundEnabled || !hasNetworkConnectivity)
        return false;

      if (wifiOnlyEnabled && !isAllowedNetwork)
        return false;

      return true;
    }
  }

  public readonly struct PendingRemoteStat
  {
    public PendingRemoteStat(bool exists, string? sha256Hex)
    {
      Exists = exists;
      Sha256Hex = sha256Hex;
    }

    public bool Exists { get; }
    public string? Sha256Hex { get; }
  }

  /// <summary>
  /// Tracks the latest remote stat notification ignored while a synchronization was already
  /// in progress, so <see cref="TryConsumeFollowUp"/> can trigger a follow-up sync once the
  /// active sync ends if the synced baseline still differs from the latest observed server hash.
  /// </summary>
  public sealed class DeferredPushStatTracker
  {
    private readonly object _lock = new object();
    private PendingRemoteStat? _pending;

    public void RecordIgnoredWhileSyncing(bool remoteExists, string? remoteSha256Hex, bool isInitialStat)
    {
      if (!remoteExists && isInitialStat)
        return;
      if (remoteExists && string.IsNullOrWhiteSpace(remoteSha256Hex))
        return;

      lock (_lock)
      {
        _pending = new PendingRemoteStat(remoteExists, remoteSha256Hex?.Trim());
      }
    }

    public void Clear()
    {
      lock (_lock)
      {
        _pending = null;
      }
    }

    /// <summary>
    /// Consumes any deferred remote stat once syncing has ended and returns true if a follow-up
    /// sync is still needed against <paramref name="currentBaseVersionHash"/>.
    /// </summary>
    public bool TryConsumeFollowUp(
        string? currentBaseVersionHash,
        bool isSyncing,
        out PendingRemoteStat pendingStat)
    {
      pendingStat = default;
      if (isSyncing)
        return false;

      PendingRemoteStat? snapshot;
      lock (_lock)
      {
        snapshot = _pending;
        _pending = null;
      }

      if (!snapshot.HasValue)
        return false;

      bool shouldTrigger = SyncPushBackoffPolicy.ShouldTriggerSyncOnRemoteStat(
          snapshot.Value.Exists,
          snapshot.Value.Sha256Hex,
          currentBaseVersionHash,
          isSyncing: false);

      if (!shouldTrigger)
        return false;

      pendingStat = snapshot.Value;
      return true;
    }
  }
}
