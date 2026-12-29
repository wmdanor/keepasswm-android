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
using System.IO;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace keepass2android.modern.Core
{
  public enum DetailedSyncStatus
  {
    NeverSynced = 0,
    Syncing = 1,
    Synced = 2,
    LocalChanged = 3,
    ServerChanged = 4,
    BothChanged = 5,
    ServerUnreachable = 6,
    ServerFileMissing = 7,
    SignInRefused = 8,
    SaveFailed = 9,
    SaveChangesLost = 10,
    Error = 11
  }

  public enum SyncErrorKind
  {
    None = 0,
    ServerUnreachable = 1,
    ServerFileMissing = 2,
    SignInRefused = 3,
    Other = 4
  }

  public sealed class SyncStatusInput
  {
    public bool HasSyncBaseline { get; init; }
    public string? BaseVersionHash { get; init; }
    public string? LocalVersionHash { get; init; }
    public string? ObservedServerHash { get; init; }
    public bool HasLocalChanges { get; init; }
    public bool HasPendingOrFailedUpload { get; init; }
    public bool HasUnmergedCopies { get; init; }
    public bool ObservedServerChanged { get; init; }
    public bool CanCheckServer { get; init; } = true;
    public bool IsSyncing { get; init; }
    public bool IsSaving { get; init; }
    public bool SaveFailed { get; init; }
    public bool SaveChangesLost { get; init; }
    public SyncErrorKind ErrorKind { get; init; }
  }

  public sealed class SyncStatusEvaluation
  {
    public DetailedSyncStatus Status { get; init; }
    public bool LocalChanged { get; init; }
    public bool ServerChanged { get; init; }
    public string Title { get; init; } = string.Empty;
  }

  /// <summary>
  /// Pure, platform-independent evaluator for Android's hash-based 4-state sync matrix and
  /// reachability/auth/missing-file states, with 100% wording parity with Desktop RemoteSyncState.
  /// </summary>
  public static class SyncStatusEvaluator
  {
    public const int MaxStatusMessageRunes = 300;
    private const string RedactedPlaceholder = "[remote location]";
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);

    // Matches quoted URLs ("scheme://..." or 'scheme://...') including spaces inside paths/credentials.
    private static readonly Regex QuotedUrlRegex = new Regex(
        "\"[A-Za-z][A-Za-z0-9+.-]*://[^\"\\r\\n]*\"|'[A-Za-z][A-Za-z0-9+.-]*://[^'\\r\\n]*'",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    // Matches any scheme:// URL (including prefixed schemes such as url.sftp:// or err-https://),
    // optional space-containing userinfo before '@' (RFC 3986 userinfo never contains '/'),
    // and optional space-containing vault filenames ending in a KeePass extension.
    private static readonly Regex UnquotedUrlRegex = new Regex(
        "[A-Za-z][A-Za-z0-9+.-]*://(?:[^/\\r\\n\"'<>()\\[\\]{},;@]{1,128}@)?[^\\s\"'<>()\\[\\]{},;]*(?:(?: [^\\s\"'<>()\\[\\]{},;:/]+){1,6}\\.(?:kdbx|kdb|keyx|key)(?![A-Za-z0-9]))?",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        RegexTimeout);

    // Defense-in-depth: redacts bare user:password@host[:port][/path] fragments without a scheme.
    private static readonly Regex BareCredentialRegex = new Regex(
        "[^\\s\"'<>()\\[\\]{},;@:]+:[^\\s\"'<>()\\[\\]{},;@]+@[^\\s\"'<>()\\[\\]{},;]+",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    public static SyncStatusEvaluation Evaluate(SyncStatusInput input)
    {
      if (input == null)
        throw new ArgumentNullException(nameof(input));

      bool hasBaseline = input.HasSyncBaseline || !string.IsNullOrWhiteSpace(input.BaseVersionHash);

      bool localHashDiffers = !string.IsNullOrWhiteSpace(input.BaseVersionHash)
          && !string.IsNullOrWhiteSpace(input.LocalVersionHash)
          && !string.Equals(input.LocalVersionHash.Trim(), input.BaseVersionHash.Trim(), StringComparison.OrdinalIgnoreCase);

      bool serverHashDiffers = input.CanCheckServer
          && !string.IsNullOrWhiteSpace(input.BaseVersionHash)
          && !string.IsNullOrWhiteSpace(input.ObservedServerHash)
          && !string.Equals(input.ObservedServerHash.Trim(), input.BaseVersionHash.Trim(), StringComparison.OrdinalIgnoreCase);

      bool localChanged = localHashDiffers
          || input.HasLocalChanges
          || input.HasPendingOrFailedUpload
          || input.HasUnmergedCopies
          || input.SaveFailed;

      bool serverChanged = input.CanCheckServer && (serverHashDiffers || input.ObservedServerChanged);

      DetailedSyncStatus status;
      if (input.SaveFailed)
      {
        status = DetailedSyncStatus.SaveFailed;
      }
      else if (input.SaveChangesLost)
      {
        status = DetailedSyncStatus.SaveChangesLost;
      }
      else if (input.IsSyncing || input.IsSaving)
      {
        status = DetailedSyncStatus.Syncing;
      }
      else if (input.ErrorKind != SyncErrorKind.None)
      {
        status = input.ErrorKind switch
        {
          SyncErrorKind.ServerUnreachable => DetailedSyncStatus.ServerUnreachable,
          SyncErrorKind.ServerFileMissing => DetailedSyncStatus.ServerFileMissing,
          SyncErrorKind.SignInRefused => DetailedSyncStatus.SignInRefused,
          _ => DetailedSyncStatus.Error
        };
      }
      else if (!hasBaseline && !localChanged && !serverChanged)
      {
        status = DetailedSyncStatus.NeverSynced;
      }
      else if (serverChanged && localChanged)
      {
        status = DetailedSyncStatus.BothChanged;
      }
      else if (serverChanged)
      {
        status = DetailedSyncStatus.ServerChanged;
      }
      else if (localChanged)
      {
        status = DetailedSyncStatus.LocalChanged;
      }
      else
      {
        status = DetailedSyncStatus.Synced;
      }

      return new SyncStatusEvaluation
      {
        Status = status,
        LocalChanged = localChanged,
        ServerChanged = serverChanged,
        Title = StatusTitle(status, input.IsSaving)
      };
    }

    public static string StatusTitle(DetailedSyncStatus status, bool isSaving = false)
    {
      return status switch
      {
        DetailedSyncStatus.Syncing => isSaving ? "Saving changes\u2026" : "Sync in progress\u2026",
        DetailedSyncStatus.Synced => "Synced",
        DetailedSyncStatus.LocalChanged => "Changes here to upload",
        DetailedSyncStatus.ServerChanged => "Newer version on the server",
        DetailedSyncStatus.BothChanged => "Changes on both sides, will be merged",
        DetailedSyncStatus.ServerUnreachable => "Server not reachable",
        DetailedSyncStatus.ServerFileMissing => "Server file missing",
        DetailedSyncStatus.SignInRefused => "Sign-in refused",
        DetailedSyncStatus.SaveFailed => "Save failed (changes kept in memory)",
        DetailedSyncStatus.SaveChangesLost => "Save failed after locking (unsaved changes were lost)",
        DetailedSyncStatus.Error => "Sync failed",
        _ => "Not synced yet"
      };
    }

    /// <summary>
    /// Classifies a sync exception and/or error message into a detailed reachability,
    /// missing-file, authentication-refusal, or generic failure category.
    /// </summary>
    public static SyncErrorKind ClassifyError(Exception? exception, string? message = null)
    {
      if (exception != null)
      {
        SyncErrorKind fromEx = ClassifyExceptionChain(exception);
        if (fromEx != SyncErrorKind.None)
          return fromEx;
      }

      string combined = BuildCombinedMessage(exception, message);
      if (string.IsNullOrWhiteSpace(combined))
        return exception != null ? SyncErrorKind.Other : SyncErrorKind.None;

      return ClassifyErrorMessage(combined);
    }

    /// <summary>
    /// Strips control/bidi characters, redacts raw storage URLs and embedded credentials
    /// (including space-containing credentials/paths and prefixed schemes), and caps message
    /// length so sync status dialogs stay strictly plain text and never expose remote secrets.
    /// </summary>
    public static string SanitizeStatusMessage(string? message)
    {
      if (string.IsNullOrWhiteSpace(message))
        return string.Empty;

      var normalized = new StringBuilder(message.Length);
      bool lastWasSpace = true;
      foreach (Rune rune in message.EnumerateRunes())
      {
        UnicodeCategory category = Rune.GetUnicodeCategory(rune);
        if (category == UnicodeCategory.Format || category == UnicodeCategory.Surrogate)
          continue;

        if (Rune.IsWhiteSpace(rune)
            || category == UnicodeCategory.Control
            || rune.Value == 0x2028
            || rune.Value == 0x2029)
        {
          if (!lastWasSpace)
          {
            normalized.Append(' ');
            lastWasSpace = true;
          }
          continue;
        }

        normalized.Append(rune.ToString());
        lastWasSpace = false;
      }

      string cleaned = normalized.ToString().Trim();
      if (string.IsNullOrEmpty(cleaned))
        return string.Empty;

      string redacted;
      try
      {
        redacted = QuotedUrlRegex.Replace(cleaned, match =>
        {
          char quote = match.Value[0];
          return $"{quote}{RedactedPlaceholder}{quote}";
        });
        redacted = UnquotedUrlRegex.Replace(redacted, RedactPreservingTrailingPunctuation);
        redacted = BareCredentialRegex.Replace(redacted, RedactPreservingTrailingPunctuation);
      }
      catch (RegexMatchTimeoutException)
      {
        // Fail closed if an adversarial exception string triggers regex timeout.
        return RedactedPlaceholder;
      }

      return TruncateRunes(redacted, MaxStatusMessageRunes);
    }

    private static string RedactPreservingTrailingPunctuation(Match match)
    {
      string value = match.Value;
      int end = value.Length;
      while (end > 0 && (value[end - 1] == '.' || value[end - 1] == ':'))
        end--;
      string trailing = end < value.Length ? value.Substring(end) : string.Empty;
      return RedactedPlaceholder + trailing;
    }

    private static string TruncateRunes(string text, int maxRunes)
    {
      int count = 0;
      var sb = new StringBuilder(Math.Min(text.Length, maxRunes + 2));
      foreach (Rune rune in text.EnumerateRunes())
      {
        if (count >= maxRunes)
        {
          sb.Append('\u2026');
          return sb.ToString();
        }
        sb.Append(rune.ToString());
        count++;
      }
      return text;
    }

    private static SyncErrorKind ClassifyExceptionChain(Exception root)
    {
      var seen = new HashSet<Exception>();
      var stack = new Stack<Exception>();
      stack.Push(root);

      SyncErrorKind best = SyncErrorKind.None;

      while (stack.Count > 0)
      {
        Exception current = stack.Pop();
        if (!seen.Add(current))
          continue;

        if (current is AggregateException agg)
        {
          foreach (Exception inner in agg.InnerExceptions)
          {
            if (inner != null)
              stack.Push(inner);
          }
        }
        else if (current.InnerException != null)
        {
          stack.Push(current.InnerException);
        }

        string typeName = current.GetType().FullName ?? current.GetType().Name;
        if (current is FileNotFoundException
            || typeName.IndexOf("FileNotFoundException", StringComparison.OrdinalIgnoreCase) >= 0)
        {
          return SyncErrorKind.ServerFileMissing;
        }

        if (current is UnauthorizedAccessException)
        {
          best = MergePriority(best, SyncErrorKind.SignInRefused);
          continue;
        }

        if (current is SocketException
            || current is TimeoutException
            || typeName.IndexOf("UnknownHostException", StringComparison.OrdinalIgnoreCase) >= 0
            || typeName.IndexOf("ConnectException", StringComparison.OrdinalIgnoreCase) >= 0
            || typeName.IndexOf("SocketTimeoutException", StringComparison.OrdinalIgnoreCase) >= 0
            || typeName.IndexOf("NoRouteToHostException", StringComparison.OrdinalIgnoreCase) >= 0
            || typeName.IndexOf("SocketException", StringComparison.OrdinalIgnoreCase) >= 0
            || typeName.IndexOf("OfflineModeException", StringComparison.OrdinalIgnoreCase) >= 0)
        {
          best = MergePriority(best, SyncErrorKind.ServerUnreachable);
          continue;
        }

        if (current is HttpRequestException httpEx)
        {
          if (httpEx.StatusCode.HasValue)
          {
            int code = (int)httpEx.StatusCode.Value;
            if (code == 404)
              return SyncErrorKind.ServerFileMissing;
            if (code == 401 || code == 403)
            {
              best = MergePriority(best, SyncErrorKind.SignInRefused);
              continue;
            }
          }
          best = MergePriority(best, SyncErrorKind.ServerUnreachable);
          continue;
        }

        SyncErrorKind fromMsg = ClassifyErrorMessage(current.Message);
        if (fromMsg != SyncErrorKind.None && fromMsg != SyncErrorKind.Other)
        {
          best = MergePriority(best, fromMsg);
        }
      }

      return best;
    }

    private static SyncErrorKind MergePriority(SyncErrorKind existing, SyncErrorKind candidate)
    {
      if (candidate == SyncErrorKind.ServerFileMissing || existing == SyncErrorKind.ServerFileMissing)
        return SyncErrorKind.ServerFileMissing;
      if (candidate == SyncErrorKind.SignInRefused || existing == SyncErrorKind.SignInRefused)
        return SyncErrorKind.SignInRefused;
      if (candidate == SyncErrorKind.ServerUnreachable || existing == SyncErrorKind.ServerUnreachable)
        return SyncErrorKind.ServerUnreachable;
      return existing != SyncErrorKind.None ? existing : candidate;
    }

    private static string BuildCombinedMessage(Exception? ex, string? message)
    {
      var parts = new List<string>();
      if (!string.IsNullOrWhiteSpace(message))
        parts.Add(message);

      if (ex != null)
      {
        var seen = new HashSet<Exception>();
        var stack = new Stack<Exception>();
        stack.Push(ex);
        while (stack.Count > 0)
        {
          Exception cur = stack.Pop();
          if (!seen.Add(cur))
            continue;
          if (!string.IsNullOrWhiteSpace(cur.Message))
            parts.Add(cur.Message);

          if (cur is AggregateException agg)
          {
            for (int i = agg.InnerExceptions.Count - 1; i >= 0; i--)
            {
              if (agg.InnerExceptions[i] != null)
                stack.Push(agg.InnerExceptions[i]);
            }
          }
          else if (cur.InnerException != null)
          {
            stack.Push(cur.InnerException);
          }
        }
      }

      return string.Join(" | ", parts);
    }

    private static SyncErrorKind ClassifyErrorMessage(string? message)
    {
      if (string.IsNullOrWhiteSpace(message))
        return SyncErrorKind.None;

      string lower = message.ToLowerInvariant();

      // Master password mismatch is handled by OtherPasswordDialog, not SSH sign-in refusal.
      if (lower.Contains("master password", StringComparison.Ordinal))
        return SyncErrorKind.Other;

      if (ContainsAny(lower,
          "ssh_fx_no_such_file",
          "no such file",
          "file not found",
          "not on the server",
          "server file missing",
          "does not exist",
          "http 404",
          "status 404",
          "404 not found"))
      {
        return SyncErrorKind.ServerFileMissing;
      }

      if (ContainsAny(lower,
          "auth fail",
          "auth cancel",
          "authentication fail",
          "authentication refused",
          "sign-in refused",
          "permission denied",
          "userauth",
          "publickey",
          "invalid credentials",
          "access denied",
          "unauthorized",
          "unknownhostkey",
          "reject hostkey",
          "host key",
          "vault ssh key unavailable",
          "no valid ssh private key",
          "failed to load vault ssh key",
          "ssh key is encrypted",
          "http 401",
          "status 401",
          "401 unauthorized",
          "http 403",
          "status 403",
          "403 forbidden"))
      {
        return SyncErrorKind.SignInRefused;
      }

      if (ContainsAny(lower,
          "server not reachable",
          "unknownhost",
          "unable to resolve host",
          "no address associated with hostname",
          "nodename nor servname",
          "connection refused",
          "connection timed out",
          "connect timed out",
          "sockettimeout",
          "timed out",
          "timeout",
          "no route to host",
          "network is unreachable",
          "network unreachable",
          "host is unreachable",
          "enetunreach",
          "ehostunreach",
          "econnrefused",
          "econnreset",
          "connection reset",
          "connection broke",
          "connection closed",
          "connection lost",
          "broken pipe",
          "software caused connection abort",
          "failed to connect",
          "could not connect",
          "cannot connect",
          "offline mode",
          "offlinemode",
          "working on internal cache only"))
      {
        return SyncErrorKind.ServerUnreachable;
      }

      return SyncErrorKind.Other;
    }

    private static bool ContainsAny(string haystack, params string[] needles)
    {
      foreach (string needle in needles)
      {
        if (haystack.Contains(needle, StringComparison.Ordinal))
          return true;
      }
      return false;
    }
  }
}
