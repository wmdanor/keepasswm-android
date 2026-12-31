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

  public enum TopBarSyncIndicatorKind
  {
    Hidden = 0,
    Synced = 1,
    Syncing = 2,
    Pending = 3,
    Offline = 4,
    Error = 5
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
    /// Top-bar sync indicator policy: hides the icon only when never synced, displays a static
    /// green synced cloud when healthy/up-to-date, and surfaces animated or attention states when
    /// sync is running, pending changes/conflict, offline, or in error.
    /// </summary>
    public static TopBarSyncIndicatorKind GetTopBarIndicatorKind(DetailedSyncStatus status)
    {
      return status switch
      {
        DetailedSyncStatus.NeverSynced => TopBarSyncIndicatorKind.Hidden,
        DetailedSyncStatus.Synced => TopBarSyncIndicatorKind.Synced,
        DetailedSyncStatus.Syncing => TopBarSyncIndicatorKind.Syncing,
        DetailedSyncStatus.LocalChanged
            or DetailedSyncStatus.ServerChanged
            or DetailedSyncStatus.BothChanged => TopBarSyncIndicatorKind.Pending,
        DetailedSyncStatus.ServerUnreachable => TopBarSyncIndicatorKind.Offline,
        DetailedSyncStatus.ServerFileMissing
            or DetailedSyncStatus.SignInRefused
            or DetailedSyncStatus.SaveFailed
            or DetailedSyncStatus.SaveChangesLost
            or DetailedSyncStatus.Error => TopBarSyncIndicatorKind.Error,
        _ => TopBarSyncIndicatorKind.Hidden
      };
    }

    public static bool ShouldShowTopBarSyncIndicator(DetailedSyncStatus status)
    {
      return GetTopBarIndicatorKind(status) != TopBarSyncIndicatorKind.Hidden;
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

    private const int MaxPreRedactionRunes = 65_536;
    private const int MaxSchemeLength = 32;
    private const int MaxIpv6LiteralLength = 64;
    private const int MaxDnsHostLength = 255;

    /// <summary>
    /// Strips control/bidi characters, redacts raw storage URLs and embedded credentials
    /// (including bracketed IPv6 hosts, space-containing credentials/paths, query strings,
    /// and prefixed schemes) in linear time, and caps message length so sync status dialogs
    /// stay strictly plain text and never expose remote secrets.
    /// </summary>
    public static string SanitizeStatusMessage(string? message)
    {
      if (string.IsNullOrWhiteSpace(message))
        return string.Empty;

      var normalized = new StringBuilder(Math.Min(message.Length, MaxPreRedactionRunes));
      bool lastWasSpace = true;
      int emittedRunes = 0;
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
            emittedRunes++;
            if (emittedRunes >= MaxPreRedactionRunes)
              break;
          }
          continue;
        }

        normalized.Append(rune.ToString());
        lastWasSpace = false;
        emittedRunes++;
        if (emittedRunes >= MaxPreRedactionRunes)
          break;
      }

      string cleaned = normalized.ToString().Trim();
      if (string.IsNullOrEmpty(cleaned))
        return string.Empty;

      string redacted = RedactSensitiveLocations(cleaned);

      return TruncateRunes(redacted, MaxStatusMessageRunes);
    }

    private static string RedactSensitiveLocations(string text)
    {
      if (text.IndexOf("://", StringComparison.Ordinal) < 0 && text.IndexOf('@') < 0)
        return text;

      var sb = new StringBuilder(text.Length);
      int emitted = 0;
      int minBareFloor = 0;
      int singleQuoteNoCloseEnd = -1;
      int doubleQuoteNoCloseEnd = -1;
      int i = 0;

      while (i < text.Length)
      {
        char c = text[i];

        // 1. Top-level quoted URL: 'scheme://...' or "scheme://..."
        if ((c == '"' || c == '\'')
            && TryFindLeadingUrlScheme(text, i + 1, text.Length, out int quotedSep))
        {
          int close = FindQuotedUrlClose(
              text,
              quotedSep + 3,
              c,
              ref singleQuoteNoCloseEnd,
              ref doubleQuoteNoCloseEnd);
          if (close > i + 4)
          {
            sb.Append(text, emitted, i - emitted);
            sb.Append(c);
            sb.Append(RedactedPlaceholder);
            sb.Append(c);
            emitted = close + 1;
            minBareFloor = emitted;
            i = emitted;
            continue;
          }
        }

        // 2. Unquoted URL: scheme://...
        if (c == ':' && i + 2 < text.Length && text[i + 1] == '/' && text[i + 2] == '/')
        {
          int schemeStart = FindSchemeStart(text, Math.Max(emitted, minBareFloor), i);
          if (schemeStart < i)
          {
            int afterSep = i + 3;
            int clauseLimit = FindUnquotedClauseLimit(text, afterSep);
            int urlEnd = FindUrlEndWithinClause(text, afterSep, clauseLimit);

            sb.Append(text, emitted, schemeStart - emitted);
            sb.Append(RedactedPlaceholder);
            emitted = urlEnd;
            minBareFloor = urlEnd;
            i = urlEnd;
            continue;
          }

          i += 3;
          continue;
        }

        // 3. Bare credential without scheme: user[:pass]@host[:port][/path]
        if (c == '@')
        {
          if (TryMatchHostAfterAt(text, i + 1, out int hostEnd, out bool requiresPasswordColon))
          {
            int floor = Math.Max(emitted, minBareFloor);
            int clauseStart = FindCredentialClauseStart(text, floor, i);
            int credStart = FindCredentialStart(text, clauseStart, i, out bool hasPasswordColon);
            if (credStart < i && (!requiresPasswordColon || hasPasswordColon))
            {
              bool inSingleQuote = credStart > floor && text[credStart - 1] == '\'';
              int clauseLimit = inSingleQuote
                  ? FindSingleQuotedBareEnd(text, hostEnd, ref singleQuoteNoCloseEnd, ref doubleQuoteNoCloseEnd)
                  : FindUnquotedClauseLimit(text, hostEnd);
              int credEnd = FindUrlEndWithinClause(text, hostEnd, clauseLimit, initialEnd: hostEnd);

              sb.Append(text, emitted, credStart - emitted);
              sb.Append(RedactedPlaceholder);
              emitted = credEnd;
              minBareFloor = credEnd;
              i = credEnd;
              continue;
            }

            // No credential or user:pass colon existed in [floor..i], so advancing minBareFloor
            // past i preserves linear-time scanning without missing any later user:pass prefix.
            minBareFloor = i + 1;
          }
        }

        i++;
      }

      if (emitted < text.Length)
        sb.Append(text, emitted, text.Length - emitted);

      return sb.ToString();
    }

    private static int FindSingleQuotedBareEnd(
        string text,
        int hostEnd,
        ref int singleQuoteNoCloseEnd,
        ref int doubleQuoteNoCloseEnd)
    {
      int close = FindQuotedUrlClose(text, hostEnd, '\'', ref singleQuoteNoCloseEnd, ref doubleQuoteNoCloseEnd);
      return close >= hostEnd ? close : FindUnquotedClauseLimit(text, hostEnd);
    }

    private static int FindQuotedUrlClose(
        string text,
        int scanStart,
        char quoteChar,
        ref int singleQuoteNoCloseEnd,
        ref int doubleQuoteNoCloseEnd)
    {
      if (scanStart >= text.Length)
        return -1;

      if (quoteChar == '"')
      {
        if (scanStart < doubleQuoteNoCloseEnd)
          return -1;
        int dblClose = text.IndexOf('"', scanStart);
        if (dblClose < 0)
          doubleQuoteNoCloseEnd = text.Length;
        return dblClose;
      }

      // If an earlier left-to-right scan already proved no closing single quote exists before
      // singleQuoteNoCloseEnd, skip rescanning in O(1) so unclosed quotes never go quadratic.
      if (scanStart < singleQuoteNoCloseEnd)
        return -1;

      // Single quotes (apostrophes) are legal unencoded RFC 3986 sub-delims in userinfo,
      // paths, and query values (e.g. Bob's Vault, ?token=a'b, passwords containing 'word').
      // Only treat a single quote at a quote-closing boundary as a candidate terminator, and
      // extend across inner quoted tokens when URL structure (@, /, ?, &, =, or vault extension)
      // continues before the next clause delimiter or next separate quoted phrase.
      int bestClose = -1;
      bool sawUrlMarkerSinceBestClose = false;
      int stopPos = text.Length;
      for (int j = scanStart; j < text.Length; j++)
      {
        char ch = text[j];
        if (ch == '\'')
        {
          // Stop before a subsequent separate quoted URL (e.g. "'https://a','https://b'")
          // unless this quote is query-attached inside the current URL (e.g. "?redirect='https://...'").
          if ((j == scanStart || !IsQueryValuePrefix(text[j - 1]))
              && TryFindLeadingUrlScheme(text, j + 1, text.Length, out _))
          {
            stopPos = j;
            break;
          }

          bool isCloseBoundary = j + 1 >= text.Length || IsQuoteCloseBoundary(text[j + 1]);
          if (isCloseBoundary)
          {
            if (bestClose < 0 || sawUrlMarkerSinceBestClose)
            {
              bestClose = j;
              sawUrlMarkerSinceBestClose = false;
            }
            if (j + 2 < text.Length
                && (text[j + 1] == ':' || text[j + 1] == ';' || text[j + 1] == ',')
                && text[j + 2] == ' ')
            {
              stopPos = j;
              break;
            }
            continue;
          }

          // Opening a new quoted phrase after an already-found closing quote with no intervening
          // URL structure: stop immediately so repeated single-quoted credentials stay O(1) each.
          if (bestClose >= 0 && !sawUrlMarkerSinceBestClose && j > bestClose && IsOpeningQuotePrefix(text[j - 1]))
          {
            stopPos = j;
            break;
          }

          continue;
        }

        if (bestClose >= 0)
        {
          if ((ch == ':' || ch == ';' || ch == ',') && j + 1 < text.Length && text[j + 1] == ' ')
          {
            stopPos = j;
            break;
          }

          if (ch == '@' || ch == '/' || ch == '?' || ch == '&' || ch == '='
              || (ch == '.' && MatchesVaultExtensionAt(text, j, text.Length)))
          {
            sawUrlMarkerSinceBestClose = true;
          }
        }
      }

      if (bestClose < 0 && stopPos > singleQuoteNoCloseEnd)
      {
        singleQuoteNoCloseEnd = stopPos;
      }

      return bestClose;
    }

    private static bool TryFindLeadingUrlScheme(string text, int start, int end, out int sepIndex)
    {
      sepIndex = -1;
      int idx = start;
      while (idx < end && text[idx] == ' ')
        idx++;
      if (idx >= end || !char.IsAsciiLetter(text[idx]))
        return false;

      int maxEnd = Math.Min(end, idx + MaxSchemeLength);
      int i = idx + 1;
      while (i < maxEnd && IsSchemeChar(text[i]))
        i++;

      if (i + 2 < end && text[i] == ':' && text[i + 1] == '/' && text[i + 2] == '/')
      {
        sepIndex = i;
        return true;
      }
      return false;
    }

    private static int FindSchemeStart(string text, int minPos, int sep)
    {
      int start = sep;
      int floor = Math.Max(minPos, sep - MaxSchemeLength);
      while (start > floor && IsSchemeChar(text[start - 1]))
        start--;
      while (start < sep && !char.IsAsciiLetter(text[start]))
        start++;
      return start;
    }

    private static bool TryGetSeparateUrlBoundary(string text, int start, int sepIdx, out int boundary)
    {
      boundary = sepIdx;
      int schemeStart = FindSchemeStart(text, start, sepIdx);
      if (schemeStart <= start || schemeStart >= sepIdx)
        return false;

      int candidate = schemeStart;
      // Optionally step back over a bounded key= prefix (e.g. "url=https://") when preceded by a separator.
      if (candidate > start && text[candidate - 1] == '=')
      {
        int keyStart = candidate - 1;
        int minKeyStart = Math.Max(start, keyStart - MaxSchemeLength);
        while (keyStart > minKeyStart && IsSchemeChar(text[keyStart - 1]))
          keyStart--;
        if (keyStart > start && IsSeparateUrlDelimiter(text, start, keyStart - 1))
          candidate = keyStart;
      }

      if (candidate > start && IsSeparateUrlDelimiter(text, start, candidate - 1))
      {
        boundary = text[candidate - 1] == ' ' ? candidate : candidate - 1;
        return true;
      }

      return false;
    }

    private static bool IsSeparateUrlDelimiter(string text, int start, int delimIdx)
    {
      char c = text[delimIdx];
      if (c == ' ' || c == ',' || c == ';' || c == ')' || c == '}')
        return true;
      if (c == '(' || c == '{' || c == '\'' || c == '"')
      {
        // Query-attached delimiters like ?next=(https://...), ?next={https://...}, ?redirect='https://...'
        // are nested inside the current URL rather than starting a separate URL.
        return delimIdx == start || !IsQueryValuePrefix(text[delimIdx - 1]);
      }
      return false;
    }

    private static bool IsQueryValuePrefix(char c)
    {
      return c == '=' || c == '?' || c == '&';
    }

    private static int FindUnquotedClauseLimit(string text, int start)
    {
      int parenDepth = 0;
      int braceDepth = 0;
      bool inInnerDoubleQuote = false;

      for (int j = start; j < text.Length; j++)
      {
        char c = text[j];
        if (inInnerDoubleQuote)
        {
          if (c == '"')
            inInnerDoubleQuote = false;
          else if (c == ' ')
            return j;
          continue;
        }

        if (c == '"')
        {
          if (j > start && IsQueryValuePrefix(text[j - 1]))
          {
            inInnerDoubleQuote = true;
            continue;
          }
          return j;
        }

        if (c == '<' || c == '>')
          return j;

        if (c == '(')
        {
          parenDepth++;
        }
        else if (c == ')')
        {
          if (parenDepth == 0)
            return j;
          parenDepth--;
        }
        else if (c == '{')
        {
          braceDepth++;
        }
        else if (c == '}')
        {
          if (braceDepth == 0)
            return j;
          braceDepth--;
        }
        else if ((c == ':' || c == ';' || c == ',') && j + 1 < text.Length && text[j + 1] == ' ')
        {
          return j;
        }
        else if (c == ':' && j + 2 < text.Length && text[j + 1] == '/' && text[j + 2] == '/')
        {
          if (TryGetSeparateUrlBoundary(text, start, j, out int boundary))
            return boundary;
        }
      }

      return text.Length;
    }

    private static int FindUrlEndWithinClause(string text, int start, int clauseLimit, int? initialEnd = null)
    {
      int firstSpace = text.IndexOf(' ', start, clauseLimit - start);
      int urlEnd = initialEnd ?? (firstSpace >= 0 ? firstSpace : clauseLimit);
      if (urlEnd < clauseLimit && text[urlEnd] != ' ')
      {
        int nextSpace = text.IndexOf(' ', urlEnd, clauseLimit - urlEnd);
        urlEnd = nextSpace >= 0 ? nextSpace : clauseLimit;
      }

      if (urlEnd < clauseLimit)
      {
        // Space-containing userinfo (including passwords containing '@' and spaces):
        // extend through the last '@' in the clause and the host/path token immediately after it.
        int lastAt = text.LastIndexOf('@', clauseLimit - 1, clauseLimit - urlEnd);
        if (lastAt >= urlEnd)
        {
          int afterHostSpace = text.IndexOf(' ', lastAt + 1, clauseLimit - (lastAt + 1));
          urlEnd = afterHostSpace >= 0 ? afterHostSpace : clauseLimit;
        }

        // Space-containing directory or vault file path (e.g. "/My Shared Folder/vault.kdbx?token=abc"):
        // extend through the last token in the clause containing '/' or a KeePass file extension.
        int scan = urlEnd;
        int extendedEnd = urlEnd;
        while (scan < clauseLimit)
        {
          while (scan < clauseLimit && text[scan] == ' ')
            scan++;
          if (scan >= clauseLimit)
            break;

          int tokenEnd = text.IndexOf(' ', scan, clauseLimit - scan);
          if (tokenEnd < 0)
            tokenEnd = clauseLimit;

          ReadOnlySpan<char> token = text.AsSpan(scan, tokenEnd - scan);
          if (token.IndexOf('/') >= 0 || ContainsVaultExtension(token))
          {
            extendedEnd = tokenEnd;
          }

          scan = tokenEnd;
        }
        urlEnd = extendedEnd;
      }

      while (urlEnd > start && IsTrailingSentencePunctuation(text[urlEnd - 1]))
        urlEnd--;

      return urlEnd;
    }

    private static bool TryMatchHostAfterAt(string text, int start, out int hostEnd, out bool requiresPasswordColon)
    {
      hostEnd = start;
      requiresPasswordColon = false;
      if (start >= text.Length)
        return false;

      if (text[start] == '[')
      {
        // Bound the scan to MaxIpv6LiteralLength so pathological "@[" runs stay O(1) with no large allocations.
        int maxScan = Math.Min(text.Length, start + 1 + MaxIpv6LiteralLength);
        int closeBracket = -1;
        for (int i = start + 1; i < maxScan; i++)
        {
          char ch = text[i];
          if (ch == ']')
          {
            closeBracket = i;
            break;
          }
          if (ch == ' ' || ch == '[' || ch == '@' || ch == '/')
            return false;
        }
        if (closeBracket <= start + 1)
          return false;

        string ipv6 = text.Substring(start + 1, closeBracket - start - 1);
        if (Uri.CheckHostName(ipv6) != UriHostNameType.IPv6)
          return false;

        hostEnd = closeBracket + 1;
        if (hostEnd < text.Length && text[hostEnd] == ':')
          hostEnd = ConsumePort(text, hostEnd);
        return true;
      }

      int idx = start;
      int maxHostEnd = Math.Min(text.Length, start + MaxDnsHostLength + 1);
      while (idx < maxHostEnd && IsHostChar(text[idx]))
        idx++;
      if (idx == start || idx - start > MaxDnsHostLength)
        return false;

      string host = text.Substring(start, idx - start).TrimEnd('.');
      if (host.Length == 0 || Uri.CheckHostName(host) == UriHostNameType.Unknown)
        return false;

      int portEnd = (idx < text.Length && text[idx] == ':') ? ConsumePort(text, idx) : idx;
      bool hasPort = portEnd > idx + 1;
      bool hasDot = host.IndexOf('.') >= 0;
      int afterHost = hasPort ? portEnd : idx;
      bool hasPath = afterHost < text.Length && text[afterHost] == '/';

      // Single-label hosts without a port or /path (e.g. localhost, nas) are still redacted
      // when preceded by a user:pass colon, avoiding false positives on plain "foo@bar" text.
      requiresPasswordColon = !hasDot && !hasPort && !hasPath;
      hostEnd = afterHost;
      return true;
    }

    private static int ConsumePort(string text, int colonIdx)
    {
      int idx = colonIdx + 1;
      int maxPortEnd = Math.Min(text.Length, colonIdx + 6);
      while (idx < maxPortEnd && char.IsAsciiDigit(text[idx]))
        idx++;
      return idx > colonIdx + 1 ? idx : colonIdx;
    }

    private static int FindCredentialClauseStart(string text, int minPos, int atIdx)
    {
      int start = minPos;
      int innerSingleQuotes = 0;
      for (int i = atIdx - 1; i >= minPos; i--)
      {
        char c = text[i];
        if (c == '"' || c == '(' || c == '<' || c == '{')
          return i + 1;
        if (c == '\'')
        {
          bool isOpen = i == minPos || IsOpeningQuotePrefix(text[i - 1]);
          bool isClose = i + 1 < atIdx && IsQuoteCloseBoundary(text[i + 1]);
          if (isClose && !isOpen)
          {
            innerSingleQuotes++;
          }
          else if (isOpen)
          {
            if (innerSingleQuotes > 0)
              innerSingleQuotes--;
            else
              return i + 1;
          }
          continue;
        }
        if ((c == ':' || c == ';' || c == ',') && i + 1 < atIdx && text[i + 1] == ' ')
          return i + 2;
      }
      return start;
    }

    private static int FindCredentialStart(string text, int clauseStart, int atIdx, out bool hasPasswordColon)
    {
      // Look for user:pass (allowing spaces and '@' inside the password) within the clause.
      int firstColon = -1;
      for (int i = clauseStart; i < atIdx; i++)
      {
        if (text[i] == ':' && i > clauseStart && text[i - 1] != ' ' && (i + 1 >= atIdx || text[i + 1] != ' '))
        {
          firstColon = i;
          break;
        }
      }

      hasPasswordColon = firstColon >= 0;
      int anchor = hasPasswordColon ? firstColon : atIdx;
      int start = anchor;
      while (start > clauseStart && text[start - 1] != ' ' && text[start - 1] != '=')
        start--;
      return start;
    }

    private static bool IsQuoteCloseBoundary(char nextChar)
    {
      return nextChar == ' '
          || nextChar == ':'
          || nextChar == ';'
          || nextChar == ','
          || nextChar == '.'
          || nextChar == ')'
          || nextChar == ']'
          || nextChar == '}'
          || nextChar == '>'
          || nextChar == '!'
          || nextChar == '?';
    }

    private static bool IsOpeningQuotePrefix(char prevChar)
    {
      return prevChar == ' '
          || prevChar == '='
          || prevChar == '('
          || prevChar == '['
          || prevChar == '{'
          || prevChar == '<'
          || prevChar == ':';
    }

    private static bool MatchesVaultExtensionAt(string text, int dotIndex, int limit)
    {
      ReadOnlySpan<char> slice = text.AsSpan(dotIndex, Math.Min(limit - dotIndex, 6));
      return StartsWithExtensionToken(slice, ".kdbx")
          || StartsWithExtensionToken(slice, ".kdb")
          || StartsWithExtensionToken(slice, ".keyx")
          || StartsWithExtensionToken(slice, ".key");
    }

    private static bool StartsWithExtensionToken(ReadOnlySpan<char> slice, string ext)
    {
      if (slice.Length < ext.Length
          || !slice.Slice(0, ext.Length).Equals(ext.AsSpan(), StringComparison.OrdinalIgnoreCase))
      {
        return false;
      }
      return slice.Length == ext.Length || !char.IsAsciiLetterOrDigit(slice[ext.Length]);
    }

    private static bool ContainsVaultExtension(ReadOnlySpan<char> token)
    {
      return HasExtensionToken(token, ".kdbx")
          || HasExtensionToken(token, ".kdb")
          || HasExtensionToken(token, ".keyx")
          || HasExtensionToken(token, ".key");
    }

    private static bool HasExtensionToken(ReadOnlySpan<char> token, string ext)
    {
      ReadOnlySpan<char> extSpan = ext.AsSpan();
      int offset = 0;
      while (offset <= token.Length - extSpan.Length)
      {
        int rel = token.Slice(offset).IndexOf(extSpan, StringComparison.OrdinalIgnoreCase);
        if (rel < 0)
          return false;
        int after = offset + rel + extSpan.Length;
        if (after >= token.Length || !char.IsAsciiLetterOrDigit(token[after]))
          return true;
        offset = offset + rel + 1;
      }
      return false;
    }

    private static bool IsSchemeChar(char c)
    {
      return char.IsAsciiLetterOrDigit(c) || c == '+' || c == '-' || c == '.';
    }

    private static bool IsHostChar(char c)
    {
      return char.IsAsciiLetterOrDigit(c) || c == '-' || c == '.';
    }

    private static bool IsTrailingSentencePunctuation(char c)
    {
      return c == '.' || c == ':' || c == ',' || c == ';';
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
      var seen = new HashSet<Exception>(ReferenceEqualityComparer.Instance);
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
        var seen = new HashSet<Exception>(ReferenceEqualityComparer.Instance);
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
          "ssh key",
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
          "ssh_fx_no_such_file",
          "no such file",
          "file not found",
          "not on the server",
          "server file missing",
          "file does not exist",
          "path does not exist",
          "document does not exist",
          "http 404",
          "status 404",
          "404 not found"))
      {
        return SyncErrorKind.ServerFileMissing;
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
          "channel is not opened",
          "channel is broken",
          "failed to send channel request",
          "socket is not established",
          "failed to open ssh exec sync",
          "unexpected end of stream",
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
