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
using System.Collections.Specialized;
using System.Text;
using System.Web;

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Strips embedded userinfo passwords and sensitive query parameters (such as SFTP {@code phrase})
  /// from database URIs before plugin broadcasts, logs, or SQLite persistence (AND-004).
  /// </summary>
  public static class UriCredentialSanitizer
  {
    private static readonly HashSet<string> SensitiveQueryKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
      "phrase",
      "password",
      "pass",
      "passwd",
      "secret",
      "token",
      "access_token"
    };

    /// <summary>
    /// Returns a copy of <paramref name="uriOrPath"/> with any embedded userinfo password and
    /// sensitive query parameters removed while keeping host, port, path, username, and safe options.
    /// Non-URI local file paths and content/androidapp URIs are returned unchanged.
    /// </summary>
    public static string StripCredentials(string? uriOrPath, bool failClosedOnUnparseable = false)
    {
      if (string.IsNullOrEmpty(uriOrPath))
        return uriOrPath ?? string.Empty;

      if (!Uri.TryCreate(uriOrPath, UriKind.Absolute, out Uri? uri))
      {
        if (!failClosedOnUnparseable)
          return uriOrPath;
        int schemeEnd = uriOrPath.IndexOf("://", StringComparison.Ordinal);
        return schemeEnd > 0
          ? uriOrPath.Substring(0, schemeEnd + 3)
          : uriOrPath;
      }

      if (uri.IsFile
          || string.Equals(uri.Scheme, "content", StringComparison.OrdinalIgnoreCase)
          || string.Equals(uri.Scheme, "androidapp", StringComparison.OrdinalIgnoreCase))
      {
        return uriOrPath;
      }

      string? cleanUserInfo = SanitizeUserInfo(uri.UserInfo);
      bool userInfoChanged = !string.Equals(cleanUserInfo, uri.UserInfo, StringComparison.Ordinal);

      string rawQuery = uri.Query;
      string cleanQuery = SanitizeQuery(rawQuery, out bool queryChanged);

      if (!userInfoChanged && !queryChanged)
        return uriOrPath;

      // Reconstruct via UriBuilder using System.Uri components so percent-encoded paths are preserved safely.
      var builder = new UriBuilder(uri);
      if (string.IsNullOrEmpty(cleanUserInfo))
      {
        builder.UserName = string.Empty;
        builder.Password = string.Empty;
      }
      else
      {
        builder.UserName = cleanUserInfo;
        builder.Password = string.Empty;
      }
      builder.Query = cleanQuery;

      // Preserve omitted default port if the original URI did not specify one explicitly.
      if (uri.IsDefaultPort && !HasExplicitPort(uri))
      {
        builder.Port = -1;
      }

      return builder.Uri.OriginalString;
    }

    /// <summary>
    /// Returns true if <paramref name="uriOrPath"/> uses the {@code sftp://} scheme (including
    /// percent-encoded IPv6 host forms that <see cref="Uri.TryCreate(string, UriKind, out Uri)"/> rejects).
    /// </summary>
    public static bool IsSftpUri(string? uriOrPath)
    {
      return !string.IsNullOrEmpty(uriOrPath)
             && uriOrPath.StartsWith("sftp://", StringComparison.OrdinalIgnoreCase);
    }

    private static string? SanitizeUserInfo(string? userInfo)
    {
      if (string.IsNullOrEmpty(userInfo))
        return userInfo;
      int colon = userInfo.IndexOf(':');
      return colon >= 0 ? userInfo.Substring(0, colon) : userInfo;
    }

    private static string SanitizeQuery(string rawQuery, out bool changed)
    {
      changed = false;
      if (string.IsNullOrEmpty(rawQuery) || rawQuery == "?")
        return string.Empty;

      NameValueCollection parsed = HttpUtility.ParseQueryString(rawQuery);
      var kept = new List<string>();
      foreach (string? key in parsed.AllKeys)
      {
        if (key != null && SensitiveQueryKeys.Contains(key))
        {
          changed = true;
          continue;
        }
        string[]? values = parsed.GetValues(key);
        if (values == null)
          continue;
        foreach (string val in values)
        {
          if (key == null)
            kept.Add(Uri.EscapeDataString(val));
          else
            kept.Add(Uri.EscapeDataString(key) + "=" + Uri.EscapeDataString(val));
        }
      }

      return string.Join("&", kept);
    }

    private static bool HasExplicitPort(Uri uri)
    {
      string strong = uri.GetComponents(UriComponents.Host | UriComponents.StrongPort, UriFormat.Unescaped);
      string normal = uri.GetComponents(UriComponents.HostAndPort, UriFormat.Unescaped);
      return string.Equals(strong, normal, StringComparison.Ordinal);
    }
  }
}
