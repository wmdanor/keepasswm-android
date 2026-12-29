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
using System.Net;
using System.Text.RegularExpressions;

namespace keepass2android
{
  /// <summary>
  /// Decides whether an entry belongs to a website or Android app that asks for credentials.
  /// Only link fields are considered, and hosts and package names are compared as a whole: a substring match would offer
  /// the google.com login on le.com.
  /// </summary>
  public static class EntryLinkMatcher
  {
    public const string AndroidAppScheme = "androidapp://";
    public const string UrlField = "URL";
    public const string AdditionalUrlPrefix = "KP2A_URL";

    /// <summary>Score of an exact host or app match. Matches of a parent domain score lower.</summary>
    public const int ExactMatch = int.MaxValue;

    // "AndroidApp1" is written by Keepass2Android, "AndroidApp" and "AndroidApp_1" by KeePassDX and for passkeys
    private static readonly Regex AppFieldRegex = new Regex(@"^AndroidApp(_?[0-9]+)?$", RegexOptions.CultureInvariant);

    public static bool IsAppField(string? key) => key != null && AppFieldRegex.IsMatch(key);

    public static bool IsLinkField(string? key) =>
      key != null && (key == UrlField || key.StartsWith(AdditionalUrlPrefix, StringComparison.Ordinal) || IsAppField(key));

    /// <summary>
    /// Returns 0 if none of the entry's link fields matches the query, otherwise a score which is higher for closer matches.
    /// </summary>
    /// <param name="query">A URL, a domain without scheme or "androidapp://" followed by a package name.</param>
    /// <param name="fields">Entry fields with resolved references. Fields which are no link fields are ignored.</param>
    /// <param name="publicSuffixes">Domains like github.io, whose subdomains belong to different owners.</param>
    public static int GetMatchScore(string? query, IEnumerable<KeyValuePair<string, string>> fields, PublicSuffixList publicSuffixes)
    {
      string trimmedQuery = (query ?? string.Empty).Trim();
      string? queryPackage = GetPackageName(trimmedQuery);
      string? queryHost = null;
      string? queryScheme = null;
      if (queryPackage == null && !TryParseWebTarget(trimmedQuery, out queryHost, out queryScheme))
        return 0;

      int best = 0;
      foreach (var field in fields)
      {
        if (!IsLinkField(field.Key))
          continue;

        string value = (field.Value ?? string.Empty).Trim();
        string? package = GetPackageName(value) ?? (IsAppField(field.Key) && value.Length > 0 ? value : null);

        if (queryPackage != null)
        {
          if (string.Equals(package, queryPackage, StringComparison.Ordinal))
            return ExactMatch;
        }
        else if (package == null && TryParseWebTarget(value, out string? entryHost, out string? entryScheme))
        {
          if (!IsSchemeCompatible(queryScheme, entryScheme))
            continue;
          best = Math.Max(best, GetHostScore(queryHost!, entryHost, publicSuffixes));
        }
      }
      return best;
    }

    /// <summary>
    /// Tells whether the entry belongs to the same app or to any subdomain of the same website, as mail.proton.me and
    /// account.proton.me do. Use this only to recognize a login which is already saved. Which logins are suggested is
    /// decided by <see cref="GetMatchScore"/>, which is stricter.
    /// </summary>
    public static bool IsSameSiteOrApp(string? query, IEnumerable<KeyValuePair<string, string>> fields, PublicSuffixList publicSuffixes)
    {
      var links = new List<KeyValuePair<string, string>>(fields);
      if (GetMatchScore(query, links, publicSuffixes) > 0)
        return true;

      string trimmedQuery = (query ?? string.Empty).Trim();
      if (GetPackageName(trimmedQuery) != null || !TryParseWebTarget(trimmedQuery, out string? queryHost, out string? queryScheme))
        return false;
      string? queryDomain = publicSuffixes.GetRegistrableDomain(queryHost!);
      if (queryDomain == null)
        return false;

      foreach (var field in links)
      {
        if (!IsLinkField(field.Key) || IsAppField(field.Key) || GetPackageName((field.Value ?? string.Empty).Trim()) != null)
          continue;
        if (TryParseWebTarget(field.Value, out string? host, out string? entryScheme)
            && IsSchemeCompatible(queryScheme, entryScheme)
            && publicSuffixes.GetRegistrableDomain(host!) == queryDomain)
          return true;
      }
      return false;
    }

    private static bool IsSchemeCompatible(string? queryScheme, string? entryScheme)
    {
      if (string.Equals(queryScheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
      {
        // Never downgrade https:// or schemeless (default-HTTPS) saved credentials onto a cleartext http:// page.
        return string.Equals(entryScheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);
      }

      if (queryScheme == null || string.Equals(queryScheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
      {
        // HTTPS or legacy schemeless queries may match HTTPS, schemeless, or HTTP entries (allowing HTTP->HTTPS upgrade),
        // but must not match unrelated non-HTTP(S) schemes.
        return entryScheme == null
               || string.Equals(entryScheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
               || string.Equals(entryScheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);
      }

      return string.Equals(queryScheme, entryScheme, StringComparison.OrdinalIgnoreCase);
    }

    private static int GetHostScore(string queryHost, string? entryHost, PublicSuffixList publicSuffixes)
    {
      if (entryHost == null)
        return 0;
      if (queryHost == entryHost)
        return ExactMatch;

      if (entryHost.StartsWith("www.", StringComparison.Ordinal) && entryHost.IndexOf('.', 4) > 0)
      {
        entryHost = entryHost.Substring(4);
        if (queryHost == entryHost)
          return ExactMatch;
      }

      // Never treat a top-level domain, an intranet name or an IP address as the parent of another host
      if (entryHost.IndexOf('.') < 0 || IPAddress.TryParse(entryHost, out _))
        return 0;

      return queryHost.EndsWith("." + entryHost, StringComparison.Ordinal) && !publicSuffixes.IsPublicSuffix(entryHost)
        ? entryHost.Length
        : 0;
    }

    /// <summary>
    /// Returns the package name of an "androidapp://" link, or null if it is no such link.
    /// </summary>
    // This is an identifier and no URL: Uri would change it to lower case, but package names are case-sensitive
    public static string? GetPackageName(string value)
    {
      if (!value.StartsWith(AndroidAppScheme, StringComparison.OrdinalIgnoreCase))
        return null;
      return value.Substring(AndroidAppScheme.Length).TrimEnd('/');
    }

    /// <summary>
    /// Returns the lower-case ASCII host of a URL or of a domain without scheme, or null if <see cref="Uri"/> rejects it.
    /// </summary>
    public static string? GetHost(string? url)
    {
      return TryParseWebTarget(url, out string? host, out _) ? host : null;
    }

    private static bool TryParseWebTarget(string? url, out string? host, out string? explicitScheme)
    {
      host = null;
      explicitScheme = null;

      string text = (url ?? string.Empty).Trim();
      if (!Uri.TryCreate(text, UriKind.RelativeOrAbsolute, out Uri? uri))
        return false;

      // Without a scheme, "google.com" is a relative URI and "google.com:8080" is one with the scheme "google.com"
      bool hasExplicitScheme = uri.IsAbsoluteUri && (uri.Host.Length > 0 || uri.IsFile);
      if (!hasExplicitScheme)
      {
        if (!Uri.TryCreate(Uri.UriSchemeHttps + Uri.SchemeDelimiter + text, UriKind.Absolute, out uri))
          return false;
      }

      // Mail addresses and network shares have a host, but they are no websites
      if (uri.IsFile || uri.Scheme == Uri.UriSchemeMailto)
        return false;

      string parsedHost = uri.IdnHost.TrimEnd('.').ToLowerInvariant();
      if (parsedHost.Length == 0)
        return false;

      host = parsedHost;
      explicitScheme = hasExplicitScheme ? uri.Scheme.ToLowerInvariant() : null;
      return true;
    }
  }
}
