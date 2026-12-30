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
using System.Security;

namespace Kp2aAutofillParser
{
  /// <summary>
  /// Pure policy helpers for autofill web-origin normalization and certificate-pinned app/link trust records.
  /// </summary>
  public static class AutofillTrustPinHelper
  {
    private const char PinSeparator = '|';
    private const string LinkSeparator = " + ";

    /// <summary>
    /// Validates and normalizes an autofill web domain and optional web scheme (API 28+).
    /// Rejects non-http/https schemes and malformed domains, and normalizes empty/whitespace values to null.
    /// </summary>
    public static (string? WebDomain, string? WebScheme) NormalizeWebTarget(string? rawDomain, string? rawScheme)
    {
      string? domain = string.IsNullOrWhiteSpace(rawDomain) ? null : rawDomain.Trim();
      string? scheme = string.IsNullOrWhiteSpace(rawScheme) ? null : rawScheme.Trim().ToLowerInvariant();

      if (domain == null)
      {
        return (null, null);
      }

      if (scheme != null && scheme != Uri.UriSchemeHttp && scheme != Uri.UriSchemeHttps)
      {
        throw new SecurityException($"Unsupported autofill web scheme: {scheme}");
      }

      string schemeToTest = scheme ?? Uri.UriSchemeHttps;
      if (!Uri.TryCreate(schemeToTest + Uri.SchemeDelimiter + domain, UriKind.Absolute, out Uri? parsed)
          || string.IsNullOrEmpty(parsed.Host)
          || !string.Equals(parsed.Scheme, schemeToTest, StringComparison.OrdinalIgnoreCase)
          || !string.IsNullOrEmpty(parsed.UserInfo)
          || !string.IsNullOrEmpty(parsed.Query)
          || !string.IsNullOrEmpty(parsed.Fragment)
          || (parsed.AbsolutePath.Length > 0 && parsed.AbsolutePath != "/"))
      {
        throw new SecurityException($"Invalid autofill web domain: {domain}");
      }

      return (domain, scheme);
    }

    /// <summary>
    /// Normalizes a SHA-256 certificate fingerprint to canonical uppercase colon-separated hex (32 bytes / 64 hex chars).
    /// Returns null if the input is not a valid SHA-256 fingerprint.
    /// </summary>
    public static string? NormalizeCertFingerprint(string? fingerprint)
    {
      if (string.IsNullOrWhiteSpace(fingerprint))
        return null;

      string compact = fingerprint.Trim().Replace(":", string.Empty, StringComparison.Ordinal);
      if (compact.Length != 64)
        return null;

      try
      {
        byte[] bytes = Convert.FromHexString(compact);
        return FormatCertFingerprint(bytes);
      }
      catch (FormatException)
      {
        return null;
      }
    }

    /// <summary>
    /// Formats a 32-byte SHA-256 digest into canonical uppercase colon-separated hex.
    /// </summary>
    public static string? FormatCertFingerprint(byte[]? sha256Digest)
    {
      if (sha256Digest == null || sha256Digest.Length != 32)
        return null;

      string hex = Convert.ToHexString(sha256Digest);
      return string.Join(":", Enumerable.Range(0, 32).Select(i => hex.Substring(i * 2, 2)));
    }

    /// <summary>
    /// Returns true iff <paramref name="packageName"/> and its installed <paramref name="installedCertFingerprint"/>
    /// match an entry in <paramref name="allowedEntries"/>.
    /// </summary>
    public static bool IsCertificatePinnedAllowed(
      string? packageName,
      string? installedCertFingerprint,
      IEnumerable<(string PackageName, IEnumerable<string> Fingerprints)> allowedEntries)
    {
      if (string.IsNullOrWhiteSpace(packageName))
        return false;
      string? normalizedInstalled = NormalizeCertFingerprint(installedCertFingerprint);
      if (normalizedInstalled == null)
        return false;

      foreach (var entry in allowedEntries)
      {
        if (!string.Equals(entry.PackageName, packageName, StringComparison.Ordinal))
          continue;
        foreach (string allowedFp in entry.Fingerprints)
        {
          string? normalizedAllowed = NormalizeCertFingerprint(allowedFp);
          if (normalizedAllowed != null && string.Equals(normalizedInstalled, normalizedAllowed, StringComparison.Ordinal))
            return true;
        }
      }
      return false;
    }

    /// <summary>
    /// Builds a certificate-pinned storage record for a user-trusted app: <c>packageName|AA:BB:...</c>.
    /// Returns null if inputs are invalid.
    /// </summary>
    public static string? BuildPinnedAppKey(string? packageName, string? certFingerprint)
    {
      if (string.IsNullOrWhiteSpace(packageName) || packageName.IndexOf(PinSeparator) >= 0)
        return null;
      string? normalizedFp = NormalizeCertFingerprint(certFingerprint);
      if (normalizedFp == null)
        return null;
      return packageName.Trim() + PinSeparator + normalizedFp;
    }

    /// <summary>
    /// Builds a certificate-pinned storage record for a user-trusted domain-to-app link:
    /// <c>domain + packageName|AA:BB:...</c>.
    /// Returns null if inputs are invalid.
    /// </summary>
    public static string? BuildPinnedLinkKey(string? domain, string? packageName, string? certFingerprint)
    {
      if (string.IsNullOrWhiteSpace(domain))
        return null;
      string? pinnedApp = BuildPinnedAppKey(packageName, certFingerprint);
      if (pinnedApp == null)
        return null;
      return domain.Trim().ToLowerInvariant() + LinkSeparator + pinnedApp;
    }

    /// <summary>
    /// Checks whether <paramref name="storedPinnedApps"/> contains an exact certificate-pinned entry for
    /// (<paramref name="packageName"/>, <paramref name="installedCertFingerprint"/>). Unpinned legacy entries fail closed.
    /// </summary>
    public static bool IsPinnedAppTrusted(
      IEnumerable<string>? storedPinnedApps,
      string? packageName,
      string? installedCertFingerprint)
    {
      if (storedPinnedApps == null)
        return false;
      string? expected = BuildPinnedAppKey(packageName, installedCertFingerprint);
      if (expected == null)
        return false;
      foreach (string entry in storedPinnedApps)
      {
        if (string.Equals(entry, expected, StringComparison.Ordinal))
          return true;
      }
      return false;
    }

    /// <summary>
    /// Checks whether <paramref name="storedPinnedLinks"/> contains an exact certificate-pinned entry for
    /// (<paramref name="domain"/>, <paramref name="packageName"/>, <paramref name="installedCertFingerprint"/>).
    /// Unpinned legacy entries fail closed.
    /// </summary>
    public static bool IsPinnedLinkTrusted(
      IEnumerable<string>? storedPinnedLinks,
      string? domain,
      string? packageName,
      string? installedCertFingerprint)
    {
      if (storedPinnedLinks == null)
        return false;
      string? expected = BuildPinnedLinkKey(domain, packageName, installedCertFingerprint);
      if (expected == null)
        return false;
      foreach (string entry in storedPinnedLinks)
      {
        if (string.Equals(entry, expected, StringComparison.Ordinal))
          return true;
      }
      return false;
    }
  }
}
