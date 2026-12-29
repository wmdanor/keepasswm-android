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
using System.Collections.Specialized;
using System.Net;
using System.Web;

namespace KeePassLib.KeepasswmCore
{
  /// <summary>
  /// Strict URI helper for recognizing <c>sftp://...?transport=kpwm-sync-v1</c> URIs
  /// and extracting validated flat <c>.kdbx</c> vault filenames using <see cref="Uri"/>,
  /// <see cref="HttpUtility.ParseQueryString(string)"/>, and Rust <c>sync.validate_vault_name</c>.
  /// </summary>
  public static class KpwmSyncUriHelper
  {
    public const string TransportOptionName = "transport";
    public const string TransportSftp = "sftp";
    public const string TransportKpwmSyncV1 = KpwmSyncProtocol.ProtocolName;

    public static bool IsAllowedTransportValue(string? value)
    {
      return string.Equals(value, TransportSftp, StringComparison.Ordinal)
          || string.Equals(value, TransportKpwmSyncV1, StringComparison.Ordinal);
    }

    /// <summary>
    /// Returns true if <paramref name="path"/> is an <c>sftp://</c> URI with
    /// <c>transport=kpwm-sync-v1</c>. Throws <see cref="ArgumentException"/> if the
    /// <c>transport</c> option is present with an unknown or malformed value (never
    /// silently falling back to SFTP).
    /// </summary>
    public static bool IsKpwmSyncPath(string? path)
    {
      if (!TryParseSftpUri(path, out Uri? uri))
        return false;

      if (!TryExtractValidatedTransport(uri!, out string? transport))
        throw new ArgumentException("Unsupported SFTP transport option.");

      return string.Equals(transport, TransportKpwmSyncV1, StringComparison.Ordinal);
    }

    /// <summary>
    /// Non-throwing variant for UI/gating checks where malformed URIs simply return false.
    /// </summary>
    public static bool TryIsKpwmSyncPath(string? path)
    {
      if (!TryParseSftpUri(path, out Uri? uri))
        return false;

      if (!TryExtractValidatedTransport(uri!, out string? transport))
        return false;

      return string.Equals(transport, TransportKpwmSyncV1, StringComparison.Ordinal);
    }

    /// <summary>
    /// Extracts and validates the flat <c>.kdbx</c> vault filename from a
    /// <c>transport=kpwm-sync-v1</c> URI using Rust <c>sync.validate_vault_name</c>.
    /// </summary>
    public static bool TryExtractVaultName(string? path, out string vaultName, out string? error)
    {
      vaultName = string.Empty;
      error = null;

      if (!TryParseSftpUri(path, out Uri? uri))
      {
        error = "Invalid SFTP URI.";
        return false;
      }

      if (!TryExtractValidatedTransport(uri!, out string? transport))
      {
        error = "Unsupported SFTP transport option.";
        return false;
      }

      if (!string.Equals(transport, TransportKpwmSyncV1, StringComparison.Ordinal))
      {
        error = "URI does not use kpwm-sync-v1 transport.";
        return false;
      }

      string? rawPath = ExtractRawPath(path!);
      if (rawPath == null)
      {
        error = "Invalid vault path.";
        return false;
      }

      string decodedPath;
      try
      {
        decodedPath = Uri.UnescapeDataString(rawPath);
      }
      catch (UriFormatException)
      {
        error = "Invalid percent-encoding in vault path.";
        return false;
      }

      return TryNormalizeAndValidateVaultName(decodedPath, out vaultName, out error);
    }

    /// <summary>
    /// Strips at most one leading <c>'/'</c> (as stored by <c>SftpUriCodec</c>) and validates
    /// the resulting flat vault filename via Rust <c>keepasswm_core</c> <c>sync.validate_vault_name</c>.
    /// </summary>
    public static bool TryNormalizeAndValidateVaultName(string? remotePath, out string vaultName, out string? error)
    {
      vaultName = string.Empty;
      error = null;

      if (string.IsNullOrEmpty(remotePath))
      {
        error = "invalid_vault_name";
        return false;
      }

      string candidate = remotePath.StartsWith("/", StringComparison.Ordinal)
          ? remotePath.Substring(1)
          : remotePath;

      SyncVaultNameValidationResult validation = KeepasswmCoreClient.SyncValidateVaultName(candidate);
      if (!validation.Valid)
      {
        error = validation.Error ?? "invalid_vault_name";
        return false;
      }

      vaultName = candidate;
      return true;
    }

    private static string? ExtractRawPath(string sftpUri)
    {
      const int schemeLen = 7; // "sftp://"
      if (sftpUri.Length < schemeLen)
        return null;

      int queryOrFrag = sftpUri.IndexOfAny(new[] { '?', '#' }, schemeLen);
      string beforeQuery = queryOrFrag >= 0 ? sftpUri.Substring(schemeLen, queryOrFrag - schemeLen) : sftpUri.Substring(schemeLen);
      int pathStart = beforeQuery.IndexOf('/');
      return pathStart >= 0 ? beforeQuery.Substring(pathStart) : "/";
    }

    private static bool TryExtractValidatedTransport(Uri uri, out string? transport)
    {
      transport = null;
      string query = uri.Query;
      if (string.IsNullOrEmpty(query))
        return true;

      NameValueCollection parsed = HttpUtility.ParseQueryString(query);

      // Unconditionally reject bare "?transport" (no '='), even when paired with a valid "transport=..."
      string[]? bareKeys = parsed.GetValues(null);
      if (bareKeys != null)
      {
        foreach (string bare in bareKeys)
        {
          if (string.Equals(bare, TransportOptionName, StringComparison.OrdinalIgnoreCase))
            return false;
        }
      }

      string? matchedKey = null;
      foreach (string? key in parsed.AllKeys)
      {
        if (key != null && string.Equals(key, TransportOptionName, StringComparison.OrdinalIgnoreCase))
        {
          if (!string.Equals(key, TransportOptionName, StringComparison.Ordinal))
            return false;
          matchedKey = key;
        }
      }

      string[]? values = matchedKey != null ? parsed.GetValues(matchedKey) : null;
      if (values == null || values.Length == 0)
        return true;

      // Reject duplicate or invalid transport parameters to prevent option smuggling.
      if (values.Length > 1)
        return false;

      string candidate = values[0];
      if (!IsAllowedTransportValue(candidate))
        return false;

      transport = candidate;
      return true;
    }

    private static bool TryParseSftpUri(string? path, out Uri? uri)
    {
      uri = null;
      if (string.IsNullOrEmpty(path))
        return false;

      // Match SftpUriCodec.parse: never accept leading or trailing whitespace.
      if (char.IsWhiteSpace(path[0]) || char.IsWhiteSpace(path[path.Length - 1]))
        return false;

      if (!path.StartsWith("sftp://", StringComparison.OrdinalIgnoreCase))
        return false;

      if (Uri.TryCreate(path, UriKind.Absolute, out Uri? parsed))
      {
        if (!string.Equals(parsed.Scheme, "sftp", StringComparison.OrdinalIgnoreCase)
            || !string.IsNullOrEmpty(parsed.Fragment))
        {
          return false;
        }
        uri = parsed;
        return true;
      }

      // SftpUriCodec encodes IPv6 hosts with percent-encoded colons (e.g. sftp://u@2001%3Adb8%3A%3A1:22/vault.kdbx,
      // Bug #2350), which System.Uri rejects unless converted to RFC 3986 bracketed IPv6 syntax.
      if (TryNormalizePercentEncodedIpv6Authority(path, out string normalized)
          && Uri.TryCreate(normalized, UriKind.Absolute, out Uri? ipv6Parsed)
          && string.Equals(ipv6Parsed.Scheme, "sftp", StringComparison.OrdinalIgnoreCase)
          && string.IsNullOrEmpty(ipv6Parsed.Fragment))
      {
        uri = ipv6Parsed;
        return true;
      }

      return false;
    }

    private static bool TryNormalizePercentEncodedIpv6Authority(string sftpUri, out string normalized)
    {
      normalized = string.Empty;
      const int schemeLen = 7; // "sftp://"
      int authorityEnd = sftpUri.IndexOfAny(new[] { '/', '?', '#' }, schemeLen);
      string authority = authorityEnd >= 0
          ? sftpUri.Substring(schemeLen, authorityEnd - schemeLen)
          : sftpUri.Substring(schemeLen);
      string rest = authorityEnd >= 0 ? sftpUri.Substring(authorityEnd) : string.Empty;

      int atIdx = authority.IndexOf('@');
      if (atIdx <= 0 || authority.IndexOf('@', atIdx + 1) >= 0 || atIdx == authority.Length - 1)
        return false;

      string userInfo = authority.Substring(0, atIdx);
      string hostPort = authority.Substring(atIdx + 1);
      if (hostPort.StartsWith("[", StringComparison.Ordinal))
        return false;

      string rawHost = hostPort;
      string portSuffix = string.Empty;
      int colonIdx = hostPort.LastIndexOf(':');
      if (colonIdx >= 0)
      {
        rawHost = hostPort.Substring(0, colonIdx);
        portSuffix = hostPort.Substring(colonIdx);
      }

      string decodedHost;
      try
      {
        decodedHost = Uri.UnescapeDataString(rawHost);
      }
      catch (UriFormatException)
      {
        return false;
      }

      if (!IPAddress.TryParse(decodedHost, out IPAddress? ip)
          || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
      {
        return false;
      }

      normalized = $"sftp://{userInfo}@[{ip}]{portSuffix}{rest}";
      return true;
    }
  }
}
