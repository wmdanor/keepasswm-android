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
using System.Security.Cryptography;
using System.Text;

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Security policy helpers for internal AppTask Intent authentication, type allowlisting,
  /// and navigation bounds (AND-006).
  /// </summary>
  public static class AppTaskSecurityPolicy
  {
    public const int MaxNavigationGroups = 64;
    private const int TokenByteLength = 32;
    private const int TokenHexLength = TokenByteLength * 2;

    private static readonly HashSet<string> AllowedTaskTypeNames = new HashSet<string>(StringComparer.Ordinal)
    {
      "NullTask",
      "UnlockThenCloseWithResultTask",
      "SearchUrlTask",
      "OpenSpecificEntryTask",
      "AttachFileToEntryTask",
      "SelectEntryTask",
      "MoveElementsTask",
      "CreateEntryThenCloseTask",
      "SaveLoginTask",
      "NavigateToFolder",
      "NavigateToFolderAndLaunchMoveElementTask"
    };

    public static bool IsAllowedAppTaskTypeName(string? taskTypeName)
    {
      return !string.IsNullOrEmpty(taskTypeName) && AllowedTaskTypeNames.Contains(taskTypeName);
    }

    public static int ClampGroupCount(int requested)
    {
      if (requested <= 0)
        return 0;
      return requested > MaxNavigationGroups ? MaxNavigationGroups : requested;
    }

    public static string GenerateIpcTokenHex()
    {
      byte[] raw = RandomNumberGenerator.GetBytes(TokenByteLength);
      try
      {
        return Convert.ToHexString(raw);
      }
      finally
      {
        CryptographicOperations.ZeroMemory(raw);
      }
    }

    public static bool IsValidTokenFormat(string? hexToken)
    {
      if (string.IsNullOrEmpty(hexToken) || hexToken.Length != TokenHexLength)
        return false;
      try
      {
        byte[] decoded = Convert.FromHexString(hexToken);
        CryptographicOperations.ZeroMemory(decoded);
        return decoded.Length == TokenByteLength;
      }
      catch (FormatException)
      {
        return false;
      }
    }

    public static bool VerifyIpcToken(string? expectedHexToken, string? providedHexToken)
    {
      if (!IsValidTokenFormat(expectedHexToken) || !IsValidTokenFormat(providedHexToken))
        return false;

      byte[] expectedBytes = Encoding.ASCII.GetBytes(expectedHexToken!);
      byte[] providedBytes = Encoding.ASCII.GetBytes(providedHexToken!);
      try
      {
        if (expectedBytes.Length != providedBytes.Length)
          return false;
        return CryptographicOperations.FixedTimeEquals(expectedBytes, providedBytes);
      }
      finally
      {
        CryptographicOperations.ZeroMemory(expectedBytes);
        CryptographicOperations.ZeroMemory(providedBytes);
      }
    }

    /// <summary>
    /// Verifies that an activity's calling package matches our own package name before attaching
    /// internal AppTask extras or the internal IPC token to an activity result Intent.
    /// </summary>
    public static bool IsInternalCallerPackage(string? callingPackage, string? ownPackage)
    {
      return !string.IsNullOrEmpty(callingPackage)
             && !string.IsNullOrEmpty(ownPackage)
             && string.Equals(callingPackage, ownPackage, StringComparison.Ordinal);
    }
  }
}
