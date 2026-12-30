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
using System.Security.Cryptography;
using System.Text;

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Constant-time verification of biometric Keystore-decrypted QuickUnlock payloads.
  /// </summary>
  public static class QuickUnlockBiometricVerifier
  {
    public const string QuickUnlockSentinel = "QuickUnlock";

    /// <summary>
    /// Verifies that <paramref name="decryptedPayload"/> (decrypted via an authenticated BiometricPrompt
    /// CryptoObject cipher) matches the expected payload for the configured unlock mode.
    /// </summary>
    public static bool VerifyDecryptedPayload(bool isFullUnlockMode, string? decryptedPayload, string? expectedMasterPassword)
    {
      if (decryptedPayload == null)
        return false;

      string expected = isFullUnlockMode ? (expectedMasterPassword ?? string.Empty) : QuickUnlockSentinel;
      byte[] actualBytes = Encoding.UTF8.GetBytes(decryptedPayload);
      byte[] expectedBytes = Encoding.UTF8.GetBytes(expected);
      try
      {
        if (actualBytes.Length != expectedBytes.Length)
          return false;
        // Empty payload is only valid in FullUnlock mode when the database has no password key (e.g. keyfile-only).
        if (!isFullUnlockMode && actualBytes.Length == 0)
          return false;
        return CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
      }
      finally
      {
        CryptographicOperations.ZeroMemory(actualBytes);
        CryptographicOperations.ZeroMemory(expectedBytes);
      }
    }
  }
}
