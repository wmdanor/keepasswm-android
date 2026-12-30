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

using KeePassLib.Serialization;

namespace keepass2android.Io
{
  /// <summary>
  /// Optional capability implemented by remote storages (such as <c>kpwm-sync-v1</c>) that can
  /// query an authoritative 64-character hex SHA-256 of the remote encrypted vault without
  /// downloading the full <c>.kdbx</c> payload.
  /// </summary>
  public interface IAuthoritativeRemoteHashStorage
  {
    bool SupportsAuthoritativeRemoteHash(IOConnectionInfo ioc);

    /// <summary>
    /// Queries the authoritative remote SHA-256 hash. Returns <c>true</c> if the storage supports
    /// authoritative remote hash checks for <paramref name="ioc"/> (with <paramref name="exists"/>
    /// indicating whether the remote file exists and <paramref name="sha256Hex"/> holding the
    /// uppercase 64-char SHA-256 hex when <paramref name="exists"/> is <c>true</c>).
    /// </summary>
    bool TryGetAuthoritativeRemoteSha256(IOConnectionInfo ioc, out string? sha256Hex, out bool exists);
  }
}
