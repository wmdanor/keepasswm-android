/*
 * This file is part of Keepass2Android, Copyright 2026 Keepass2Android Modern UI Contributors.
 *
 *   Keepass2Android is free software: you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation, either version 3 of the License, or
 *   (at your option) any later version.
 *
 *   Keepass2Android is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.
 */

package keepass2android.javafilestorage;

import java.io.IOException;

/**
 * Thrown when encrypting, persisting, verifying, or clearing SFTP credentials in
 * {@link SftpCredentialStore} fails so callers never silently drop or strip credentials.
 */
public class SftpCredentialStoreException extends IOException {
	private static final long serialVersionUID = 1L;

	public SftpCredentialStoreException(String message) {
		super(message);
	}

	public SftpCredentialStoreException(String message, Throwable cause) {
		super(message, cause);
	}
}
