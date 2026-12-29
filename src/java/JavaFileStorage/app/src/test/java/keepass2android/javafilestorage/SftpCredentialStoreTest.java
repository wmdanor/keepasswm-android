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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.HashMap;
import java.util.Map;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

public class SftpCredentialStoreTest {

	private static SecretKey newAes256Key() throws Exception {
		KeyGenerator gen = KeyGenerator.getInstance("AES");
		gen.init(256);
		return gen.generateKey();
	}

	@Test
	public void encryptsAndRoundTripsPasswordAndPassphraseWithoutPlaintextInStore() throws Exception {
		Map<String, String> backing = new HashMap<>();
		SftpCredentialStore store = new SftpCredentialStore(newAes256Key(), backing);

		store.savePassword("nas.example.com", 2222, "alice", "S3cr3t!Pass");
		store.savePassphrase("nas.example.com", 2222, "alice", "id_ed25519", "Key#Phrase");

		assertEquals("S3cr3t!Pass", store.loadPassword("nas.example.com", 2222, "alice"));
		assertEquals("Key#Phrase", store.loadPassphrase("nas.example.com", 2222, "alice", "id_ed25519"));
		// Host/port/user/key isolation
		assertNull(store.loadPassword("other.example.com", 2222, "alice"));
		assertNull(store.loadPassword("nas.example.com", 22, "alice"));
		assertNull(store.loadPassphrase("nas.example.com", 2222, "alice", "other_key"));
		// Vault keys must never be stored in SftpCredentialStore
		store.savePassphrase("nas.example.com", 2222, "alice", "vault:auto", "should-not-store");
		assertNull(store.loadPassphrase("nas.example.com", 2222, "alice", "vault:auto"));

		// Verify neither plaintext secrets nor raw hostnames appear in backing store keys or values
		for (Map.Entry<String, String> entry : backing.entrySet()) {
			assertFalse(entry.getKey().contains("nas.example.com"));
			assertFalse(entry.getValue().contains("S3cr3t!Pass"));
			assertFalse(entry.getValue().contains("Key#Phrase"));
			assertTrue(entry.getValue().startsWith("v1:"));
		}
	}

	@Test
	public void rejectsTamperedCiphertext() throws Exception {
		Map<String, String> backing = new HashMap<>();
		SftpCredentialStore store = new SftpCredentialStore(newAes256Key(), backing);
		store.savePassword("nas.example.com", 22, "alice", "top-secret");

		assertEquals(1, backing.size());
		String key = backing.keySet().iterator().next();
		String original = backing.get(key);
		// Flip last character of Base64 ciphertext to corrupt GCM tag
		char last = original.charAt(original.length() - 1);
		char flipped = last == 'A' ? 'B' : 'A';
		backing.put(key, original.substring(0, original.length() - 1) + flipped);

		assertNull(store.loadPassword("nas.example.com", 22, "alice"));
	}

	@Test
	public void externalizesLegacyUriSecretsAndPreservesSafeOptions() throws Exception {
		Map<String, String> backing = new HashMap<>();
		SftpCredentialStore store = new SftpCredentialStore(newAes256Key(), backing);

		String legacy = "sftp://alice:MyP%40ss@nas.example.com:2222/vaults/db.kdbx?key=id_ed25519&phrase=KeyP%23hrase&connectTimeout=15";
		String clean = store.externalizeSecretsFromUri(legacy);

		assertFalse(clean.contains("MyP"));
		assertFalse(clean.contains("KeyP"));
		assertFalse(clean.contains("phrase="));
		assertTrue(clean.contains("alice@nas.example.com:2222/vaults/db.kdbx"));
		assertTrue(clean.contains("key=id_ed25519"));
		assertTrue(clean.contains("connectTimeout=15"));

		assertEquals("MyP@ss", store.loadPassword("nas.example.com", 2222, "alice"));
		assertEquals("KeyP#hrase", store.loadPassphrase("nas.example.com", 2222, "alice", "id_ed25519"));

		// Already-clean URI is returned unchanged
		assertEquals(clean, store.externalizeSecretsFromUri(clean));
	}
}
