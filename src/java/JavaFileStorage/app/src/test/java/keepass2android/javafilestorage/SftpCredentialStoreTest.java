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
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.security.GeneralSecurityException;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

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

		assertTrue(store.savePassword("nas.example.com", 2222, "alice", "S3cr3t!Pass"));
		assertTrue(store.savePassphrase("nas.example.com", 2222, "alice", "id_ed25519", "Key#Phrase"));

		assertEquals("S3cr3t!Pass", store.loadPassword("nas.example.com", 2222, "alice"));
		assertEquals("Key#Phrase", store.loadPassphrase("nas.example.com", 2222, "alice", "id_ed25519"));
		// Host/port/user/key isolation
		assertNull(store.loadPassword("other.example.com", 2222, "alice"));
		assertNull(store.loadPassword("nas.example.com", 22, "alice"));
		assertNull(store.loadPassphrase("nas.example.com", 2222, "alice", "other_key"));
		// Vault keys must never be stored in SftpCredentialStore
		assertFalse(store.savePassphrase("nas.example.com", 2222, "alice", "vault:auto", "should-not-store"));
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
		assertTrue(store.savePassword("nas.example.com", 22, "alice", "top-secret"));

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

	@Test
	public void externalizesSecretsWithoutDoubleEncodingPercentEncodedPaths() throws Exception {
		Map<String, String> backing = new HashMap<>();
		SftpCredentialStore store = new SftpCredentialStore(newAes256Key(), backing);

		// Simulates a URI already migrated by SftpUriCodec.migrateLegacyUri (contains %20, %23, UTF-8 %C3%A9)
		String alreadyEncoded = "sftp://alice:MyP%40ss@nas.example.com:22/my%20vaults/caf%C3%A9%231/db.kdbx?phrase=KeyP%23hrase";
		String clean = store.externalizeSecretsFromUri(alreadyEncoded);

		assertFalse(clean.contains("%2520"));
		assertFalse(clean.contains("%2523"));
		assertFalse(clean.contains("%25C3"));
		assertTrue(clean.contains("/my%20vaults/caf%C3%A9%231/db.kdbx"));
		assertEquals("MyP@ss", store.loadPassword("nas.example.com", 22, "alice"));
	}

	@Test
	public void rejectsCiphertextSwappedAcrossCredentialSlots() throws Exception {
		Map<String, String> backing = new HashMap<>();
		SftpCredentialStore store = new SftpCredentialStore(newAes256Key(), backing);

		assertTrue(store.savePassword("host-a.example.com", 22, "alice", "secret-a"));
		assertTrue(store.savePassword("host-b.example.com", 22, "bob", "secret-b"));
		assertEquals(2, backing.size());

		String[] keys = backing.keySet().toArray(new String[0]);
		String val0 = backing.get(keys[0]);
		String val1 = backing.get(keys[1]);
		// Swap ciphertexts between the two slots: GCM AAD bound to slotKey must reject both
		backing.put(keys[0], val1);
		backing.put(keys[1], val0);

		assertNull(store.loadPassword("host-a.example.com", 22, "alice"));
		assertNull(store.loadPassword("host-b.example.com", 22, "bob"));
	}

	@Test
	public void clearsPasswordAndPassphraseAndHandlesPasswordToKeySwitching() throws Exception {
		Map<String, String> backing = new HashMap<>();
		SftpCredentialStore store = new SftpCredentialStore(newAes256Key(), backing);
		SftpStorage storage = new SftpStorage(store);

		// 1. Start with password authentication
		String pwdUri = storage.buildFullPath(
				"nas.example.com", 22, "/vaults/db.kdbx", "alice", "old-password",
				SftpStorage.UNSET_SFTP_CONNECT_TIMEOUT, null, null, null, null);
		SftpStorage.ConnectionInfo pwdCi = storage.splitStringToConnectionInfo(pwdUri);
		assertEquals("old-password", pwdCi.password);

		// Browsing/child URI construction must not clear the stored password
		String childUri = storage.createFilePath("sftp://alice@nas.example.com/vaults", "db.kdbx");
		assertEquals("old-password", storage.splitStringToConnectionInfo(childUri).password);

		// 2. Switch to built-in public key mode (password = null, keyName = null)
		String pubKeyUri = storage.buildFullPath(
				"nas.example.com", 22, "/vaults/db.kdbx", "alice", null,
				SftpStorage.UNSET_SFTP_CONNECT_TIMEOUT, null, null, null, null);
		assertNull(store.loadPassword("nas.example.com", 22, "alice"));
		assertNull(storage.splitStringToConnectionInfo(pubKeyUri).password);

		// 3. Re-save password, then switch to custom key with passphrase
		storage.buildFullPath(
				"nas.example.com", 22, "/vaults/db.kdbx", "alice", "temp-password",
				SftpStorage.UNSET_SFTP_CONNECT_TIMEOUT, null, null, null, null);
		assertEquals("temp-password", store.loadPassword("nas.example.com", 22, "alice"));

		String customKeyUri = storage.buildFullPath(
				"nas.example.com", 22, "/vaults/db.kdbx", "alice", null,
				SftpStorage.UNSET_SFTP_CONNECT_TIMEOUT, "id_ed25519", "key-pass", null, null);
		assertNull(store.loadPassword("nas.example.com", 22, "alice"));
		SftpStorage.ConnectionInfo customCi = storage.splitStringToConnectionInfo(customKeyUri);
		assertNull(customCi.password);
		assertEquals("id_ed25519", customCi.keyName);
		assertEquals("key-pass", customCi.keyPassphrase);

		// 4. Clear custom key passphrase explicitly
		String clearedPhraseUri = storage.buildFullPath(
				"nas.example.com", 22, "/vaults/db.kdbx", "alice", null,
				SftpStorage.UNSET_SFTP_CONNECT_TIMEOUT, "id_ed25519", "", null, null);
		SftpStorage.ConnectionInfo clearedPhraseCi = storage.splitStringToConnectionInfo(clearedPhraseUri);
		assertNull(clearedPhraseCi.password);
		assertNull(clearedPhraseCi.keyPassphrase);

		// 5. Re-save password, then switch to vault: key + kpwm-sync-v1 transport
		storage.buildFullPath(
				"nas.example.com", 22, "/db.kdbx", "alice", "another-password",
				SftpStorage.UNSET_SFTP_CONNECT_TIMEOUT, null, null, null, null);
		String vaultKeyUri = storage.buildFullPath(
				"nas.example.com", 22, "/db.kdbx", "alice", null,
				SftpStorage.UNSET_SFTP_CONNECT_TIMEOUT, "vault:auto", null, null, null,
				SftpStorage.TRANSPORT_KPWM_SYNC_V1);
		assertNull(store.loadPassword("nas.example.com", 22, "alice"));
		SftpStorage.ConnectionInfo vaultCi = storage.splitStringToConnectionInfo(vaultKeyUri);
		assertNull(vaultCi.password);
		assertNull(vaultCi.keyPassphrase);
		assertEquals("vault:auto", vaultCi.keyName);
		assertEquals(SftpStorage.TRANSPORT_KPWM_SYNC_V1, vaultCi.transport);
	}

	@Test
	public void keyAuthConnectionsNeverLoadStoredPasswordEvenWhenAnotherEntrySavedOne() throws Exception {
		Map<String, String> backing = new HashMap<>();
		SftpCredentialStore store = new SftpCredentialStore(newAes256Key(), backing);
		SftpStorage storage = new SftpStorage(store);

		assertTrue(store.savePassword("nas.example.com", 22, "alice", "shared-host-password"));
		assertTrue(store.savePassphrase("nas.example.com", 22, "alice", "mykey", "mykey-phrase"));

		SftpStorage.ConnectionInfo vaultCi = storage.splitStringToConnectionInfo(
				"sftp://alice@nas.example.com/db.kdbx?key=vault%3Aauto");
		assertNull(vaultCi.password);
		assertNull(vaultCi.keyPassphrase);

		SftpStorage.ConnectionInfo customCi = storage.splitStringToConnectionInfo(
				"sftp://alice@nas.example.com/db.kdbx?key=mykey");
		assertNull(customCi.password);
		assertEquals("mykey-phrase", customCi.keyPassphrase);

		SftpStorage.ConnectionInfo pwdCi = storage.splitStringToConnectionInfo(
				"sftp://alice@nas.example.com/other.kdbx");
		assertEquals("shared-host-password", pwdCi.password);
	}

	@Test
	public void prunesUnusedCredentialsWhenRecentEntriesAreRemoved() throws Exception {
		Map<String, String> backing = new HashMap<>();
		SftpCredentialStore store = new SftpCredentialStore(newAes256Key(), backing);
		SftpStorage storage = new SftpStorage(store);

		assertTrue(store.savePassword("nas.example.com", 22, "alice", "pw-1"));
		assertTrue(store.savePassphrase("nas.example.com", 22, "alice", "mykey", "phr-1"));

		// Removing one password entry while another password entry remains keeps the password
		storage.pruneUnusedCredentialsForUri(
				"sftp://alice@nas.example.com/a.kdbx",
				new String[] { "sftp://alice@nas.example.com/b.kdbx", "sftp://alice@nas.example.com/c.kdbx?key=mykey" });
		assertEquals("pw-1", store.loadPassword("nas.example.com", 22, "alice"));
		assertEquals("phr-1", store.loadPassphrase("nas.example.com", 22, "alice", "mykey"));

		// Removing the last password entry deletes the password even when a key-auth entry remains
		storage.pruneUnusedCredentialsForUri(
				"sftp://alice@nas.example.com/b.kdbx",
				new String[] { "sftp://alice@nas.example.com/c.kdbx?key=mykey" });
		assertNull(store.loadPassword("nas.example.com", 22, "alice"));
		assertEquals("phr-1", store.loadPassphrase("nas.example.com", 22, "alice", "mykey"));

		// Removing the last custom-key entry deletes its passphrase
		storage.pruneUnusedCredentialsForUri(
				"sftp://alice@nas.example.com/c.kdbx?key=mykey",
				new String[0]);
		assertNull(store.loadPassphrase("nas.example.com", 22, "alice", "mykey"));
		assertTrue(backing.isEmpty());

		// clearAllStoredCredentials wipes everything
		assertTrue(store.savePassword("nas.example.com", 22, "alice", "pw-2"));
		storage.clearAllStoredCredentials();
		assertNull(store.loadPassword("nas.example.com", 22, "alice"));
		assertTrue(backing.isEmpty());
	}

	@Test
	public void failingKeystorePropagatesErrorAndDoesNotStripLegacyCredentials() {
		Map<String, String> backing = new HashMap<>();
		SftpCredentialStore failingStore = new SftpCredentialStore(
				() -> {
					throw new GeneralSecurityException("Keystore unavailable");
				},
				new MapBackedTestStore(backing, true, false));
		SftpStorage storage = new SftpStorage(failingStore);

		assertFalse(failingStore.savePassword("nas.example.com", 22, "alice", "only-copy"));
		assertThrows(SftpCredentialStoreException.class, () ->
				failingStore.externalizeSecretsFromUri("sftp://alice:only-copy@nas.example.com/db.kdbx?key=k&phrase=pp"));
		assertThrows(SftpCredentialStoreException.class, () ->
				storage.buildFullPath(
						"nas.example.com", 22, "/db.kdbx", "alice", "only-copy",
						SftpStorage.UNSET_SFTP_CONNECT_TIMEOUT, null, null, null, null));
		assertTrue(backing.isEmpty());
	}

	@Test
	public void failingBackingStoreCommitAndReadBackPreventSilentCredentialLoss() throws Exception {
		SecretKey key = newAes256Key();
		Map<String, String> backing = new HashMap<>();

		// 1. Backing store commit() returns false
		SftpCredentialStore commitFailStore = new SftpCredentialStore(
				() -> key,
				new MapBackedTestStore(backing, false, false));
		assertFalse(commitFailStore.savePassword("nas.example.com", 22, "alice", "only-copy"));
		assertThrows(SftpCredentialStoreException.class, () ->
				commitFailStore.externalizeSecretsFromUri("sftp://alice:only-copy@nas.example.com/db.kdbx"));

		// 2. Read-back sees corrupted write -> fails and restores prior valid ciphertext
		Map<String, String> backing2 = new HashMap<>();
		AtomicBoolean corruptNextPut = new AtomicBoolean(false);
		SftpCredentialStore.BackingStore flakyWriteStore = new SftpCredentialStore.BackingStore() {
			@Override
			public String get(String k) {
				return backing2.get(k);
			}

			@Override
			public boolean put(String k, String v) {
				if (corruptNextPut.compareAndSet(true, false)) {
					backing2.put(k, "v1:AAAA");
					return true;
				}
				backing2.put(k, v);
				return true;
			}

			@Override
			public boolean remove(String k) {
				backing2.remove(k);
				return true;
			}

			@Override
			public boolean contains(String k) {
				return backing2.containsKey(k);
			}

			@Override
			public boolean clear() {
				backing2.clear();
				return true;
			}
		};
		SftpCredentialStore store = new SftpCredentialStore(() -> key, flakyWriteStore);
		assertTrue(store.savePassword("nas.example.com", 22, "alice", "good-old-password"));

		corruptNextPut.set(true);
		assertFalse(store.savePassword("nas.example.com", 22, "alice", "new-password"));
		assertEquals("good-old-password", store.loadPassword("nas.example.com", 22, "alice"));

		// 3. Failed passphrase save when switching from password -> custom key preserves existing password
		AtomicInteger failOnPutNumber = new AtomicInteger(1);
		AtomicInteger putCount = new AtomicInteger(0);
		SftpCredentialStore.BackingStore failFirstPutStore = new SftpCredentialStore.BackingStore() {
			@Override
			public String get(String k) {
				return backing2.get(k);
			}

			@Override
			public boolean put(String k, String v) {
				if (putCount.incrementAndGet() == failOnPutNumber.get()) {
					return false;
				}
				backing2.put(k, v);
				return true;
			}

			@Override
			public boolean remove(String k) {
				backing2.remove(k);
				return true;
			}

			@Override
			public boolean contains(String k) {
				return backing2.containsKey(k);
			}

			@Override
			public boolean clear() {
				backing2.clear();
				return true;
			}
		};
		SftpCredentialStore partialFailStore = new SftpCredentialStore(() -> key, failFirstPutStore);
		SftpStorage storage = new SftpStorage(partialFailStore);
		assertThrows(SftpCredentialStoreException.class, () ->
				storage.buildFullPath(
						"nas.example.com", 22, "/db.kdbx", "alice", null,
						SftpStorage.UNSET_SFTP_CONNECT_TIMEOUT, "id_ed25519", "key-pass", null, null));
		assertEquals("good-old-password", partialFailStore.loadPassword("nas.example.com", 22, "alice"));

		// 4. Partial failure during migration throws and succeeds on retry
		Map<String, String> retryBacking = new HashMap<>();
		AtomicInteger migrationPuts = new AtomicInteger(0);
		SftpCredentialStore retryStore = new SftpCredentialStore(
				() -> key,
				new SftpCredentialStore.BackingStore() {
					@Override
					public String get(String k) {
						return retryBacking.get(k);
					}

					@Override
					public boolean put(String k, String v) {
						// Fail on second write (passphrase) during first attempt
						if (migrationPuts.incrementAndGet() == 2) {
							return false;
						}
						retryBacking.put(k, v);
						return true;
					}

					@Override
					public boolean remove(String k) {
						retryBacking.remove(k);
						return true;
					}

					@Override
					public boolean contains(String k) {
						return retryBacking.containsKey(k);
					}

					@Override
					public boolean clear() {
						retryBacking.clear();
						return true;
					}
				});

		String legacy = "sftp://alice:only-copy@nas.example.com/db.kdbx?key=k&phrase=pp";
		assertThrows(SftpCredentialStoreException.class, () -> retryStore.externalizeSecretsFromUri(legacy));
		// Retry succeeds once backing store recovers
		String migrated = retryStore.externalizeSecretsFromUri(legacy);
		assertEquals("sftp://alice@nas.example.com/db.kdbx?key=k", migrated);
		assertEquals("only-copy", retryStore.loadPassword("nas.example.com", 22, "alice"));
		assertEquals("pp", retryStore.loadPassphrase("nas.example.com", 22, "alice", "k"));
	}

	private static final class MapBackedTestStore implements SftpCredentialStore.BackingStore {
		private final Map<String, String> _map;
		private final boolean _allowPut;
		private final boolean _failRemove;

		MapBackedTestStore(Map<String, String> map, boolean allowPut, boolean failRemove) {
			_map = map;
			_allowPut = allowPut;
			_failRemove = failRemove;
		}

		@Override
		public String get(String key) {
			return _map.get(key);
		}

		@Override
		public boolean put(String key, String value) {
			if (!_allowPut) {
				return false;
			}
			_map.put(key, value);
			return true;
		}

		@Override
		public boolean remove(String key) {
			if (_failRemove) {
				return false;
			}
			_map.remove(key);
			return true;
		}

		@Override
		public boolean contains(String key) {
			return _map.containsKey(key);
		}

		@Override
		public boolean clear() {
			_map.clear();
			return true;
		}
	}
}
