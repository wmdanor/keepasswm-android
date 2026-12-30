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

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Log;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Encrypted storage for non-vault SFTP passwords and SSH key passphrases so secrets are never
 * embedded in {@code sftp://} URIs, persisted in SQLite recent-file tables, or leaked in plugin
 * broadcasts.
 *
 * <p>Uses Android Keystore AES-256-GCM on API 23+ (with an app-private 0600 key fallback on
 * API 21-22) and stores authenticated ciphertexts in {@code MODE_PRIVATE} SharedPreferences.</p>
 */
final class SftpCredentialStore {
	private static final String TAG = "KP2AJFS";
	private static final String PREFS_NAME = "kp2a_sftp_credentials";
	private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
	private static final String KEY_ALIAS = "keepass2android.sftp_creds_v1";
	private static final String LEGACY_KEY_FILENAME = "sftp_creds_v1.key";
	private static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";
	private static final int GCM_IV_LENGTH_BYTES = 12;
	private static final int GCM_TAG_LENGTH_BITS = 128;
	private static final String VERSION_PREFIX = "v1:";

	/** Package-private hook for testing Keystore failures on the JVM. */
	interface KeyProvider {
		SecretKey getOrCreateKey() throws GeneralSecurityException;
	}

	/** Package-private hook for testing SharedPreferences commit/read-back failures on the JVM. */
	interface BackingStore {
		String get(String key);

		boolean put(String key, String value);

		boolean remove(String key);

		boolean contains(String key);

		boolean clear();
	}

	private static final class MapBackingStore implements BackingStore {
		private final Map<String, String> _map;

		MapBackingStore(Map<String, String> map) {
			_map = map;
		}

		@Override
		public String get(String key) {
			return _map.get(key);
		}

		@Override
		public boolean put(String key, String value) {
			_map.put(key, value);
			return true;
		}

		@Override
		public boolean remove(String key) {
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

	private final Context _appContext;
	private final KeyProvider _injectedKeyProvider;
	private final BackingStore _injectedBackingStore;
	private final SecureRandom _secureRandom = new SecureRandom();

	SftpCredentialStore(Context appContext) {
		_appContext = appContext != null ? appContext.getApplicationContext() : null;
		_injectedKeyProvider = null;
		_injectedBackingStore = null;
	}

	/** Package-private constructor for pure-JVM unit testing without Android Keystore/SharedPreferences. */
	SftpCredentialStore(SecretKey testKey, Map<String, String> backingStore) {
		this(() -> testKey, new MapBackingStore(backingStore));
	}

	/** Package-private constructor for testing Keystore and backing-store failure modes on the JVM. */
	SftpCredentialStore(KeyProvider keyProvider, BackingStore backingStore) {
		_appContext = null;
		_injectedKeyProvider = keyProvider;
		_injectedBackingStore = backingStore;
	}

	boolean savePassword(String host, int port, String username, String password) {
		if (password == null || password.isEmpty()) {
			return false;
		}
		String slot = passwordSlotKey(host, port, username);
		if (slot == null) {
			return false;
		}
		return encryptAndStore(slot, password);
	}

	String loadPassword(String host, int port, String username) {
		String slot = passwordSlotKey(host, port, username);
		if (slot == null) {
			return null;
		}
		return loadAndDecrypt(slot);
	}

	boolean deletePassword(String host, int port, String username) {
		String slot = passwordSlotKey(host, port, username);
		if (slot == null) {
			return true;
		}
		return removeRaw(slot);
	}

	boolean savePassphrase(String host, int port, String username, String keyName, String passphrase) {
		if (passphrase == null || passphrase.isEmpty() || SftpStorage.isVaultKeyName(keyName)) {
			return false;
		}
		String slot = passphraseSlotKey(host, port, username, keyName);
		if (slot == null) {
			return false;
		}
		return encryptAndStore(slot, passphrase);
	}

	String loadPassphrase(String host, int port, String username, String keyName) {
		if (SftpStorage.isVaultKeyName(keyName)) {
			return null;
		}
		String slot = passphraseSlotKey(host, port, username, keyName);
		if (slot == null) {
			return null;
		}
		return loadAndDecrypt(slot);
	}

	boolean deletePassphrase(String host, int port, String username, String keyName) {
		if (SftpStorage.isVaultKeyName(keyName)) {
			return true;
		}
		String slot = passphraseSlotKey(host, port, username, keyName);
		if (slot == null) {
			return true;
		}
		return removeRaw(slot);
	}

	/**
	 * Deletes stored password/passphrase slots associated with {@code removedUri} when no entry
	 * in {@code remainingUris} still references the same credential slot.
	 */
	void pruneUnusedCredentialsForUri(String removedUri, String[] remainingUris) {
		if (removedUri == null
				|| !removedUri.regionMatches(true, 0, SftpUriCodec.SCHEME_PREFIX, 0, SftpUriCodec.SCHEME_PREFIX.length())) {
			return;
		}

		final SftpUriCodec.ParsedUri removed;
		try {
			removed = SftpUriCodec.parse(removedUri);
		} catch (Exception e) {
			return;
		}

		String removedKeyName = removed.options.get(SftpStorage.SFTP_KEYNAME_OPTION_NAME);
		boolean removedHasKey = removedKeyName != null && !removedKeyName.isBlank();
		boolean removedIsVaultKey = SftpStorage.isVaultKeyName(removedKeyName);

		String removedPwdSlot = passwordSlotKey(removed.host, removed.port, removed.username);
		String removedPhraseSlot = (removedHasKey && !removedIsVaultKey)
				? passphraseSlotKey(removed.host, removed.port, removed.username, removedKeyName)
				: null;

		boolean pwdStillReferenced = false;
		boolean phraseStillReferenced = false;

		if (remainingUris != null) {
			for (String candidateUri : remainingUris) {
				if (candidateUri == null
						|| !candidateUri.regionMatches(true, 0, SftpUriCodec.SCHEME_PREFIX, 0, SftpUriCodec.SCHEME_PREFIX.length())) {
					continue;
				}
				final SftpUriCodec.ParsedUri candidate;
				try {
					candidate = SftpUriCodec.parse(candidateUri);
				} catch (Exception e) {
					continue;
				}

				String candidateKeyName = candidate.options.get(SftpStorage.SFTP_KEYNAME_OPTION_NAME);
				boolean candidateHasKey = candidateKeyName != null && !candidateKeyName.isBlank();
				boolean candidateIsVaultKey = SftpStorage.isVaultKeyName(candidateKeyName);

				if (removedPwdSlot != null && !candidateHasKey) {
					String candidatePwdSlot = passwordSlotKey(candidate.host, candidate.port, candidate.username);
					if (removedPwdSlot.equals(candidatePwdSlot)) {
						pwdStillReferenced = true;
					}
				}
				if (removedPhraseSlot != null && candidateHasKey && !candidateIsVaultKey) {
					String candidatePhraseSlot = passphraseSlotKey(
							candidate.host, candidate.port, candidate.username, candidateKeyName);
					if (removedPhraseSlot.equals(candidatePhraseSlot)) {
						phraseStillReferenced = true;
					}
				}
			}
		}

		if (removedPwdSlot != null && !pwdStillReferenced) {
			removeRaw(removedPwdSlot);
		}
		if (removedPhraseSlot != null && !phraseStillReferenced) {
			removeRaw(removedPhraseSlot);
		}
	}

	boolean clearAll() {
		if (_injectedBackingStore != null) {
			return _injectedBackingStore.clear();
		}
		if (_appContext == null) {
			return false;
		}
		SharedPreferences prefs = _appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
		return prefs != null && prefs.edit().clear().commit();
	}

	/**
	 * Parses a potentially legacy {@code sftp://} URI, saves and verifies any inline password or
	 * non-vault {@code phrase} query option into encrypted storage, and returns the credential-free URI.
	 *
	 * @throws SftpCredentialStoreException if encrypting, committing, or verifying any secret fails
	 *                                        (so callers retain the original URI and retry later).
	 */
	String externalizeSecretsFromUri(String sftpUri) throws IOException {
		if (sftpUri == null || sftpUri.isEmpty()) {
			return sftpUri;
		}
		if (!sftpUri.regionMatches(true, 0, SftpUriCodec.SCHEME_PREFIX, 0, SftpUriCodec.SCHEME_PREFIX.length())) {
			return sftpUri;
		}

		SftpUriCodec.ParsedUri parsed = SftpUriCodec.parse(sftpUri);
		boolean changed = false;

		Map<String, String> cleanOptions = new HashMap<>(parsed.options);
		String keyName = cleanOptions.get(SftpStorage.SFTP_KEYNAME_OPTION_NAME);
		boolean isVaultKey = SftpStorage.isVaultKeyName(keyName);

		if (parsed.password != null && !parsed.password.isEmpty()) {
			if (!isVaultKey && !savePassword(parsed.host, parsed.port, parsed.username, parsed.password)) {
				throw new SftpCredentialStoreException("Failed to store SFTP password in encrypted credential store.");
			}
			changed = true;
		} else if (parsed.password != null) {
			changed = true;
		}

		if (cleanOptions.containsKey(SftpStorage.SFTP_KEYPASSPHRASE_OPTION_NAME)) {
			String phrase = cleanOptions.remove(SftpStorage.SFTP_KEYPASSPHRASE_OPTION_NAME);
			if (phrase != null && !phrase.isEmpty() && !isVaultKey) {
				if (!savePassphrase(parsed.host, parsed.port, parsed.username, keyName, phrase)) {
					throw new SftpCredentialStoreException("Failed to store SFTP key passphrase in encrypted credential store.");
				}
			}
			changed = true;
		}

		if (!changed) {
			return sftpUri;
		}

		return SftpUriCodec.buildFullPath(
				parsed.host, parsed.port, parsed.localPath, parsed.username, null, cleanOptions);
	}

	private boolean encryptAndStore(String slotKey, String secret) {
		try {
			SecretKey key = getOrCreateSecretKey();
			if (key == null) {
				return false;
			}
			Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
			final byte[] iv;
			if (_injectedKeyProvider == null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
				// Android Keystore requires provider-generated randomized IVs for GCM encryption.
				cipher.init(Cipher.ENCRYPT_MODE, key);
				iv = cipher.getIV();
			} else {
				iv = new byte[GCM_IV_LENGTH_BYTES];
				_secureRandom.nextBytes(iv);
				cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
			}
			if (iv == null || iv.length != GCM_IV_LENGTH_BYTES) {
				logWarn("SftpCredentialStore: unexpected GCM IV length.");
				return false;
			}

			byte[] aad = slotKey.getBytes(StandardCharsets.UTF_8);
			cipher.updateAAD(aad);

			byte[] plaintext = secret.getBytes(StandardCharsets.UTF_8);
			byte[] ciphertext;
			try {
				ciphertext = cipher.doFinal(plaintext);
			} finally {
				Arrays.fill(plaintext, (byte) 0);
			}
			byte[] combined = new byte[iv.length + ciphertext.length];
			System.arraycopy(iv, 0, combined, 0, iv.length);
			System.arraycopy(ciphertext, 0, combined, iv.length, ciphertext.length);
			String encoded = VERSION_PREFIX + encodeBase64(combined);

			String previousRaw = getRaw(slotKey);
			if (!putRaw(slotKey, encoded)) {
				logWarn("SftpCredentialStore: backing store rejected credential commit.");
				return false;
			}

			// Read-back verification ensures the persisted ciphertext decrypts cleanly before any
			// caller strips or discards the plaintext secret.
			String verified = loadAndDecrypt(slotKey);
			if (!constantTimeEquals(secret, verified)) {
				logWarn("SftpCredentialStore: credential read-back verification failed.");
				if (previousRaw != null) {
					putRaw(slotKey, previousRaw);
				} else {
					removeRaw(slotKey);
				}
				return false;
			}
			return true;
		} catch (Exception e) {
			logWarn("SftpCredentialStore: failed to store encrypted SFTP credential: " + e.getClass().getSimpleName());
			return false;
		}
	}

	private static boolean constantTimeEquals(String expected, String actual) {
		if (expected == null || actual == null) {
			return false;
		}
		byte[] expectedBytes = expected.getBytes(StandardCharsets.UTF_8);
		byte[] actualBytes = actual.getBytes(StandardCharsets.UTF_8);
		try {
			return MessageDigest.isEqual(expectedBytes, actualBytes);
		} finally {
			Arrays.fill(expectedBytes, (byte) 0);
			Arrays.fill(actualBytes, (byte) 0);
		}
	}

	private String loadAndDecrypt(String slotKey) {
		try {
			String encoded = getRaw(slotKey);
			if (encoded == null || !encoded.startsWith(VERSION_PREFIX)) {
				return null;
			}
			byte[] combined = decodeBase64(encoded.substring(VERSION_PREFIX.length()));
			if (combined.length <= GCM_IV_LENGTH_BYTES) {
				return null;
			}
			byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
			byte[] ciphertext = new byte[combined.length - GCM_IV_LENGTH_BYTES];
			System.arraycopy(combined, 0, iv, 0, GCM_IV_LENGTH_BYTES);
			System.arraycopy(combined, GCM_IV_LENGTH_BYTES, ciphertext, 0, ciphertext.length);

			SecretKey key = getOrCreateSecretKey();
			if (key == null) {
				return null;
			}
			Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
			cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
			cipher.updateAAD(slotKey.getBytes(StandardCharsets.UTF_8));
			byte[] plaintext = cipher.doFinal(ciphertext);
			try {
				return new String(plaintext, StandardCharsets.UTF_8);
			} finally {
				Arrays.fill(plaintext, (byte) 0);
			}
		} catch (Exception e) {
			logWarn("SftpCredentialStore: failed to decrypt SFTP credential: " + e.getClass().getSimpleName());
			return null;
		}
	}

	private boolean putRaw(String key, String value) {
		if (_injectedBackingStore != null) {
			return _injectedBackingStore.put(key, value);
		}
		if (_appContext == null) {
			return false;
		}
		SharedPreferences prefs = _appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
		return prefs != null && prefs.edit().putString(key, value).commit();
	}

	private boolean removeRaw(String key) {
		if (_injectedBackingStore != null) {
			if (!_injectedBackingStore.contains(key)) {
				return true;
			}
			return _injectedBackingStore.remove(key);
		}
		if (_appContext == null) {
			return false;
		}
		SharedPreferences prefs = _appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
		if (prefs == null) {
			return false;
		}
		if (!prefs.contains(key)) {
			return true;
		}
		return prefs.edit().remove(key).commit();
	}

	private String getRaw(String key) {
		if (_injectedBackingStore != null) {
			return _injectedBackingStore.get(key);
		}
		if (_appContext == null) {
			return null;
		}
		SharedPreferences prefs = _appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
		return prefs != null ? prefs.getString(key, null) : null;
	}

	private synchronized SecretKey getOrCreateSecretKey() throws GeneralSecurityException {
		if (_injectedKeyProvider != null) {
			return _injectedKeyProvider.getOrCreateKey();
		}
		if (_appContext == null) {
			return null;
		}
		if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
			try {
				KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
				ks.load(null);
				if (ks.containsAlias(KEY_ALIAS)) {
					KeyStore.Entry entry = ks.getEntry(KEY_ALIAS, null);
					if (entry instanceof KeyStore.SecretKeyEntry) {
						return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
					}
				}
				KeyGenerator keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
				KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
						KEY_ALIAS,
						KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
						.setBlockModes(KeyProperties.BLOCK_MODE_GCM)
						.setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
						.setKeySize(256)
						.build();
				keyGen.init(spec);
				return keyGen.generateKey();
			} catch (Exception e) {
				throw new GeneralSecurityException("Failed to initialize AndroidKeyStore SFTP key", e);
			}
		}

		// API 21-22 fallback: private key file restricted to app UID (0600)
		try {
			File keyFile = new File(_appContext.getFilesDir(), LEGACY_KEY_FILENAME);
			if (keyFile.exists() && keyFile.length() == 32) {
				byte[] raw = new byte[32];
				try (FileInputStream fis = new FileInputStream(keyFile)) {
					if (fis.read(raw) == 32) {
						return new SecretKeySpec(raw, "AES");
					}
				} finally {
					Arrays.fill(raw, (byte) 0);
				}
			}
			byte[] raw = new byte[32];
			try {
				_secureRandom.nextBytes(raw);
				try (FileOutputStream fos = _appContext.openFileOutput(LEGACY_KEY_FILENAME, Context.MODE_PRIVATE)) {
					fos.write(raw);
				}
				keyFile.setReadable(false, false);
				keyFile.setWritable(false, false);
				keyFile.setReadable(true, true);
				keyFile.setWritable(true, true);
				return new SecretKeySpec(raw, "AES");
			} finally {
				Arrays.fill(raw, (byte) 0);
			}
		} catch (Exception e) {
			throw new GeneralSecurityException("Failed to initialize legacy SFTP key", e);
		}
	}

	private static String passwordSlotKey(String host, int port, String username) {
		if (host == null || host.isEmpty() || username == null || username.isEmpty()) {
			return null;
		}
		return "pwd:" + sha256Hex(host.toLowerCase(Locale.ROOT) + "\0" + port + "\0" + username);
	}

	private static String passphraseSlotKey(String host, int port, String username, String keyName) {
		if (host == null || host.isEmpty() || username == null || username.isEmpty()) {
			return null;
		}
		String safeKey = keyName == null ? "" : keyName;
		return "phr:" + sha256Hex(host.toLowerCase(Locale.ROOT) + "\0" + port + "\0" + username + "\0" + safeKey);
	}

	private static String sha256Hex(String input) {
		try {
			MessageDigest md = MessageDigest.getInstance("SHA-256");
			byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
			StringBuilder sb = new StringBuilder(digest.length * 2);
			for (byte b : digest) {
				sb.append(String.format(Locale.ROOT, "%02x", b));
			}
			return sb.toString();
		} catch (Exception e) {
			throw new IllegalStateException("SHA-256 unavailable", e);
		}
	}

	private void logWarn(String message) {
		if (_injectedBackingStore != null || _injectedKeyProvider != null) {
			return;
		}
		Log.w(TAG, message);
	}

	private String encodeBase64(byte[] data) {
		if (_injectedBackingStore != null || _injectedKeyProvider != null || Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
			return Base64.getEncoder().encodeToString(data);
		}
		return android.util.Base64.encodeToString(data, android.util.Base64.NO_WRAP);
	}

	private byte[] decodeBase64(String encoded) {
		if (_injectedBackingStore != null || _injectedKeyProvider != null || Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
			return Base64.getDecoder().decode(encoded);
		}
		return android.util.Base64.decode(encoded, android.util.Base64.NO_WRAP);
	}
}
