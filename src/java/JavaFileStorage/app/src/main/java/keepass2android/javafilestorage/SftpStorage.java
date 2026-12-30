/*
 * This file is part of Keepass2Android, Copyright 2025 Philipp Crocoll.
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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UnsupportedEncodingException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.security.KeyFactory;
import java.security.Signature;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.Vector;

import com.jcraft.jsch.Channel;
import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.ChannelSftp;
import com.jcraft.jsch.ChannelSftp.LsEntry;
import com.jcraft.jsch.Identity;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.JSchException;
import com.jcraft.jsch.Logger;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.SftpATTRS;
import com.jcraft.jsch.SocketFactory;
import com.jcraft.jsch.SftpException;
import com.jcraft.jsch.UserInfo;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.util.Log;

@SuppressWarnings("unused")  // Exposed by JavaFileStorageBindings
public class SftpStorage extends JavaFileStorageBase {
	private static volatile boolean sEd25519Configured = false;
	private static volatile String sEd25519Status = "uninitialized";

	private static void ensureAndroidEd25519Configured() {
		if (sEd25519Configured) {
			return;
		}
		synchronized (SftpStorage.class) {
			if (sEd25519Configured) {
				return;
			}
			try {
				// JSch 2.27.2 ships com.jcraft.jsch.jce.SignatureEd25519 as a Multi-Release JAR
				// class whose base version throws UnsupportedOperationException on Android D8/R8.
				// JSch looks up the Ed25519 SignatureEdDSA implementation under the config key
				// "ssh-ed25519" (used by both KeyPairEdDSA and Session CheckSignatures).
				Signature.getInstance("Ed25519");
				KeyFactory.getInstance("Ed25519");
				JSch.setConfig("ssh-ed25519", AndroidSignatureEd25519.class.getName());
				sEd25519Status = "android-jca";
			} catch (Throwable t) {
				sEd25519Status = "default(" + t.getClass().getSimpleName() + ")";
				Log.w(TAG, "Platform Ed25519 JCA unavailable; leaving default JSch ssh-ed25519: " + t.getMessage());
			}
			sEd25519Configured = true;
		}
	}

	@FunctionalInterface
	interface ValueResolver<T> {
		/**
		 * Takes a raw value and resolves it to either a String containing the String representation
		 * of that value, or null. The latter signifying that the raw value could not be "resolved".
		 *
		 * @param value
		 * @return String, or null if not resolvable
		 */
		String resolve(T value);
	}

	public static final int DEFAULT_SFTP_PORT = 22;
	public static final int UNSET_SFTP_CONNECT_TIMEOUT = -1;
	private static final String SFTP_CONNECT_TIMEOUT_OPTION_NAME = "connectTimeout";
	static final String SFTP_KEYNAME_OPTION_NAME = "key";
	static final String SFTP_KEYPASSPHRASE_OPTION_NAME = "phrase";
	public static final String SFTP_TRANSPORT_OPTION_NAME = SftpUriCodec.TRANSPORT_OPTION_NAME;
	public static final String TRANSPORT_SFTP = SftpUriCodec.TRANSPORT_SFTP;
	public static final String TRANSPORT_KPWM_SYNC_V1 = SftpUriCodec.TRANSPORT_KPWM_SYNC_V1;
	public static final String VAULT_KEY_PREFIX = "vault:";

	public static final String SSH_CFG_KEX = "kex";
	public static final String SSH_CFG_SERVER_HOST_KEY = "server_host_key";
	private static final Set<String> SSH_CFG_CSV_EXPANDABLE = Set.of(SSH_CFG_KEX, SSH_CFG_SERVER_HOST_KEY);
	private static final ValueResolver<Integer> cTimeoutResolver = c ->
			c == null || c == UNSET_SFTP_CONNECT_TIMEOUT ? null : String.valueOf(c);

	private static final ValueResolver<String> nonBlankStringResolver = s ->
			s == null || s.isBlank() ? null : s;

	private static final String TAG = "KP2AJFS";
	private static final String THREAD_TAG = TAG + "[thread]";
	private static final Object UPLOAD_LOCK = new Object();
	private static final int SERVER_ALIVE_INTERVAL_MS = 30_000;
	private static final int DEFAULT_EXEC_CHANNEL_CONNECT_TIMEOUT_MS = 15_000;
	private static final OutputStream DISCARD_STREAM = new OutputStream() {
		@Override
		public void write(int b) {
		}

		@Override
		public void write(byte[] b, int off, int len) {
		}
	};
	private JSch jsch;
	private volatile VaultSshIdentityProvider _vaultSshIdentityProvider;

	public static boolean isVaultKeyName(String keyName) {
		if (keyName == null) {
			return false;
		}
		String trimmed = keyName.trim();
		return trimmed.length() >= VAULT_KEY_PREFIX.length()
				&& trimmed.regionMatches(true, 0, VAULT_KEY_PREFIX, 0, VAULT_KEY_PREFIX.length());
	}

	@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
	public void setVaultSshIdentityProvider(VaultSshIdentityProvider provider) {
		_vaultSshIdentityProvider = provider;
	}

	public class ConnectionInfo
	{
		public String host;
		public String username;
		public String password;
		public String localPath;
		public String keyName;
		public String keyPassphrase;
		public String transport;
		public int port;
		public int connectTimeoutSec = UNSET_SFTP_CONNECT_TIMEOUT;
		public final Map<String, String> configOpts = new HashMap<>();


		public String toString() {
			return "ConnectionInfo{host=" + host + ",port=" + port + ",user=" + username +
					",pwd=<hidden>,localPath=" + localPath + ",key=" + keyName +
					",phrase=<hidden>,transport=" + transport +
					",connectTimeout=" + connectTimeoutSec +
					",cfgOpts=" + configOpts +
					"}";
		}
	}

	private static Map<String, String> buildOptionMap(ConnectionInfo ci, boolean includeSensitive) {
		OptionMapBuilder b = new OptionMapBuilder()
				.addOption(SFTP_CONNECT_TIMEOUT_OPTION_NAME, ci.connectTimeoutSec, cTimeoutResolver)
				.addOption(SFTP_KEYNAME_OPTION_NAME, ci.keyName, nonBlankStringResolver)
				.addOption(SFTP_TRANSPORT_OPTION_NAME, ci.transport, nonBlankStringResolver);
		// Assume all config options are not sensitive and use the same resolver...
		for (Map.Entry<String, String> entry : ci.configOpts.entrySet()) {
			b.addOption(entry.getKey(), entry.getValue(), nonBlankStringResolver);
		}
		if (includeSensitive) {
			b.addOption(SFTP_KEYPASSPHRASE_OPTION_NAME, ci.keyPassphrase, nonBlankStringResolver);
		}
		return b.build();
	}

	Context _appContext;
	private final SftpPublicPrivateKeyUtils _keyUtils;
	private final SftpCredentialStore _credentialStore;

	public SftpStorage(Context appContext) {
		_appContext = appContext;
		_keyUtils = new SftpPublicPrivateKeyUtils(getBaseDir());
		_credentialStore = new SftpCredentialStore(appContext);
	}

	/** Package-private constructor for pure-JVM unit tests exercising credential store behavior. */
	SftpStorage(SftpCredentialStore credentialStore) {
		_appContext = null;
		_keyUtils = null;
		_credentialStore = credentialStore;
	}

	private static final String SFTP_PROTOCOL_ID = "sftp";

	@Override
	public boolean checkForFileChangeFast(String path,
			String previousFileVersion) throws Exception {
		String currentVersion = getCurrentFileVersionFast(path);
		if (currentVersion == null)
			return false;
		return currentVersion.equals(previousFileVersion) == false;
	}

	@Override
	public String getCurrentFileVersionFast(String path) {

		return null; // no simple way to get the version "fast"
	}

	@Override
	public InputStream openFileForRead(String path) throws Exception {
		ConnectionInfo cInfo = splitStringToConnectionInfo(path);
		ChannelSftp c = init(cInfo);

		try {
			byte[] buff = new byte[8000];

			int bytesRead = 0;

			InputStream in = c.get(cInfo.localPath);
			ByteArrayOutputStream bao = new ByteArrayOutputStream();

			while ((bytesRead = in.read(buff)) != -1) {
				bao.write(buff, 0, bytesRead);
			}

			byte[] data = bao.toByteArray();

			ByteArrayInputStream bin = new ByteArrayInputStream(data);
			c.getSession().disconnect();

			return bin;

		} catch (Exception e) {
			tryDisconnect(c);
			throw convertException(e);
		}
	}

	private void tryDisconnect(ChannelSftp c) {
		try {
			c.getSession().disconnect();
		} catch (JSchException je) {

		}
	}

	@Override
	public void uploadFile(String path, byte[] data, boolean writeTransactional)
			throws Exception {
		// Writing directly to the file could leave an incomplete one, so do not offer it, whatever the settings say
		replaceFile(path, data, null);
	}

	/**
	 * Replaces the file in one step, if the file on the server is still the expected one.
	 *
	 * @param expectedSha256 hex SHA-256 of the file on the server, empty if there must not be a file,
	 *                       or null to replace whatever is there
	 * @return false if another device changed the file. It is not replaced then.
	 */
	@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
	public boolean replaceFile(String path, byte[] data, String expectedSha256) throws Exception {
		ConnectionInfo cInfo = splitStringToConnectionInfo(path);
		ChannelSftp c = init(cInfo);
		try {
			// One at a time, because all uploads of this device use the same temporary name
			synchronized (UPLOAD_LOCK) {
				return SftpReplace.replace(c, cInfo.localPath, data, getUploadId(), expectedSha256);
			}
		} finally {
			tryDisconnect(c);
		}
	}

	private String getUploadId() {
		SharedPreferences prefs = _appContext.getSharedPreferences("sftp_storage", Context.MODE_PRIVATE);
		String id = prefs.getString("upload_id", null);
		if (id == null) {
			id = UUID.randomUUID().toString().substring(0, 13);
			prefs.edit().putString("upload_id", id).commit();
		}
		return id;
	}

	@Override
	public String createFolder(String parentPath, String newDirName)
			throws Exception {
		ConnectionInfo cInfo = splitStringToConnectionInfo(parentPath);
		try {
			ChannelSftp c = init(cInfo);
			String newPath = concatPaths(cInfo.localPath, newDirName);
			c.mkdir(newPath);
			tryDisconnect(c);

			return buildUriOnly(cInfo.host, cInfo.port, newPath,
					cInfo.username, cInfo.connectTimeoutSec,
					cInfo.keyName,
					cInfo.configOpts.get(SSH_CFG_KEX),
					cInfo.configOpts.get(SSH_CFG_SERVER_HOST_KEY),
					cInfo.transport);
		} catch (Exception e) {
			throw convertException(e);
		}

	}

	private String extractSessionPath(String newPath) throws UnsupportedEncodingException {
		return SftpUriCodec.parse(newPath).localPath;
	}

	private String concatPaths(String parentPath, String newDirName) {
		StringBuilder fp = new StringBuilder(parentPath);
		if (!parentPath.endsWith("/"))
			fp.append("/");
		return fp.append(newDirName).toString();
	}

	@Override
	public String createFilePath(final String parentUri, String newFileName)
			throws Exception {
		ConnectionInfo cInfo = parseConnectionInfo(parentUri, false);
		if (TRANSPORT_KPWM_SYNC_V1.equals(cInfo.transport)) {
			if (!"/".equals(cInfo.localPath) || newFileName == null || newFileName.indexOf('/') >= 0) {
				throw new IllegalArgumentException("KeePassWM Sync Server only supports flat vault filenames at root.");
			}
		}
		String newPath = concatPaths(cInfo.localPath, newFileName);
		return buildUriOnly(cInfo.host, cInfo.port, newPath,
				cInfo.username, cInfo.connectTimeoutSec,
				cInfo.keyName,
				cInfo.configOpts.get(SSH_CFG_KEX),
				cInfo.configOpts.get(SSH_CFG_SERVER_HOST_KEY),
				cInfo.transport);
	}

	@Override
	public List<FileEntry> listFiles(String parentPath) throws Exception {
		ConnectionInfo cInfo = splitStringToConnectionInfo(parentPath);
		ChannelSftp c = init(cInfo);

		return listFiles(parentPath, c);
	}

	private void setFromAttrs(FileEntry fileEntry, SftpATTRS attrs) {
		fileEntry.isDirectory = attrs.isDir();
		fileEntry.canRead = true; // currently not inferred from the
									// permissions.
		fileEntry.canWrite = true; // currently not inferred from the
									// permissions.
		fileEntry.lastModifiedTime = ((long) attrs.getMTime()) * 1000;
		if (fileEntry.isDirectory)
			fileEntry.sizeInBytes = 0;
		else
			fileEntry.sizeInBytes = attrs.getSize();
	}

	private Exception convertException(Exception e) {

		if (SftpException.class.isAssignableFrom(e.getClass()) )
		{
			SftpException sftpEx = (SftpException)e;
			if (sftpEx.id == ChannelSftp.SSH_FX_NO_SUCH_FILE)
				return new FileNotFoundException(sftpEx.getMessage());
		}

		return e;

	}

	@Override
	public FileEntry getFileEntry(String filename) throws Exception {
		ConnectionInfo cInfo = splitStringToConnectionInfo(filename);
		ChannelSftp c = init(cInfo);
		try {
			FileEntry fileEntry = new FileEntry();
			SftpATTRS attr = c.stat(cInfo.localPath);
			setFromAttrs(fileEntry, attr);

			// Full URI
			fileEntry.path = filename;

			fileEntry.displayName = getFilename(cInfo.localPath);

			tryDisconnect(c);

			return fileEntry;
		} catch (Exception e) {
			logDebug("Exception in getFileEntry! " + e);
			tryDisconnect(c);
			throw convertException(e);
		}
	}

	@Override
	public void delete(String path) throws Exception {
		ConnectionInfo cInfo = splitStringToConnectionInfo(path);
		ChannelSftp c = init(cInfo);

		delete(path, c);
	}

	private void delete(String path, ChannelSftp c) throws Exception {
		String sessionLocalPath = extractSessionPath(path);
		try {
			if (c.stat(sessionLocalPath).isDir())
			{
				List<FileEntry> contents = listFiles(path, c);
				for (FileEntry fe: contents)
				{
					delete(fe.path, c);
				}
				c.rmdir(sessionLocalPath);
			}
			else
			{
				c.rm(sessionLocalPath);
			}
		} catch (Exception e) {
			tryDisconnect(c);
			throw convertException(e);
		}

	}

	private List<FileEntry> listFiles(String path, ChannelSftp c) throws Exception {

		try {
			List<FileEntry> res = new ArrayList<FileEntry>();
			@SuppressWarnings("rawtypes")
			java.util.Vector vv = c.ls(extractSessionPath(path));
			if (vv != null) {
				for (int ii = 0; ii < vv.size(); ii++) {

					Object obj = vv.elementAt(ii);
					if (obj instanceof com.jcraft.jsch.ChannelSftp.LsEntry) {
						LsEntry lsEntry = (com.jcraft.jsch.ChannelSftp.LsEntry) obj;
						String filename = lsEntry.getFilename();

						if (filename == null || filename.isEmpty() || ".".equals(filename) || "..".equals(filename))
							continue;
						if (filename.indexOf('/') >= 0) {
							Log.w(TAG, "Skipping SFTP entry with path separator in filename");
							continue;
						}

						String childPath;
						try {
							childPath = createFilePath(path, filename);
						} catch (IllegalArgumentException e) {
							Log.w(TAG, "Skipping SFTP entry with invalid filename: " + e.getMessage());
							continue;
						}

						FileEntry fileEntry = new FileEntry();
						fileEntry.displayName = filename;
						fileEntry.path = childPath;
						SftpATTRS attrs = lsEntry.getAttrs();
						setFromAttrs(fileEntry, attrs);
						res.add(fileEntry);
					}

				}
			}
			return res;
		} catch (Exception e) {
			tryDisconnect(c);
			throw convertException(e);
		}
	}

	@Override
	public void startSelectFile(
			JavaFileStorage.FileStorageSetupInitiatorActivity activity,
			boolean isForSave, int requestCode) {
		activity.performManualFileSelect(isForSave, requestCode, getProtocolId());
	}

	@Override
	protected String decode(String encodedString)
			throws UnsupportedEncodingException {
		return java.net.URLDecoder.decode(encodedString, UTF_8);
	}

	@Override
	protected String encode(final String unencoded)
			throws UnsupportedEncodingException {
		return java.net.URLEncoder.encode(unencoded, UTF_8);
	}


	ChannelSftp init(ConnectionInfo cInfo) throws JSchException, UnsupportedEncodingException {
		if (TRANSPORT_KPWM_SYNC_V1.equals(cInfo.transport)) {
			throw new JSchException("SFTP channel is disabled when transport=kpwm-sync-v1.");
		}

		Log.d(TAG, "init SFTP");
		Session session = openSshSession(cInfo, true);
		Channel channel = null;
		try {
			channel = session.openChannel("sftp");
			channel.connect();
			return (ChannelSftp) channel;
		} catch (JSchException e) {
			if (channel != null) {
				try {
					channel.disconnect();
				} catch (Throwable ignored) {
				}
			}
			try {
				session.disconnect();
			} catch (Throwable ignored) {
			}
			throw e;
		}
	}

	/**
	 * Opens an authenticated SSH {@link ChannelExec} running {@code kpwm-sync-v1} with PTY
	 * disabled and stderr discarded. Shares 100% of {@link #openSshSession} (Ed25519 JCA,
	 * known_hosts, ephemeral vault keys wiped immediately after connect, and IPv6->IPv4
	 * fallback). Never falls back to SFTP.
	 */
	@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
	public SshExecSession openSyncExecSession(String path, boolean allowInteractivePrompt) throws Exception {
		return openSyncExecSession(path, allowInteractivePrompt, null);
	}

	@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
	public SshExecSession openSyncExecSession(String path, boolean allowInteractivePrompt, SshExecCancelToken cancelToken) throws Exception {
		ConnectionInfo cInfo = splitStringToConnectionInfo(path);
		if (!TRANSPORT_KPWM_SYNC_V1.equals(cInfo.transport)) {
			throw new IllegalArgumentException("Sync exec session requires transport=kpwm-sync-v1.");
		}
		SshExecCancelToken effectiveCancel = cancelToken != null ? cancelToken : new SshExecCancelToken();
		if (effectiveCancel.isCanceled()) {
			throw new IOException("SSH connection canceled.");
		}

		Session session = openSshSession(cInfo, allowInteractivePrompt, true, effectiveCancel);
		ChannelExec channel = null;
		java.util.concurrent.atomic.AtomicReference<Socket> connectedSocketRef = new java.util.concurrent.atomic.AtomicReference<>();
		try {
			channel = (ChannelExec) session.openChannel("exec");
			effectiveCancel.registerChannel(channel);
			channel.setCommand(TRANSPORT_KPWM_SYNC_V1);
			channel.setPty(false);
			channel.setErrStream(DISCARD_STREAM);
			InputStream in = channel.getInputStream();
			OutputStream out = channel.getOutputStream();

			int timeoutMs = resolveConnectTimeoutMs(cInfo.connectTimeoutSec, true);
			channel.connect(timeoutMs);
			if (!effectiveCancel.tryFinishConnect(connectedSocketRef)) {
				throw new IOException("SSH connection canceled.");
			}
			return new SshExecSession(session, channel, connectedSocketRef.get(), in, out);
		} catch (Exception e) {
			effectiveCancel.tryFinishConnect(connectedSocketRef);
			Socket sock = connectedSocketRef.get();
			if (sock != null) {
				try {
					sock.close();
				} catch (Throwable ignored) {
				}
			}
			if (channel != null) {
				try {
					channel.disconnect();
				} catch (Throwable ignored) {
				}
			}
			try {
				session.disconnect();
			} catch (Throwable ignored) {
			}
			throw e;
		}
	}

	private Session openSshSession(ConnectionInfo cInfo, boolean allowInteractivePrompt)
			throws JSchException, UnsupportedEncodingException {
		try {
			return openSshSession(cInfo, allowInteractivePrompt, false, null);
		} catch (IOException e) {
			throw new JSchException(e.getMessage(), e);
		}
	}

	private Session openSshSession(
			ConnectionInfo cInfo,
			boolean allowInteractivePrompt,
			boolean requireBoundedTimeout,
			SshExecCancelToken cancelToken)
			throws JSchException, IOException {
		ensureAndroidEd25519Configured();

		if (cancelToken != null && cancelToken.isCanceled()) {
			throw new IOException("SSH connection canceled.");
		}

		String base_dir = getBaseDir();

		if (isVaultKeyName(cInfo.keyName)) {
			JSch localJsch = new JSch();
			localJsch.setKnownHosts(base_dir + "/known_hosts");

			VaultSshIdentityProvider provider = _vaultSshIdentityProvider;
			String selector = cInfo.keyName.trim().substring(VAULT_KEY_PREFIX.length());
			VaultSshIdentity[] identities = provider != null
					? provider.resolveIdentities(selector, cInfo.host, cInfo.port, cInfo.username)
					: null;

			if (identities == null || identities.length == 0) {
				throw new JSchException("Vault SSH key unavailable. Unlock the database or check the selected SSH Key entry.");
			}

			int loadedCount = 0;
			JSchException lastLoadError = null;
			try {
				for (VaultSshIdentity id : identities) {
					if (id == null) {
						continue;
					}
					try {
						if (id.privateKey == null || id.privateKey.length == 0) {
							continue;
						}
						String identityName = (id.name != null && !id.name.isEmpty()) ? id.name : "vault-ssh-key";
						try {
							localJsch.addIdentity(identityName, id.privateKey, id.publicKey, id.passphrase);
							loadedCount++;
						} catch (JSchException je) {
							lastLoadError = je;
						}
					} finally {
						id.wipe();
					}
				}

				if (loadedCount == 0) {
					if (lastLoadError != null) {
						throw new JSchException("Failed to load vault SSH key (" + lastLoadError.getMessage() + ")", lastLoadError);
					}
					throw new JSchException("No valid SSH private key could be loaded from the vault.");
				}

				int decryptedCount = 0;
				List<String> identityDetails = new ArrayList<>();
				Vector<Identity> repoIdentities = localJsch.getIdentityRepository().getIdentities();
				if (repoIdentities != null) {
					for (Identity repoId : repoIdentities) {
						if (repoId == null) {
							continue;
						}
						boolean encrypted = repoId.isEncrypted();
						if (!encrypted) {
							decryptedCount++;
						}
						String alg = repoId.getAlgName();
						identityDetails.add(repoId.getName() + "[" + (alg != null ? alg : "unknown") + ",enc=" + encrypted + "]");
					}
				}

				if (decryptedCount == 0 && !identityDetails.isEmpty()) {
					throw new JSchException("Vault SSH key is encrypted and could not be decrypted with the entry's Passphrase ("
							+ String.join(", ", identityDetails) + ").");
				}

				Log.e(THREAD_TAG, "getting session...");
				Session session = localJsch.getSession(cInfo.username, cInfo.host, cInfo.port);
				if (cancelToken != null) {
					cancelToken.registerSession(session);
				}
				sessionConfigure(session, cInfo, allowInteractivePrompt, cancelToken);
				try {
					sessionConnect(session, cInfo, requireBoundedTimeout, cancelToken);
				} catch (JSchException connectEx) {
					String detail = " (vault:" + selector + ", tried " + loadedCount + "/" + identities.length
							+ ": " + String.join(", ", identityDetails)
							+ ", ed25519=" + sEd25519Status
							+ (lastLoadError != null ? "; loadErr=" + lastLoadError.getMessage() : "") + ")";
					throw new JSchException(connectEx.getMessage() + detail, connectEx);
				} finally {
					session.setUserInfo(null);
				}

				return session;
			} finally {
				for (VaultSshIdentity id : identities) {
					if (id != null) {
						id.wipe();
					}
				}
				try {
					localJsch.removeAllIdentity();
				} catch (JSchException ignored) {
				}
			}
		}

		JSch localJsch = new JSch();
		jsch = localJsch;
		localJsch.setKnownHosts(base_dir + "/known_hosts");

		String key_filepath = _keyUtils.resolveKeyFilePath(localJsch, cInfo.keyName);

		if (key_filepath != null) {
			try {
				localJsch.addIdentity(key_filepath);
			} catch (java.lang.Exception e) {

			}
		}

		try {
			Log.e(THREAD_TAG, "getting session...");
			Session session = localJsch.getSession(cInfo.username, cInfo.host, cInfo.port);
			if (cancelToken != null) {
				cancelToken.registerSession(session);
			}

			sessionConfigure(session, cInfo, allowInteractivePrompt, cancelToken);
			try {
				sessionConnect(session, cInfo, requireBoundedTimeout, cancelToken);
			} finally {
				session.setUserInfo(null);
			}
			return session;
		} finally {
			try {
				localJsch.removeAllIdentity();
			} catch (JSchException ignored) {
			}
		}
	}

	/**
	 * Socket factory which tries all addresses a host name resolves to (e.g. AAAA and A records)
	 * one after the other. JSch's default only uses the first address, so a broken IPv6 route
	 * made the connection fail although the IPv4 address would work.
	 */
	static class FallbackSocketFactory implements SocketFactory {
		// per-address timeout used for all but the last address if the user did not set a timeout,
		// so that a dead address does not block the fallback to the next one for minutes
		private static final int DEFAULT_ADDRESS_TIMEOUT_MS = 10000;
		private static final java.util.concurrent.ConcurrentHashMap<String, InetAddress> LAST_WORKING_ADDRESS =
				new java.util.concurrent.ConcurrentHashMap<>();
		private final int connectTimeoutMs;
		private final SshExecCancelToken cancelToken;

		FallbackSocketFactory(int connectTimeoutMs) {
			this(connectTimeoutMs, null);
		}

		FallbackSocketFactory(int connectTimeoutMs, SshExecCancelToken cancelToken) {
			this.connectTimeoutMs = connectTimeoutMs;
			this.cancelToken = cancelToken;
		}

		@Override
		public Socket createSocket(String host, int port) throws IOException {
			if (cancelToken != null && cancelToken.isCanceled()) {
				throw new IOException("SSH connection canceled.");
			}
			InetAddress[] addresses = InetAddress.getAllByName(host);
			// try the address which worked last time first: one SFTP operation opens several
			// connections and a dead address should only cost its timeout once
			InetAddress preferred = LAST_WORKING_ADDRESS.get(host + ":" + port);
			if (preferred != null) {
				for (int i = 1; i < addresses.length; i++) {
					if (addresses[i].equals(preferred)) {
						addresses[i] = addresses[0];
						addresses[0] = preferred;
						break;
					}
				}
			}
			IOException firstError = null;
			for (int i = 0; i < addresses.length; i++) {
				if (cancelToken != null && cancelToken.isCanceled()) {
					throw new IOException("SSH connection canceled.");
				}
				boolean isLast = i == addresses.length - 1;
				int timeout = connectTimeoutMs;
				if (timeout <= 0 && !isLast) {
					timeout = DEFAULT_ADDRESS_TIMEOUT_MS;
				}
				Socket socket = new Socket();
				try {
					if (cancelToken != null) {
						cancelToken.registerSocket(socket);
					}
					socket.connect(new InetSocketAddress(addresses[i], port), Math.max(timeout, 0));
					socket.setTcpNoDelay(true);
					if (cancelToken != null && cancelToken.isCanceled()) {
						cancelToken.unregisterSocket(socket);
						try {
							socket.close();
						} catch (IOException ignored) {
						}
						throw new IOException("SSH connection canceled.");
					}
					LAST_WORKING_ADDRESS.put(host + ":" + port, addresses[i]);
					return socket;
				} catch (IOException e) {
					Log.d(TAG, "connect to " + addresses[i] + " failed: " + e);
					if (cancelToken != null) {
						cancelToken.unregisterSocket(socket);
					}
					try {
						socket.close();
					} catch (IOException ignored) {
					}
					if (cancelToken != null && cancelToken.isCanceled()) {
						throw e;
					}
					if (firstError == null) {
						firstError = e;
					} else {
						firstError.addSuppressed(e);
					}
				}
			}
			throw firstError != null ? firstError : new UnknownHostException(host);
		}

		@Override
		public InputStream getInputStream(Socket socket) throws IOException {
			return socket.getInputStream();
		}

		@Override
		public OutputStream getOutputStream(Socket socket) throws IOException {
			return socket.getOutputStream();
		}
	}

	static int resolveConnectTimeoutMs(int connectTimeoutSec, boolean requireBoundedDefault) {
		if (connectTimeoutSec > 0) {
			return Math.min(connectTimeoutSec, 3600) * 1000;
		}
		return requireBoundedDefault ? DEFAULT_EXEC_CHANNEL_CONNECT_TIMEOUT_MS : 0;
	}

	private void sessionConnect(
			Session session,
			ConnectionInfo cInfo,
			boolean requireBoundedTimeout,
			SshExecCancelToken cancelToken) throws JSchException {
		int timeoutMs = resolveConnectTimeoutMs(cInfo.connectTimeoutSec, requireBoundedTimeout);
		session.setSocketFactory(new FallbackSocketFactory(timeoutMs, cancelToken));
		if (timeoutMs > 0) {
			session.connect(timeoutMs);
		} else {
			session.connect();
		}
		// End a session whose server stopped answering, so that it does not block the next uploads
		session.setServerAliveInterval(SERVER_ALIVE_INTERVAL_MS);
	}

	private static final class NonInteractiveUserInfo implements UserInfo {
		private final String _password;
		private final String _passphrase;

		NonInteractiveUserInfo(String password, String passphrase) {
			_password = password;
			_passphrase = passphrase;
		}

		@Override
		public String getPassphrase() {
			return _passphrase;
		}

		@Override
		public String getPassword() {
			return _password;
		}

		@Override
		public boolean promptPassword(String message) {
			return _password != null;
		}

		@Override
		public boolean promptPassphrase(String message) {
			return _passphrase != null;
		}

		@Override
		public boolean promptYesNo(String message) {
			return false;
		}

		@Override
		public void showMessage(String message) {
		}
	}

	private static final class PromptTrackingUserInfo implements UserInfo {
		private final UserInfo _delegate;
		private final SshExecCancelToken _cancelToken;

		PromptTrackingUserInfo(UserInfo delegate, SshExecCancelToken cancelToken) {
			_delegate = delegate;
			_cancelToken = cancelToken;
		}

		@Override
		public String getPassphrase() {
			return _delegate.getPassphrase();
		}

		@Override
		public String getPassword() {
			return _delegate.getPassword();
		}

		@Override
		public boolean promptPassword(String message) {
			return _delegate.promptPassword(message);
		}

		@Override
		public boolean promptPassphrase(String message) {
			return _delegate.promptPassphrase(message);
		}

		@Override
		public boolean promptYesNo(String message) {
			_cancelToken.setPromptActive(true);
			try {
				return _delegate.promptYesNo(message);
			} finally {
				_cancelToken.setPromptActive(false);
			}
		}

		@Override
		public void showMessage(String message) {
			_cancelToken.setPromptActive(true);
			try {
				_delegate.showMessage(message);
			} finally {
				_cancelToken.setPromptActive(false);
			}
		}
	}

	private void sessionConfigure(
			Session session,
			ConnectionInfo cInfo,
			boolean allowInteractivePrompt,
			SshExecCancelToken cancelToken) {
		if (allowInteractivePrompt) {
			Log.e(TAG, "creating SftpUserInfo");
			UserInfo ui = new SftpUserInfo(cInfo.password, cInfo.keyPassphrase, _appContext);
			if (cancelToken != null) {
				ui = new PromptTrackingUserInfo(ui, cancelToken);
			}
			session.setUserInfo(ui);
		} else {
			session.setConfig("StrictHostKeyChecking", "yes");
			session.setUserInfo(new NonInteractiveUserInfo(cInfo.password, cInfo.keyPassphrase));
		}

		if (isVaultKeyName(cInfo.keyName) && (cInfo.password == null || cInfo.password.isEmpty())) {
			session.setConfig("PreferredAuthentications", "publickey");
		} else {
			session.setConfig("PreferredAuthentications", "publickey,password");
		}

		for (Map.Entry<String, String> e : cInfo.configOpts.entrySet()) {
			String cfgKey = e.getKey();
			String before = session.getConfig(cfgKey);
			String after = e.getValue();

			if (SSH_CFG_CSV_EXPANDABLE.contains(cfgKey)) {
				SshConfigCsvValueResolver resolver = new SshConfigCsvValueResolver(cfgKey, after);
				after = resolver.resolve(before);
			}
			session.setConfig(cfgKey, after);
		}
	}

	private String getBaseDir() {
		return _appContext.getFilesDir().getAbsolutePath();
	}

	public boolean deleteCustomKey(String keyName) throws FileNotFoundException {
		return _keyUtils.deleteCustomKey(keyName);
	}

	public String[] getCustomKeyNames() {
		return _keyUtils.getCustomKeyNames();
	}

	@SuppressWarnings("unused")  // Exposed by JavaFileStorageBindings
	public String createKeyPair() throws Exception {
		return _keyUtils.createKeyPair(jsch != null ? jsch : new JSch());
	}

	@SuppressWarnings("unused")  // Exposed by JavaFileStorageBindings
	public void savePrivateKeyContent(String keyName, String keyContent) throws IOException, Exception {
		_keyUtils.savePrivateKeyContent(keyName, keyContent);
	}

	@SuppressWarnings("unused")  // Exposed by JavaFileStorageBindings
	public void setJschLogging(boolean enabled, String logFilename) {
		Logger impl = null;
		if (enabled) {
			if (logFilename != null) {
				impl = Kp2aJSchLogger.createFileLogger(logFilename);
			} else {
				impl = Kp2aJSchLogger.createAndroidLogger();
			}
		}
		JSch.setLogger(impl);
	}

	/**
	 * Exposed for testing purposes only.
	 * @param keyName
	 * @return
	 */
	public String sanitizeCustomKeyName(String keyName) {
		return _keyUtils.getSanitizedCustomKeyName(keyName);
	}

	/**
	 * Exposed for testing purposes only.
	 * @param keyContent
	 * @return
	 * @throws Exception
	 */
	public String getValidatedCustomKeyContent(String keyContent) throws Exception {
		return _keyUtils.getValidatedCustomKeyContent(keyContent);
	}

	/**
	 * Exposed for testing purposes only.
	 * @param currentValues
	 * @param spec
	 * @return
	 * @throws Exception
	 */
	public String resolveCsvValues(String currentValues, String spec) {
		return new SshConfigCsvValueResolver("test", spec)
				.resolve(currentValues);
	}

	public ConnectionInfo splitStringToConnectionInfo(String filename)
			throws UnsupportedEncodingException {
		return parseConnectionInfo(filename, true);
	}

	private ConnectionInfo parseConnectionInfo(String filename, boolean loadStoredSecrets)
			throws UnsupportedEncodingException {

		SftpUriCodec.ParsedUri parsed = SftpUriCodec.parse(filename);
		ConnectionInfo ci = new ConnectionInfo();
		ci.username = parsed.username;
		ci.password = parsed.password;
		ci.host = parsed.host;
		ci.port = parsed.port;
		ci.localPath = parsed.localPath;

		Map<String, String> options = parsed.options;

		if (options.containsKey(SFTP_CONNECT_TIMEOUT_OPTION_NAME)) {
			String optVal = options.get(SFTP_CONNECT_TIMEOUT_OPTION_NAME);
			try {
				ci.connectTimeoutSec = Integer.parseInt(optVal);
			} catch (NumberFormatException nan) {
				logDebug(SFTP_CONNECT_TIMEOUT_OPTION_NAME + " option not a number: " + optVal);
			}
		}
		if (options.containsKey(SFTP_KEYNAME_OPTION_NAME)) {
			ci.keyName = options.get(SFTP_KEYNAME_OPTION_NAME);
		}
		if (options.containsKey(SFTP_KEYPASSPHRASE_OPTION_NAME)) {
			ci.keyPassphrase = options.get(SFTP_KEYPASSPHRASE_OPTION_NAME);
		}
		if (options.containsKey(SFTP_TRANSPORT_OPTION_NAME)) {
			ci.transport = options.get(SFTP_TRANSPORT_OPTION_NAME);
		}

		// Migrate any legacy inline password/passphrase into Keystore-backed storage,
		// or resolve stored credentials when the URI is already credential-free.
		// Never load a stored password for key-based (custom or vault:) connections.
		if (loadStoredSecrets && _credentialStore != null) {
			boolean hasKeyAuth = ci.keyName != null && !ci.keyName.isBlank();
			boolean isVaultKey = isVaultKeyName(ci.keyName);

			if (!hasKeyAuth) {
				if (ci.password != null && !ci.password.isEmpty()) {
					_credentialStore.savePassword(ci.host, ci.port, ci.username, ci.password);
				} else {
					String storedPassword = _credentialStore.loadPassword(ci.host, ci.port, ci.username);
					if (storedPassword != null) {
						ci.password = storedPassword;
					}
				}
			}

			if (hasKeyAuth && !isVaultKey) {
				if (ci.keyPassphrase != null && !ci.keyPassphrase.isEmpty()) {
					_credentialStore.savePassphrase(ci.host, ci.port, ci.username, ci.keyName, ci.keyPassphrase);
				} else {
					String storedPassphrase = _credentialStore.loadPassphrase(ci.host, ci.port, ci.username, ci.keyName);
					if (storedPassphrase != null) {
						ci.keyPassphrase = storedPassphrase;
					}
				}
			}
		}

		for (String cfgKey : SSH_CFG_CSV_EXPANDABLE) {
			if (options.containsKey(cfgKey)) {
				ci.configOpts.put(cfgKey, options.get(cfgKey));
			}
		}

		return ci;
	}

	@Override
	public void prepareFileUsage(JavaFileStorage.FileStorageSetupInitiatorActivity activity, String path, int requestCode, boolean alwaysReturnSuccess) {
		Intent intent = new Intent();
		intent.putExtra(EXTRA_PATH, path);
		activity.onImmediateResult(requestCode, RESULT_FILEUSAGE_PREPARED, intent);
	}

	@Override
	public String getProtocolId() {
		return SFTP_PROTOCOL_ID;
	}

	@Override
	public void onResume(JavaFileStorage.FileStorageSetupActivity setupAct) {

	}

	@Override
	public boolean requiresSetup(String path) {
		return false;
	}

	@Override
	public void onCreate(FileStorageSetupActivity activity,
			Bundle savedInstanceState) {

	}

	@Override
	public String getDisplayName(String path) {
		try
		{
			ConnectionInfo ci = parseConnectionInfo(path, false);
			StringBuilder dName = new StringBuilder(getProtocolPrefix())
					.append(ci.username)
					.append("@")
					.append(ci.host)
					.append(ci.localPath);
			appendOptions(dName, buildOptionMap(ci, false));
			return dName.toString();
		}
		catch (Exception e)
		{
			return getProtocolPrefix();
		}
	}

	@Override
	public String getFilename(String path) throws Exception {
		if (path == null)
			return "";
		if (path.regionMatches(true, 0, getProtocolPrefix(), 0, getProtocolPrefix().length())) {
			path = SftpUriCodec.parse(path).localPath;
		}
		if (path.endsWith("/"))
			path = path.substring(0, path.length()-1);
		int lastIndex = path.lastIndexOf("/");
		if (lastIndex >= 0)
			return path.substring(lastIndex + 1);
		else
			return path;
	}

	@Override
	public void onStart(FileStorageSetupActivity activity) {

	}

	@Override
	public void onActivityResult(FileStorageSetupActivity activity,
			int requestCode, int resultCode, Intent data) {


	}

	private String buildUriOnly(String host, int port, String localPath,
								String username, int connectTimeoutSec,
								String keyName, String kexAlgorithms,
								String shkAlgorithms, String transport)
			throws UnsupportedEncodingException {
		Map<String, String> options = new OptionMapBuilder()
				.addOption(SFTP_CONNECT_TIMEOUT_OPTION_NAME, connectTimeoutSec, cTimeoutResolver)
				.addOption(SFTP_KEYNAME_OPTION_NAME, keyName, nonBlankStringResolver)
				.addOption(SSH_CFG_KEX, kexAlgorithms, nonBlankStringResolver)
				.addOption(SSH_CFG_SERVER_HOST_KEY, shkAlgorithms, nonBlankStringResolver)
				.addOption(SFTP_TRANSPORT_OPTION_NAME, transport, nonBlankStringResolver)
				.build();

		return SftpUriCodec.buildFullPath(host, port, localPath, username, null, options);
	}

	public String buildFullPath(String host, int port, String localPath,
										String username, String password,
										int connectTimeoutSec,
										String keyName, String keyPassphrase,
										String kexAlgorithms, String shkAlgorithms)
			throws IOException {
		return buildFullPath(host, port, localPath, username, password, connectTimeoutSec,
				keyName, keyPassphrase, kexAlgorithms, shkAlgorithms, null);
	}

	@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
	public String buildFullPath(String host, int port, String localPath,
										String username, String password,
										int connectTimeoutSec,
										String keyName, String keyPassphrase,
										String kexAlgorithms, String shkAlgorithms,
										String transport)
			throws IOException {

		String fullPath = buildUriOnly(host, port, localPath, username,
				connectTimeoutSec, keyName, kexAlgorithms, shkAlgorithms, transport);

		if (_credentialStore != null) {
			boolean hasKeyAuth = keyName != null && !keyName.isBlank();
			boolean isVaultKey = isVaultKeyName(keyName);

			// Persist any new secrets first so a Keystore/commit failure never deletes prior credentials.
			if (!hasKeyAuth && password != null && !password.isEmpty()) {
				if (!_credentialStore.savePassword(host, port, username, password)) {
					throw new SftpCredentialStoreException(
							"Failed to store SFTP password securely. Please try again.");
				}
			}
			if (hasKeyAuth && !isVaultKey && keyPassphrase != null && !keyPassphrase.isEmpty()) {
				if (!_credentialStore.savePassphrase(host, port, username, keyName, keyPassphrase)) {
					throw new SftpCredentialStoreException(
							"Failed to store SFTP key passphrase securely. Please try again.");
				}
			}

			// Clear any password/passphrase slot that was intentionally removed or switched to key auth.
			if (hasKeyAuth || password == null || password.isEmpty()) {
				if (!_credentialStore.deletePassword(host, port, username)) {
					throw new SftpCredentialStoreException(
							"Failed to clear stored SFTP password. Please try again.");
				}
			}
			if (hasKeyAuth && !isVaultKey && (keyPassphrase == null || keyPassphrase.isEmpty())) {
				if (!_credentialStore.deletePassphrase(host, port, username, keyName)) {
					throw new SftpCredentialStoreException(
							"Failed to clear stored SFTP key passphrase. Please try again.");
				}
			}
		}

		return fullPath;
	}

	@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
	public static String migrateLegacyUri(String legacyUri) throws UnsupportedEncodingException {
		return SftpUriCodec.migrateLegacyUri(legacyUri);
	}

	@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
	public String externalizeSecretsFromUri(String uri) throws IOException {
		return _credentialStore != null ? _credentialStore.externalizeSecretsFromUri(uri) : uri;
	}

	@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
	public String migrateLegacyUriAndExternalizeSecrets(String legacyUri) throws IOException {
		String normalized = SftpUriCodec.migrateLegacyUri(legacyUri);
		return externalizeSecretsFromUri(normalized);
	}

	@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
	public void pruneUnusedCredentialsForUri(String removedUri, String[] remainingUris) {
		if (_credentialStore != null) {
			_credentialStore.pruneUnusedCredentialsForUri(removedUri, remainingUris);
		}
	}

	@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
	public void clearAllStoredCredentials() {
		if (_credentialStore != null) {
			_credentialStore.clearAll();
		}
	}

	private void appendOptions(StringBuilder uri, Map<String, String> opts)
			throws UnsupportedEncodingException {
		SftpUriCodec.appendOptions(uri, opts);
	}


	@Override
	public void prepareFileUsage(Context appContext, String path) {
		//nothing to do

	}

	private static class OptionMapBuilder {
		private final Map<String, String> options = new HashMap<>();

		/**
		 * Attempts to add a raw value <code>oVal</code> to the underlying option map with key <code>oName</code>
		 * iff the <code>resolver</code> produces a non-null output when invoked using the raw value.
		 *
		 * @param oName the name/key associated with the value, if added
		 * @param oVal the raw value attempting to be added
		 * @param resolver the resolver that determines if the value will be added
		 *
		 * @return OptionMapBuilder (updated)
		 * @param <T> the raw value type
		 */
		<T> OptionMapBuilder addOption(final String oName, T oVal, ValueResolver<T> resolver) {
			String resolved = resolver.resolve(oVal);
			if (resolved != null) {
				options.put(oName, resolved);
			}
			return this;
		}

		Map<String, String> build() {
			return new HashMap<>(options);
		}
	}
}
