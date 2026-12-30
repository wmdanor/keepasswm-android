/*
 * This file is part of KeePassWM Android, Copyright 2026 KeePassWM Contributors.
 *
 *   KeePassWM Android is free software: you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation, either version 3 of the License, or
 *   (at your option) any later version.
 *
 *   KeePassWM Android is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with KeePassWM Android.  If not, see <http://www.gnu.org/licenses/>.
 */

package keepass2android.javafilestorage;

import java.io.IOException;
import java.net.Socket;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.Session;

/**
 * Thread-safe cancellation signal for an in-flight {@link SftpStorage#openSyncExecSession}
 * TCP connect and SSH handshake. Calling {@link #cancel()} immediately closes the active
 * socket and disconnects any active JSch session/channel so vault lock, activity pause, or
 * operation timeouts abort stalled handshakes promptly.
 */
@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
public final class SshExecCancelToken {
	private final AtomicBoolean _canceled = new AtomicBoolean(false);
	private final AtomicBoolean _promptActive = new AtomicBoolean(false);
	private final Object _lock = new Object();
	private Socket _socket;
	private Session _session;
	private ChannelExec _channel;

	public boolean isCanceled() {
		return _canceled.get();
	}

	public boolean isPromptActive() {
		return _promptActive.get();
	}

	void setPromptActive(boolean active) {
		_promptActive.set(active);
	}

	void registerSocket(Socket socket) throws IOException {
		boolean shouldClose = false;
		synchronized (_lock) {
			if (_canceled.get()) {
				shouldClose = true;
			} else {
				_socket = socket;
			}
		}
		if (shouldClose) {
			closeQuietly(socket);
			throw new IOException("SSH connection canceled.");
		}
	}

	void unregisterSocket(Socket socket) {
		synchronized (_lock) {
			if (_socket == socket) {
				_socket = null;
			}
		}
	}

	void registerSession(Session session) throws IOException {
		boolean shouldDisconnect = false;
		synchronized (_lock) {
			if (_canceled.get()) {
				shouldDisconnect = true;
			} else {
				_session = session;
			}
		}
		if (shouldDisconnect) {
			disconnectQuietly(session);
			throw new IOException("SSH connection canceled.");
		}
	}

	void registerChannel(ChannelExec channel) throws IOException {
		boolean shouldDisconnect = false;
		synchronized (_lock) {
			if (_canceled.get()) {
				shouldDisconnect = true;
			} else {
				_channel = channel;
			}
		}
		if (shouldDisconnect) {
			disconnectQuietly(channel);
			throw new IOException("SSH connection canceled.");
		}
	}

	/**
	 * Atomically detaches in-flight connect handles once {@code channel.connect()} succeeds.
	 * Returns {@code false} if {@link #cancel()} already ran before handoff completed.
	 */
	boolean tryFinishConnect() {
		return tryFinishConnect(null);
	}

	/**
	 * Atomically detaches in-flight connect handles once {@code channel.connect()} succeeds,
	 * passing ownership of the connected TCP {@link Socket} to {@code socketOut} so
	 * {@link SshExecSession#close()} can close it immediately before JSch channel/session
	 * teardown. Returns {@code false} if {@link #cancel()} already ran.
	 */
	boolean tryFinishConnect(AtomicReference<Socket> socketOut) {
		synchronized (_lock) {
			boolean ok = !_canceled.get();
			if (ok && socketOut != null) {
				socketOut.set(_socket);
			}
			_socket = null;
			_session = null;
			_channel = null;
			return ok;
		}
	}

	public void cancel() {
		if (!_canceled.compareAndSet(false, true)) {
			return;
		}
		Socket socket;
		ChannelExec channel;
		Session session;
		synchronized (_lock) {
			socket = _socket;
			channel = _channel;
			session = _session;
			_socket = null;
			_channel = null;
			_session = null;
		}
		// Close socket first so blocked connect()/handshake read() unblocks immediately.
		closeQuietly(socket);
		disconnectQuietly(channel);
		disconnectQuietly(session);
	}

	private static void closeQuietly(Socket socket) {
		if (socket != null) {
			try {
				socket.close();
			} catch (Throwable ignored) {
			}
		}
	}

	private static void disconnectQuietly(ChannelExec channel) {
		if (channel != null) {
			try {
				channel.disconnect();
			} catch (Throwable ignored) {
			}
		}
	}

	private static void disconnectQuietly(Session session) {
		if (session != null) {
			try {
				session.disconnect();
			} catch (Throwable ignored) {
			}
		}
	}
}
