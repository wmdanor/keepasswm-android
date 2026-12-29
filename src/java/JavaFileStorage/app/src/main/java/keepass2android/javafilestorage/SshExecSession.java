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

import java.io.Closeable;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.util.concurrent.atomic.AtomicBoolean;

import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.Session;

/**
 * Owns an authenticated JSch SSH {@link Session} and raw binary {@link ChannelExec}
 * stream pair for {@code kpwm-sync-v1} sync sessions. Thread-safe {@link #close()}
 * immediately closes the underlying TCP socket first and then disconnects channel and
 * session so blocked readers/writers and JSch teardown abort promptly without stalling
 * on {@code SSH_MSG_CHANNEL_CLOSE} or SSH rekeying.
 */
@SuppressWarnings("unused") // Exposed by JavaFileStorageBindings
public final class SshExecSession implements Closeable {
	private final Session _session;
	private final ChannelExec _channel;
	private final Socket _socket;
	private final InputStream _inputStream;
	private final OutputStream _outputStream;
	private final AtomicBoolean _closed = new AtomicBoolean(false);

	SshExecSession(Session session, ChannelExec channel, Socket socket, InputStream inputStream, OutputStream outputStream) {
		_session = session;
		_channel = channel;
		_socket = socket;
		_inputStream = inputStream;
		_outputStream = outputStream;
	}

	public InputStream getInputStream() {
		return _inputStream;
	}

	public OutputStream getOutputStream() {
		return _outputStream;
	}

	public boolean isConnected() {
		return !_closed.get() && _channel != null && _channel.isConnected() && _session != null && _session.isConnected();
	}

	@Override
	public void close() {
		if (!_closed.compareAndSet(false, true)) {
			return;
		}
		// Close the underlying TCP socket first so JSch's Channel.disconnect()/Session.disconnect()
		// cannot stall attempting to write SSH_MSG_CHANNEL_CLOSE during rekey or a blackholed link.
		if (_socket != null) {
			try {
				_socket.close();
			} catch (Throwable ignored) {
			}
		}
		if (_channel != null) {
			try {
				_channel.disconnect();
			} catch (Throwable ignored) {
			}
		}
		if (_session != null) {
			try {
				_session.disconnect();
			} catch (Throwable ignored) {
			}
		}
		if (_outputStream != null) {
			try {
				_outputStream.close();
			} catch (Throwable ignored) {
			}
		}
		if (_inputStream != null) {
			try {
				_inputStream.close();
			} catch (Throwable ignored) {
			}
		}
	}
}
