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

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace KeePassLib.KeepasswmCore
{
  public class KpwmSyncException : Exception
  {
    public KpwmSyncException(string message) : base(message) { }
    public KpwmSyncException(string message, Exception innerException) : base(message, innerException) { }
  }

  public class KpwmSyncProtocolException : KpwmSyncException
  {
    public string? ProtocolErrorSlug { get; }

    public KpwmSyncProtocolException(string? protocolErrorSlug, string message)
        : base(message)
    {
      ProtocolErrorSlug = protocolErrorSlug;
    }

    public KpwmSyncProtocolException(string? protocolErrorSlug, string message, Exception innerException)
        : base(message, innerException)
    {
      ProtocolErrorSlug = protocolErrorSlug;
    }
  }

  public sealed class KpwmSyncIntegrityException : KpwmSyncProtocolException
  {
    public KpwmSyncIntegrityException(string message)
        : base("integrity_mismatch", message)
    {
    }
  }

  public sealed class KpwmSyncServerException : KpwmSyncException
  {
    public SyncErrorCode ErrorCode { get; }
    public string ErrorCodeSlug { get; }
    public string ServerMessage { get; }
    public SyncVaultStat? ConflictCurrent { get; }

    public KpwmSyncServerException(
        SyncErrorCode errorCode,
        string errorCodeSlug,
        string serverMessage,
        SyncVaultStat? conflictCurrent = null)
        : base($"Sync server error ({errorCodeSlug}): {serverMessage}")
    {
      ErrorCode = errorCode;
      ErrorCodeSlug = errorCodeSlug;
      ServerMessage = serverMessage;
      ConflictCurrent = conflictCurrent;
    }
  }

  public sealed class KpwmSyncHelloInfo
  {
    public KpwmSyncHelloInfo(
        uint protocolVersion,
        string serverVersion,
        ulong serverMaxVaultBytes,
        ulong effectiveMaxVaultBytes,
        IReadOnlyList<string> features)
    {
      ProtocolVersion = protocolVersion;
      ServerVersion = serverVersion;
      ServerMaxVaultBytes = serverMaxVaultBytes;
      EffectiveMaxVaultBytes = effectiveMaxVaultBytes;
      Features = features;
    }

    public uint ProtocolVersion { get; }
    public string ServerVersion { get; }
    public ulong ServerMaxVaultBytes { get; }
    public ulong EffectiveMaxVaultBytes { get; }
    public IReadOnlyList<string> Features { get; }
  }

  public sealed class KpwmSyncGetResult
  {
    private readonly byte[] _sha256Bytes;

    public KpwmSyncGetResult(byte[] sha256Bytes, string sha256HexLower, ulong size, long mtime)
    {
      _sha256Bytes = (byte[])sha256Bytes.Clone();
      Sha256HexLower = sha256HexLower;
      Sha256HexUpper = sha256HexLower.ToUpperInvariant();
      Size = size;
      Mtime = mtime;
    }

    public byte[] GetSha256Bytes() => (byte[])_sha256Bytes.Clone();
    public string Sha256HexLower { get; }
    public string Sha256HexUpper { get; }
    public ulong Size { get; }
    public long Mtime { get; }
  }

  public enum KpwmSyncPutOutcome
  {
    Replaced = 1,
    ChangedOnServer = 2,
  }

  public sealed class KpwmSyncPutResult
  {
    private KpwmSyncPutResult(KpwmSyncPutOutcome outcome, SyncVaultStat? newStat, SyncVaultStat? conflictCurrent)
    {
      Outcome = outcome;
      NewStat = newStat;
      ConflictCurrent = conflictCurrent;
    }

    public KpwmSyncPutOutcome Outcome { get; }
    public SyncVaultStat? NewStat { get; }
    public SyncVaultStat? ConflictCurrent { get; }

    public static KpwmSyncPutResult Replaced(SyncVaultStat stat) =>
        new KpwmSyncPutResult(KpwmSyncPutOutcome.Replaced, stat, null);

    public static KpwmSyncPutResult ChangedOnServer(SyncVaultStat current) =>
        new KpwmSyncPutResult(KpwmSyncPutOutcome.ChangedOnServer, null, current);
  }

  /// <summary>
  /// Wraps a private <c>0600</c> temporary file stream containing a verified encrypted
  /// <c>.kdbx</c> download and guarantees deletion on <see cref="Dispose(bool)"/>.
  /// </summary>
  public sealed class KpwmSyncTempFileStream : Stream
  {
    private readonly FileStream _inner;
    private readonly string _tempFilePath;
    private int _disposed;

    public KpwmSyncGetResult Metadata { get; }

    internal KpwmSyncTempFileStream(FileStream inner, string tempFilePath, KpwmSyncGetResult metadata)
    {
      _inner = inner;
      _tempFilePath = tempFilePath;
      Metadata = metadata;
    }

    public override bool CanRead => _inner.CanRead;
    public override bool CanSeek => _inner.CanSeek;
    public override bool CanWrite => false;
    public override long Length => _inner.Length;
    public override long Position
    {
      get => _inner.Position;
      set => _inner.Position = value;
    }

    public override void Flush() => _inner.Flush();
    public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
    public override int Read(Span<byte> buffer) => _inner.Read(buffer);
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        _inner.ReadAsync(buffer, offset, count, cancellationToken);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        _inner.ReadAsync(buffer, cancellationToken);
    public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
      if (Interlocked.Exchange(ref _disposed, 1) == 0)
      {
        try
        {
          if (disposing)
            _inner.Dispose();
        }
        finally
        {
          try
          {
            if (File.Exists(_tempFilePath))
              File.Delete(_tempFilePath);
          }
          catch
          {
          }
        }
      }
      base.Dispose(disposing);
    }
  }

  /// <summary>
  /// Pure, platform-independent streaming <c>kpwm-sync-v1</c> protocol client over any
  /// full-duplex byte stream (e.g. JSch SSH <c>ChannelExec</c>, OpenSSH <c>ssh -T</c>,
  /// or in-memory test duplex streams).
  ///
  /// Uses <see cref="KeepasswmCoreClient"/> (pure-Rust <c>prost</c> FFI) for all Protobuf
  /// wire encoding/decoding and KDBX/vault-name validation, <see cref="IncrementalHash"/>
  /// for streaming SHA-256 verification, and <see cref="CryptographicOperations.FixedTimeEquals"/>
  /// for digest comparisons.
  /// </summary>
  public sealed class KpwmSyncClient : IDisposable
  {
    public static readonly TimeSpan DefaultHeartbeatTimeout = TimeSpan.FromSeconds(90);

    private readonly Stream _input;
    private readonly Stream _output;
    private readonly Action? _onAbortClose;
    private readonly bool _leaveOpen;
    private ulong _nextRequestId = 1;
    private ulong _effectiveMaxVaultBytes = KpwmSyncProtocol.MaxVaultBytes;
    private int _aborted;
    private int _disposed;

    public ulong EffectiveMaxVaultBytes => _effectiveMaxVaultBytes;
    public bool IsSessionAborted => Volatile.Read(ref _aborted) != 0;

    public KpwmSyncClient(
        Stream input,
        Stream output,
        Action? onAbortClose = null,
        bool leaveOpen = false)
    {
      _input = input ?? throw new ArgumentNullException(nameof(input));
      _output = output ?? throw new ArgumentNullException(nameof(output));
      _onAbortClose = onAbortClose;
      _leaveOpen = leaveOpen;
    }

    public void AbortSession()
    {
      if (Interlocked.Exchange(ref _aborted, 1) != 0)
        return;

      try { _onAbortClose?.Invoke(); } catch { }
      if (!_leaveOpen)
      {
        try { _output.Dispose(); } catch { }
        try { _input.Dispose(); } catch { }
      }
    }

    public void Dispose()
    {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
        return;

      AbortSession();
    }

    private void ThrowIfDisposedOrAborted()
    {
      if (Volatile.Read(ref _disposed) != 0)
        throw new ObjectDisposedException(nameof(KpwmSyncClient));
      if (Volatile.Read(ref _aborted) != 0)
        throw new IOException("Sync session was closed after a protocol or stream error.");
    }

    private ulong NextRequestId() => _nextRequestId++;

    private static void EnsureValidVaultName(string vault)
    {
      if (string.IsNullOrEmpty(vault))
        throw new ArgumentException("Vault name is required.", nameof(vault));

      SyncVaultNameValidationResult check = KeepasswmCoreClient.SyncValidateVaultName(vault);
      if (!check.Valid)
        throw new KpwmSyncProtocolException(check.Error ?? "invalid_vault_name", "Invalid vault name.");
    }

    private async Task WriteFrameAndFlushAsync(byte[] frame, CancellationToken ct)
    {
      await _output.WriteAsync(frame, 0, frame.Length, ct).ConfigureAwait(false);
      await _output.FlushAsync(ct).ConfigureAwait(false);
    }

    private async Task<SyncServerMessage> ReadServerMessageAsync(CancellationToken ct)
    {
      byte[] prefix = new byte[KpwmSyncProtocol.FramePrefixLength];
      await ReadExactAsync(_input, prefix, 0, prefix.Length, ct).ConfigureAwait(false);

      uint headerLen = BinaryPrimitives.ReadUInt32BigEndian(prefix);
      if (headerLen == 0)
      {
        AbortSession();
        throw new KpwmSyncProtocolException("invalid_framing", "Server sent zero-length frame prefix.");
      }

      // Enforce MAX_HEADER_BYTES strictly BEFORE allocating the header buffer.
      if (headerLen > KpwmSyncProtocol.MaxHeaderBytes)
      {
        AbortSession();
        throw new KpwmSyncProtocolException(
            "header_too_large",
            $"Server frame header length {headerLen} exceeds maximum {KpwmSyncProtocol.MaxHeaderBytes} bytes.");
      }

      byte[] payload = new byte[headerLen];
      await ReadExactAsync(_input, payload, 0, payload.Length, ct).ConfigureAwait(false);

      SyncDecodeResult decoded = KeepasswmCoreClient.SyncDecodeServerPayload(payload);
      if (!decoded.Ok || decoded.Message == null)
      {
        AbortSession();
        throw new KpwmSyncProtocolException(
            decoded.Error ?? "invalid_protobuf",
            $"Failed to decode server frame ({decoded.Error ?? "unknown"}).");
      }

      return decoded.Message;
    }

    public async Task<KpwmSyncHelloInfo> HelloAsync(CancellationToken ct = default)
    {
      ThrowIfDisposedOrAborted();

      ulong id = NextRequestId();
      SyncEncodeResult encoded = KeepasswmCoreClient.SyncEncodeHello(id, KpwmSyncProtocol.ProtocolVersion);
      if (!encoded.Ok || encoded.FrameBytes == null)
        throw new KpwmSyncProtocolException(encoded.Error, "Failed to encode hello request.");

      try
      {
        await WriteFrameAndFlushAsync(encoded.FrameBytes, ct).ConfigureAwait(false);
        SyncServerMessage msg = await ReadServerMessageAsync(ct).ConfigureAwait(false);

        if (msg.Kind == SyncServerMessageKind.Error)
        {
          AbortSession();
          throw CreateServerException(msg);
        }

        if (msg.Kind != SyncServerMessageKind.HelloOk || msg.Id != id)
        {
          AbortSession();
          throw new KpwmSyncProtocolException("unexpected_message", "Expected hello_ok response with matching request id.");
        }

        if (msg.ProtocolVersion != KpwmSyncProtocol.ProtocolVersion)
        {
          AbortSession();
          throw new KpwmSyncProtocolException("unsupported_version", "Server returned unsupported protocol version.");
        }

        if (msg.MaxVaultBytes < KpwmSyncProtocol.MinKdbxBytes)
        {
          AbortSession();
          throw new KpwmSyncProtocolException("body_too_small", "Server advertised max_vault_bytes below minimum KDBX size.");
        }

        ulong effectiveMax = Math.Min(msg.MaxVaultBytes, KpwmSyncProtocol.MaxVaultBytes);
        _effectiveMaxVaultBytes = effectiveMax;

        return new KpwmSyncHelloInfo(
            msg.ProtocolVersion,
            msg.ServerVersion ?? string.Empty,
            msg.MaxVaultBytes,
            effectiveMax,
            msg.Features ?? Array.Empty<string>());
      }
      catch (KpwmSyncException)
      {
        throw;
      }
      catch (Exception)
      {
        AbortSession();
        throw;
      }
    }

    public async Task PingAsync(CancellationToken ct = default)
    {
      ThrowIfDisposedOrAborted();

      ulong id = NextRequestId();
      SyncEncodeResult encoded = KeepasswmCoreClient.SyncEncodePing(id);
      if (!encoded.Ok || encoded.FrameBytes == null)
        throw new KpwmSyncProtocolException(encoded.Error, "Failed to encode ping request.");

      try
      {
        await WriteFrameAndFlushAsync(encoded.FrameBytes, ct).ConfigureAwait(false);
        SyncServerMessage msg = await ReadServerMessageAsync(ct).ConfigureAwait(false);

        if (msg.Kind == SyncServerMessageKind.Error)
        {
          if (msg.Id != id)
            AbortSession();
          throw CreateServerException(msg);
        }

        if (msg.Kind != SyncServerMessageKind.Pong || msg.Id != id)
        {
          AbortSession();
          throw new KpwmSyncProtocolException("unexpected_message", "Expected pong response with matching request id.");
        }
      }
      catch (KpwmSyncException)
      {
        throw;
      }
      catch (Exception)
      {
        AbortSession();
        throw;
      }
    }

    public async Task<SyncVaultStat> StatAsync(string vault, CancellationToken ct = default)
    {
      ThrowIfDisposedOrAborted();
      EnsureValidVaultName(vault);

      ulong id = NextRequestId();
      SyncEncodeResult encoded = KeepasswmCoreClient.SyncEncodeStat(id, vault);
      if (!encoded.Ok || encoded.FrameBytes == null)
        throw new KpwmSyncProtocolException(encoded.Error, "Failed to encode stat request.");

      try
      {
        await WriteFrameAndFlushAsync(encoded.FrameBytes, ct).ConfigureAwait(false);
        SyncServerMessage msg = await ReadServerMessageAsync(ct).ConfigureAwait(false);

        if (msg.Kind == SyncServerMessageKind.Error)
        {
          if (msg.Id != id)
            AbortSession();
          throw CreateServerException(msg);
        }

        if (msg.Kind != SyncServerMessageKind.StatOk || msg.Id != id || msg.Stat == null)
        {
          AbortSession();
          throw new KpwmSyncProtocolException("unexpected_message", "Expected stat_ok response with matching request id.");
        }

        return msg.Stat;
      }
      catch (KpwmSyncException)
      {
        throw;
      }
      catch (Exception)
      {
        AbortSession();
        throw;
      }
    }

    public async Task<KpwmSyncGetResult> GetToStreamAsync(
        string vault,
        Stream destination,
        CancellationToken ct = default)
    {
      if (destination == null)
        throw new ArgumentNullException(nameof(destination));

      ThrowIfDisposedOrAborted();
      EnsureValidVaultName(vault);

      ulong id = NextRequestId();
      SyncEncodeResult encoded = KeepasswmCoreClient.SyncEncodeGet(id, vault);
      if (!encoded.Ok || encoded.FrameBytes == null)
        throw new KpwmSyncProtocolException(encoded.Error, "Failed to encode get request.");

      SyncServerMessage msg;
      try
      {
        await WriteFrameAndFlushAsync(encoded.FrameBytes, ct).ConfigureAwait(false);
        msg = await ReadServerMessageAsync(ct).ConfigureAwait(false);
      }
      catch (KpwmSyncException)
      {
        throw;
      }
      catch (Exception)
      {
        AbortSession();
        throw;
      }

      if (msg.Kind == SyncServerMessageKind.Error)
      {
        if (msg.Id != id)
          AbortSession();
        if (msg.ErrorCode == SyncErrorCode.NotFound)
          throw new FileNotFoundException("Remote vault not found.");
        throw CreateServerException(msg);
      }

      if (msg.Kind != SyncServerMessageKind.GetOk || msg.Id != id)
      {
        AbortSession();
        throw new KpwmSyncProtocolException("unexpected_message", "Expected get_ok response with matching request id.");
      }

      ulong bodyBytes = msg.GetBodyBytes;
      if (bodyBytes < KpwmSyncProtocol.MinKdbxBytes
          || bodyBytes > _effectiveMaxVaultBytes
          || msg.GetSize != bodyBytes)
      {
        AbortSession();
        throw new KpwmSyncProtocolException("body_too_large", "Server get_ok body size is out of allowed bounds.");
      }

      byte[]? expectedHash = msg.GetSha256BytesCopy();
      if (expectedHash == null || expectedHash.Length != 32 || string.IsNullOrEmpty(msg.GetSha256HexLower))
      {
        AbortSession();
        throw new KpwmSyncProtocolException("invalid_vault_hash", "Server get_ok response is missing a valid SHA-256 digest.");
      }

      byte[] buffer = new byte[KpwmSyncProtocol.StreamChunkBytes];
      byte[] headerCheck = new byte[KpwmSyncProtocol.MinKdbxBytes];
      int headerCollected = 0;
      bool headerValidated = false;
      ulong remaining = bodyBytes;

      try
      {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        while (remaining > 0)
        {
          int toRead = (int)Math.Min((ulong)buffer.Length, remaining);
          int n = await _input.ReadAsync(buffer, 0, toRead, ct).ConfigureAwait(false);
          if (n <= 0)
          {
            AbortSession();
            throw new EndOfStreamException("Unexpected end of stream while receiving vault body.");
          }

          if (!headerValidated)
          {
            int takeHeader = Math.Min(headerCheck.Length - headerCollected, n);
            Buffer.BlockCopy(buffer, 0, headerCheck, headerCollected, takeHeader);
            headerCollected += takeHeader;

            if (headerCollected == headerCheck.Length)
            {
              if (!KeepasswmCoreClient.SyncValidateKdbxHeader(headerCheck))
              {
                AbortSession();
                throw new KpwmSyncIntegrityException("Downloaded vault payload failed KDBX magic header verification.");
              }
              headerValidated = true;
            }
          }

          hasher.AppendData(buffer, 0, n);
          await destination.WriteAsync(buffer, 0, n, ct).ConfigureAwait(false);
          remaining -= (ulong)n;
        }

        if (!headerValidated)
        {
          AbortSession();
          throw new KpwmSyncIntegrityException("Downloaded vault payload was shorter than KDBX magic header.");
        }

        byte[] computedHash = hasher.GetHashAndReset();
        if (!CryptographicOperations.FixedTimeEquals(computedHash, expectedHash))
        {
          AbortSession();
          throw new KpwmSyncIntegrityException("Downloaded vault SHA-256 digest did not match server header.");
        }

        return new KpwmSyncGetResult(expectedHash, msg.GetSha256HexLower!, bodyBytes, msg.GetMtime);
      }
      catch (KpwmSyncException)
      {
        AbortSession();
        throw;
      }
      catch (Exception)
      {
        AbortSession();
        throw;
      }
    }

    /// <summary>
    /// Streams the encrypted vault directly into a private <c>0600</c> temporary file under
    /// <paramref name="tempDirectory"/>, verifies KDBX magic header and SHA-256 digest, and
    /// deletes the partial file + closes the SSH session on any error.
    /// </summary>
    public async Task<KpwmSyncTempFileStream> GetToTempFileAsync(
        string vault,
        string tempDirectory,
        CancellationToken ct = default)
    {
      if (string.IsNullOrWhiteSpace(tempDirectory))
        throw new ArgumentException("Temporary directory is required.", nameof(tempDirectory));

      Directory.CreateDirectory(tempDirectory);
      string tempPath = Path.Combine(tempDirectory, $"kpwm-sync-{Guid.NewGuid():N}.tmp");

      FileStream? fileStream = null;
      try
      {
        var options = new FileStreamOptions
        {
          Mode = FileMode.CreateNew,
          Access = FileAccess.ReadWrite,
          Share = FileShare.None,
          BufferSize = KpwmSyncProtocol.StreamChunkBytes,
        };
        if (!OperatingSystem.IsWindows())
          options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

        fileStream = new FileStream(tempPath, options);
        KpwmSyncGetResult meta = await GetToStreamAsync(vault, fileStream, ct).ConfigureAwait(false);
        await fileStream.FlushAsync(ct).ConfigureAwait(false);
        fileStream.Position = 0;

        FileStream ownedStream = fileStream;
        fileStream = null;
        return new KpwmSyncTempFileStream(ownedStream, tempPath, meta);
      }
      catch
      {
        try { fileStream?.Dispose(); } catch { }
        try
        {
          if (File.Exists(tempPath))
            File.Delete(tempPath);
        }
        catch
        {
        }
        throw;
      }
    }

    public async Task<KpwmSyncPutResult> PutFromStreamAsync(
        string vault,
        Stream source,
        long length,
        byte[]? expectedSha256,
        CancellationToken ct = default)
    {
      if (source == null)
        throw new ArgumentNullException(nameof(source));

      ThrowIfDisposedOrAborted();
      EnsureValidVaultName(vault);

      if (length < (long)KpwmSyncProtocol.MinKdbxBytes)
        throw new KpwmSyncProtocolException("body_too_small", "Vault payload is smaller than minimum KDBX header size.");

      ulong bodyBytes = (ulong)length;
      if (bodyBytes > _effectiveMaxVaultBytes)
        throw new KpwmSyncProtocolException("body_too_large", "Vault payload exceeds server maximum allowed size.");

      if (expectedSha256 != null && expectedSha256.Length != 32)
        throw new KpwmSyncProtocolException("invalid_vault_hash", "Expected SHA-256 digest must be exact 32 bytes.");

      // Read initial chunk and verify KDBX header BEFORE emitting the Put frame header on the wire.
      byte[] buffer = new byte[KpwmSyncProtocol.StreamChunkBytes];
      int firstTarget = (int)Math.Min((ulong)buffer.Length, bodyBytes);
      int firstRead = 0;
      while (firstRead < (int)KpwmSyncProtocol.MinKdbxBytes)
      {
        int n = await source.ReadAsync(buffer, firstRead, firstTarget - firstRead, ct).ConfigureAwait(false);
        if (n <= 0)
          throw new KpwmSyncProtocolException("invalid_kdbx_header", "Vault stream ended before 12-byte KDBX magic header.");
        firstRead += n;
      }

      if (!KeepasswmCoreClient.SyncValidateKdbxHeader(buffer.AsSpan(0, (int)KpwmSyncProtocol.MinKdbxBytes)))
        throw new KpwmSyncProtocolException("invalid_kdbx_header", "Vault stream failed KDBX magic header validation.");

      ulong id = NextRequestId();
      SyncEncodeResult encoded = KeepasswmCoreClient.SyncEncodePut(
          id,
          vault,
          expectedSha256 != null ? expectedSha256.AsSpan() : ReadOnlySpan<byte>.Empty,
          hasExpectedSha256: expectedSha256 != null,
          bodyBytes: bodyBytes);
      if (!encoded.Ok || encoded.FrameBytes == null)
        throw new KpwmSyncProtocolException(encoded.Error, "Failed to encode put request.");

      try
      {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await _output.WriteAsync(encoded.FrameBytes, 0, encoded.FrameBytes.Length, ct).ConfigureAwait(false);
        hasher.AppendData(buffer, 0, firstRead);
        await _output.WriteAsync(buffer, 0, firstRead, ct).ConfigureAwait(false);

        ulong remaining = bodyBytes - (ulong)firstRead;
        while (remaining > 0)
        {
          int toRead = (int)Math.Min((ulong)buffer.Length, remaining);
          int n = await source.ReadAsync(buffer, 0, toRead, ct).ConfigureAwait(false);
          if (n <= 0)
          {
            // Partial body already written to the stream -> mandatory session abort to prevent desync.
            AbortSession();
            throw new EndOfStreamException("Source vault stream ended before declared body_bytes.");
          }

          hasher.AppendData(buffer, 0, n);
          await _output.WriteAsync(buffer, 0, n, ct).ConfigureAwait(false);
          remaining -= (ulong)n;
        }

        await _output.FlushAsync(ct).ConfigureAwait(false);
        byte[] uploadedHash = hasher.GetHashAndReset();

        SyncServerMessage msg = await ReadServerMessageAsync(ct).ConfigureAwait(false);

        if (msg.Kind == SyncServerMessageKind.StatOk && msg.Id == id && msg.Stat != null)
        {
          ReadOnlySpan<byte> serverHash = msg.Stat.Sha256Span;
          if (!msg.Stat.Exists
              || msg.Stat.Size != bodyBytes
              || serverHash.Length != 32
              || !CryptographicOperations.FixedTimeEquals(uploadedHash, serverHash))
          {
            AbortSession();
            throw new KpwmSyncIntegrityException("Server stat_ok after upload did not match uploaded vault size or SHA-256 digest.");
          }
          return KpwmSyncPutResult.Replaced(msg.Stat);
        }

        if (msg.Kind == SyncServerMessageKind.Error
            && msg.Id == id
            && msg.ErrorCode == SyncErrorCode.Conflict
            && msg.ConflictCurrent != null)
        {
          return KpwmSyncPutResult.ChangedOnServer(msg.ConflictCurrent);
        }

        // Any other error or response mismatch after a Put must immediately close the session.
        AbortSession();
        if (msg.Kind == SyncServerMessageKind.Error)
          throw CreateServerException(msg);

        throw new KpwmSyncProtocolException("unexpected_message", "Unexpected server response to put request.");
      }
      catch (KpwmSyncException)
      {
        throw;
      }
      catch (Exception)
      {
        AbortSession();
        throw;
      }
    }

    public async Task SubscribeAsync(
        string vault,
        Func<SyncVaultStat, Task>? onInitialStat,
        Func<SyncVaultStat, Task> onChanged,
        Func<Task>? onHeartbeat = null,
        TimeSpan? heartbeatTimeout = null,
        CancellationToken ct = default)
    {
      if (onChanged == null)
        throw new ArgumentNullException(nameof(onChanged));

      ThrowIfDisposedOrAborted();
      EnsureValidVaultName(vault);

      TimeSpan watchdogTimeout = heartbeatTimeout ?? DefaultHeartbeatTimeout;
      if (watchdogTimeout <= TimeSpan.Zero)
        throw new ArgumentOutOfRangeException(nameof(heartbeatTimeout), "Heartbeat timeout must be positive.");

      // Ensure prompt cancellation unblocks synchronous/blocking underlying stream reads (e.g., JSch InputStream).
      using CancellationTokenRegistration cancelReg = ct.Register(AbortSession);

      try
      {
        await RunWithWatchdogAsync(
            watchdogTimeout,
            "Sync server hello handshake timed out.",
            token => HelloAsync(token),
            ct).ConfigureAwait(false);

        ulong subId = NextRequestId();
        SyncEncodeResult encodedSub = KeepasswmCoreClient.SyncEncodeSubscribe(subId, vault);
        if (!encodedSub.Ok || encodedSub.FrameBytes == null)
          throw new KpwmSyncProtocolException(encodedSub.Error, "Failed to encode subscribe request.");

        await RunWithWatchdogAsync(
            watchdogTimeout,
            "Sync server subscribe request timed out.",
            token => WriteFrameAndFlushAsync(encodedSub.FrameBytes, token),
            ct).ConfigureAwait(false);

        SyncServerMessage initialMsg = await ReadWithWatchdogAsync(watchdogTimeout, ct).ConfigureAwait(false);
        if (initialMsg.Kind == SyncServerMessageKind.Error)
        {
          AbortSession();
          throw CreateServerException(initialMsg);
        }

        if (initialMsg.Kind != SyncServerMessageKind.StatOk || initialMsg.Id != subId || initialMsg.Stat == null)
        {
          AbortSession();
          throw new KpwmSyncProtocolException("unexpected_message", "Expected stat_ok response to subscribe request.");
        }

        if (onInitialStat != null)
          await onInitialStat(initialMsg.Stat).ConfigureAwait(false);

        while (!ct.IsCancellationRequested)
        {
          SyncServerMessage evt = await ReadWithWatchdogAsync(watchdogTimeout, ct).ConfigureAwait(false);

          if (evt.Kind == SyncServerMessageKind.Changed)
          {
            if (!string.Equals(evt.Vault, vault, StringComparison.Ordinal) || evt.Stat == null)
            {
              AbortSession();
              throw new KpwmSyncProtocolException(
                  "unexpected_vault",
                  "Server delivered changed event for an unexpected vault.");
            }

            await onChanged(evt.Stat).ConfigureAwait(false);
          }
          else if (evt.Kind == SyncServerMessageKind.Heartbeat)
          {
            if (onHeartbeat != null)
              await onHeartbeat().ConfigureAwait(false);
          }
          else if (evt.Kind == SyncServerMessageKind.Error)
          {
            AbortSession();
            throw CreateServerException(evt);
          }
          else
          {
            AbortSession();
            throw new KpwmSyncProtocolException("unexpected_message", "Unexpected frame received on subscribe stream.");
          }
        }

        ct.ThrowIfCancellationRequested();
      }
      catch
      {
        AbortSession();
        throw;
      }
    }

    private async Task RunWithWatchdogAsync(
        TimeSpan timeout,
        string timeoutMessage,
        Func<CancellationToken, Task> op,
        CancellationToken ct)
    {
      using var watchdogCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
      watchdogCts.CancelAfter(timeout);
      using CancellationTokenRegistration watchdogReg = watchdogCts.Token.Register(AbortSession);

      try
      {
        await op(watchdogCts.Token).ConfigureAwait(false);
      }
      catch (Exception ex) when (ct.IsCancellationRequested && ex is not OperationCanceledException)
      {
        throw new OperationCanceledException(ct);
      }
      catch (Exception ex) when (!ct.IsCancellationRequested && watchdogCts.IsCancellationRequested)
      {
        throw new TimeoutException(timeoutMessage, ex);
      }
    }

    private async Task<SyncServerMessage> ReadWithWatchdogAsync(TimeSpan timeout, CancellationToken ct)
    {
      using var watchdogCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
      watchdogCts.CancelAfter(timeout);
      using CancellationTokenRegistration watchdogReg = watchdogCts.Token.Register(AbortSession);

      try
      {
        return await ReadServerMessageAsync(watchdogCts.Token).ConfigureAwait(false);
      }
      catch (Exception ex) when (ct.IsCancellationRequested && ex is not OperationCanceledException)
      {
        throw new OperationCanceledException(ct);
      }
      catch (Exception ex) when (!ct.IsCancellationRequested && watchdogCts.IsCancellationRequested)
      {
        throw new TimeoutException("Sync server heartbeat liveness watchdog expired.", ex);
      }
    }

    private static KpwmSyncServerException CreateServerException(SyncServerMessage msg)
    {
      SyncErrorCode code = msg.ErrorCode ?? SyncErrorCode.InternalError;
      string slug = msg.ErrorCodeSlug ?? "internal_error";
      string message = msg.ErrorMessage ?? "Sync server rejected request.";
      return new KpwmSyncServerException(code, slug, message, msg.ConflictCurrent);
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, int offset, int count, CancellationToken ct)
    {
      int totalRead = 0;
      while (totalRead < count)
      {
        int n = await stream.ReadAsync(buffer, offset + totalRead, count - totalRead, ct).ConfigureAwait(false);
        if (n <= 0)
          throw new EndOfStreamException("Unexpected end of stream while reading sync frame.");
        totalRead += n;
      }
    }
  }
}
