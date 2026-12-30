using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using KeePassLib.KeepasswmCore;
using Xunit;

namespace KeePassLibTests
{
  /// <summary>
  /// Comprehensive unit tests for <see cref="KpwmSyncClient"/> over in-memory duplex streams:
  /// chunked 64 KiB streaming, 0600 temp-file cleanup, SHA-256 verification, KDBX header checks,
  /// pre-allocation header_len bounds, conflict mapping, desync aborts, vault-name mismatch
  /// rejection on ChangedEvent, heartbeat liveness watchdog, and cancellation abort.
  /// </summary>
  public class KpwmSyncClientTests
  {
    private static byte[] MakeValidKdbx(int totalLength, byte seed = 0x5A)
    {
      Assert.True(totalLength >= 12);
      byte[] data = new byte[totalLength];
      // Valid KDBX 4.0 header magic
      byte[] magic = { 0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x00, 0x00, 0x04, 0x00 };
      Buffer.BlockCopy(magic, 0, data, 0, magic.Length);
      for (int i = magic.Length; i < data.Length; i++)
      {
        data[i] = (byte)((i * 31 + seed) & 0xFF);
      }
      return data;
    }

    // Minimal protobuf wire encoder helpers strictly for crafting synthetic server frames in tests.
    // All decoding is performed by Rust keepasswm-core (KeepasswmCoreClient).
    private static class TestServerFrameBuilder
    {
      private static void WriteVarint(MemoryStream ms, ulong value)
      {
        while (value >= 0x80)
        {
          ms.WriteByte((byte)((value & 0x7F) | 0x80));
          value >>= 7;
        }
        ms.WriteByte((byte)value);
      }

      private static void WriteTag(MemoryStream ms, int fieldNumber, int wireType)
      {
        WriteVarint(ms, (ulong)((fieldNumber << 3) | wireType));
      }

      private static void WriteBytesField(MemoryStream ms, int fieldNumber, byte[] data)
      {
        WriteTag(ms, fieldNumber, 2);
        WriteVarint(ms, (ulong)data.Length);
        ms.Write(data, 0, data.Length);
      }

      private static void WriteStringField(MemoryStream ms, int fieldNumber, string value)
      {
        WriteBytesField(ms, fieldNumber, Encoding.UTF8.GetBytes(value));
      }

      private static void WriteUInt64Field(MemoryStream ms, int fieldNumber, ulong value)
      {
        WriteTag(ms, fieldNumber, 0);
        WriteVarint(ms, value);
      }

      private static byte[] FramePayload(byte[] payload)
      {
        byte[] framed = new byte[4 + payload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(framed.AsSpan(0, 4), (uint)payload.Length);
        Buffer.BlockCopy(payload, 0, framed, 4, payload.Length);
        return framed;
      }

      private static byte[] BuildVaultStat(bool exists, byte[]? sha256, ulong size, long mtime)
      {
        using var ms = new MemoryStream();
        if (exists)
        {
          WriteUInt64Field(ms, 1, 1);
          if (sha256 != null)
            WriteBytesField(ms, 2, sha256);
          if (size != 0)
            WriteUInt64Field(ms, 3, size);
          if (mtime != 0)
            WriteUInt64Field(ms, 4, unchecked((ulong)mtime));
        }
        return ms.ToArray();
      }

      public static byte[] HelloOk(ulong id, uint protocolVersion, string serverVersion, ulong maxVaultBytes, params string[] features)
      {
        using var inner = new MemoryStream();
        if (protocolVersion != 0)
          WriteUInt64Field(inner, 1, protocolVersion);
        if (!string.IsNullOrEmpty(serverVersion))
          WriteStringField(inner, 2, serverVersion);
        if (maxVaultBytes != 0)
          WriteUInt64Field(inner, 3, maxVaultBytes);
        foreach (string f in features)
          WriteStringField(inner, 4, f);

        using var outer = new MemoryStream();
        WriteUInt64Field(outer, 1, id);
        WriteBytesField(outer, 2, inner.ToArray());
        return FramePayload(outer.ToArray());
      }

      public static byte[] Pong(ulong id)
      {
        using var outer = new MemoryStream();
        WriteUInt64Field(outer, 1, id);
        WriteBytesField(outer, 3, Array.Empty<byte>());
        return FramePayload(outer.ToArray());
      }

      public static byte[] StatOk(ulong id, bool exists, byte[]? sha256 = null, ulong size = 0, long mtime = 0)
      {
        using var inner = new MemoryStream();
        WriteBytesField(inner, 1, BuildVaultStat(exists, sha256, size, mtime));

        using var outer = new MemoryStream();
        WriteUInt64Field(outer, 1, id);
        WriteBytesField(outer, 4, inner.ToArray());
        return FramePayload(outer.ToArray());
      }

      public static byte[] GetOk(ulong id, byte[] sha256, ulong size, long mtime, ulong bodyBytes)
      {
        using var inner = new MemoryStream();
        WriteBytesField(inner, 1, sha256);
        WriteUInt64Field(inner, 2, size);
        if (mtime != 0)
          WriteUInt64Field(inner, 3, unchecked((ulong)mtime));
        WriteUInt64Field(inner, 4, bodyBytes);

        using var outer = new MemoryStream();
        WriteUInt64Field(outer, 1, id);
        WriteBytesField(outer, 6, inner.ToArray());
        return FramePayload(outer.ToArray());
      }

      public static byte[] Error(ulong? id, int errorCode, string message, bool includeConflictStat = false, bool conflictExists = false, byte[]? conflictSha = null, ulong conflictSize = 0, long conflictMtime = 0)
      {
        using var inner = new MemoryStream();
        WriteUInt64Field(inner, 1, (ulong)errorCode);
        WriteStringField(inner, 2, message);
        if (includeConflictStat)
          WriteBytesField(inner, 3, BuildVaultStat(conflictExists, conflictSha, conflictSize, conflictMtime));

        using var outer = new MemoryStream();
        if (id.HasValue)
          WriteUInt64Field(outer, 1, id.Value);
        WriteBytesField(outer, 7, inner.ToArray());
        return FramePayload(outer.ToArray());
      }

      public static byte[] ChangedEvent(string vault, bool exists, byte[]? sha256 = null, ulong size = 0, long mtime = 0)
      {
        using var inner = new MemoryStream();
        WriteStringField(inner, 1, vault);
        WriteBytesField(inner, 2, BuildVaultStat(exists, sha256, size, mtime));

        using var outer = new MemoryStream();
        WriteBytesField(outer, 8, inner.ToArray());
        return FramePayload(outer.ToArray());
      }

      public static byte[] HeartbeatEvent()
      {
        using var outer = new MemoryStream();
        WriteBytesField(outer, 9, Array.Empty<byte>());
        return FramePayload(outer.ToArray());
      }
    }

    private sealed class BlockingPipeStream : Stream
    {
      private readonly BlockingCollection<byte[]> _chunks = new BlockingCollection<byte[]>();
      private byte[]? _current;
      private int _offset;
      private bool _closed;

      public void Push(byte[] data)
      {
        if (!_closed && data.Length > 0)
          _chunks.Add(data);
      }

      public void CompleteWrite()
      {
        _closed = true;
        try { _chunks.CompleteAdding(); } catch { }
      }

      public override bool CanRead => true;
      public override bool CanSeek => false;
      public override bool CanWrite => false;
      public override long Length => throw new NotSupportedException();
      public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
      public override void Flush() { }
      public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
      public override void SetLength(long value) => throw new NotSupportedException();
      public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

      public override int Read(byte[] buffer, int offset, int count)
      {
        while (true)
        {
          if (_current != null && _offset < _current.Length)
          {
            int take = Math.Min(count, _current.Length - _offset);
            Buffer.BlockCopy(_current, _offset, buffer, offset, take);
            _offset += take;
            if (_offset >= _current.Length)
            {
              _current = null;
              _offset = 0;
            }
            return take;
          }

          try
          {
            if (!_chunks.TryTake(out byte[]? next, Timeout.Infinite))
              return 0;
            _current = next;
            _offset = 0;
          }
          catch (InvalidOperationException)
          {
            return 0;
          }
        }
      }

      public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
      {
        return Task.Run(() =>
        {
          while (true)
          {
            if (_current != null && _offset < _current.Length)
            {
              int take = Math.Min(count, _current.Length - _offset);
              Buffer.BlockCopy(_current, _offset, buffer, offset, take);
              _offset += take;
              if (_offset >= _current.Length)
              {
                _current = null;
                _offset = 0;
              }
              return take;
            }

            try
            {
              if (!_chunks.TryTake(out byte[]? next, Timeout.Infinite, cancellationToken))
                return 0;
              _current = next;
              _offset = 0;
            }
            catch (InvalidOperationException)
            {
              return 0;
            }
          }
        }, cancellationToken);
      }

      protected override void Dispose(bool disposing)
      {
        CompleteWrite();
        base.Dispose(disposing);
      }
    }

    [Fact]
    public async Task Hello_CachesEffectiveMaxVaultBytesClampedToProtocolLimit()
    {
      using var serverToClient = new MemoryStream();
      using var clientToServer = new MemoryStream();

      // Server advertises 1 MiB -> effective limit is 1 MiB
      byte[] helloFrame = TestServerFrameBuilder.HelloOk(1, 1, "keepasswm-server/0.1.0", 1_048_576UL, "subscribe", "atomic-put");
      serverToClient.Write(helloFrame);
      serverToClient.Position = 0;

      using var client = new KpwmSyncClient(serverToClient, clientToServer);
      KpwmSyncHelloInfo info = await client.HelloAsync();

      Assert.Equal(1u, info.ProtocolVersion);
      Assert.Equal("keepasswm-server/0.1.0", info.ServerVersion);
      Assert.Equal(1_048_576UL, info.EffectiveMaxVaultBytes);
      Assert.Equal(1_048_576UL, client.EffectiveMaxVaultBytes);
      Assert.Contains("subscribe", info.Features);
    }

    [Fact]
    public async Task GetToTempFile_MultiChunk64KiB_VerifiesHashSets0600AndDeletesOnDispose()
    {
      byte[] vaultPayload = MakeValidKdbx(210_000, seed: 0x11); // > 3 x 64 KiB chunks
      byte[] sha256 = SHA256.HashData(vaultPayload);

      using var serverToClient = new MemoryStream();
      serverToClient.Write(TestServerFrameBuilder.HelloOk(1, 1, "keepasswm-server/0.1.0", 67_108_864UL));
      serverToClient.Write(TestServerFrameBuilder.GetOk(2, sha256, (ulong)vaultPayload.Length, 1_770_000_000L, (ulong)vaultPayload.Length));
      serverToClient.Write(vaultPayload);
      serverToClient.Position = 0;

      using var clientToServer = new MemoryStream();
      string tempDir = Path.Combine(Path.GetTempPath(), "kpwm-sync-test-" + Guid.NewGuid().ToString("N"));
      try
      {
        using var client = new KpwmSyncClient(serverToClient, clientToServer);
        await client.HelloAsync();

        string[] filesBefore = Directory.Exists(tempDir) ? Directory.GetFiles(tempDir) : Array.Empty<string>();
        Assert.Empty(filesBefore);

        byte[] readBack;
        using (KpwmSyncTempFileStream tempStream = await client.GetToTempFileAsync("personal.kdbx", tempDir))
        {
          string[] filesDuring = Directory.GetFiles(tempDir);
          Assert.Single(filesDuring);
          if (!OperatingSystem.IsWindows())
          {
            UnixFileMode mode = File.GetUnixFileMode(filesDuring[0]);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, mode);
          }

          Assert.Equal(Convert.ToHexString(sha256).ToLowerInvariant(), tempStream.Metadata.Sha256HexLower);
          Assert.Equal(Convert.ToHexString(sha256), tempStream.Metadata.Sha256HexUpper);
          Assert.Equal((ulong)vaultPayload.Length, tempStream.Metadata.Size);

          using var ms = new MemoryStream();
          await tempStream.CopyToAsync(ms);
          readBack = ms.ToArray();
        }

        Assert.Equal(vaultPayload, readBack);
        // Temp file must be deleted on Dispose
        Assert.Empty(Directory.GetFiles(tempDir));
      }
      finally
      {
        if (Directory.Exists(tempDir))
          Directory.Delete(tempDir, recursive: true);
      }
    }

    [Fact]
    public async Task GetToTempFile_Sha256Mismatch_DeletesTempFileAndAbortsSession()
    {
      byte[] vaultPayload = MakeValidKdbx(150_000, seed: 0x22);
      byte[] wrongSha256 = SHA256.HashData(MakeValidKdbx(150_000, seed: 0x99));

      using var serverToClient = new MemoryStream();
      serverToClient.Write(TestServerFrameBuilder.GetOk(1, wrongSha256, (ulong)vaultPayload.Length, 1_770_000_000L, (ulong)vaultPayload.Length));
      serverToClient.Write(vaultPayload);
      serverToClient.Position = 0;

      using var clientToServer = new MemoryStream();
      bool aborted = false;
      string tempDir = Path.Combine(Path.GetTempPath(), "kpwm-sync-badsha-" + Guid.NewGuid().ToString("N"));
      try
      {
        using var client = new KpwmSyncClient(serverToClient, clientToServer, onAbortClose: () => aborted = true);
        await Assert.ThrowsAsync<KpwmSyncIntegrityException>(() => client.GetToTempFileAsync("personal.kdbx", tempDir));
        Assert.True(aborted);
        Assert.True(client.IsSessionAborted);
        Assert.Empty(Directory.GetFiles(tempDir));
      }
      finally
      {
        if (Directory.Exists(tempDir))
          Directory.Delete(tempDir, recursive: true);
      }
    }

    [Fact]
    public async Task GetToTempFile_InvalidKdbxMagic_AbortsImmediatelyAndDeletesTempFile()
    {
      byte[] notKdbx = Encoding.UTF8.GetBytes("THIS IS NOT A KDBX DATABASE PAYLOAD AT ALL");
      byte[] sha256 = SHA256.HashData(notKdbx);

      using var serverToClient = new MemoryStream();
      serverToClient.Write(TestServerFrameBuilder.GetOk(1, sha256, (ulong)notKdbx.Length, 1_770_000_000L, (ulong)notKdbx.Length));
      serverToClient.Write(notKdbx);
      serverToClient.Position = 0;

      using var clientToServer = new MemoryStream();
      bool aborted = false;
      string tempDir = Path.Combine(Path.GetTempPath(), "kpwm-sync-badmagic-" + Guid.NewGuid().ToString("N"));
      try
      {
        using var client = new KpwmSyncClient(serverToClient, clientToServer, onAbortClose: () => aborted = true);
        await Assert.ThrowsAsync<KpwmSyncIntegrityException>(() => client.GetToTempFileAsync("personal.kdbx", tempDir));
        Assert.True(aborted);
        Assert.Empty(Directory.GetFiles(tempDir));
      }
      finally
      {
        if (Directory.Exists(tempDir))
          Directory.Delete(tempDir, recursive: true);
      }
    }

    [Fact]
    public async Task HeaderLengthExceedingMax16384_RejectedPreAllocationAndAbortsSession()
    {
      // Only 4 bytes on wire declaring 16_385 bytes -> must fail BEFORE attempting to read/allocate payload
      byte[] oversizedPrefix = new byte[4];
      BinaryPrimitives.WriteUInt32BigEndian(oversizedPrefix, KpwmSyncProtocol.MaxHeaderBytes + 1);

      using var serverToClient = new MemoryStream(oversizedPrefix);
      using var clientToServer = new MemoryStream();
      bool aborted = false;

      using var client = new KpwmSyncClient(serverToClient, clientToServer, onAbortClose: () => aborted = true);
      KpwmSyncProtocolException ex = await Assert.ThrowsAsync<KpwmSyncProtocolException>(() => client.PingAsync());
      Assert.Equal("header_too_large", ex.ProtocolErrorSlug);
      Assert.True(aborted);
    }

    [Fact]
    public async Task HeaderLengthZero_RejectedAndAbortsSession()
    {
      using var serverToClient = new MemoryStream(new byte[] { 0, 0, 0, 0 });
      using var clientToServer = new MemoryStream();
      bool aborted = false;

      using var client = new KpwmSyncClient(serverToClient, clientToServer, onAbortClose: () => aborted = true);
      KpwmSyncProtocolException ex = await Assert.ThrowsAsync<KpwmSyncProtocolException>(() => client.PingAsync());
      Assert.Equal("invalid_framing", ex.ProtocolErrorSlug);
      Assert.True(aborted);
    }

    [Fact]
    public async Task Get_NotFoundError_MapsToFileNotFoundExceptionWithoutDesync()
    {
      using var serverToClient = new MemoryStream();
      serverToClient.Write(TestServerFrameBuilder.Error(1, 4, "vault not found"));
      serverToClient.Write(TestServerFrameBuilder.Pong(2));
      serverToClient.Position = 0;

      using var clientToServer = new MemoryStream();
      using var client = new KpwmSyncClient(serverToClient, clientToServer);

      await Assert.ThrowsAsync<FileNotFoundException>(() => client.GetToStreamAsync("missing.kdbx", new MemoryStream()));
      Assert.False(client.IsSessionAborted);
      // Session remains clean after NotFound on Get
      await client.PingAsync();
    }

    [Fact]
    public async Task Get_ExceedingEffectiveMaxVaultBytes_RejectedAndAbortsSession()
    {
      byte[] sha = new byte[32];
      using var serverToClient = new MemoryStream();
      serverToClient.Write(TestServerFrameBuilder.HelloOk(1, 1, "keepasswm-server/0.1.0", 1024UL));
      serverToClient.Write(TestServerFrameBuilder.GetOk(2, sha, 2048UL, 1_770_000_000L, 2048UL));
      serverToClient.Position = 0;

      using var clientToServer = new MemoryStream();
      bool aborted = false;
      using var client = new KpwmSyncClient(serverToClient, clientToServer, onAbortClose: () => aborted = true);
      await client.HelloAsync();
      await Assert.ThrowsAsync<KpwmSyncProtocolException>(() => client.GetToStreamAsync("personal.kdbx", new MemoryStream()));
      Assert.True(aborted);
    }

    [Fact]
    public async Task PutFromStream_MultiChunkAndConflictMapping_WorksEndToEnd()
    {
      byte[] v1 = MakeValidKdbx(140_000, seed: 0x33);
      byte[] v1Sha = SHA256.HashData(v1);
      byte[] winnerSha = SHA256.HashData(MakeValidKdbx(100, seed: 0x77));

      using var serverToClient = new MemoryStream();
      serverToClient.Write(TestServerFrameBuilder.StatOk(1, true, v1Sha, (ulong)v1.Length, 1_770_000_001L));
      serverToClient.Write(TestServerFrameBuilder.Error(
          id: 2,
          errorCode: 7, // ERROR_CODE_CONFLICT
          message: "vault modified concurrently",
          includeConflictStat: true,
          conflictExists: true,
          conflictSha: winnerSha,
          conflictSize: 100UL,
          conflictMtime: 1_770_000_005L));
      serverToClient.Position = 0;

      using var clientToServer = new MemoryStream();
      using var client = new KpwmSyncClient(serverToClient, clientToServer);

      KpwmSyncPutResult res1 = await client.PutFromStreamAsync("personal.kdbx", new MemoryStream(v1), v1.Length, expectedSha256: null);
      Assert.Equal(KpwmSyncPutOutcome.Replaced, res1.Outcome);
      Assert.NotNull(res1.NewStat);
      Assert.Equal(Convert.ToHexString(v1Sha).ToLowerInvariant(), res1.NewStat!.Sha256HexLower);

      KpwmSyncPutResult res2 = await client.PutFromStreamAsync("personal.kdbx", new MemoryStream(v1), v1.Length, expectedSha256: v1Sha);
      Assert.Equal(KpwmSyncPutOutcome.ChangedOnServer, res2.Outcome);
      Assert.NotNull(res2.ConflictCurrent);
      Assert.Equal(Convert.ToHexString(winnerSha).ToLowerInvariant(), res2.ConflictCurrent!.Sha256HexLower);
    }

    [Fact]
    public async Task PutFromStream_InvalidKdbxHeader_RejectedBeforeWritingAnythingToWire()
    {
      using var serverToClient = new MemoryStream();
      using var clientToServer = new MemoryStream();
      using var client = new KpwmSyncClient(serverToClient, clientToServer);

      byte[] junk = Encoding.UTF8.GetBytes("not a valid kdbx file header");
      await Assert.ThrowsAsync<KpwmSyncProtocolException>(
          () => client.PutFromStreamAsync("personal.kdbx", new MemoryStream(junk), junk.Length, null));
      Assert.Equal(0, clientToServer.Length);
      Assert.False(client.IsSessionAborted);
    }

    [Fact]
    public async Task PutFromStream_TruncatedSourceStream_AbortsSessionImmediately()
    {
      byte[] validPrefix = MakeValidKdbx(64, seed: 0x44);
      using var serverToClient = new MemoryStream();
      using var clientToServer = new MemoryStream();
      bool aborted = false;

      using var client = new KpwmSyncClient(serverToClient, clientToServer, onAbortClose: () => aborted = true);
      // Claim 200 bytes, but source only has 64 bytes -> partial body written -> mandatory abort!
      await Assert.ThrowsAsync<EndOfStreamException>(
          () => client.PutFromStreamAsync("personal.kdbx", new MemoryStream(validPrefix), 200, null));
      Assert.True(aborted);
      Assert.True(client.IsSessionAborted);
    }

    [Fact]
    public async Task PutFromStream_StatOkSha256Mismatch_AbortsSessionAndThrowsIntegrityException()
    {
      byte[] payload = MakeValidKdbx(128, seed: 0x22);
      byte[] wrongSha = SHA256.HashData(MakeValidKdbx(128, seed: 0x99));

      using var serverToClient = new MemoryStream();
      serverToClient.Write(TestServerFrameBuilder.StatOk(1, true, wrongSha, (ulong)payload.Length, 1_770_000_001L));
      serverToClient.Position = 0;

      using var clientToServer = new MemoryStream();
      bool aborted = false;
      using var client = new KpwmSyncClient(serverToClient, clientToServer, onAbortClose: () => aborted = true);

      await Assert.ThrowsAsync<KpwmSyncIntegrityException>(
          () => client.PutFromStreamAsync("personal.kdbx", new MemoryStream(payload), payload.Length, null));
      Assert.True(aborted);
      Assert.True(client.IsSessionAborted);
    }

    [Fact]
    public async Task PutFromStream_StatOkSizeOrExistsMismatch_AbortsSessionAndThrowsIntegrityException()
    {
      byte[] payload = MakeValidKdbx(128, seed: 0x33);
      byte[] realSha = SHA256.HashData(payload);

      // Wrong size
      using (var serverToClient = new MemoryStream())
      {
        serverToClient.Write(TestServerFrameBuilder.StatOk(1, true, realSha, (ulong)(payload.Length + 1), 1_770_000_001L));
        serverToClient.Position = 0;
        using var clientToServer = new MemoryStream();
        bool aborted = false;
        using var client = new KpwmSyncClient(serverToClient, clientToServer, onAbortClose: () => aborted = true);

        await Assert.ThrowsAsync<KpwmSyncIntegrityException>(
            () => client.PutFromStreamAsync("personal.kdbx", new MemoryStream(payload), payload.Length, null));
        Assert.True(aborted);
        Assert.True(client.IsSessionAborted);
      }

      // exists = false
      using (var serverToClient = new MemoryStream())
      {
        serverToClient.Write(TestServerFrameBuilder.StatOk(1, false));
        serverToClient.Position = 0;
        using var clientToServer = new MemoryStream();
        bool aborted = false;
        using var client = new KpwmSyncClient(serverToClient, clientToServer, onAbortClose: () => aborted = true);

        await Assert.ThrowsAsync<KpwmSyncIntegrityException>(
            () => client.PutFromStreamAsync("personal.kdbx", new MemoryStream(payload), payload.Length, null));
        Assert.True(aborted);
        Assert.True(client.IsSessionAborted);
      }
    }

    [Fact]
    public async Task Subscribe_RejectsChangedEventForDifferentVaultNameAndAborts()
    {
      byte[] sha = SHA256.HashData(MakeValidKdbx(64));
      using var serverToClient = new MemoryStream();
      serverToClient.Write(TestServerFrameBuilder.HelloOk(1, 1, "keepasswm-server/0.1.0", 67_108_864UL));
      serverToClient.Write(TestServerFrameBuilder.StatOk(2, false));
      serverToClient.Write(TestServerFrameBuilder.ChangedEvent("other.kdbx", true, sha, 64UL, 1_770_000_000L));
      serverToClient.Position = 0;

      using var clientToServer = new MemoryStream();
      bool aborted = false;
      bool changedCalled = false;

      using var client = new KpwmSyncClient(serverToClient, clientToServer, onAbortClose: () => aborted = true);
      KpwmSyncProtocolException ex = await Assert.ThrowsAsync<KpwmSyncProtocolException>(() =>
          client.SubscribeAsync(
              "personal.kdbx",
              onInitialStat: _ => Task.CompletedTask,
              onChanged: _ =>
              {
                changedCalled = true;
                return Task.CompletedTask;
              },
              heartbeatTimeout: TimeSpan.FromSeconds(5)));

      Assert.Equal("unexpected_vault", ex.ProtocolErrorSlug);
      Assert.False(changedCalled);
      Assert.True(aborted);
    }

    [Fact]
    public async Task Subscribe_HeartbeatWatchdogExpiresAndAbortsSession()
    {
      using var pipe = new BlockingPipeStream();
      pipe.Push(TestServerFrameBuilder.HelloOk(1, 1, "keepasswm-server/0.1.0", 67_108_864UL));
      pipe.Push(TestServerFrameBuilder.StatOk(2, false));
      pipe.Push(TestServerFrameBuilder.HeartbeatEvent());

      using var clientToServer = new MemoryStream();
      bool aborted = false;
      int heartbeats = 0;

      using var client = new KpwmSyncClient(
          pipe,
          clientToServer,
          onAbortClose: () =>
          {
            aborted = true;
            pipe.CompleteWrite();
          });

      await Assert.ThrowsAsync<TimeoutException>(() =>
          client.SubscribeAsync(
              "personal.kdbx",
              onInitialStat: _ => Task.CompletedTask,
              onChanged: _ => Task.CompletedTask,
              onHeartbeat: () =>
              {
                heartbeats++;
                return Task.CompletedTask;
              },
              heartbeatTimeout: TimeSpan.FromMilliseconds(200)));

      Assert.Equal(1, heartbeats);
      Assert.True(aborted);
    }

    [Fact]
    public async Task Subscribe_CancellationInvokesAbortImmediatelyAndExitsCleanly()
    {
      using var pipe = new BlockingPipeStream();
      pipe.Push(TestServerFrameBuilder.HelloOk(1, 1, "keepasswm-server/0.1.0", 67_108_864UL));
      pipe.Push(TestServerFrameBuilder.StatOk(2, false));

      using var clientToServer = new MemoryStream();
      using var cts = new CancellationTokenSource();
      var initialSeen = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
      bool aborted = false;

      using var client = new KpwmSyncClient(
          pipe,
          clientToServer,
          onAbortClose: () =>
          {
            aborted = true;
            pipe.CompleteWrite();
          });

      Task subTask = client.SubscribeAsync(
          "personal.kdbx",
          onInitialStat: _ =>
          {
            initialSeen.TrySetResult(true);
            return Task.CompletedTask;
          },
          onChanged: _ => Task.CompletedTask,
          heartbeatTimeout: TimeSpan.FromSeconds(10),
          ct: cts.Token);

      await initialSeen.Task.WaitAsync(TimeSpan.FromSeconds(3));
      cts.Cancel();

      await Assert.ThrowsAnyAsync<OperationCanceledException>(() => subTask.WaitAsync(TimeSpan.FromSeconds(3)));
      Assert.True(aborted);
    }

    [Fact]
    public async Task Subscribe_StalledHelloHandshake_TriggersWatchdogTimeoutAndAbortsSession()
    {
      using var pipe = new BlockingPipeStream(); // Never sends HelloOk
      using var clientToServer = new MemoryStream();
      bool aborted = false;

      using var client = new KpwmSyncClient(
          pipe,
          clientToServer,
          onAbortClose: () =>
          {
            aborted = true;
            pipe.CompleteWrite();
          });

      await Assert.ThrowsAsync<TimeoutException>(() =>
          client.SubscribeAsync(
              "personal.kdbx",
              onInitialStat: _ => Task.CompletedTask,
              onChanged: _ => Task.CompletedTask,
              heartbeatTimeout: TimeSpan.FromMilliseconds(200)));

      Assert.True(aborted);
      Assert.True(client.IsSessionAborted);
    }

    [Fact]
    public async Task GetToStream_HeaderReadEof_AbortsSessionImmediately()
    {
      using var serverToClient = new MemoryStream(Array.Empty<byte>());
      using var clientToServer = new MemoryStream();
      bool aborted = false;

      using var client = new KpwmSyncClient(serverToClient, clientToServer, onAbortClose: () => aborted = true);
      await Assert.ThrowsAsync<EndOfStreamException>(() => client.GetToStreamAsync("personal.kdbx", new MemoryStream()));
      Assert.True(aborted);
      Assert.True(client.IsSessionAborted);
    }

    [Fact]
    public async Task Ping_MismatchedIdError_AbortsSession()
    {
      using var serverToClient = new MemoryStream();
      serverToClient.Write(TestServerFrameBuilder.Error(999, 1, "bad request"));
      serverToClient.Position = 0;

      using var clientToServer = new MemoryStream();
      bool aborted = false;

      using var client = new KpwmSyncClient(serverToClient, clientToServer, onAbortClose: () => aborted = true);
      await Assert.ThrowsAsync<KpwmSyncServerException>(() => client.PingAsync());
      Assert.True(aborted);
      Assert.True(client.IsSessionAborted);
    }

    [Fact]
    public async Task Subscribe_CallbackException_AbortsSession()
    {
      byte[] sha = SHA256.HashData(MakeValidKdbx(64));
      using var serverToClient = new MemoryStream();
      serverToClient.Write(TestServerFrameBuilder.HelloOk(1, 1, "keepasswm-server/0.1.0", 67_108_864UL));
      serverToClient.Write(TestServerFrameBuilder.StatOk(2, false));
      serverToClient.Write(TestServerFrameBuilder.ChangedEvent("personal.kdbx", true, sha, 64UL, 1_770_000_000L));
      serverToClient.Position = 0;

      using var clientToServer = new MemoryStream();
      bool aborted = false;

      using var client = new KpwmSyncClient(serverToClient, clientToServer, onAbortClose: () => aborted = true);
      await Assert.ThrowsAsync<InvalidOperationException>(() =>
          client.SubscribeAsync(
              "personal.kdbx",
              onInitialStat: _ => Task.CompletedTask,
              onChanged: _ => throw new InvalidOperationException("boom"),
              heartbeatTimeout: TimeSpan.FromSeconds(5)));

      Assert.True(aborted);
      Assert.True(client.IsSessionAborted);
    }

    [Fact]
    public async Task Subscribe_StalledSubscribeWrite_TriggersWatchdogTimeoutAndAbortsSession()
    {
      using var serverToClient = new MemoryStream();
      serverToClient.Write(TestServerFrameBuilder.HelloOk(1, 1, "keepasswm-server/0.1.0", 67_108_864UL));
      serverToClient.Position = 0;

      using var clientToServer = new BlockOnSecondWriteStream();
      bool aborted = false;

      using var client = new KpwmSyncClient(
          serverToClient,
          clientToServer,
          onAbortClose: () =>
          {
            aborted = true;
            clientToServer.ReleaseBlockedWrite();
          });

      await Assert.ThrowsAsync<TimeoutException>(() =>
          client.SubscribeAsync(
              "personal.kdbx",
              onInitialStat: _ => Task.CompletedTask,
              onChanged: _ => Task.CompletedTask,
              heartbeatTimeout: TimeSpan.FromMilliseconds(200)));

      Assert.True(aborted);
      Assert.True(client.IsSessionAborted);
    }

    private sealed class BlockOnSecondWriteStream : Stream
    {
      private int _writeCount;
      private readonly TaskCompletionSource<bool> _release = new(TaskCreationOptions.RunContinuationsAsynchronously);

      public void ReleaseBlockedWrite() => _release.TrySetResult(true);

      public override bool CanRead => false;
      public override bool CanSeek => false;
      public override bool CanWrite => true;
      public override long Length => 0;
      public override long Position { get => 0; set => throw new NotSupportedException(); }
      public override void Flush() { }
      public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
      public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
      public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
      public override void SetLength(long value) => throw new NotSupportedException();
      public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();

      public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
      {
        int n = Interlocked.Increment(ref _writeCount);
        if (n >= 2)
        {
          using CancellationTokenRegistration reg = cancellationToken.Register(() => _release.TrySetCanceled(cancellationToken));
          await _release.Task.ConfigureAwait(false);
          throw new IOException("Write stream closed.");
        }
      }

      public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        => new ValueTask(WriteAsync(buffer.ToArray(), 0, buffer.Length, cancellationToken));
    }
  }
}
