// This file is part of Keepass2Android, Copyright 2025 Philipp Crocoll.
//
//   Keepass2Android is free software: you can redistribute it and/or modify
//   it under the terms of the GNU General Public License as published by
//   the Free Software Foundation, either version 3 of the License, or
//   (at your option) any later version.
//
//   Keepass2Android is distributed in the hope that it will be useful,
//   but WITHOUT ANY WARRANTY; without even the implied warranty of
//   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//   GNU General Public License for more details.
//
//   You should have received a copy of the GNU General Public License
//   along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using Android.Content;
using KeePassLib.KeepasswmCore;
using KeePassLib.Serialization;
using KeePassLib.Utility;
#if !EXCLUDE_JAVAFILESTORAGE

namespace keepass2android.Io
{
  public sealed class VaultSshIdentityMaterial
  {
    public string Name { get; set; } = string.Empty;
    public byte[]? PrivateKey { get; set; }
    public byte[]? PublicKey { get; set; }
    public byte[]? Passphrase { get; set; }

    public void Wipe()
    {
      if (PrivateKey != null)
      {
        MemUtil.ZeroByteArray(PrivateKey);
        PrivateKey = null;
      }
      if (PublicKey != null)
      {
        MemUtil.ZeroByteArray(PublicKey);
        PublicKey = null;
      }
      if (Passphrase != null)
      {
        MemUtil.ZeroByteArray(Passphrase);
        Passphrase = null;
      }
    }
  }

  public class SftpFileStorage : JavaFileStorage, IConditionalReplace, IAuthoritativeRemoteHashStorage
  {
    public static Func<string, string, int, string, IReadOnlyList<VaultSshIdentityMaterial>>? VaultIdentityResolver { get; set; }
    public static Func<bool>? IsVaultUnlockedForSftp { get; set; }

    public static bool IsVaultKeyPath(IOConnectionInfo? ioc) => SftpVaultKeyPath.IsVaultKeyPath(ioc?.Path);
    public static bool IsKpwmSyncPath(IOConnectionInfo? ioc) => KpwmSyncUriHelper.TryIsKpwmSyncPath(ioc?.Path);

    private readonly Context _appContext;

    public SftpFileStorage(Context ctx, IKp2aApp app, bool debugEnabled) :
        base(new Keepass2android.Javafilestorage.SftpStorage(ctx.ApplicationContext), app)
    {
      _appContext = ctx.ApplicationContext ?? ctx;
      var storage = BaseStorage;
      if (storage != null)
      {
        storage.SetVaultSshIdentityProvider(new VaultSshIdentityProviderAdapter());
        if (debugEnabled)
        {
          string? logFilename = null;
          if (Kp2aLog.LogToFile)
          {
            logFilename = Kp2aLog.LogFilename;
          }
          storage.SetJschLogging(true, logFilename);
        }
        else
        {
          storage.SetJschLogging(false, null);
        }
      }
    }

    private Keepass2android.Javafilestorage.SftpStorage? BaseStorage
    {
      get
      {
        return _jfs as Keepass2android.Javafilestorage.SftpStorage;
      }
    }

    private static long _lastTempSweepUtcTicks;

    private string GetSyncTempDir()
    {
      string baseCache = _appContext.CacheDir?.AbsolutePath ?? Path.GetTempPath();
      string dir = Path.Combine(baseCache, "kpwm-sync");
      Directory.CreateDirectory(dir);
      SweepStaleTempFilesBestEffort(dir);
      return dir;
    }

    private static void SweepStaleTempFilesBestEffort(string dir)
    {
      long nowTicks = DateTime.UtcNow.Ticks;
      long prevTicks = System.Threading.Interlocked.Read(ref _lastTempSweepUtcTicks);
      if (nowTicks - prevTicks < TimeSpan.FromMinutes(15).Ticks)
        return;
      if (System.Threading.Interlocked.CompareExchange(ref _lastTempSweepUtcTicks, nowTicks, prevTicks) != prevTicks)
        return;

      try
      {
        DateTime cutoffUtc = DateTime.UtcNow.AddHours(-1);
        foreach (string file in Directory.EnumerateFiles(dir, "kpwm-*.tmp"))
        {
          try
          {
            if (File.GetLastWriteTimeUtc(file) < cutoffUtc)
              File.Delete(file);
          }
          catch
          {
          }
        }
      }
      catch
      {
      }
    }

    public Keepass2android.Javafilestorage.SshExecSession OpenSyncExecSession(
        IOConnectionInfo ioc,
        bool allowInteractivePrompt,
        Keepass2android.Javafilestorage.SshExecCancelToken? cancelToken = null)
    {
      if (ioc == null)
        throw new ArgumentNullException(nameof(ioc));
      string path = IocToPath(ioc);
      if (!KpwmSyncUriHelper.IsKpwmSyncPath(path))
        throw new ArgumentException("Sync exec session requires transport=kpwm-sync-v1.");

      try
      {
        var session = BaseStorage!.OpenSyncExecSession(path, allowInteractivePrompt, cancelToken);
        if (session == null)
          throw new IOException("Failed to open SSH exec sync session.");
        return session;
      }
      catch (Java.Lang.Exception e)
      {
        throw LogAndConvertJavaException(e);
      }
    }

    public override bool UserShouldBackup
    {
      get { return true; }
    }

    public bool SupportsConditionalReplace => true;

    public bool SupportsAuthoritativeRemoteHash(IOConnectionInfo ioc)
    {
      return KpwmSyncUriHelper.TryIsKpwmSyncPath(ioc?.Path);
    }

    private static readonly TimeSpan SyncMetadataTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan SyncTransferTimeout = TimeSpan.FromSeconds(120);

    public bool TryGetAuthoritativeRemoteSha256(IOConnectionInfo ioc, out string? sha256Hex, out bool exists)
    {
      string path = IocToPath(ioc);
      if (!KpwmSyncUriHelper.IsKpwmSyncPath(path))
      {
        sha256Hex = null;
        exists = false;
        return false;
      }

      SyncVaultStat stat = RunSyncOperation(ioc, allowInteractivePrompt: true, SyncMetadataTimeout, async (client, vault, ct) =>
      {
        await client.HelloAsync(ct).ConfigureAwait(false);
        return await client.StatAsync(vault, ct).ConfigureAwait(false);
      });

      exists = stat.Exists;
      sha256Hex = stat.Exists ? stat.Sha256HexUpper : null;
      return true;
    }

    public override string? GetCurrentFileVersionFast(IOConnectionInfo ioc)
    {
      string path = IocToPath(ioc);
      if (KpwmSyncUriHelper.IsKpwmSyncPath(path))
      {
        SyncVaultStat stat = RunSyncOperation(ioc, allowInteractivePrompt: true, SyncMetadataTimeout, async (client, vault, ct) =>
        {
          await client.HelloAsync(ct).ConfigureAwait(false);
          return await client.StatAsync(vault, ct).ConfigureAwait(false);
        });
        return stat.Exists ? stat.Sha256HexUpper : null;
      }

      return base.GetCurrentFileVersionFast(ioc);
    }

    public override Stream OpenFileForRead(IOConnectionInfo ioc)
    {
      string path = IocToPath(ioc);
      if (KpwmSyncUriHelper.IsKpwmSyncPath(path))
      {
        string tempDir = GetSyncTempDir();
        return RunSyncOperation(ioc, allowInteractivePrompt: true, SyncTransferTimeout, async (client, vault, ct) =>
        {
          await client.HelloAsync(ct).ConfigureAwait(false);
          return (Stream)await client.GetToTempFileAsync(vault, tempDir, ct).ConfigureAwait(false);
        });
      }

      return base.OpenFileForRead(ioc);
    }

    public bool ReplaceIfUnchanged(IOConnectionInfo ioc, byte[] data, string expectedHash)
    {
      string path = IocToPath(ioc);
      if (KpwmSyncUriHelper.IsKpwmSyncPath(path))
      {
        if (data == null)
          throw new ArgumentNullException(nameof(data));

        byte[]? expectedSha256Bytes = ParseExpectedSha256(expectedHash);
        KpwmSyncPutResult result = RunSyncOperation(ioc, allowInteractivePrompt: true, SyncTransferTimeout, async (client, vault, ct) =>
        {
          await client.HelloAsync(ct).ConfigureAwait(false);
          using var source = new MemoryStream(data, writable: false);
          return await client.PutFromStreamAsync(vault, source, data.Length, expectedSha256Bytes, ct).ConfigureAwait(false);
        });
        return result.Outcome == KpwmSyncPutOutcome.Replaced;
      }

      try
      {
        return BaseStorage!.ReplaceFile(path, data, expectedHash);
      }
      catch (Java.Lang.Exception e)
      {
        throw LogAndConvertJavaException(e);
      }
    }

    public override IWriteTransaction OpenWriteTransaction(IOConnectionInfo ioc, bool useFileTransaction)
    {
      string path = IocToPath(ioc);
      if (KpwmSyncUriHelper.IsKpwmSyncPath(path))
      {
        return new KpwmSyncWriteTransaction(this, ioc, GetSyncTempDir());
      }

      return base.OpenWriteTransaction(ioc, useFileTransaction);
    }

    public override FileDescription GetFileDescription(IOConnectionInfo ioc)
    {
      string path = IocToPath(ioc);
      if (KpwmSyncUriHelper.IsKpwmSyncPath(path))
      {
        if (!KpwmSyncUriHelper.TryExtractVaultName(path, out string vaultName, out string? error))
          throw new ArgumentException(error ?? "Invalid vault name.");

        SyncVaultStat stat = RunSyncOperation(ioc, allowInteractivePrompt: true, SyncMetadataTimeout, async (client, vault, ct) =>
        {
          await client.HelloAsync(ct).ConfigureAwait(false);
          return await client.StatAsync(vault, ct).ConfigureAwait(false);
        });

        if (!stat.Exists)
          throw new FileNotFoundException("Remote vault not found.");

        long clampedMtime = Math.Clamp(
            stat.Mtime,
            DateTimeOffset.MinValue.ToUnixTimeSeconds(),
            DateTimeOffset.MaxValue.ToUnixTimeSeconds());

        return new FileDescription
        {
          CanRead = true,
          CanWrite = true,
          DisplayName = vaultName,
          IsDirectory = false,
          LastModified = DateTimeOffset.FromUnixTimeSeconds(clampedMtime).UtcDateTime,
          Path = path,
          SizeInBytes = (long)Math.Min(stat.Size, (ulong)long.MaxValue),
        };
      }

      return base.GetFileDescription(ioc);
    }

    public override IEnumerable<FileDescription> ListContents(IOConnectionInfo ioc)
    {
      if (KpwmSyncUriHelper.IsKpwmSyncPath(IocToPath(ioc)))
        throw new NotSupportedException("Directory listing is not supported by KeePassWM Sync Server (kpwm-sync-v1).");

      return base.ListContents(ioc);
    }

    public override void CreateDirectory(IOConnectionInfo ioc, string newDirName)
    {
      if (KpwmSyncUriHelper.IsKpwmSyncPath(IocToPath(ioc)))
        throw new NotSupportedException("Creating directories is not supported by KeePassWM Sync Server (kpwm-sync-v1).");

      base.CreateDirectory(ioc, newDirName);
    }

    public override void Delete(IOConnectionInfo ioc)
    {
      if (KpwmSyncUriHelper.IsKpwmSyncPath(IocToPath(ioc)))
        throw new NotSupportedException("Deleting vaults is not supported by KeePassWM Sync Server (kpwm-sync-v1).");

      base.Delete(ioc);
    }

    private static byte[]? ParseExpectedSha256(string? expectedHash)
    {
      if (string.IsNullOrEmpty(expectedHash) || string.Equals(expectedHash, IConditionalReplace.NoFile, StringComparison.Ordinal))
        return null;

      if (expectedHash.Length != 64)
        throw new ArgumentException("Expected SHA-256 hash must be 64 hexadecimal characters.");

      byte[] bytes = Convert.FromHexString(expectedHash);
      if (bytes.Length != 32)
        throw new ArgumentException("Expected SHA-256 hash must decode to 32 bytes.");
      return bytes;
    }

    private T RunSyncOperation<T>(
        IOConnectionInfo ioc,
        bool allowInteractivePrompt,
        TimeSpan timeout,
        Func<KpwmSyncClient, string, System.Threading.CancellationToken, Task<T>> action)
    {
      string path = IocToPath(ioc);
      if (!KpwmSyncUriHelper.TryExtractVaultName(path, out string vaultName, out string? err))
        throw new ArgumentException(err ?? "Invalid sync vault filename.");

      if (Java.Lang.Thread.Interrupted())
        throw new Java.Lang.InterruptedException("Sync operation interrupted.");

      var cts = new System.Threading.CancellationTokenSource();
      var done = new System.Threading.ManualResetEventSlim(false);
      var connectCancel = new Keepass2android.Javafilestorage.SshExecCancelToken();
      Keepass2android.Javafilestorage.SshExecSession? activeSession = null;
      bool resultClaimed = false;

      Task<T> opTask = Task.Run(async () =>
      {
        Keepass2android.Javafilestorage.SshExecSession? session = null;
        System.Threading.CancellationTokenRegistration cancelReg = cts.Token.Register(() =>
        {
          try { connectCancel.Cancel(); } catch { }
          try { System.Threading.Volatile.Read(ref activeSession)?.Close(); } catch { }
        });

        try
        {
          cts.Token.ThrowIfCancellationRequested();

          session = BaseStorage!.OpenSyncExecSession(path, allowInteractivePrompt, connectCancel);
          if (session == null)
            throw new IOException("Failed to open SSH exec sync session.");

          System.Threading.Volatile.Write(ref activeSession, session);

          if (cts.IsCancellationRequested)
          {
            session.Close();
            cts.Token.ThrowIfCancellationRequested();
          }

          using Stream? inputStream = session.InputStream;
          using Stream? outputStream = session.OutputStream;
          if (inputStream == null || outputStream == null)
            throw new IOException("Failed to open SSH exec sync streams.");

          Keepass2android.Javafilestorage.SshExecSession liveSession = session;
          using var client = new KpwmSyncClient(
              inputStream,
              outputStream,
              onAbortClose: () => liveSession.Close(),
              leaveOpen: true);

          return await action(client, vaultName, cts.Token).ConfigureAwait(false);
        }
        finally
        {
          System.Threading.Volatile.Write(ref activeSession, null);
          // Dispose registration first (blocks until any running callback finishes) before JNI Dispose.
          try { cancelReg.Dispose(); } catch { }
          if (session != null)
          {
            try { session.Close(); } catch { }
            try { session.Dispose(); } catch { }
          }
          try { done.Set(); } catch { }
        }
      });

      try
      {
        SyncWaitOutcome waitOutcome = SyncOperationWaiter.Wait(
            done,
            timeout,
            consumeThreadInterrupt: () => Java.Lang.Thread.Interrupted(),
            isInteractivePromptActive: () => allowInteractivePrompt && connectCancel.IsPromptActive,
            onCancel: () => cts.Cancel());

        if (waitOutcome == SyncWaitOutcome.Interrupted)
          throw new Java.Lang.InterruptedException("Sync operation interrupted.");
        if (waitOutcome == SyncWaitOutcome.TimedOut)
          throw new TimeoutException("Sync server operation timed out.");

        T result = opTask.GetAwaiter().GetResult();
        resultClaimed = true;
        return result;
      }
      catch (System.Threading.ThreadInterruptedException)
      {
        // Route abort strictly through cts.Cancel() -> cancelReg so cancelReg.Dispose() in opTask's
        // finally block always waits for abort callbacks before disposing JNI handles.
        try { cts.Cancel(); } catch { }
        throw new Java.Lang.InterruptedException("Sync operation interrupted.");
      }
      catch (Java.Lang.InterruptedException)
      {
        throw;
      }
      catch (Java.Lang.Exception e)
      {
        throw LogAndConvertJavaException(e);
      }
      catch (Exception e) when (e.InnerException is Java.Lang.Exception javaInner)
      {
        throw LogAndConvertJavaException(javaInner);
      }
      finally
      {
        bool claimed = resultClaimed;
        _ = opTask.ContinueWith(
            completed =>
            {
              if (!claimed && completed.Status == TaskStatus.RanToCompletion && completed.Result is IDisposable unclaimed)
              {
                try { unclaimed.Dispose(); } catch { }
              }
              try { connectCancel.Cancel(); } catch { }
              try { connectCancel.Dispose(); } catch { }
              try { done.Dispose(); } catch { }
              try { cts.Dispose(); } catch { }
            },
            TaskContinuationOptions.ExecuteSynchronously);
      }
    }

    private sealed class KpwmSyncWriteTransaction : IWriteTransaction
    {
      private readonly SftpFileStorage _storage;
      private readonly IOConnectionInfo _ioc;
      private readonly string _tempPath;
      private FileStream? _stream;
      private bool _disposed;

      public KpwmSyncWriteTransaction(SftpFileStorage storage, IOConnectionInfo ioc, string tempDir)
      {
        _storage = storage;
        _ioc = ioc;
        _tempPath = Path.Combine(tempDir, $"kpwm-put-{Guid.NewGuid():N}.tmp");
      }

      public Stream OpenFile()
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

        _stream = new FileStream(_tempPath, options);
        return _stream;
      }

      public void CommitWrite()
      {
        if (_stream != null)
        {
          try
          {
            if (_stream.CanWrite)
              _stream.Flush();
          }
          catch (ObjectDisposedException)
          {
          }
          try { _stream.Dispose(); } catch { }
          _stream = null;
        }

        var fileInfo = new FileInfo(_tempPath);
        if (!fileInfo.Exists || fileInfo.Length == 0)
          throw new IOException("No vault payload was written to the sync write transaction.");

        long length = fileInfo.Length;
        KpwmSyncPutResult result = _storage.RunSyncOperation(_ioc, allowInteractivePrompt: true, SyncTransferTimeout, async (client, vault, ct) =>
        {
          await client.HelloAsync(ct).ConfigureAwait(false);
          SyncVaultStat current = await client.StatAsync(vault, ct).ConfigureAwait(false);
          byte[]? expectedSha256 = current.Exists ? current.GetSha256Bytes() : null;

          using var readStream = new FileStream(_tempPath, FileMode.Open, FileAccess.Read, FileShare.None, KpwmSyncProtocol.StreamChunkBytes);
          return await client.PutFromStreamAsync(vault, readStream, length, expectedSha256, ct).ConfigureAwait(false);
        });

        if (result.Outcome == KpwmSyncPutOutcome.ChangedOnServer)
          throw new SourceFileChangedException();
      }

      public void Dispose()
      {
        if (_disposed)
          return;
        _disposed = true;
        try { _stream?.Dispose(); } catch { }
        _stream = null;
        try
        {
          if (File.Exists(_tempPath))
            File.Delete(_tempPath);
        }
        catch
        {
        }
      }
    }

    private sealed class VaultSshIdentityProviderAdapter : Java.Lang.Object, Keepass2android.Javafilestorage.IVaultSshIdentityProvider
    {
      public Keepass2android.Javafilestorage.VaultSshIdentity[] ResolveIdentities(
          string? keySelector,
          string? host,
          int port,
          string? username)
      {
        var resolver = VaultIdentityResolver;
        if (resolver == null)
          return Array.Empty<Keepass2android.Javafilestorage.VaultSshIdentity>();

        IReadOnlyList<VaultSshIdentityMaterial> materials = resolver(
            keySelector ?? "auto",
            host ?? string.Empty,
            port,
            username ?? string.Empty);

        if (materials == null || materials.Count == 0)
          return Array.Empty<Keepass2android.Javafilestorage.VaultSshIdentity>();

        var result = new List<Keepass2android.Javafilestorage.VaultSshIdentity>(materials.Count);
        try
        {
          foreach (var m in materials)
          {
            if (m == null || m.PrivateKey == null || m.PrivateKey.Length == 0)
              continue;
            result.Add(new Keepass2android.Javafilestorage.VaultSshIdentity(
                m.Name,
                m.PrivateKey,
                m.PublicKey,
                m.Passphrase));
          }
          return result.ToArray();
        }
        finally
        {
          foreach (var m in materials)
          {
            m?.Wipe();
          }
        }
      }
    }
  }
}
#endif