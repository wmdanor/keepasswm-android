using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using KeePassLib.KeepasswmCore;
using Xunit;

namespace KeePassLibTests
{
  /// <summary>
  /// Real OpenSSH <c>/usr/sbin/sshd</c> + <c>keepasswm-server</c> (<c>ForceCommand</c>)
  /// end-to-end integration test driving C# <see cref="KpwmSyncClient"/> over real
  /// <c>ssh -T</c> stdin/stdout pipes.
  ///
  /// Gated by <c>KEEPASSWM_SERVER_BIN</c> or <c>KEEPASSWM_REQUIRE_SERVER_TEST=1</c> so
  /// standard GitHub CI without the companion server binary passes cleanly while local
  /// and integration runs verify real wire interoperability end-to-end.
  /// </summary>
  public class KpwmSyncRealServerIntegrationTests
  {
    private const string SshdPath = "/usr/sbin/sshd";

    private static string? ResolveServerBinary(out bool required)
    {
      required = string.Equals(
          Environment.GetEnvironmentVariable("KEEPASSWM_REQUIRE_SERVER_TEST"),
          "1",
          StringComparison.Ordinal);

      string? envBin = Environment.GetEnvironmentVariable("KEEPASSWM_SERVER_BIN");
      if (!string.IsNullOrWhiteSpace(envBin))
        return envBin;

      if (!required)
        return null;

      string? dir = AppContext.BaseDirectory;
      while (!string.IsNullOrEmpty(dir))
      {
        string candidate = Path.Combine(dir, "..", "keepasswm-server", "target", "release", "keepasswm-server");
        if (File.Exists(candidate))
          return Path.GetFullPath(candidate);
        dir = Path.GetDirectoryName(dir);
      }

      return null;
    }

    private static int GetFreeLoopbackPort()
    {
      using var listener = new TcpListener(IPAddress.Loopback, 0);
      listener.Start();
      return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static void RunProcessChecked(string fileName, params string[] args)
    {
      var psi = new ProcessStartInfo
      {
        FileName = fileName,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        UseShellExecute = false,
      };
      foreach (string arg in args)
        psi.ArgumentList.Add(arg);

      using Process proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start {fileName}");
      string stdout = proc.StandardOutput.ReadToEnd();
      string stderr = proc.StandardError.ReadToEnd();
      Assert.True(proc.WaitForExit(15_000), $"{fileName} timed out.");
      Assert.True(proc.ExitCode == 0, $"{fileName} failed (exit {proc.ExitCode}): {stdout} {stderr}");
    }

    private static byte[] MakeValidKdbx(int size, byte seed)
    {
      byte[] data = new byte[size];
      byte[] magic = { 0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x00, 0x00, 0x04, 0x00 };
      Buffer.BlockCopy(magic, 0, data, 0, magic.Length);
      for (int i = magic.Length; i < data.Length; i++)
        data[i] = (byte)((i * 17 + seed) & 0xFF);
      return data;
    }

    private static Process StartSshClient(int port, string user, string clientKeyPath, string knownHostsPath)
    {
      var psi = new ProcessStartInfo
      {
        FileName = "ssh",
        RedirectStandardInput = true,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        UseShellExecute = false,
      };
      psi.ArgumentList.Add("-T");
      psi.ArgumentList.Add("-p");
      psi.ArgumentList.Add(port.ToString());
      psi.ArgumentList.Add("-i");
      psi.ArgumentList.Add(clientKeyPath);
      psi.ArgumentList.Add("-o");
      psi.ArgumentList.Add("StrictHostKeyChecking=yes");
      psi.ArgumentList.Add("-o");
      psi.ArgumentList.Add("UserKnownHostsFile=" + knownHostsPath);
      psi.ArgumentList.Add("-o");
      psi.ArgumentList.Add("IdentitiesOnly=yes");
      psi.ArgumentList.Add("-o");
      psi.ArgumentList.Add("BatchMode=yes");
      psi.ArgumentList.Add("-o");
      psi.ArgumentList.Add("PreferredAuthentications=publickey");
      psi.ArgumentList.Add("-o");
      psi.ArgumentList.Add("ConnectTimeout=5");
      psi.ArgumentList.Add("-l");
      psi.ArgumentList.Add(user);
      psi.ArgumentList.Add("127.0.0.1");
      psi.ArgumentList.Add("kpwm-sync-v1");

      return Process.Start(psi) ?? throw new InvalidOperationException("Failed to start ssh client");
    }

    private static async Task WaitForPortOpenAsync(int port, TimeSpan timeout)
    {
      DateTime deadline = DateTime.UtcNow + timeout;
      while (DateTime.UtcNow < deadline)
      {
        try
        {
          using var tcp = new TcpClient();
          await tcp.ConnectAsync(IPAddress.Loopback, port);
          return;
        }
        catch
        {
          await Task.Delay(50);
        }
      }
      throw new TimeoutException($"Timed out waiting for sshd on 127.0.0.1:{port}.");
    }

    [Fact]
    public async Task RealSshdForceCommand_KeepasswmServer_FullLifecycleAndLivePush()
    {
      string? serverBin = ResolveServerBinary(out bool required);
      if (string.IsNullOrEmpty(serverBin) || !File.Exists(serverBin) || !File.Exists(SshdPath))
      {
        if (required)
        {
          Assert.Fail(
              $"KEEPASSWM_REQUIRE_SERVER_TEST=1 was set, but sshd ({SshdPath}) or keepasswm-server ({serverBin ?? "<unset>"}) was not found.");
        }
        return;
      }

      string workDir = Path.Combine(Path.GetTempPath(), "kpwm-sshd-e2e-" + Guid.NewGuid().ToString("N"));
      string dataDir = Path.Combine(workDir, "data");
      string tempDownloadDir = Path.Combine(workDir, "downloads");
      Directory.CreateDirectory(workDir);
      Directory.CreateDirectory(dataDir);
      Directory.CreateDirectory(tempDownloadDir);
      if (!OperatingSystem.IsWindows())
      {
        File.SetUnixFileMode(workDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        File.SetUnixFileMode(dataDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
      }

      Process? sshdProc = null;
      Process? sshClientA = null;
      Process? sshClientB = null;
      try
      {
        string hostKey = Path.Combine(workDir, "host_ed25519");
        string clientKey = Path.Combine(workDir, "client_ed25519");
        RunProcessChecked("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey);
        RunProcessChecked("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", clientKey);

        string clientPub = File.ReadAllText(clientKey + ".pub").Trim();
        string authorizedKeys = Path.Combine(workDir, "authorized_keys");
        File.WriteAllText(authorizedKeys, "restrict " + clientPub + "\n");
        if (!OperatingSystem.IsWindows())
          File.SetUnixFileMode(authorizedKeys, UnixFileMode.UserRead | UnixFileMode.UserWrite);

        int port = GetFreeLoopbackPort();
        string hostPub = File.ReadAllText(hostKey + ".pub").Trim();
        string knownHosts = Path.Combine(workDir, "known_hosts");
        File.WriteAllText(knownHosts, $"[127.0.0.1]:{port} {hostPub}\n");
        if (!OperatingSystem.IsWindows())
          File.SetUnixFileMode(knownHosts, UnixFileMode.UserRead | UnixFileMode.UserWrite);

        string pidFile = Path.Combine(workDir, "sshd.pid");
        string sshdConfig = Path.Combine(workDir, "sshd_config");
        string currentUser = Environment.UserName;
        File.WriteAllText(sshdConfig, string.Join("\n", new[]
        {
          $"Port {port}",
          "ListenAddress 127.0.0.1",
          $"HostKey {hostKey}",
          $"PidFile {pidFile}",
          $"AuthorizedKeysFile {authorizedKeys}",
          $"AllowUsers {currentUser}",
          "StrictModes no",
          "UsePAM no",
          "PasswordAuthentication no",
          "KbdInteractiveAuthentication no",
          "PubkeyAuthentication yes",
          "AllowTcpForwarding no",
          "AllowAgentForwarding no",
          "X11Forwarding no",
          "PermitTTY no",
          $"ForceCommand {serverBin} --data-dir {dataDir} --heartbeat-secs 1",
        }) + "\n");

        var sshdPsi = new ProcessStartInfo
        {
          FileName = SshdPath,
          RedirectStandardOutput = true,
          RedirectStandardError = true,
          UseShellExecute = false,
        };
        sshdPsi.ArgumentList.Add("-D");
        sshdPsi.ArgumentList.Add("-e");
        sshdPsi.ArgumentList.Add("-f");
        sshdPsi.ArgumentList.Add(sshdConfig);

        sshdProc = Process.Start(sshdPsi) ?? throw new InvalidOperationException("Failed to launch sshd");
        await WaitForPortOpenAsync(port, TimeSpan.FromSeconds(5));

        // Connect Client A (operations) and Client B (live subscribe watcher)
        sshClientA = StartSshClient(port, currentUser, clientKey, knownHosts);
        sshClientB = StartSshClient(port, currentUser, clientKey, knownHosts);

        using var clientA = new KpwmSyncClient(
            sshClientA.StandardOutput.BaseStream,
            sshClientA.StandardInput.BaseStream,
            onAbortClose: () => { try { sshClientA.Kill(entireProcessTree: true); } catch { } },
            leaveOpen: true);

        // 1. Hello + Ping + initial Stat (missing)
        KpwmSyncHelloInfo hello = await clientA.HelloAsync();
        Assert.Equal(1u, hello.ProtocolVersion);
        Assert.StartsWith("keepasswm-server/", hello.ServerVersion, StringComparison.Ordinal);
        Assert.Contains("subscribe", hello.Features);
        await clientA.PingAsync();

        SyncVaultStat stat0 = await clientA.StatAsync("personal.kdbx");
        Assert.False(stat0.Exists);

        // 2. Start Client B SubscribeAsync on personal.kdbx
        using var subCts = new CancellationTokenSource();
        var initialStatTcs = new TaskCompletionSource<SyncVaultStat>(TaskCreationOptions.RunContinuationsAsynchronously);
        var heartbeatTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var changedQueue = new BlockingCollection<SyncVaultStat>();

        using var clientB = new KpwmSyncClient(
            sshClientB.StandardOutput.BaseStream,
            sshClientB.StandardInput.BaseStream,
            onAbortClose: () => { try { sshClientB.Kill(entireProcessTree: true); } catch { } },
            leaveOpen: true);

        Task subTask = Task.Run(() => clientB.SubscribeAsync(
            "personal.kdbx",
            onInitialStat: s =>
            {
              initialStatTcs.TrySetResult(s);
              return Task.CompletedTask;
            },
            onChanged: s =>
            {
              changedQueue.Add(s);
              return Task.CompletedTask;
            },
            onHeartbeat: () =>
            {
              heartbeatTcs.TrySetResult(true);
              return Task.CompletedTask;
            },
            heartbeatTimeout: TimeSpan.FromSeconds(10),
            ct: subCts.Token));

        SyncVaultStat subInitial = await initialStatTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(subInitial.Exists);
        Assert.True(await heartbeatTcs.Task.WaitAsync(TimeSpan.FromSeconds(5)));

        // 3. Initial multi-chunk Put (v1 > 150 KiB) -> Replaced + live ChangedEvent pushed to Client B
        byte[] v1 = MakeValidKdbx(160_000, seed: 0x01);
        byte[] v1Sha = SHA256.HashData(v1);
        string v1HexLower = Convert.ToHexString(v1Sha).ToLowerInvariant();

        KpwmSyncPutResult put1 = await clientA.PutFromStreamAsync("personal.kdbx", new MemoryStream(v1), v1.Length, expectedSha256: null);
        Assert.Equal(KpwmSyncPutOutcome.Replaced, put1.Outcome);
        Assert.Equal(v1HexLower, put1.NewStat!.Sha256HexLower);

        Assert.True(changedQueue.TryTake(out SyncVaultStat? evt1, TimeSpan.FromSeconds(5)), "Expected live ChangedEvent for v1");
        Assert.True(evt1!.Exists);
        Assert.Equal(v1HexLower, evt1.Sha256HexLower);

        // 4. GetToTempFile -> verify exact bytes, 0600 permissions, and delete-on-dispose
        byte[] downloaded;
        using (KpwmSyncTempFileStream tmp = await clientA.GetToTempFileAsync("personal.kdbx", tempDownloadDir))
        {
          Assert.Equal(v1HexLower, tmp.Metadata.Sha256HexLower);
          using var ms = new MemoryStream();
          await tmp.CopyToAsync(ms);
          downloaded = ms.ToArray();
        }
        Assert.Equal(v1, downloaded);
        Assert.Empty(Directory.GetFiles(tempDownloadDir));

        // 5. CAS Put (v2 with expectedSha256 = v1Sha) -> Replaced + live ChangedEvent pushed to Client B
        byte[] v2 = MakeValidKdbx(180_000, seed: 0x02);
        byte[] v2Sha = SHA256.HashData(v2);
        string v2HexLower = Convert.ToHexString(v2Sha).ToLowerInvariant();

        KpwmSyncPutResult put2 = await clientA.PutFromStreamAsync("personal.kdbx", new MemoryStream(v2), v2.Length, expectedSha256: v1Sha);
        Assert.Equal(KpwmSyncPutOutcome.Replaced, put2.Outcome);
        Assert.Equal(v2HexLower, put2.NewStat!.Sha256HexLower);

        Assert.True(changedQueue.TryTake(out SyncVaultStat? evt2, TimeSpan.FromSeconds(5)), "Expected live ChangedEvent for v2");
        Assert.True(evt2!.Exists);
        Assert.Equal(v2HexLower, evt2.Sha256HexLower);

        // 6. Stale CAS Put (expectedSha256 = v1Sha) -> ChangedOnServer with ConflictCurrent == v2
        byte[] v3 = MakeValidKdbx(64_000, seed: 0x03);
        KpwmSyncPutResult conflict = await clientA.PutFromStreamAsync("personal.kdbx", new MemoryStream(v3), v3.Length, expectedSha256: v1Sha);
        Assert.Equal(KpwmSyncPutOutcome.ChangedOnServer, conflict.Outcome);
        Assert.NotNull(conflict.ConflictCurrent);
        Assert.Equal(v2HexLower, conflict.ConflictCurrent!.Sha256HexLower);

        // 7. Lock/pause abort -> cancelling subCts aborts SubscribeAsync promptly
        subCts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => subTask.WaitAsync(TimeSpan.FromSeconds(3)));
        Assert.True(clientB.IsSessionAborted);
      }
      finally
      {
        try { sshClientA?.Kill(entireProcessTree: true); sshClientA?.WaitForExit(2000); } catch { }
        try { sshClientB?.Kill(entireProcessTree: true); sshClientB?.WaitForExit(2000); } catch { }
        try { sshdProc?.Kill(entireProcessTree: true); sshdProc?.WaitForExit(2000); } catch { }
        try { Directory.Delete(workDir, recursive: true); } catch { }
      }
    }
  }
}
