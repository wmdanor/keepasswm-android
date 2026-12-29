using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using KeePassLib.KeepasswmCore;
using Xunit;

namespace KeePassLibTests
{
  /// <summary>
  /// Executes all shared <c>kpwm-sync-v1</c> wire protocol vectors from
  /// <c>build/keepasswm-core/src/cases/sync-protocol/*.json</c> through
  /// <see cref="KeepasswmCoreClient"/> (<c>libkeepasswm_core.so</c>) and verifies
  /// <see cref="KpwmSyncUriHelper"/> URI/transport/vault-name rules.
  /// </summary>
  public class SyncProtocolSharedCasesTests
  {
    private static string FindSyncCasesDirectory()
    {
      string? dir = AppContext.BaseDirectory;
      while (!string.IsNullOrEmpty(dir))
      {
        string candidate = Path.Combine(dir, "build", "keepasswm-core", "src", "cases", "sync-protocol");
        if (Directory.Exists(candidate))
          return candidate;
        dir = Path.GetDirectoryName(dir);
      }

      throw new DirectoryNotFoundException(
          "Could not locate build/keepasswm-core/src/cases/sync-protocol. Run ./scripts/dev/build-core.sh host.");
    }

    private static JsonDocument LoadCaseFile(string fileName)
    {
      string path = Path.Combine(FindSyncCasesDirectory(), fileName);
      Assert.True(File.Exists(path), $"Missing shared sync-protocol case file: {path}");
      return JsonDocument.Parse(File.ReadAllText(path));
    }

    [Fact]
    public void SharedCase01_ValidClientRequests_ReEncodeByteForByteIdentically()
    {
      using JsonDocument doc = LoadCaseFile("01_valid_client_requests.json");
      JsonElement vectors = doc.RootElement.GetProperty("vectors");
      Assert.True(vectors.GetArrayLength() >= 12);

      // Map each vector id to its canonical structured inputs matching 01_valid_client_requests.json
      string maxVaultName = "A0_b-1.c2_" + new string('a', 113) + ".kdbx";
      Assert.Equal(128, maxVaultName.Length);

      var vectorInputs = new Dictionary<string, Func<SyncEncodeResult>>(StringComparer.Ordinal)
      {
        ["hello_v1"] = () => KeepasswmCoreClient.SyncEncodeHello(1UL, 1u),
        ["hello_future_v2"] = () => KeepasswmCoreClient.SyncEncodeHello(2UL, 2u),
        ["hello_zero_version"] = () => KeepasswmCoreClient.SyncEncodeHello(10UL, 0u),
        ["ping_zero_id"] = () => KeepasswmCoreClient.SyncEncodePing(0UL),
        ["ping_max_u64_id"] = () => KeepasswmCoreClient.SyncEncodePing(ulong.MaxValue),
        ["stat_min_vault_name"] = () => KeepasswmCoreClient.SyncEncodeStat(3UL, "a.kdbx"),
        ["stat_max_vault_name"] = () => KeepasswmCoreClient.SyncEncodeStat(4UL, maxVaultName),
        ["get_standard"] = () => KeepasswmCoreClient.SyncEncodeGet(5UL, "personal-2026_v1.kdbx"),
        ["put_initial_create_min_body"] = () => KeepasswmCoreClient.SyncEncodePut(6UL, "personal.kdbx", ReadOnlySpan<byte>.Empty, false, 12UL),
        ["put_cas_update_max_body"] = () => KeepasswmCoreClient.SyncEncodePutWithHexHash(
            7UL,
            "work.vault.kdbx",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            67_108_864UL),
        ["subscribe_standard"] = () => KeepasswmCoreClient.SyncEncodeSubscribe(8UL, "personal.kdbx"),
        ["unsubscribe_standard"] = () => KeepasswmCoreClient.SyncEncodeUnsubscribe(9UL, "personal.kdbx"),
      };

      int checkedCount = 0;
      foreach (JsonElement vec in vectors.EnumerateArray())
      {
        string id = vec.GetProperty("id").GetString()!;
        string expectedFramedHex = vec.GetProperty("framed_hex").GetString()!;
        Assert.True(vectorInputs.TryGetValue(id, out Func<SyncEncodeResult>? encoder), $"Unhandled vector id: {id}");

        SyncEncodeResult res = encoder!();
        Assert.True(res.Ok, $"Expected ok=true for vector '{id}', got error '{res.Error}'");
        Assert.NotNull(res.FrameBytes);
        string actualFramedHex = Convert.ToHexString(res.FrameBytes!).ToLowerInvariant();
        Assert.Equal(expectedFramedHex, actualFramedHex);
        checkedCount++;
      }

      Assert.Equal(vectorInputs.Count, checkedCount);
    }

    [Fact]
    public void SharedCase02_ValidServerMessages_DecodeFramedAndPayloadIdentically()
    {
      using JsonDocument doc = LoadCaseFile("02_valid_server_messages.json");
      JsonElement vectors = doc.RootElement.GetProperty("vectors");
      Assert.True(vectors.GetArrayLength() >= 15);

      foreach (JsonElement vec in vectors.EnumerateArray())
      {
        string id = vec.GetProperty("id").GetString()!;
        byte[] framed = Convert.FromHexString(vec.GetProperty("framed_hex").GetString()!);
        byte[] payload = Convert.FromHexString(vec.GetProperty("payload_hex").GetString()!);
        string expectedKind = vec.GetProperty("expected_kind").GetString()!;
        JsonElement expectedIdEl = vec.GetProperty("expected_id");
        ulong? expectedId = expectedIdEl.ValueKind == JsonValueKind.Null ? null : expectedIdEl.GetUInt64();
        JsonElement expectedBodyEl = vec.GetProperty("expected_body_bytes");
        ulong? expectedBodyBytes = expectedBodyEl.ValueKind == JsonValueKind.Null ? null : expectedBodyEl.GetUInt64();

        SyncDecodeResult fromFrame = KeepasswmCoreClient.SyncDecodeServerFrame(framed);
        SyncDecodeResult fromPayload = KeepasswmCoreClient.SyncDecodeServerPayload(payload);

        Assert.True(fromFrame.Ok, $"Frame decode failed for '{id}': {fromFrame.Error}");
        Assert.True(fromPayload.Ok, $"Payload decode failed for '{id}': {fromPayload.Error}");
        Assert.NotNull(fromFrame.Message);
        Assert.NotNull(fromPayload.Message);

        foreach (SyncServerMessage msg in new[] { fromFrame.Message!, fromPayload.Message! })
        {
          Assert.Equal(MapExpectedKind(expectedKind), msg.Kind);
          Assert.Equal(expectedId, msg.Id);
          if (expectedBodyBytes.HasValue)
          {
            Assert.Equal(SyncServerMessageKind.GetOk, msg.Kind);
            Assert.Equal(expectedBodyBytes.Value, msg.GetBodyBytes);
            Assert.Equal(expectedBodyBytes.Value, msg.GetSize);
            Assert.Equal(32, msg.GetSha256Span.Length);
          }
        }
      }
    }

    [Fact]
    public void SharedCase03_InvalidVaultNames_AllRejected()
    {
      using JsonDocument doc = LoadCaseFile("03_invalid_vault_names.json");
      JsonElement vectors = doc.RootElement.GetProperty("vectors");
      Assert.True(vectors.GetArrayLength() >= 20);

      foreach (JsonElement vec in vectors.EnumerateArray())
      {
        string id = vec.GetProperty("id").GetString()!;
        string value = vec.GetProperty("value").GetString()!;

        SyncVaultNameValidationResult res = KeepasswmCoreClient.SyncValidateVaultName(value);
        Assert.False(res.Valid, $"Expected invalid vault name for vector '{id}'");
        Assert.Equal("invalid_vault_name", res.Error);

        SyncEncodeResult encodeRes = KeepasswmCoreClient.SyncEncodeStat(1UL, value);
        Assert.False(encodeRes.Ok, $"Expected encode rejection for invalid vault name '{id}'");
        Assert.Equal("invalid_vault_name", encodeRes.Error);
      }
    }

    [Fact]
    public void SharedCase04_InvalidHashes_AllRejected()
    {
      using JsonDocument doc = LoadCaseFile("04_invalid_hashes.json");
      JsonElement vectors = doc.RootElement.GetProperty("vectors");
      Assert.True(vectors.GetArrayLength() >= 9);

      foreach (JsonElement vec in vectors.EnumerateArray())
      {
        string id = vec.GetProperty("id").GetString()!;
        string value = vec.GetProperty("value").GetString()!;

        SyncEncodeResult encodeRes = KeepasswmCoreClient.SyncEncodePutWithHexHash(1UL, "personal.kdbx", value, 12UL);
        Assert.False(encodeRes.Ok, $"Expected invalid hash rejection for vector '{id}'");
        Assert.Equal("invalid_vault_hash", encodeRes.Error);
      }
    }

    [Fact]
    public void SharedCase05_ClientEncodeBoundaryRejections_MatchSpec()
    {
      // Verify 05_invalid_client_frames.json exists and test client-side encode boundary errors
      // (body_too_small, body_too_large, invalid_vault_name, invalid_vault_hash).
      using JsonDocument doc = LoadCaseFile("05_invalid_client_frames.json");
      Assert.True(doc.RootElement.GetProperty("vectors").GetArrayLength() > 0);

      SyncEncodeResult tooSmall = KeepasswmCoreClient.SyncEncodePut(1UL, "personal.kdbx", ReadOnlySpan<byte>.Empty, false, 11UL);
      Assert.False(tooSmall.Ok);
      Assert.Equal("body_too_small", tooSmall.Error);

      SyncEncodeResult tooLarge = KeepasswmCoreClient.SyncEncodePut(1UL, "personal.kdbx", ReadOnlySpan<byte>.Empty, false, 67_108_865UL);
      Assert.False(tooLarge.Ok);
      Assert.Equal("body_too_large", tooLarge.Error);

      SyncEncodeResult zeroBody = KeepasswmCoreClient.SyncEncodePut(1UL, "personal.kdbx", ReadOnlySpan<byte>.Empty, false, 0UL);
      Assert.False(zeroBody.Ok);
      Assert.Equal("body_too_small", zeroBody.Error);
    }

    [Fact]
    public void SharedCase06_InvalidServerFrames_AllRejectedWithExactError()
    {
      using JsonDocument doc = LoadCaseFile("06_invalid_server_frames.json");
      JsonElement vectors = doc.RootElement.GetProperty("vectors");
      Assert.True(vectors.GetArrayLength() >= 40);

      foreach (JsonElement vec in vectors.EnumerateArray())
      {
        string id = vec.GetProperty("id").GetString()!;
        string expectedError = vec.GetProperty("expected_error").GetString()!;

        SyncDecodeResult res;
        if (vec.TryGetProperty("framed_hex", out JsonElement framedEl))
        {
          byte[] framed = Convert.FromHexString(framedEl.GetString()!);
          res = KeepasswmCoreClient.SyncDecodeServerFrame(framed);
        }
        else if (vec.TryGetProperty("payload_hex", out JsonElement payloadEl))
        {
          byte[] payload = Convert.FromHexString(payloadEl.GetString()!);
          res = KeepasswmCoreClient.SyncDecodeServerPayload(payload);
        }
        else if (vec.TryGetProperty("oversized_payload_bytes", out JsonElement oversizedEl))
        {
          int len = oversizedEl.GetInt32();
          byte[] oversized = new byte[len];
          res = KeepasswmCoreClient.SyncDecodeServerPayload(oversized);
        }
        else
        {
          throw new InvalidOperationException($"Vector '{id}' had no framed_hex, payload_hex, or oversized_payload_bytes.");
        }

        Assert.False(res.Ok, $"Expected decode failure for vector '{id}'");
        Assert.Equal(expectedError, res.Error);
      }
    }

    [Fact]
    public void SharedCase07_KdbxHeaders_AllMatchExpectedValidity()
    {
      using JsonDocument doc = LoadCaseFile("07_kdbx_headers.json");
      JsonElement vectors = doc.RootElement.GetProperty("vectors");
      Assert.True(vectors.GetArrayLength() >= 19);

      foreach (JsonElement vec in vectors.EnumerateArray())
      {
        string id = vec.GetProperty("id").GetString()!;
        byte[] bytes = Convert.FromHexString(vec.GetProperty("bytes_hex").GetString()!);
        bool expectedValid = vec.GetProperty("valid").GetBoolean();

        bool actual = KeepasswmCoreClient.SyncValidateKdbxHeader(bytes);
        Assert.True(expectedValid == actual, $"KDBX header mismatch for vector '{id}': expected {expectedValid}, got {actual}");
      }
    }

    [Fact]
    public void KpwmSyncUriHelper_ValidatesTransportAllowlistAndFlatVaultNames()
    {
      Assert.False(KpwmSyncUriHelper.IsKpwmSyncPath("sftp://sync@nas.local/vault.kdbx?key=vault%3Aauto"));
      Assert.False(KpwmSyncUriHelper.IsKpwmSyncPath("sftp://sync@nas.local/vault.kdbx?key=vault%3Aauto&transport=sftp"));
      Assert.True(KpwmSyncUriHelper.IsKpwmSyncPath("sftp://sync@nas.local/personal.kdbx?key=vault%3Aauto&transport=kpwm-sync-v1"));
      Assert.True(KpwmSyncUriHelper.IsKpwmSyncPath("sftp://sync@2001%3Adb8%3A%3A1:2222/personal.kdbx?key=vault%3Aauto&transport=kpwm-sync-v1"));
      Assert.True(KpwmSyncUriHelper.IsKpwmSyncPath("sftp://sync@[2001:db8::1]:2222/personal.kdbx?key=vault%3Aauto&transport=kpwm-sync-v1"));

      Assert.True(KpwmSyncUriHelper.TryExtractVaultName(
          "sftp://sync@nas.local:2222/personal-2026.kdbx?key=vault%3Aauto&transport=kpwm-sync-v1",
          out string vaultName,
          out _));
      Assert.Equal("personal-2026.kdbx", vaultName);

      // Subdirectory or traversal paths rejected for kpwm-sync-v1 (including unnormalized dot-segments!)
      Assert.False(KpwmSyncUriHelper.TryExtractVaultName(
          "sftp://sync@nas.local/sub/personal.kdbx?transport=kpwm-sync-v1",
          out _,
          out _));
      Assert.False(KpwmSyncUriHelper.TryExtractVaultName(
          "sftp://sync@nas.local/sub/../personal.kdbx?transport=kpwm-sync-v1",
          out _,
          out _));
      Assert.False(KpwmSyncUriHelper.TryExtractVaultName(
          "sftp://sync@nas.local/./personal.kdbx?transport=kpwm-sync-v1",
          out _,
          out _));
      Assert.False(KpwmSyncUriHelper.TryExtractVaultName(
          "sftp://sync@nas.local/.hidden.kdbx?transport=kpwm-sync-v1",
          out _,
          out _));
      Assert.False(KpwmSyncUriHelper.TryExtractVaultName(
          "sftp://sync@nas.local/a..b.kdbx?transport=kpwm-sync-v1",
          out _,
          out _));

      // Leading/trailing whitespace rejected (matching SftpUriCodec.parse)
      Assert.False(KpwmSyncUriHelper.TryIsKpwmSyncPath(" sftp://sync@nas.local/personal.kdbx?transport=kpwm-sync-v1"));
      Assert.False(KpwmSyncUriHelper.TryIsKpwmSyncPath("sftp://sync@nas.local/personal.kdbx?transport=kpwm-sync-v1 "));

      // Invalid / smuggled / duplicate / bare / uppercase transport options must throw (never silently fall back to SFTP)
      foreach (string bad in new[]
      {
        "sftp://sync@nas.local/vault.kdbx?transport=exec",
        "sftp://sync@nas.local/vault.kdbx?transport=SFTP",
        "sftp://sync@nas.local/vault.kdbx?Transport=kpwm-sync-v1",
        "sftp://sync@nas.local/vault.kdbx?transport=",
        "sftp://sync@nas.local/vault.kdbx?transport",
        "sftp://sync@nas.local/vault.kdbx?transport=kpwm-sync-v1&transport",
        "sftp://sync@nas.local/vault.kdbx?transport&transport=sftp",
        "sftp://sync@nas.local/vault.kdbx?transport=sftp&transport=kpwm-sync-v1",
      })
      {
        Assert.Throws<ArgumentException>(() => KpwmSyncUriHelper.IsKpwmSyncPath(bad));
        Assert.False(KpwmSyncUriHelper.TryIsKpwmSyncPath(bad));
      }
    }

    private static SyncServerMessageKind MapExpectedKind(string slug)
    {
      return slug switch
      {
        "hello_ok" => SyncServerMessageKind.HelloOk,
        "pong" => SyncServerMessageKind.Pong,
        "stat_ok" => SyncServerMessageKind.StatOk,
        "unsubscribe_ok" => SyncServerMessageKind.UnsubscribeOk,
        "get_ok" => SyncServerMessageKind.GetOk,
        "error" => SyncServerMessageKind.Error,
        "changed" => SyncServerMessageKind.Changed,
        "heartbeat" => SyncServerMessageKind.Heartbeat,
        _ => throw new InvalidOperationException($"Unknown expected_kind '{slug}'"),
      };
    }
  }
}
