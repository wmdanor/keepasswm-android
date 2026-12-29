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

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace KeePassLib.KeepasswmCore
{
  public sealed class KeepasswmCoreOperationInfo
  {
    public KeepasswmCoreOperationInfo(string op, IReadOnlyList<uint> rules)
    {
      Op = op;
      Rules = rules;
    }

    public string Op { get; }
    public IReadOnlyList<uint> Rules { get; }
  }

  public sealed class KeepasswmCoreVersionInfo
  {
    public KeepasswmCoreVersionInfo(string version, uint abi, IReadOnlyList<KeepasswmCoreOperationInfo> operations)
    {
      Version = version;
      Abi = abi;
      Operations = operations;
    }

    public string Version { get; }
    public uint Abi { get; }
    public IReadOnlyList<KeepasswmCoreOperationInfo> Operations { get; }
  }

  /// <summary>
  /// High-level managed client for the native <c>keepasswm_core</c> Rust FFI library.
  /// Enforces strict status checking, deterministic buffer deallocation via
  /// <c>kpwm_core_free</c>, and built-in <see cref="JsonSerializer"/> marshaling.
  /// </summary>
  public static partial class KeepasswmCoreClient
  {
    public const uint ExpectedAbiVersion = 1;
    public const string CorePingOp = "core.ping";
    public const uint CorePingRulesVersion = 1;
    public const string MergePlanOp = "merge.plan";
    public const uint MergePlanRulesVersion = 1;
    public const string SyncEncodeClientRequestOp = "sync.encode_client_request";
    public const string SyncDecodeServerPayloadOp = "sync.decode_server_payload";
    public const string SyncDecodeServerFrameOp = "sync.decode_server_frame";
    public const string SyncValidateVaultNameOp = "sync.validate_vault_name";
    public const string SyncValidateKdbxHeaderOp = "sync.validate_kdbx_header";
    public const uint SyncProtocolRulesVersion = 1;
    public const int MaxInputBytes = KeepasswmCoreNative.MaxInputBytes;

    private static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions
    {
      PropertyNameCaseInsensitive = false,
      WriteIndented = false,
    };

    private sealed class VersionPayloadDto
    {
      [JsonPropertyName("version")]
      public string? Version { get; set; }

      [JsonPropertyName("abi")]
      public uint? Abi { get; set; }

      [JsonPropertyName("operations")]
      public List<OperationPayloadDto>? Operations { get; set; }
    }

    private sealed class OperationPayloadDto
    {
      [JsonPropertyName("op")]
      public string? Op { get; set; }

      [JsonPropertyName("rules")]
      public List<uint>? Rules { get; set; }
    }

    private sealed class RequestEnvelopeDto<TInput>
    {
      [JsonPropertyName("op")]
      public string Op { get; set; } = string.Empty;

      [JsonPropertyName("rules")]
      public uint Rules { get; set; }

      [JsonPropertyName("input")]
      public TInput Input { get; set; } = default!;
    }

    private sealed class ResponseEnvelopeDto<TOutput>
    {
      [JsonPropertyName("op")]
      public string? Op { get; set; }

      [JsonPropertyName("rules")]
      public uint? Rules { get; set; }

      [JsonPropertyName("output")]
      public TOutput? Output { get; set; }
    }

    private sealed class PingInputDto
    {
      [JsonPropertyName("message")]
      public string Message { get; set; } = string.Empty;
    }

    private sealed class PingOutputDto
    {
      [JsonPropertyName("message")]
      public string? Message { get; set; }
    }

    /// <summary>
    /// Queries <c>kpwm_core_version</c> and validates its JSON metadata contract.
    /// Throws <see cref="KeepasswmCoreException"/> on any non-OK status or invalid response.
    /// </summary>
    public static KeepasswmCoreVersionInfo GetVersion()
    {
      KeepasswmCoreStatus status = TryGetVersionRaw(out byte[]? responseUtf8);
      if (status != KeepasswmCoreStatus.Ok || responseUtf8 == null)
      {
        throw new KeepasswmCoreException(
            status == KeepasswmCoreStatus.Ok ? KeepasswmCoreStatus.InternalError : status,
            $"keepasswm_core version query failed with status {status} ({(int)status}).");
      }

      VersionPayloadDto? dto;
      try
      {
        dto = JsonSerializer.Deserialize<VersionPayloadDto>(responseUtf8, JsonOptions);
      }
      catch (JsonException ex)
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            "keepasswm_core returned malformed version JSON.",
            ex);
      }

      if (dto == null
          || string.IsNullOrWhiteSpace(dto.Version)
          || !dto.Abi.HasValue
          || dto.Abi.Value != ExpectedAbiVersion
          || dto.Operations == null)
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            "keepasswm_core version metadata did not satisfy the expected ABI v1 contract.");
      }

      var ops = new List<KeepasswmCoreOperationInfo>(dto.Operations.Count);
      foreach (OperationPayloadDto opDto in dto.Operations)
      {
        if (opDto == null || string.IsNullOrWhiteSpace(opDto.Op) || opDto.Rules == null)
        {
          throw new KeepasswmCoreException(
              KeepasswmCoreStatus.InternalError,
              "keepasswm_core version metadata contained an invalid operation descriptor.");
        }
        ops.Add(new KeepasswmCoreOperationInfo(opDto.Op, opDto.Rules.ToArray()));
      }

      return new KeepasswmCoreVersionInfo(dto.Version, dto.Abi.Value, ops);
    }

    /// <summary>
    /// Calls the <c>core.ping</c> (rules v1) round-trip smoke operation.
    /// Throws <see cref="KeepasswmCoreException"/> on any non-OK status or mismatched response.
    /// </summary>
    public static string Ping(string message)
    {
      if (message == null)
        throw new ArgumentNullException(nameof(message));

      byte[] requestUtf8 = JsonSerializer.SerializeToUtf8Bytes(
          new RequestEnvelopeDto<PingInputDto>
          {
            Op = CorePingOp,
            Rules = CorePingRulesVersion,
            Input = new PingInputDto { Message = message },
          },
          JsonOptions);

      KeepasswmCoreStatus status = TryCallRaw(requestUtf8, out byte[]? responseUtf8);
      if (status != KeepasswmCoreStatus.Ok || responseUtf8 == null)
      {
        throw new KeepasswmCoreException(
            status == KeepasswmCoreStatus.Ok ? KeepasswmCoreStatus.InternalError : status,
            $"keepasswm_core operation '{CorePingOp}' failed with status {status} ({(int)status}).");
      }

      ResponseEnvelopeDto<PingOutputDto>? envelope;
      try
      {
        envelope = JsonSerializer.Deserialize<ResponseEnvelopeDto<PingOutputDto>>(responseUtf8, JsonOptions);
      }
      catch (JsonException ex)
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            $"keepasswm_core operation '{CorePingOp}' returned malformed JSON.",
            ex);
      }

      if (envelope == null
          || !string.Equals(envelope.Op, CorePingOp, StringComparison.Ordinal)
          || envelope.Rules != CorePingRulesVersion
          || envelope.Output?.Message == null)
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            $"keepasswm_core operation '{CorePingOp}' returned an invalid response envelope.");
      }

      return envelope.Output.Message;
    }

    /// <summary>
    /// Runs a lightweight, non-sensitive runtime self-check (<c>kpwm_core_version</c> +
    /// <c>core.ping</c>) and returns a concise version banner for diagnostics UI.
    /// Throws <see cref="KeepasswmCoreException"/> if either call fails or disagrees.
    /// </summary>
    public static string VerifyAndGetBanner()
    {
      KeepasswmCoreVersionInfo version = GetVersion();
      var requiredOps = new (string Op, uint Rules)[]
      {
        (CorePingOp, CorePingRulesVersion),
        (MergePlanOp, MergePlanRulesVersion),
        (SyncEncodeClientRequestOp, SyncProtocolRulesVersion),
        (SyncDecodeServerPayloadOp, SyncProtocolRulesVersion),
        (SyncDecodeServerFrameOp, SyncProtocolRulesVersion),
        (SyncValidateVaultNameOp, SyncProtocolRulesVersion),
        (SyncValidateKdbxHeaderOp, SyncProtocolRulesVersion),
      };

      foreach ((string requiredOp, uint requiredRule) in requiredOps)
      {
        bool found = false;
        foreach (KeepasswmCoreOperationInfo op in version.Operations)
        {
          if (string.Equals(op.Op, requiredOp, StringComparison.Ordinal))
          {
            foreach (uint rule in op.Rules)
            {
              if (rule == requiredRule)
              {
                found = true;
                break;
              }
            }
          }
          if (found)
            break;
        }

        if (!found)
        {
          throw new KeepasswmCoreException(
              KeepasswmCoreStatus.UnknownOp,
              $"keepasswm_core did not advertise {requiredOp} v{requiredRule}.");
        }
      }

      const string probe = "keepasswm-android";
      string echoed = Ping(probe);
      if (!string.Equals(echoed, probe, StringComparison.Ordinal))
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            "keepasswm_core core.ping round-trip mismatch.");
      }

      return $"core {version.Version} (abi {version.Abi})";
    }

    internal static KeepasswmCoreStatus TryGetVersionRaw(out byte[]? responseUtf8)
    {
      responseUtf8 = null;
      KeepasswmCoreNative.EnsureLoaded();

      int rawStatus = KeepasswmCoreNative.Version(out IntPtr outPtr, out nuint outLen);
      using var handle = new KeepasswmCoreBufferHandle(outPtr, outLen);

      KeepasswmCoreStatus status = KeepasswmCoreNative.MapStatus(rawStatus);
      if (status != KeepasswmCoreStatus.Ok)
        return status;

      if (handle.IsInvalid || handle.Length == 0)
        return KeepasswmCoreStatus.InternalError;

      responseUtf8 = handle.CopyToManagedArray();
      return KeepasswmCoreStatus.Ok;
    }

    internal static unsafe KeepasswmCoreStatus TryCallRaw(ReadOnlySpan<byte> requestUtf8, out byte[]? responseUtf8)
    {
      responseUtf8 = null;
      KeepasswmCoreNative.EnsureLoaded();

      int rawStatus;
      IntPtr outPtr;
      nuint outLen;
      fixed (byte* inputPtr = requestUtf8)
      {
        rawStatus = KeepasswmCoreNative.Call(inputPtr, (nuint)requestUtf8.Length, out outPtr, out outLen);
      }

      using var handle = new KeepasswmCoreBufferHandle(outPtr, outLen);

      KeepasswmCoreStatus status = KeepasswmCoreNative.MapStatus(rawStatus);
      if (status != KeepasswmCoreStatus.Ok)
        return status;

      if (handle.IsInvalid || handle.Length == 0)
        return KeepasswmCoreStatus.InternalError;

      responseUtf8 = handle.CopyToManagedArray();
      return KeepasswmCoreStatus.Ok;
    }

    internal static unsafe KeepasswmCoreStatus TryCallRawPointer(
        IntPtr inputPtr,
        nuint inputLen,
        out byte[]? responseUtf8)
    {
      responseUtf8 = null;
      KeepasswmCoreNative.EnsureLoaded();

      int rawStatus = KeepasswmCoreNative.Call((byte*)inputPtr, inputLen, out IntPtr outPtr, out nuint outLen);
      using var handle = new KeepasswmCoreBufferHandle(outPtr, outLen);

      KeepasswmCoreStatus status = KeepasswmCoreNative.MapStatus(rawStatus);
      if (status != KeepasswmCoreStatus.Ok)
        return status;

      if (handle.IsInvalid || handle.Length == 0)
        return KeepasswmCoreStatus.InternalError;

      responseUtf8 = handle.CopyToManagedArray();
      return KeepasswmCoreStatus.Ok;
    }

    internal static KeepasswmCoreStatus FreeRaw(IntPtr ptr, nuint len)
    {
      KeepasswmCoreNative.EnsureLoaded();
      return KeepasswmCoreNative.MapStatus(KeepasswmCoreNative.Free(ptr, len));
    }
  }
}
