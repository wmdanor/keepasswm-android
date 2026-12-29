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
using System.Collections.Generic;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace KeePassLib.KeepasswmCore
{
  /// <summary>
  /// Canonical wire protocol constants for <c>kpwm-sync-v1</c> (matching <c>rules/sync-protocol.md</c>).
  /// </summary>
  public static class KpwmSyncProtocol
  {
    public const string ProtocolName = "kpwm-sync-v1";
    public const uint ProtocolVersion = 1;
    public const int FramePrefixLength = 4;
    public const int MaxHeaderBytes = 16_384;
    public const ulong MinKdbxBytes = 12UL;
    public const ulong MaxVaultBytes = 67_108_864UL;
    public const int StreamChunkBytes = 65_536;
  }

  public enum SyncServerMessageKind
  {
    HelloOk = 1,
    Pong = 2,
    StatOk = 3,
    UnsubscribeOk = 4,
    GetOk = 5,
    Error = 6,
    Changed = 7,
    Heartbeat = 8,
  }

  public enum SyncErrorCode
  {
    BadRequest = 1,
    UnsupportedVersion = 2,
    InvalidVaultName = 3,
    NotFound = 4,
    TooLarge = 5,
    InvalidKdbx = 6,
    Conflict = 7,
    InternalError = 8,
  }

  public sealed class SyncVaultStat
  {
    private readonly byte[]? _sha256Bytes;

    public SyncVaultStat(bool exists, byte[]? sha256Bytes, string? sha256HexLower, ulong size, long mtime)
    {
      Exists = exists;
      _sha256Bytes = sha256Bytes != null ? (byte[])sha256Bytes.Clone() : null;
      Sha256HexLower = sha256HexLower;
      Sha256HexUpper = sha256HexLower != null ? sha256HexLower.ToUpperInvariant() : null;
      Size = size;
      Mtime = mtime;
    }

    public bool Exists { get; }
    public byte[]? GetSha256Bytes() => _sha256Bytes != null ? (byte[])_sha256Bytes.Clone() : null;
    public ReadOnlySpan<byte> Sha256Span => _sha256Bytes != null ? _sha256Bytes.AsSpan() : ReadOnlySpan<byte>.Empty;
    public string? Sha256HexLower { get; }
    public string? Sha256HexUpper { get; }
    public ulong Size { get; }
    public long Mtime { get; }
  }

  public sealed class SyncServerMessage
  {
    private readonly byte[]? _getSha256Bytes;

    public SyncServerMessageKind Kind { get; init; }
    public ulong? Id { get; init; }

    // HelloOk
    public uint ProtocolVersion { get; init; }
    public string? ServerVersion { get; init; }
    public ulong MaxVaultBytes { get; init; }
    public IReadOnlyList<string>? Features { get; init; }

    // StatOk / Changed
    public SyncVaultStat? Stat { get; init; }
    public string? Vault { get; init; }

    // GetOk
    public string? GetSha256HexLower { get; init; }
    public string? GetSha256HexUpper { get; init; }
    public ulong GetSize { get; init; }
    public long GetMtime { get; init; }
    public ulong GetBodyBytes { get; init; }

    // Error
    public SyncErrorCode? ErrorCode { get; init; }
    public string? ErrorCodeSlug { get; init; }
    public string? ErrorMessage { get; init; }
    public SyncVaultStat? ConflictCurrent { get; init; }

    internal SyncServerMessage(byte[]? getSha256Bytes = null)
    {
      _getSha256Bytes = getSha256Bytes != null ? (byte[])getSha256Bytes.Clone() : null;
    }

    public ReadOnlySpan<byte> GetSha256Span => _getSha256Bytes != null ? _getSha256Bytes.AsSpan() : ReadOnlySpan<byte>.Empty;
    public byte[]? GetSha256BytesCopy() => _getSha256Bytes != null ? (byte[])_getSha256Bytes.Clone() : null;
  }

  public sealed class SyncEncodeResult
  {
    private readonly byte[]? _frameBytes;

    private SyncEncodeResult(bool ok, byte[]? frameBytes, string? error)
    {
      Ok = ok;
      _frameBytes = frameBytes;
      Error = error;
    }

    public bool Ok { get; }
    public string? Error { get; }
    public byte[]? FrameBytes => _frameBytes != null ? (byte[])_frameBytes.Clone() : null;

    internal static SyncEncodeResult Success(byte[] frameBytes) => new SyncEncodeResult(true, frameBytes, null);
    internal static SyncEncodeResult Failure(string error) => new SyncEncodeResult(false, null, error);
  }

  public sealed class SyncDecodeResult
  {
    private SyncDecodeResult(bool ok, SyncServerMessage? message, string? error)
    {
      Ok = ok;
      Message = message;
      Error = error;
    }

    public bool Ok { get; }
    public SyncServerMessage? Message { get; }
    public string? Error { get; }

    internal static SyncDecodeResult Success(SyncServerMessage message) => new SyncDecodeResult(true, message, null);
    internal static SyncDecodeResult Failure(string error) => new SyncDecodeResult(false, null, error);
  }

  public sealed class SyncVaultNameValidationResult
  {
    public SyncVaultNameValidationResult(bool valid, string? error)
    {
      Valid = valid;
      Error = error;
    }

    public bool Valid { get; }
    public string? Error { get; }
  }

  public static partial class KeepasswmCoreClient
  {
    private sealed class SyncEncodeClientRequestInputDto
    {
      [JsonPropertyName("op")]
      public string Op { get; set; } = string.Empty;

      [JsonPropertyName("id")]
      public string Id { get; set; } = string.Empty;

      [JsonPropertyName("protocol_version")]
      [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
      public uint? ProtocolVersion { get; set; }

      [JsonPropertyName("vault")]
      [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
      public string? Vault { get; set; }

      [JsonPropertyName("expected_sha256")]
      [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
      public string? ExpectedSha256 { get; set; }

      [JsonPropertyName("body_bytes")]
      [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
      public string? BodyBytes { get; set; }
    }

    private sealed class SyncEncodeClientRequestOutputDto
    {
      [JsonPropertyName("ok")]
      public bool? Ok { get; set; }

      [JsonPropertyName("frame_b64")]
      public string? FrameB64 { get; set; }

      [JsonPropertyName("error")]
      public string? Error { get; set; }
    }

    private sealed class SyncDecodeServerPayloadInputDto
    {
      [JsonPropertyName("payload_b64")]
      public string PayloadB64 { get; set; } = string.Empty;
    }

    private sealed class SyncDecodeServerFrameInputDto
    {
      [JsonPropertyName("frame_b64")]
      public string FrameB64 { get; set; } = string.Empty;
    }

    private sealed class SyncVaultStatDto
    {
      [JsonPropertyName("exists")]
      public bool? Exists { get; set; }

      [JsonPropertyName("sha256")]
      public string? Sha256 { get; set; }

      [JsonPropertyName("size")]
      public string? Size { get; set; }

      [JsonPropertyName("mtime")]
      public string? Mtime { get; set; }
    }

    private sealed class SyncServerMessageDto
    {
      [JsonPropertyName("kind")]
      public string? Kind { get; set; }

      [JsonPropertyName("id")]
      public string? Id { get; set; }

      [JsonPropertyName("protocol_version")]
      public uint? ProtocolVersion { get; set; }

      [JsonPropertyName("server_version")]
      public string? ServerVersion { get; set; }

      [JsonPropertyName("max_vault_bytes")]
      public string? MaxVaultBytes { get; set; }

      [JsonPropertyName("features")]
      public List<string>? Features { get; set; }

      [JsonPropertyName("stat")]
      public SyncVaultStatDto? Stat { get; set; }

      [JsonPropertyName("sha256")]
      public string? Sha256 { get; set; }

      [JsonPropertyName("size")]
      public string? Size { get; set; }

      [JsonPropertyName("mtime")]
      public string? Mtime { get; set; }

      [JsonPropertyName("body_bytes")]
      public string? BodyBytes { get; set; }

      [JsonPropertyName("code")]
      public string? Code { get; set; }

      [JsonPropertyName("message")]
      public string? Message { get; set; }

      [JsonPropertyName("current")]
      public SyncVaultStatDto? Current { get; set; }

      [JsonPropertyName("vault")]
      public string? Vault { get; set; }
    }

    private sealed class SyncDecodeServerOutputDto
    {
      [JsonPropertyName("ok")]
      public bool? Ok { get; set; }

      [JsonPropertyName("message")]
      public SyncServerMessageDto? Message { get; set; }

      [JsonPropertyName("error")]
      public string? Error { get; set; }
    }

    private sealed class SyncValidateVaultNameInputDto
    {
      [JsonPropertyName("vault")]
      public string Vault { get; set; } = string.Empty;
    }

    private sealed class SyncValidateVaultNameOutputDto
    {
      [JsonPropertyName("valid")]
      public bool? Valid { get; set; }

      [JsonPropertyName("error")]
      public string? Error { get; set; }
    }

    private sealed class SyncValidateKdbxHeaderInputDto
    {
      [JsonPropertyName("header_b64")]
      public string HeaderB64 { get; set; } = string.Empty;
    }

    private sealed class SyncValidateKdbxHeaderOutputDto
    {
      [JsonPropertyName("valid")]
      public bool? Valid { get; set; }
    }

    private static TOutput InvokeTypedOp<TInput, TOutput>(string opName, uint rulesVersion, TInput input)
    {
      byte[] requestUtf8 = JsonSerializer.SerializeToUtf8Bytes(
          new RequestEnvelopeDto<TInput>
          {
            Op = opName,
            Rules = rulesVersion,
            Input = input,
          },
          JsonOptions);

      KeepasswmCoreStatus status = TryCallRaw(requestUtf8, out byte[]? responseUtf8);
      if (status != KeepasswmCoreStatus.Ok || responseUtf8 == null)
      {
        throw new KeepasswmCoreException(
            status == KeepasswmCoreStatus.Ok ? KeepasswmCoreStatus.InternalError : status,
            $"keepasswm_core operation '{opName}' failed with status {status} ({(int)status}).");
      }

      ResponseEnvelopeDto<TOutput>? envelope;
      try
      {
        envelope = JsonSerializer.Deserialize<ResponseEnvelopeDto<TOutput>>(responseUtf8, JsonOptions);
      }
      catch (JsonException ex)
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            $"keepasswm_core operation '{opName}' returned malformed JSON.",
            ex);
      }

      if (envelope == null
          || !string.Equals(envelope.Op, opName, StringComparison.Ordinal)
          || envelope.Rules != rulesVersion
          || envelope.Output == null)
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            $"keepasswm_core operation '{opName}' returned an invalid response envelope.");
      }

      return envelope.Output;
    }

    public static SyncEncodeResult SyncEncodeHello(ulong id, uint protocolVersion = KpwmSyncProtocol.ProtocolVersion)
    {
      return SyncEncodeClientRequestInternal(new SyncEncodeClientRequestInputDto
      {
        Op = "hello",
        Id = FormatDecimalU64(id),
        ProtocolVersion = protocolVersion,
      });
    }

    public static SyncEncodeResult SyncEncodePing(ulong id)
    {
      return SyncEncodeClientRequestInternal(new SyncEncodeClientRequestInputDto
      {
        Op = "ping",
        Id = FormatDecimalU64(id),
      });
    }

    public static SyncEncodeResult SyncEncodeStat(ulong id, string vault)
    {
      if (vault == null)
        throw new ArgumentNullException(nameof(vault));

      return SyncEncodeClientRequestInternal(new SyncEncodeClientRequestInputDto
      {
        Op = "stat",
        Id = FormatDecimalU64(id),
        Vault = vault,
      });
    }

    public static SyncEncodeResult SyncEncodeGet(ulong id, string vault)
    {
      if (vault == null)
        throw new ArgumentNullException(nameof(vault));

      return SyncEncodeClientRequestInternal(new SyncEncodeClientRequestInputDto
      {
        Op = "get",
        Id = FormatDecimalU64(id),
        Vault = vault,
      });
    }

    public static SyncEncodeResult SyncEncodePut(ulong id, string vault, ReadOnlySpan<byte> expectedSha256, bool hasExpectedSha256, ulong bodyBytes)
    {
      if (vault == null)
        throw new ArgumentNullException(nameof(vault));

      string? expectedHex = null;
      if (hasExpectedSha256)
      {
        if (expectedSha256.Length != 32)
          return SyncEncodeResult.Failure("invalid_vault_hash");
        expectedHex = Convert.ToHexString(expectedSha256).ToLowerInvariant();
      }

      return SyncEncodePutWithHexHash(id, vault, expectedHex, bodyBytes);
    }

    public static SyncEncodeResult SyncEncodePutWithHexHash(ulong id, string vault, string? expectedSha256Hex, ulong bodyBytes)
    {
      if (vault == null)
        throw new ArgumentNullException(nameof(vault));

      return SyncEncodeClientRequestInternal(new SyncEncodeClientRequestInputDto
      {
        Op = "put",
        Id = FormatDecimalU64(id),
        Vault = vault,
        ExpectedSha256 = expectedSha256Hex,
        BodyBytes = FormatDecimalU64(bodyBytes),
      });
    }

    public static SyncEncodeResult SyncEncodeSubscribe(ulong id, string vault)
    {
      if (vault == null)
        throw new ArgumentNullException(nameof(vault));

      return SyncEncodeClientRequestInternal(new SyncEncodeClientRequestInputDto
      {
        Op = "subscribe",
        Id = FormatDecimalU64(id),
        Vault = vault,
      });
    }

    public static SyncEncodeResult SyncEncodeUnsubscribe(ulong id, string vault)
    {
      if (vault == null)
        throw new ArgumentNullException(nameof(vault));

      return SyncEncodeClientRequestInternal(new SyncEncodeClientRequestInputDto
      {
        Op = "unsubscribe",
        Id = FormatDecimalU64(id),
        Vault = vault,
      });
    }

    private static SyncEncodeResult SyncEncodeClientRequestInternal(SyncEncodeClientRequestInputDto input)
    {
      SyncEncodeClientRequestOutputDto output = InvokeTypedOp<SyncEncodeClientRequestInputDto, SyncEncodeClientRequestOutputDto>(
          SyncEncodeClientRequestOp,
          SyncProtocolRulesVersion,
          input);

      if (!output.Ok.HasValue)
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            $"keepasswm_core operation '{SyncEncodeClientRequestOp}' omitted ok flag.");
      }

      if (!output.Ok.Value)
      {
        if (string.IsNullOrEmpty(output.Error))
        {
          throw new KeepasswmCoreException(
              KeepasswmCoreStatus.InternalError,
              $"keepasswm_core operation '{SyncEncodeClientRequestOp}' omitted error slug.");
        }
        return SyncEncodeResult.Failure(output.Error);
      }

      if (string.IsNullOrEmpty(output.FrameB64))
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            $"keepasswm_core operation '{SyncEncodeClientRequestOp}' omitted frame_b64.");
      }

      try
      {
        byte[] frameBytes = Convert.FromBase64String(output.FrameB64);
        return SyncEncodeResult.Success(frameBytes);
      }
      catch (FormatException ex)
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            $"keepasswm_core operation '{SyncEncodeClientRequestOp}' returned invalid Base64.",
            ex);
      }
    }

    public static SyncDecodeResult SyncDecodeServerPayload(ReadOnlySpan<byte> payload)
    {
      SyncDecodeServerOutputDto output = InvokeTypedOp<SyncDecodeServerPayloadInputDto, SyncDecodeServerOutputDto>(
          SyncDecodeServerPayloadOp,
          SyncProtocolRulesVersion,
          new SyncDecodeServerPayloadInputDto
          {
            PayloadB64 = Convert.ToBase64String(payload),
          });

      return ParseDecodeServerOutput(SyncDecodeServerPayloadOp, output);
    }

    public static SyncDecodeResult SyncDecodeServerFrame(ReadOnlySpan<byte> frame)
    {
      SyncDecodeServerOutputDto output = InvokeTypedOp<SyncDecodeServerFrameInputDto, SyncDecodeServerOutputDto>(
          SyncDecodeServerFrameOp,
          SyncProtocolRulesVersion,
          new SyncDecodeServerFrameInputDto
          {
            FrameB64 = Convert.ToBase64String(frame),
          });

      return ParseDecodeServerOutput(SyncDecodeServerFrameOp, output);
    }

    public static SyncVaultNameValidationResult SyncValidateVaultName(string vault)
    {
      if (vault == null)
        throw new ArgumentNullException(nameof(vault));

      SyncValidateVaultNameOutputDto output = InvokeTypedOp<SyncValidateVaultNameInputDto, SyncValidateVaultNameOutputDto>(
          SyncValidateVaultNameOp,
          SyncProtocolRulesVersion,
          new SyncValidateVaultNameInputDto { Vault = vault });

      if (!output.Valid.HasValue)
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            $"keepasswm_core operation '{SyncValidateVaultNameOp}' omitted valid flag.");
      }

      return new SyncVaultNameValidationResult(output.Valid.Value, output.Error);
    }

    public static bool SyncValidateKdbxHeader(ReadOnlySpan<byte> headerBytes)
    {
      SyncValidateKdbxHeaderOutputDto output = InvokeTypedOp<SyncValidateKdbxHeaderInputDto, SyncValidateKdbxHeaderOutputDto>(
          SyncValidateKdbxHeaderOp,
          SyncProtocolRulesVersion,
          new SyncValidateKdbxHeaderInputDto
          {
            HeaderB64 = Convert.ToBase64String(headerBytes),
          });

      if (!output.Valid.HasValue)
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            $"keepasswm_core operation '{SyncValidateKdbxHeaderOp}' omitted valid flag.");
      }

      return output.Valid.Value;
    }

    private static SyncDecodeResult ParseDecodeServerOutput(string opName, SyncDecodeServerOutputDto output)
    {
      if (!output.Ok.HasValue)
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            $"keepasswm_core operation '{opName}' omitted ok flag.");
      }

      if (!output.Ok.Value)
      {
        if (string.IsNullOrEmpty(output.Error))
        {
          throw new KeepasswmCoreException(
              KeepasswmCoreStatus.InternalError,
              $"keepasswm_core operation '{opName}' omitted error slug.");
        }
        return SyncDecodeResult.Failure(output.Error);
      }

      if (output.Message == null || string.IsNullOrEmpty(output.Message.Kind))
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            $"keepasswm_core operation '{opName}' omitted decoded message.");
      }

      SyncServerMessageDto m = output.Message;
      switch (m.Kind)
      {
        case "hello_ok":
          return SyncDecodeResult.Success(new SyncServerMessage
          {
            Kind = SyncServerMessageKind.HelloOk,
            Id = ParseRequiredU64(opName, "id", m.Id),
            ProtocolVersion = m.ProtocolVersion ?? throw InvalidField(opName, "protocol_version"),
            ServerVersion = m.ServerVersion ?? throw InvalidField(opName, "server_version"),
            MaxVaultBytes = ParseRequiredU64(opName, "max_vault_bytes", m.MaxVaultBytes),
            Features = m.Features != null ? m.Features.ToArray() : Array.Empty<string>(),
          });

        case "pong":
          return SyncDecodeResult.Success(new SyncServerMessage
          {
            Kind = SyncServerMessageKind.Pong,
            Id = ParseRequiredU64(opName, "id", m.Id),
          });

        case "stat_ok":
          return SyncDecodeResult.Success(new SyncServerMessage
          {
            Kind = SyncServerMessageKind.StatOk,
            Id = ParseRequiredU64(opName, "id", m.Id),
            Stat = ParseRequiredVaultStat(opName, "stat", m.Stat),
          });

        case "unsubscribe_ok":
          return SyncDecodeResult.Success(new SyncServerMessage
          {
            Kind = SyncServerMessageKind.UnsubscribeOk,
            Id = ParseRequiredU64(opName, "id", m.Id),
          });

        case "get_ok":
          byte[] getHash = ParseRequiredSha256Hex(opName, "sha256", m.Sha256);
          string getHashLower = m.Sha256!;
          return SyncDecodeResult.Success(new SyncServerMessage(getHash)
          {
            Kind = SyncServerMessageKind.GetOk,
            Id = ParseRequiredU64(opName, "id", m.Id),
            GetSha256HexLower = getHashLower,
            GetSha256HexUpper = getHashLower.ToUpperInvariant(),
            GetSize = ParseRequiredU64(opName, "size", m.Size),
            GetMtime = ParseRequiredI64(opName, "mtime", m.Mtime),
            GetBodyBytes = ParseRequiredU64(opName, "body_bytes", m.BodyBytes),
          });

        case "error":
          SyncErrorCode code = ParseRequiredErrorCode(opName, m.Code);
          return SyncDecodeResult.Success(new SyncServerMessage
          {
            Kind = SyncServerMessageKind.Error,
            Id = m.Id != null ? ParseRequiredU64(opName, "id", m.Id) : null,
            ErrorCode = code,
            ErrorCodeSlug = m.Code,
            ErrorMessage = m.Message ?? throw InvalidField(opName, "message"),
            ConflictCurrent = m.Current != null ? ParseRequiredVaultStat(opName, "current", m.Current) : null,
          });

        case "changed":
          return SyncDecodeResult.Success(new SyncServerMessage
          {
            Kind = SyncServerMessageKind.Changed,
            Vault = m.Vault ?? throw InvalidField(opName, "vault"),
            Stat = ParseRequiredVaultStat(opName, "stat", m.Stat),
          });

        case "heartbeat":
          return SyncDecodeResult.Success(new SyncServerMessage
          {
            Kind = SyncServerMessageKind.Heartbeat,
          });

        default:
          throw InvalidField(opName, "kind");
      }
    }

    private static SyncVaultStat ParseRequiredVaultStat(string opName, string fieldName, SyncVaultStatDto? dto)
    {
      if (dto == null || !dto.Exists.HasValue)
        throw InvalidField(opName, fieldName);

      ulong size = ParseRequiredU64(opName, fieldName + ".size", dto.Size);
      long mtime = ParseRequiredI64(opName, fieldName + ".mtime", dto.Mtime);
      if (dto.Exists.Value)
      {
        byte[] hashBytes = ParseRequiredSha256Hex(opName, fieldName + ".sha256", dto.Sha256);
        return new SyncVaultStat(true, hashBytes, dto.Sha256!, size, mtime);
      }

      if (dto.Sha256 != null || size != 0 || mtime != 0)
        throw InvalidField(opName, fieldName);

      return new SyncVaultStat(false, null, null, 0, 0);
    }

    private static byte[] ParseRequiredSha256Hex(string opName, string fieldName, string? hex)
    {
      if (string.IsNullOrEmpty(hex) || hex.Length != 64)
        throw InvalidField(opName, fieldName);

      try
      {
        byte[] bytes = Convert.FromHexString(hex);
        if (bytes.Length != 32)
          throw InvalidField(opName, fieldName);
        return bytes;
      }
      catch (FormatException ex)
      {
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            $"keepasswm_core operation '{opName}' returned invalid hex for '{fieldName}'.",
            ex);
      }
    }

    private static SyncErrorCode ParseRequiredErrorCode(string opName, string? slug)
    {
      return slug switch
      {
        "bad_request" => SyncErrorCode.BadRequest,
        "unsupported_version" => SyncErrorCode.UnsupportedVersion,
        "invalid_vault_name" => SyncErrorCode.InvalidVaultName,
        "not_found" => SyncErrorCode.NotFound,
        "too_large" => SyncErrorCode.TooLarge,
        "invalid_kdbx" => SyncErrorCode.InvalidKdbx,
        "conflict" => SyncErrorCode.Conflict,
        "internal_error" => SyncErrorCode.InternalError,
        _ => throw InvalidField(opName, "code"),
      };
    }

    private static string FormatDecimalU64(ulong value) => value.ToString(CultureInfo.InvariantCulture);

    private static ulong ParseRequiredU64(string opName, string fieldName, string? raw)
    {
      if (string.IsNullOrEmpty(raw)
          || !ulong.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out ulong value))
      {
        throw InvalidField(opName, fieldName);
      }
      return value;
    }

    private static long ParseRequiredI64(string opName, string fieldName, string? raw)
    {
      if (string.IsNullOrEmpty(raw)
          || !long.TryParse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long value))
      {
        throw InvalidField(opName, fieldName);
      }
      return value;
    }

    private static KeepasswmCoreException InvalidField(string opName, string fieldName)
    {
      return new KeepasswmCoreException(
          KeepasswmCoreStatus.InternalError,
          $"keepasswm_core operation '{opName}' returned invalid field '{fieldName}'.");
    }
  }
}
