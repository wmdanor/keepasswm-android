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
using System.Runtime.InteropServices;
#if ANDROID
using Java.Lang;
#endif

namespace KeePassLib.KeepasswmCore
{
  /// <summary>
  /// Status codes returned by the native <c>keepasswm_core</c> C ABI
  /// (matching <c>kpwm_status_t</c> in <c>crates/ffi/include/keepasswm_core.h</c>).
  /// </summary>
  public enum KeepasswmCoreStatus
  {
    Ok = 0,
    BadInput = 1,
    UnknownOp = 2,
    InternalError = 3,
  }

  /// <summary>
  /// Raised when a <c>keepasswm_core</c> FFI call returns a non-OK status or
  /// violates the expected JSON envelope contract. Messages intentionally exclude
  /// raw request/response payloads and sensitive entry metadata.
  /// </summary>
  public sealed class KeepasswmCoreException : System.Exception
  {
    public KeepasswmCoreStatus Status { get; }

    public KeepasswmCoreException(KeepasswmCoreStatus status, string message)
        : base(message)
    {
      Status = status;
    }

    public KeepasswmCoreException(KeepasswmCoreStatus status, string message, System.Exception innerException)
        : base(message, innerException)
    {
      Status = status;
    }
  }

  internal static partial class KeepasswmCoreNative
  {
    internal const string LibraryName = "keepasswm_core";
    internal const int MaxInputBytes = 16 * 1024 * 1024;

#if ANDROID
    private static readonly Lazy<bool> s_loaded = new Lazy<bool>(() =>
    {
      JavaSystem.LoadLibrary(LibraryName);
      return true;
    });
#endif

    internal static void EnsureLoaded()
    {
#if ANDROID
      _ = s_loaded.Value;
#endif
    }

    internal static KeepasswmCoreStatus MapStatus(int rawStatus)
    {
      return rawStatus switch
      {
        (int)KeepasswmCoreStatus.Ok => KeepasswmCoreStatus.Ok,
        (int)KeepasswmCoreStatus.BadInput => KeepasswmCoreStatus.BadInput,
        (int)KeepasswmCoreStatus.UnknownOp => KeepasswmCoreStatus.UnknownOp,
        (int)KeepasswmCoreStatus.InternalError => KeepasswmCoreStatus.InternalError,
        _ => KeepasswmCoreStatus.InternalError,
      };
    }

    [LibraryImport(LibraryName, EntryPoint = "kpwm_core_call")]
    internal static unsafe partial int Call(
        byte* inputPtr,
        nuint inputLen,
        out IntPtr outPtr,
        out nuint outLen);

    [LibraryImport(LibraryName, EntryPoint = "kpwm_core_free")]
    internal static partial int Free(
        IntPtr ptr,
        nuint len);

    [LibraryImport(LibraryName, EntryPoint = "kpwm_core_version")]
    internal static partial int Version(
        out IntPtr outPtr,
        out nuint outLen);
  }

  /// <summary>
  /// SafeHandle owning a Rust-allocated UTF-8 response buffer returned by
  /// <c>kpwm_core_call</c> or <c>kpwm_core_version</c>, guaranteed to release it
  /// exactly once via <c>kpwm_core_free</c>.
  /// </summary>
  internal sealed class KeepasswmCoreBufferHandle : SafeHandle
  {
    private nuint _length;

    internal KeepasswmCoreBufferHandle(IntPtr ptr, nuint length)
        : base(IntPtr.Zero, ownsHandle: true)
    {
      SetHandle(ptr);
      _length = length;
    }

    public override bool IsInvalid => handle == IntPtr.Zero;

    internal nuint Length => _length;

    internal unsafe byte[] CopyToManagedArray()
    {
      if (IsInvalid || IsClosed)
        throw new ObjectDisposedException(nameof(KeepasswmCoreBufferHandle));
      if (_length == 0 || _length > (nuint)int.MaxValue)
        throw new KeepasswmCoreException(
            KeepasswmCoreStatus.InternalError,
            "keepasswm_core returned an invalid output buffer length.");

      var span = new ReadOnlySpan<byte>((void*)handle, (int)_length);
      return span.ToArray();
    }

    protected override bool ReleaseHandle()
    {
      IntPtr ptr = handle;
      nuint len = _length;
      SetHandle(IntPtr.Zero);
      _length = 0;

      if (ptr == IntPtr.Zero)
        return true;

      int status = KeepasswmCoreNative.Free(ptr, len);
      return status == (int)KeepasswmCoreStatus.Ok;
    }
  }
}
