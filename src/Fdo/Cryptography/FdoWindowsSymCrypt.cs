// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace Fdo.Cryptography;

internal sealed class FdoWindowsSymCrypt
{
    private const int IkeSafePrimeGroup = 1;
    private const int MsbFirst = 2;
    private const uint DhKey = 0x2000;
    private const uint SearchSystem32 = 0x00000800;
    private static readonly object ConfigurationLock = new();
    private static FdoWindowsSymCrypt? s_provider;

    /// <summary>Keeps the native module alive for the lifetime of the delegates.</summary>
    private readonly ModuleHandle _module;
    private readonly AllocateGroup _allocateGroup;
    private readonly SelectGroup _selectGroup;
    private readonly AllocateKey _allocateKey;
    private readonly Free _freeGroup;
    private readonly Free _freeKey;
    private readonly SetLength _setLength;
    private readonly Import _import;
    private readonly Export _export;
    private readonly Agree _agree;

    private FdoWindowsSymCrypt(ModuleHandle module)
    {
        _module = module;
        _allocateGroup = Resolve<AllocateGroup>("SymCryptDlgroupAllocate");
        _selectGroup = Resolve<SelectGroup>("SymCryptDlgroupSetValueSafePrime");
        _allocateKey = Resolve<AllocateKey>("SymCryptDlkeyAllocate");
        _freeGroup = Resolve<Free>("SymCryptDlgroupFree");
        _freeKey = Resolve<Free>("SymCryptDlkeyFree");
        _setLength = Resolve<SetLength>("SymCryptDlkeySetPrivateKeyLength");
        _import = Resolve<Import>("SymCryptDlkeySetValue");
        _export = Resolve<Export>("SymCryptDlkeyGetValue");
        _agree = Resolve<Agree>("SymCryptDhSecretAgreement");
        Check(Resolve<Initialize>("SymCryptModuleInitEx")(103, 13), "initialize the module");
    }

    internal static void Configure(string modulePath, string sha256)
    {
        if (!FdoPlatform.IsWindows() ||
            RuntimeInformation.ProcessArchitecture is not (Architecture.X64 or Architecture.Arm64))
        {
            throw new PlatformNotSupportedException("Windows FDO 1.1 DH requires a native x64 or ARM64 process.");
        }

        FdoGuard.ThrowIfNull(modulePath);
        FdoGuard.ThrowIfNull(sha256);
        if (!Path.IsPathFullyQualified(modulePath) || Path.GetPathRoot(modulePath)?.Length != 3 ||
            !string.Equals(Path.GetFileName(modulePath), "symcrypt.dll", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Supply an absolute drive-letter path to symcrypt.dll.", nameof(modulePath));
        }

        if (sha256.Length != 64)
        {
            throw new ArgumentException("Supply a 64-digit hexadecimal SHA-256 digest.", nameof(sha256));
        }

        foreach (char digit in sha256)
        {
            if (!Uri.IsHexDigit(digit))
            {
                throw new ArgumentException("The DLL's SHA-256 digest must contain only hex digits.", nameof(sha256));
            }
        }

        lock (ConfigurationLock)
        {
            if (s_provider is not null)
            {
                throw new InvalidOperationException("Windows FDO 1.1 DH is already configured.");
            }

            string path = Path.GetFullPath(modulePath);
            using FileStream pinned = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            using SHA256 hasher = SHA256.Create();
            string actual = BitConverter.ToString(hasher.ComputeHash(pinned)).Replace("-", "");
            if (!string.Equals(actual, sha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new CryptographicException("The Windows DH module does not match the approved SHA-256.");
            }

            ModuleHandle module = LoadLibraryEx(path, IntPtr.Zero, SearchSystem32);
            try
            {
                if (module.IsInvalid)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not load the Windows DH module.");
                }

                var mapped = new char[32768];
                uint size = GetModuleFileName(module, mapped, (uint)mapped.Length);
                if (size == 0 || size >= mapped.Length)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not read the mapped DH module path.");
                }

                if (!string.Equals(Path.GetFullPath(new string(mapped, 0, (int)size)), path,
                    StringComparison.OrdinalIgnoreCase))
                {
                    throw new CryptographicException("Windows did not map the approved DH module path.");
                }

                Volatile.Write(ref s_provider, new FdoWindowsSymCrypt(module));
            }
            catch
            {
                module.Dispose();
                throw;
            }
        }
    }

    internal static void RequireConfigured() => _ = GetProvider();

    private static FdoWindowsSymCrypt GetProvider() => Volatile.Read(ref s_provider)
        ?? throw new PlatformNotSupportedException("The host has not configured Windows FDO 1.1 finite-field DH.");

    internal static IFdoPairedKeyExchange Create(FdoKeyExchangeSuite suite)
    {
        FdoWindowsSymCrypt provider = GetProvider();
        (int width, int privateWidth) = suite switch
        {
            FdoKeyExchangeSuite.DhkexId14 => (256, 32),
            FdoKeyExchangeSuite.DhkexId15 => (384, 96),
            _ => throw new ArgumentOutOfRangeException(nameof(suite)),
        };
        nint group = Require(provider._allocateGroup((uint)(8 * width), 0));
        nint local = 0;
        try
        {
            Check(provider._selectGroup(IkeSafePrimeGroup, group), "select the RFC 3526 group");
            local = Require(provider._allocateKey(group));
            byte[] exponent = FdoRandom.GetBytes(privateWidth);
            try
            {
                exponent[0] |= 0x80;
                Check(provider._setLength(local, (uint)(8 * privateWidth), 0), "set the private exponent length");
                Check(provider._import(exponent, (nuint)privateWidth, null, 0, MsbFirst, DhKey, local),
                    "derive the DH public value");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(exponent);
            }

            var value = new byte[width];
            Check(provider._export(local, null, 0, value, (nuint)width, MsbFirst, 0), "export the DH public value");
            return new Exchange(provider, group, local, MinimalShare(value).ToArray(), width);
        }
        catch
        {
            if (local != 0)
            {
                provider._freeKey(local);
            }

            provider._freeGroup(group);
            throw;
        }
    }

    private T Resolve<T>(string export) where T : Delegate
    {
        nint address = GetProcAddress(_module, export);
        if (address == 0)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"The Windows DH module lacks '{export}'.");
        }

        return Marshal.GetDelegateForFunctionPointer<T>(address);
    }

    private static nint Require(nint address) => address != 0
        ? address : throw new CryptographicException("SymCrypt could not allocate a DH object.");

    private static void Check(int status, string operation)
    {
        if (status != 0)
        {
            throw new CryptographicException($"SymCrypt could not {operation}: 0x{status:X8}.");
        }
    }

    private static ReadOnlySpan<byte> MinimalShare(ReadOnlySpan<byte> value)
    {
        int first = 0;
        while (first < value.Length - 1 && value[first] == 0)
        {
            first++;
        }

        return value[first..];
    }

    private sealed class Exchange(FdoWindowsSymCrypt provider, nint group, nint local, byte[] publicShare, int width)
        : IFdoPairedKeyExchange
    {
        private readonly object _sync = new();
        private bool _disposed;

        public byte[] ExportParameter()
        {
            lock (_sync)
            {
                RequireOpen();
                return (byte[])publicShare.Clone();
            }
        }

        public byte[] DeriveSharedSecret(ReadOnlySpan<byte> peerParameter, out byte[] contextRand)
        {
            lock (_sync)
            {
                RequireOpen();
                contextRand = [];
                nint peer = 0;
                var secret = new byte[width];
                try
                {
                    if (peerParameter.IsEmpty || peerParameter.Length > width ||
                        MinimalShare(peerParameter).SequenceEqual(publicShare))
                    {
                        throw new CryptographicException(
                            "The peer DH value has an invalid length or matches the local key.");
                    }

                    peer = Require(provider._allocateKey(group));
                    byte[] encoded = peerParameter.ToArray();
                    Check(provider._import(null, 0, encoded, (nuint)encoded.Length, MsbFirst, DhKey, peer),
                        "validate the peer DH value");
                    Check(provider._agree(local, peer, MsbFirst, 0, secret, (nuint)width), "derive the DH agreement");
                    return secret;
                }
                catch
                {
                    CryptographicOperations.ZeroMemory(secret);
                    throw;
                }
                finally
                {
                    if (peer != 0)
                    {
                        provider._freeKey(peer);
                    }

                    Close();
                }
            }
        }

        public void Dispose()
        {
            lock (_sync)
            {
                Close();
            }
        }

        private void Close()
        {
            if (!_disposed)
            {
                _disposed = true;
                provider._freeKey(local);
                provider._freeGroup(group);
            }
        }

        private void RequireOpen()
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(Exchange));
            }
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "LoadLibraryExW", ExactSpelling = true,
        CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern ModuleHandle LoadLibraryEx(string path, IntPtr file, uint flags);

    [DllImport("kernel32.dll", EntryPoint = "GetModuleFileNameW", ExactSpelling = true,
        CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetModuleFileName(ModuleHandle module, [Out] char[] path, uint pathSize);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Ansi,
        BestFitMapping = false, ThrowOnUnmappableChar = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr GetProcAddress(ModuleHandle module, [MarshalAs(UnmanagedType.LPStr)] string export);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FreeLibrary(IntPtr module);

    private sealed class ModuleHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public ModuleHandle() : base(ownsHandle: true)
        {
        }

        protected override bool ReleaseHandle() => FreeLibrary(handle);
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Initialize(uint api, uint minor);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate nint AllocateGroup(uint primeBits, uint orderBits);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int SelectGroup(int type, nint group);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate nint AllocateKey(nint group);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void Free(nint handle);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int SetLength(nint key, uint bits, uint flags);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Import(byte[]? privateValue, nuint privateLength, byte[]? publicValue, nuint publicLength,
        int format, uint flags, nint key);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Export(nint key, [Out] byte[]? privateValue, nuint privateLength,
        [Out] byte[] publicValue, nuint publicLength, int format, uint flags);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Agree(nint local, nint peer, int format, uint flags, [Out] byte[] output, nuint outputLength);
}
#endif
