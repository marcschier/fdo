// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Fdo.StandardCryptoProbe;

internal static class SymCryptDhNative
{
    internal const int IkeSafePrimeGroup = 1;
    internal const int MsbFirst = 2;
    internal const uint DhKey = 0x2000;

    internal static WindowsNativeLoadProbe.ModuleHandle LoadModule()
    {
        string path = Environment.GetEnvironmentVariable("FDO_STANDARD_SYMCRYPT_PROVIDER")
            ?? throw new InvalidOperationException("The SymCrypt probe needs the pinned hosted module path.");
        string digest = Environment.GetEnvironmentVariable("FDO_STANDARD_SYMCRYPT_SHA256")
            ?? throw new InvalidOperationException("The SymCrypt probe needs the pinned hosted module digest.");
        var module = WindowsNativeLoadProbe.OpenWithExport(path, "SymCryptModuleInitEx", digest);
        try
        {
            Check(module.Resolve<Initialize>("SymCryptModuleInitEx")(103, 13), "initialize the pinned module");
            return module;
        }
        catch
        {
            module.Dispose();
            throw;
        }
    }

    internal static byte[] ImportPrivateAndDerivePublic(
        WindowsNativeLoadProbe.ModuleHandle module, nint key, int width, byte[] privateBytes)
    {
        try
        {
            Check(module.Resolve<SetLength>("SymCryptDlkeySetPrivateKeyLength")(key,
                (uint)(privateBytes.Length * 8), 0), "set the exact-width input bound");
            Check(module.Resolve<Import>("SymCryptDlkeySetValue")(privateBytes, (nuint)privateBytes.Length,
                null, 0, MsbFirst, DhKey, key), "derive the public value from only the private exponent");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateBytes);
        }

        var result = new byte[width];
        Check(module.Resolve<Export>("SymCryptDlkeyGetValue")(key, null, 0, result, (nuint)width, MsbFirst, 0),
            "export only the public key");
        return result;
    }

    internal static void Check(int result, string operation)
    {
        if (result != 0)
        {
            throw new CryptographicException($"SymCrypt could not {operation}: 0x{result:X8}.");
        }
    }

    internal static void EnsureAllocated(nint handle)
    {
        if (handle == 0)
        {
            throw new CryptographicException("SymCrypt could not allocate a DH object.");
        }
    }

    internal static void FreeIfAllocated(Free free, nint handle)
    {
        if (handle != 0)
        {
            free(handle);
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Initialize(uint api, uint minor);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate nint AllocateGroup(uint primeBits, uint orderBits);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int SelectGroup(int type, nint group);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate nint AllocateKey(nint group);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate void Free(nint handle);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int SetLength(nint key, uint bits, uint flags);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int Import(byte[]? privateValue, nuint privateLength, byte[]? publicValue, nuint publicLength,
        int format, uint flags, nint key);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Export(nint key, [Out] byte[]? privateValue, nuint privateLength,
        [Out] byte[] publicValue, nuint publicLength, int format, uint flags);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int Agree(nint local, nint peer, int format, uint flags, [Out] byte[] output, nuint outputLength);
}
