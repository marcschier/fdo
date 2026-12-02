// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System.Runtime.InteropServices;

namespace Fdo.Cryptography;

internal static partial class FdoAesCtr
{
    private const string Cng = "bcrypt.dll";
    private const string OpenSsl = "libcrypto.so.3";

    [DllImport(Cng, ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int BCryptOpenAlgorithmProvider(
        out nint algorithm, string algorithmId, string? implementation, uint flags);

    [DllImport(Cng, ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe extern int BCryptSetProperty(
        nint handle, string property, byte* input, uint inputLength, uint flags);

    [DllImport(Cng, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe extern int BCryptGenerateSymmetricKey(
        nint algorithm, out nint key, nint keyObject, uint keyObjectLength, byte* secret, uint secretLength,
        uint flags);

    [DllImport(Cng, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe extern int BCryptEncrypt(
        nint key, byte* input, uint inputLength, nint paddingInfo, byte* iv, uint ivLength,
        byte* output, uint outputLength, out uint written, uint flags);

    [DllImport(Cng, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int BCryptDestroyKey(nint key);

    [DllImport(Cng, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int BCryptCloseAlgorithmProvider(nint algorithm, uint flags);

    [DllImport(OpenSsl, EntryPoint = "EVP_CIPHER_fetch", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static unsafe extern nint OpenSslCipherFetch(nint context, byte* algorithm, nint properties);

    [DllImport(OpenSsl, EntryPoint = "EVP_CIPHER_free", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void OpenSslCipherFree(nint cipher);

    [DllImport(OpenSsl, EntryPoint = "EVP_CIPHER_CTX_new", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OpenSslContextNew();

    [DllImport(OpenSsl, EntryPoint = "EVP_CIPHER_CTX_free", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void OpenSslContextFree(nint context);

    [DllImport(OpenSsl, EntryPoint = "EVP_EncryptInit_ex", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static unsafe extern int OpenSslEncryptInit(nint context, nint cipher, nint engine, byte* key, byte* iv);

    [DllImport(OpenSsl, EntryPoint = "EVP_EncryptUpdate", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static unsafe extern int OpenSslEncryptUpdate(
        nint context, byte* output, out int written, byte* input, int length);

    [DllImport(OpenSsl, EntryPoint = "EVP_EncryptFinal_ex", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static unsafe extern int OpenSslEncryptFinal(nint context, byte* output, out int written);
}
#endif
