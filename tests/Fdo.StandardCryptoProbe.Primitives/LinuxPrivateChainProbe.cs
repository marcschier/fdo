// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Fdo.StandardCryptoProbe;

internal static class LinuxPrivateChainProbe
{
    private const string Library = "libcrypto.so.3";
    private const int SslServerPurpose = 2;

    public static int VerifyServer(byte[] leafDer, byte[] rootDer, byte[]? issuerDer, string dnsName)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
        {
            throw new PlatformNotSupportedException("The private chain probe requires Linux OpenSSL 3.");
        }

        nint store = 0;
        nint context = 0;
        nint leaf = 0;
        nint issuer = 0;
        nint untrusted = 0;
        try
        {
            leaf = Decode(leafDer);
            store = X509_STORE_new();
            context = X509_STORE_CTX_new();
            if (store == 0 || context == 0)
            {
                throw new CryptographicException("OpenSSL could not allocate a private chain context.");
            }

            if (issuerDer is not null)
            {
                issuer = Decode(issuerDer);
                untrusted = OPENSSL_sk_new_null();
                if (untrusted == 0 || OPENSSL_sk_push(untrusted, issuer) != 1)
                {
                    throw new CryptographicException("OpenSSL could not add the supplied issuer.");
                }
            }

            AddTrustedRoot(store, rootDer);
            if (X509_STORE_CTX_init(context, store, leaf, untrusted) != 1 ||
                X509_STORE_CTX_set_purpose(context, SslServerPurpose) != 1)
            {
                throw new CryptographicException("OpenSSL could not configure private server validation.");
            }

            nint parameters = X509_STORE_CTX_get0_param(context);
            if (parameters == 0 || X509_VERIFY_PARAM_set1_host(parameters, dnsName, 0) != 1)
            {
                throw new CryptographicException("OpenSSL could not configure DNS-name validation.");
            }

            int result = X509_verify_cert(context);
            int error = X509_STORE_CTX_get_error(context);
            return (result, error) switch
            {
                (1, 0) => 0,
                (0, > 0) => error,
                _ => throw new CryptographicException($"Unexpected OpenSSL chain result: {result}, {error}."),
            };
        }
        finally
        {
            if (context != 0)
            {
                X509_STORE_CTX_free(context);
            }

            if (store != 0)
            {
                X509_STORE_free(store);
            }

            if (untrusted != 0)
            {
                OPENSSL_sk_free(untrusted);
            }

            FreeCertificate(issuer);
            FreeCertificate(leaf);
        }
    }

    internal static void AddTrustedRoot(nint store, byte[] rootDer)
    {
        nint root = Decode(rootDer);
        try
        {
            if (X509_STORE_add_cert(store, root) != 1)
            {
                throw new CryptographicException("OpenSSL could not add the configured root.");
            }
        }
        finally
        {
            FreeCertificate(root);
        }
    }

    private static void FreeCertificate(nint certificate)
    {
        if (certificate != 0)
        {
            X509_free(certificate);
        }
    }

    private static unsafe nint Decode(byte[] der)
    {
        fixed (byte* start = der)
        {
            byte* end = start;
            nint certificate = d2i_X509(0, ref end, der.Length);
            if (certificate != 0 && end == start + der.Length)
            {
                return certificate;
            }

            FreeCertificate(certificate);
            throw new CryptographicException("OpenSSL did not consume exactly one certificate.");
        }
    }

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint X509_STORE_new();

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void X509_STORE_free(nint store);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int X509_STORE_add_cert(nint store, nint certificate);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint X509_STORE_CTX_new();

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void X509_STORE_CTX_free(nint context);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int X509_STORE_CTX_init(nint context, nint store, nint leaf, nint untrusted);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int X509_STORE_CTX_set_purpose(nint context, int purpose);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint X509_STORE_CTX_get0_param(nint context);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int X509_VERIFY_PARAM_set1_host(
        nint parameters, [MarshalAs(UnmanagedType.LPUTF8Str)] string name, nuint length);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int X509_verify_cert(nint context);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int X509_STORE_CTX_get_error(nint context);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern unsafe nint d2i_X509(nint destination, ref byte* data, nint length);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void X509_free(nint certificate);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OPENSSL_sk_new_null();

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OPENSSL_sk_push(nint stack, nint item);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void OPENSSL_sk_free(nint stack);
}
