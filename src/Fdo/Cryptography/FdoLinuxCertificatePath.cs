// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Fdo.Cryptography;

[UnsupportedOSPlatform("browser")]
internal static partial class FdoLinuxCertificatePath
{
    private const string Library = "libcrypto.so.3";
    private const int SslServerPurpose = 2;
    private const uint CheckLeafCrl = 4;
    private const int UnableToGetCrl = 3;
    private const int UnableToDecryptCrlSignature = 5;
    private const int CrlSignatureFailure = 8;
    private const int CrlNotYetValid = 11;
    private const int CrlHasExpired = 12;
    private const int InvalidCrlLastUpdate = 15;
    private const int InvalidCrlNextUpdate = 16;
    private const int CertificateRevoked = 23;
    private const int UnableToGetCrlIssuer = 33;
    private const int KeyUsageNoCrlSign = 35;
    private const int UnhandledCriticalCrlExtension = 36;
    private const int CrlWithoutNextUpdateMaxAgeDays = 3;
    private static readonly VerifyCallback s_allowExpiredCrl = AllowExpiredCrl;

    internal enum RevocationVerdict
    {
        Invalid = 0,
        Unknown = 1,
        Stale = 2,
        Revoked = 3,
        Good = 4,
    }

    public static int Verify(
        IReadOnlyList<ReadOnlyMemory<byte>> certificates, ReadOnlyMemory<byte> root,
        IReadOnlyList<ReadOnlyMemory<byte>>? revocationLists)
    {
        int result = VerifyCore(certificates, 0, root, null, null);
        if (result != 0 || revocationLists is null)
        {
            return result;
        }

        int targets = certificates.Count - (certificates[certificates.Count - 1].Span.SequenceEqual(root.Span) ? 1 : 0);
        for (int i = 0; i < targets; i++)
        {
            // OpenSSL's all-chain flag also checks the configured root. Check each non-anchor as a target instead.
            result = VerifyCore(certificates, i, root, revocationLists, null);
            if (result != 0)
            {
                return result;
            }
        }

        return 0;
    }

    public static int VerifyServer(byte[] leafDer, byte[] rootDer, byte[]? issuerDer, string dnsName) =>
        VerifyCore(issuerDer is null ? [leafDer] : [leafDer, issuerDer], 0, rootDer, null, dnsName);

    internal static (RevocationVerdict Verdict, bool Cacheable) VerifyCrlForValidatedPath(
        IReadOnlyList<ReadOnlyMemory<byte>> path, ReadOnlyMemory<byte> root, int depth, ReadOnlyMemory<byte> crl)
    {
        ReadOnlyMemory<byte>[] evidence = [crl];
        int result = VerifyCore(path, depth, root, evidence, null);
        if (result == CrlHasExpired &&
            VerifyCore(path, depth, root, evidence, null, allowExpiredCrl: true) == CertificateRevoked)
        {
            return (RevocationVerdict.Revoked, false);
        }

        return result switch
        {
            0 => (RevocationVerdict.Good, true),
            CertificateRevoked => (RevocationVerdict.Revoked, true),
            UnableToGetCrl or UnableToDecryptCrlSignature or CrlSignatureFailure or CrlNotYetValid or
                CrlHasExpired or InvalidCrlLastUpdate or InvalidCrlNextUpdate or UnableToGetCrlIssuer or
                KeyUsageNoCrlSign or UnhandledCriticalCrlExtension => (RevocationVerdict.Unknown, false),
            _ => (RevocationVerdict.Invalid, false),
        };
    }

    private static int VerifyCore(IReadOnlyList<ReadOnlyMemory<byte>> certificates, int start,
        ReadOnlyMemory<byte> root, IReadOnlyList<ReadOnlyMemory<byte>>? revocationLists, string? dnsName,
        bool allowExpiredCrl = false)
    {
        if (!FdoPlatform.IsLinux())
        {
            throw new PlatformNotSupportedException("The OpenSSL private certificate path requires Linux.");
        }

        if (certificates.Count == 0)
        {
            throw new CryptographicException("A certificate path must contain a leaf.");
        }

        nint store = 0;
        nint context = 0;
        var decoded = new nint[certificates.Count - start];
        nint untrusted = 0;
        try
        {
            store = X509_STORE_new();
            context = X509_STORE_CTX_new();
            if (store == 0 || context == 0)
            {
                throw new CryptographicException("OpenSSL could not allocate a private chain context.");
            }

            untrusted = OPENSSL_sk_new_null();
            if (untrusted == 0)
            {
                throw new CryptographicException("OpenSSL could not allocate the untrusted chain input.");
            }

            for (int i = 0; i < decoded.Length; i++)
            {
                decoded[i] = Decode(certificates[start + i].Span);
                if (i != 0 && OPENSSL_sk_push(untrusted, decoded[i]) <= 0)
                {
                    throw new CryptographicException("OpenSSL could not add the supplied issuer.");
                }
            }

            AddTrustedRoot(store, root.Span);
            if (revocationLists is not null)
            {
                foreach (ReadOnlyMemory<byte> crl in revocationLists)
                {
                    int crlError = AddRevocationList(store, crl.Span, allowExpiredCrl);
                    if (crlError != 0)
                    {
                        return crlError;
                    }
                }
            }

            if (X509_STORE_CTX_init(context, store, decoded[0], untrusted) != 1)
            {
                throw new CryptographicException("OpenSSL could not configure private certificate validation.");
            }

            nint parameters = X509_STORE_CTX_get0_param(context);
            if (parameters == 0 ||
                (revocationLists is not null && X509_VERIFY_PARAM_set_flags(parameters, CheckLeafCrl) != 1) ||
                (dnsName is not null && (X509_STORE_CTX_set_purpose(context, SslServerPurpose) != 1 ||
                    X509_VERIFY_PARAM_set1_host(parameters, dnsName, 0) != 1)))
            {
                throw new CryptographicException("OpenSSL could not configure certificate validation parameters.");
            }

            if (allowExpiredCrl)
            {
                X509_STORE_CTX_set_verify_cb(context, s_allowExpiredCrl);
            }

            int result = X509_verify_cert(context);
            int error = X509_STORE_CTX_get_error(context);
            if (result == 1 && (error == 0 || (allowExpiredCrl && error == CrlHasExpired)))
            {
                RequireExactPath(context, certificates, start, root.Span);
                return allowExpiredCrl ? CrlHasExpired : 0;
            }

            if (result == 0 && error > 0)
            {
                if (error == CertificateRevoked)
                {
                    RequireExactPath(context, certificates, start, root.Span);
                }

                return error;
            }

            throw new CryptographicException($"Unexpected OpenSSL chain result: {result}, {error}.");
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

            foreach (nint certificate in decoded)
            {
                FreeCertificate(certificate);
            }
        }
    }

    /// <summary>Lets OpenSSL check the signature and serial without overriding any other failure.</summary>
    /// <param name="accepted">The verification result before the callback.</param>
    /// <param name="context">The active OpenSSL certificate verification context.</param>
    /// <returns>One if verification may continue; otherwise zero.</returns>
    private static int AllowExpiredCrl(int accepted, nint context) =>
        accepted != 0 || (X509_STORE_CTX_get_error(context) == CrlHasExpired &&
            X509_STORE_CTX_get_error_depth(context) == 0) ? 1 : 0;

    internal static void AddTrustedRoot(nint store, ReadOnlySpan<byte> rootDer)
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

    private static unsafe int AddRevocationList(nint store, ReadOnlySpan<byte> der, bool allowExpiredCrl)
    {
        fixed (byte* start = der)
        {
            byte* end = start;
            nint crl = d2i_X509_CRL(0, ref end, der.Length);
            try
            {
                if (crl == 0 || end != start + der.Length)
                {
                    return UnableToGetCrl;
                }

                if (X509_CRL_get0_nextUpdate(crl) == 0)
                {
                    nint issued = X509_CRL_get0_lastUpdate(crl);
                    if (issued == 0 || ASN1_TIME_diff(out int days, out _, issued, 0) != 1)
                    {
                        return InvalidCrlLastUpdate;
                    }

                    // Bound good status by the signed issue time even when the response is downloaded again.
                    if (days >= CrlWithoutNextUpdateMaxAgeDays && !allowExpiredCrl)
                    {
                        return CrlHasExpired;
                    }
                }

                if (X509_STORE_add_crl(store, crl) != 1)
                {
                    throw new CryptographicException("OpenSSL could not add the supplied DER CRL.");
                }

                return 0;
            }
            finally
            {
                if (crl != 0)
                {
                    X509_CRL_free(crl);
                }
            }
        }
    }

    private static void RequireExactPath(nint context, IReadOnlyList<ReadOnlyMemory<byte>> supplied,
        int start, ReadOnlySpan<byte> root)
    {
        nint path = X509_STORE_CTX_get0_chain(context);
        int suppliedCount = supplied.Count - start;
        int count = path == 0 ? 0 : OPENSSL_sk_num(path);
        if ((count != suppliedCount && count != suppliedCount + 1) ||
            !Matches(OPENSSL_sk_value(path, count - 1), root))
        {
            throw new CryptographicException("OpenSSL selected a different certificate path or trust anchor.");
        }

        for (int i = 0; i < suppliedCount; i++)
        {
            if (!Matches(OPENSSL_sk_value(path, i), supplied[start + i].Span))
            {
                throw new CryptographicException("OpenSSL did not preserve the supplied certificate leaf order.");
            }
        }
    }

    internal static unsafe byte[] ExportPeerCertificate(nint certificate)
    {
        int length = certificate == 0 ? 0 : i2d_X509(certificate, null);
        if (length is < 1 or > ushort.MaxValue)
        {
            throw new CryptographicException("OpenSSL returned an invalid peer certificate length.");
        }

        var encoded = new byte[length];
        if (!EncodeCertificate(certificate, encoded))
        {
            throw new CryptographicException("OpenSSL did not encode the complete peer certificate.");
        }

        return encoded;
    }

    private static unsafe bool Matches(nint certificate, ReadOnlySpan<byte> expected)
    {
        if (certificate == 0 || i2d_X509(certificate, null) != expected.Length)
        {
            return false;
        }

        var encoded = new byte[expected.Length];
        return EncodeCertificate(certificate, encoded) && encoded.AsSpan().SequenceEqual(expected);
    }

    private static unsafe bool EncodeCertificate(nint certificate, Span<byte> encoded)
    {
        fixed (byte* start = encoded)
        {
            byte* end = start;
            return i2d_X509(certificate, &end) == encoded.Length && end == start + encoded.Length;
        }
    }

    private static void FreeCertificate(nint certificate)
    {
        if (certificate != 0)
        {
            X509_free(certificate);
        }
    }

    private static unsafe nint Decode(ReadOnlySpan<byte> der)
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
    private static extern int X509_STORE_add_crl(nint store, nint crl);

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
    private static extern nint X509_STORE_CTX_get0_chain(nint context);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int X509_VERIFY_PARAM_set_flags(nint parameters, nuint flags);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    [SuppressMessage("Globalization", "CA2101", Justification = "The OpenSSL ABI requires UTF-8.")]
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
    private static extern int X509_STORE_CTX_get_error_depth(nint context);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int VerifyCallback(int accepted, nint context);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void X509_STORE_CTX_set_verify_cb(nint context, VerifyCallback callback);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern unsafe nint d2i_X509(nint destination, ref byte* data, nint length);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern unsafe int i2d_X509(nint certificate, byte** output);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern unsafe nint d2i_X509_CRL(nint destination, ref byte* data, nint length);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint X509_CRL_get0_nextUpdate(nint crl);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint X509_CRL_get0_lastUpdate(nint crl);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int ASN1_TIME_diff(out int days, out int seconds, nint from, nint to);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void X509_CRL_free(nint crl);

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
    private static extern int OPENSSL_sk_num(nint stack);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OPENSSL_sk_value(nint stack, int index);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void OPENSSL_sk_free(nint stack);
}
#endif
