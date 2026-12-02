// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Fdo.Cryptography;

internal static partial class FdoLinuxCertificatePath
{
    private const uint NoExplicitResponderTrust = 0x20;
    private const int CacheAgeSeconds = 4 * 24 * 60 * 60;

    internal enum OcspVerdict
    {
        Invalid,
        Unknown,
        Stale,
        Revoked,
        Good,
    }

    public static unsafe byte[] EncodeOcspRequest(ReadOnlySpan<byte> certificate, ReadOnlySpan<byte> issuer)
    {
        if (!FdoPlatform.IsLinux())
        {
            throw new PlatformNotSupportedException("The OpenSSL OCSP request encoder requires Linux.");
        }

        nint target = 0;
        nint authority = 0;
        nint request = 0;
        nint id = 0;
        try
        {
            target = Decode(certificate);
            authority = Decode(issuer);
            request = OCSP_REQUEST_new();
            id = OCSP_cert_to_id(0, target, authority);
            if (request == 0 || id == 0 || OCSP_request_add0_id(request, id) == 0)
            {
                throw new CryptographicException("OpenSSL could not create the OCSP request.");
            }

            id = 0; // The request owns its CertID after add0 succeeds.
            int length = i2d_OCSP_REQUEST(request, null);
            if (length is < 1 or > 255)
            {
                throw new CryptographicException("OpenSSL returned an invalid OCSP request length.");
            }

            var encoded = new byte[length];
            fixed (byte* start = encoded)
            {
                byte* cursor = start;
                if (i2d_OCSP_REQUEST(request, &cursor) != length || cursor != start + length)
                {
                    throw new CryptographicException("OpenSSL did not encode the complete OCSP request.");
                }
            }

            return encoded;
        }
        finally
        {
            if (id != 0)
            {
                OCSP_CERTID_free(id);
            }

            if (request != 0)
            {
                OCSP_REQUEST_free(request);
            }

            FreeCertificate(authority);
            FreeCertificate(target);
        }
    }

    public static unsafe (OcspVerdict Verdict, bool Cacheable) VerifyOcsp(
        IReadOnlyList<ReadOnlyMemory<byte>> path, ReadOnlyMemory<byte> root, int depth, ReadOnlySpan<byte> responseDer)
    {
        if (depth < 0 || depth >= path.Count || path[depth].Span.SequenceEqual(root.Span))
        {
            throw new ArgumentOutOfRangeException(nameof(depth));
        }

        if (Verify(path, root, revocationLists: null) != 0)
        {
            return (OcspVerdict.Invalid, false);
        }

        nint response = 0;
        nint basic = 0;
        nint id = 0;
        nint store = 0;
        nint signers = 0;
        bool rootIsSupplied = path[path.Count - 1].Span.SequenceEqual(root.Span);
        var chain = new nint[path.Count - depth + (rootIsSupplied ? 0 : 1)];
        try
        {
            fixed (byte* start = responseDer)
            {
                byte* cursor = start;
                response = d2i_OCSP_RESPONSE(0, ref cursor, responseDer.Length);
                if (response == 0 || cursor != start + responseDer.Length || OCSP_response_status(response) != 0)
                {
                    return (OcspVerdict.Invalid, false);
                }
            }

            basic = OCSP_response_get1_basic(response);
            if (basic == 0)
            {
                return (OcspVerdict.Invalid, false);
            }

            store = X509_STORE_new();
            signers = OPENSSL_sk_new_null();
            if (store == 0 || signers == 0)
            {
                throw new CryptographicException("OpenSSL could not allocate the OCSP verification store.");
            }

            AddTrustedRoot(store, root.Span);
            for (int i = 0; i < chain.Length; i++)
            {
                chain[i] = Decode(depth + i == path.Count ? root.Span : path[depth + i].Span);
                if (i != 0 && OPENSSL_sk_push(signers, chain[i]) <= 0)
                {
                    throw new CryptographicException("OpenSSL could not add an OCSP issuer.");
                }
            }

            id = OCSP_cert_to_id(0, chain[0], chain[1]);
            if (id == 0)
            {
                throw new CryptographicException("OpenSSL could not form the OCSP certificate identifier.");
            }

            int index = OCSP_resp_find(basic, id, -1);
            if (index < 0 || OCSP_resp_find(basic, id, index) >= 0 ||
                OCSP_basic_verify(basic, signers, store, NoExplicitResponderTrust) != 1 ||
                OCSP_resp_find_status(basic, id, out int status, 0, 0, out nint thisUpdate, out nint nextUpdate) != 1)
            {
                return (OcspVerdict.Invalid, false);
            }

            bool cacheable = thisUpdate != 0 && nextUpdate != 0 &&
                OCSP_check_validity(thisUpdate, nextUpdate, 0, CacheAgeSeconds) == 1;
            if (status == 1)
            {
                return (OcspVerdict.Revoked, cacheable);
            }

            if (thisUpdate == 0 || OCSP_check_validity(thisUpdate, nextUpdate, 0, -1) != 1)
            {
                return (OcspVerdict.Stale, false);
            }

            return status == 0 ? (OcspVerdict.Good, cacheable) : (OcspVerdict.Unknown, false);
        }
        finally
        {
            if (id != 0)
            {
                OCSP_CERTID_free(id);
            }

            if (basic != 0)
            {
                OCSP_BASICRESP_free(basic);
            }

            if (response != 0)
            {
                OCSP_RESPONSE_free(response);
            }

            if (signers != 0)
            {
                OPENSSL_sk_free(signers);
            }

            if (store != 0)
            {
                X509_STORE_free(store);
            }

            foreach (nint certificate in chain)
            {
                FreeCertificate(certificate);
            }
        }
    }

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern unsafe nint d2i_OCSP_RESPONSE(nint destination, ref byte* data, nint length);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void OCSP_RESPONSE_free(nint response);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OCSP_response_status(nint response);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OCSP_response_get1_basic(nint response);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void OCSP_BASICRESP_free(nint basic);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OCSP_cert_to_id(nint digest, nint certificate, nint issuer);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void OCSP_CERTID_free(nint id);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OCSP_resp_find(nint basic, nint id, int last);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OCSP_basic_verify(nint basic, nint signers, nint store, nuint flags);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OCSP_resp_find_status(
        nint basic, nint id, out int status, nint reason, nint revokedAt, out nint thisUpdate, out nint nextUpdate);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OCSP_check_validity(nint thisUpdate, nint nextUpdate, nint drift, nint maximumAge);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OCSP_REQUEST_new();

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void OCSP_REQUEST_free(nint request);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OCSP_request_add0_id(nint request, nint id);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern unsafe int i2d_OCSP_REQUEST(nint request, byte** output);
}
#endif
