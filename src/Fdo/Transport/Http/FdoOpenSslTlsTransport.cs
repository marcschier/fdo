// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Cryptography;

namespace Fdo.Transport.Http;

[UnsupportedOSPlatform("browser")]
internal static class FdoOpenSslTlsTransport
{
    private const string Library = "libssl.so.3";
    private const string Crypto = "libcrypto.so.3";
    private const int VerifyPeer = 1;
    private const int WantRead = 2;
    private const int WantWrite = 3;
    private const int ZeroReturn = 6;
    private const int SetServerName = 55;
    private const int SetMinimumProtocol = 123;
    private const int Tls12 = 0x0303;
    private const int ShutdownBioWriter = 142;

    public static Task<FdoBoundedHttpResponse.Response> ExchangeHttpResponseAsync(
        EndPoint endpoint, string targetHost, ReadOnlyMemory<byte> root, byte[] request, int bodyLimit,
        CancellationToken token, Func<ReadOnlyMemory<byte>, bool>? matchesLeafPin = null,
        Func<int, bool>? readBody = null) =>
        ExchangeAsync(endpoint, targetHost, root, request, matchesLeafPin, null, null, null,
            (read, cancellation) => FdoBoundedHttpResponse.ReadAsync(read, bodyLimit, cancellation, readBody), token);

#if FDO_STANDARD_CHAIN_FIXTURES
    internal static Task SendAsync(IPEndPoint endpoint, string targetHost, byte[] root, byte[] request,
        Action beforeWrite, Task? received, CancellationToken token,
        Func<ReadOnlyMemory<byte>, bool>? matchesLeafPin = null) =>
        ExchangeAsync(endpoint, targetHost, root, request, matchesLeafPin, beforeWrite, received, null,
            static (_, _) => Task.FromResult(true), token);

    internal static Task<int> ExchangeFirstByteAsync(
        IPEndPoint endpoint, string targetHost, byte[] root, byte[] request,
        Action responseBlocked, CancellationToken token) =>
        ExchangeAsync(endpoint, targetHost, root, request, null, null, null,
            responseBlocked, ReadFirstByteAsync, token);

    private static async Task<int> ReadFirstByteAsync(
        Func<byte[], CancellationToken, Task<int>> read, CancellationToken token)
    {
        var buffer = new byte[1];
        return await read(buffer, token).ConfigureAwait(false) == 0 ? -1 : buffer[0];
    }
#endif

    private static async Task<T> ExchangeAsync<T>(
        EndPoint endpoint, string targetHost, ReadOnlyMemory<byte> root, byte[] request,
        Func<ReadOnlyMemory<byte>, bool>? matchesLeafPin,
        Action? beforeWrite, Task? received, Action? responseBlocked, ReadResponse<T> readResponse,
        CancellationToken token)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
        {
            throw new PlatformNotSupportedException("The private TLS transport requires Linux OpenSSL 3.");
        }

        if (string.IsNullOrWhiteSpace(targetHost) || targetHost.Contains('\0'))
        {
            throw new ArgumentException("A TLS verification name is required.", nameof(targetHost));
        }

        NetworkStream network = await FdoSocketConnect.OpenPortableStreamAsync(endpoint, token)
            .ConfigureAwait(false);
        await using var networkLifetime = network.ConfigureAwait(false);
        nint context = SSL_CTX_new(TLS_client_method());
        Require(context != 0, "allocate a context");
        nint tls = 0;
        nint tlsBio = 0;
        nint networkBio = 0;
        try
        {
            nint store = SSL_CTX_get_cert_store(context);
            Require(store != 0, "open the private certificate store");
            FdoLinuxCertificatePath.AddTrustedRoot(store, root.Span);
            SSL_CTX_set_verify(context, VerifyPeer, 0);
            Require(SSL_CTX_ctrl(context, SetMinimumProtocol, Tls12, 0) == 1, "set the minimum TLS version");

            tls = SSL_new(context);
            Require(tls != 0, "allocate a TLS session");
            Require(BIO_new_bio_pair(out tlsBio, 0, out networkBio, 0) == 1, "allocate the memory BIO pair");
            SSL_set_bio(tls, tlsBio, tlsBio);
            tlsBio = 0; // SSL_free now owns this half.
            byte[] transportBuffer = new byte[16 * 1024];
            if (IPAddress.TryParse(targetHost, out IPAddress? serverAddress))
            {
                nint parameters = SSL_get0_param(tls);
                string ip = new IPAddress(serverAddress.GetAddressBytes()).ToString();
                Require(parameters != 0 && X509_VERIFY_PARAM_set1_ip_asc(parameters, ip) == 1,
                    "set the verification address");
            }
            else
            {
                Require(SSL_ctrl(tls, SetServerName, 0, targetHost) == 1, "set SNI");
                Require(SSL_set1_host(tls, targetHost) == 1, "set the verification name");
            }
            byte[] protocols = "\bhttp/1.1"u8.ToArray();
            Require(SSL_set_alpn_protos(tls, protocols, (uint)protocols.Length) == 0, "offer HTTP/1.1");

            await RunAsync(network, networkBio, transportBuffer, tls, () => SSL_connect(tls), token)
                .ConfigureAwait(false);
            Require(SSL_get_verify_result(tls) == 0, "validate the exclusive-root chain");
            Require(UsesHttp11(tls), "establish HTTP/1.1 before writing");
            if (matchesLeafPin is not null &&
                !matchesLeafPin(FdoLinuxCertificatePath.ExportPeerCertificate(SSL_get0_peer_certificate(tls))))
            {
                throw new AuthenticationException("The TLS peer certificate did not match the configured leaf pin.");
            }

            token.ThrowIfCancellationRequested();
            beforeWrite?.Invoke();
            GCHandle buffer = GCHandle.Alloc(request, GCHandleType.Pinned);
            try
            {
                nint address = buffer.AddrOfPinnedObject();
                int written = await RunAsync(network, networkBio, transportBuffer, tls,
                    () => SSL_write(tls, address, request.Length), token).ConfigureAwait(false);
                Require(written == request.Length, "write the full request");
            }
            finally
            {
                buffer.Free();
            }

            if (received is not null)
            {
                await received.ConfigureAwait(false);
            }

            return await readResponse(ReadAsync, token).ConfigureAwait(false);

            Task<int> ReadAsync(byte[] response, CancellationToken cancellation) =>
                RunAsync(network, networkBio, transportBuffer, tls, () => SSL_read(tls, response, response.Length),
                    cancellation, readResponse: true, responseBlocked: responseBlocked);
        }
        finally
        {
            if (tls != 0)
            {
                SSL_free(tls);
            }

            if (tlsBio != 0)
            {
                _ = BIO_free(tlsBio);
            }

            if (networkBio != 0)
            {
                _ = BIO_free(networkBio);
            }

            SSL_CTX_free(context);
        }
    }

    private delegate Task<T> ReadResponse<T>(Func<byte[], CancellationToken, Task<int>> read, CancellationToken token);

    private static async Task<int> RunAsync(Stream network, nint bio, byte[] buffer, nint tls, Func<int> operation,
        CancellationToken token, bool readResponse = false, Action? responseBlocked = null)
    {
        bool inputClosed = false;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            ERR_clear_error();
            int result = operation();
            int error = result > 0 ? 0 : SSL_get_error(tls, result);
            await FlushAsync(network, bio, buffer, token).ConfigureAwait(false);
            if (result > 0)
            {
                return result;
            }

            if (readResponse && error == ZeroReturn)
            {
                return 0;
            }

            if (error is not (WantRead or WantWrite))
            {
                if (readResponse)
                {
                    throw new IOException($"OpenSSL could not read the response: SSL error {error}.");
                }

                throw new AuthenticationException(
                    $"OpenSSL TLS stopped: SSL error {error}, verification result {SSL_get_verify_result(tls)}.");
            }

            if (error == WantWrite)
            {
                continue;
            }

            if (inputClosed)
            {
                throw new IOException("OpenSSL requested more TLS input after the transport closed.");
            }

            int capacity = ClampSize(BIO_ctrl_get_write_guarantee(bio), buffer.Length);
            if (capacity == 0)
            {
                throw new IOException("The OpenSSL BIO could not accept more ciphertext.");
            }

            responseBlocked?.Invoke();
            responseBlocked = null;
            int length = await network.ReadAsync(buffer.AsMemory(0, capacity), token).ConfigureAwait(false);
            if (length == 0)
            {
                Require(BIO_ctrl(bio, ShutdownBioWriter, 0, 0) == 1, "signal the end of TLS input");
                inputClosed = true;
            }
            else if (BIO_write(bio, buffer, length) != length)
            {
                throw new IOException("The OpenSSL BIO did not accept the full ciphertext block.");
            }
        }
    }

    private static async Task FlushAsync(Stream network, nint bio, byte[] buffer, CancellationToken token)
    {
        int pending;
        while ((pending = ClampSize(BIO_ctrl_pending(bio), buffer.Length)) != 0)
        {
            int count = BIO_read(bio, buffer, pending);
            if (count <= 0)
            {
                throw new IOException("Could not read the OpenSSL BIO's pending ciphertext.");
            }

            await network.WriteAsync(buffer.AsMemory(0, count), token).ConfigureAwait(false);
        }
    }

    private static int ClampSize(nuint size, int limit) => size < (nuint)limit ? (int)size : limit;

    private static unsafe bool UsesHttp11(nint tls)
    {
        SSL_get0_alpn_selected(tls, out byte* name, out uint size);
        return size == 0 || (size == 8 && name != null && new ReadOnlySpan<byte>(name, 8).SequenceEqual("http/1.1"u8));
    }

    private static void Require(bool succeeded, string step)
    {
        if (!succeeded)
        {
            throw new AuthenticationException($"OpenSSL could not {step}.");
        }
    }

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint TLS_client_method();

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint SSL_CTX_new(nint method);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void SSL_CTX_free(nint context);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint SSL_CTX_get_cert_store(nint context);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void SSL_CTX_set_verify(nint context, int mode, nint callback);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint SSL_CTX_ctrl(nint context, int command, nint value, nint data);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint SSL_new(nint context);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void SSL_free(nint tls);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void SSL_set_bio(nint tls, nint input, nint output);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    [SuppressMessage("Globalization", "CA2101", Justification = "The OpenSSL ABI requires UTF-8.")]
    private static extern nint SSL_ctrl(nint tls, int command, nint value,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string data);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    [SuppressMessage("Globalization", "CA2101", Justification = "The OpenSSL ABI requires UTF-8.")]
    private static extern int SSL_set1_host(nint tls, [MarshalAs(UnmanagedType.LPUTF8Str)] string name);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint SSL_get0_param(nint tls);

    [DllImport(Crypto, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    [SuppressMessage("Globalization", "CA2101", Justification = "The OpenSSL ABI requires UTF-8.")]
    private static extern int X509_VERIFY_PARAM_set1_ip_asc(nint parameters,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string address);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int SSL_set_alpn_protos(nint tls, byte[] protocols, uint size);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern unsafe void SSL_get0_alpn_selected(nint tls, out byte* protocols, out uint size);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint SSL_get_verify_result(nint tls);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint SSL_get0_peer_certificate(nint tls);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int SSL_connect(nint tls);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int SSL_write(nint tls, nint data, int length);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int SSL_read(nint tls, [Out] byte[] data, int length);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int SSL_get_error(nint tls, int result);

    [DllImport(Crypto, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void ERR_clear_error();

    [DllImport(Crypto, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int BIO_new_bio_pair(
        out nint first, nuint firstCapacity, out nint second, nuint secondCapacity);

    [DllImport(Crypto, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int BIO_free(nint bio);

    [DllImport(Crypto, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nuint BIO_ctrl_pending(nint bio);

    [DllImport(Crypto, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nuint BIO_ctrl_get_write_guarantee(nint bio);

    [DllImport(Crypto, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint BIO_ctrl(nint bio, int command, nint value, nint opt);

    [DllImport(Crypto, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int BIO_read(nint bio, [Out] byte[] buffer, int length);

    [DllImport(Crypto, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int BIO_write(nint bio, byte[] buffer, int length);
}
#endif
