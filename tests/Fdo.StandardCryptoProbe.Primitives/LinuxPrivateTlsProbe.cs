// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Transport.Http;

namespace Fdo.StandardCryptoProbe;

[UnsupportedOSPlatform("browser")]
internal static class LinuxPrivateTlsProbe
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

    public static Task SendAsync(IPEndPoint endpoint, string targetHost, byte[] root, byte[] request,
        Action beforeWrite, Task? received, CancellationToken token) =>
        ExchangeAsync(endpoint, targetHost, root, request, beforeWrite, received, null, false, token);

    public static Task<int> ExchangeFirstByteAsync(IPEndPoint endpoint, string targetHost, byte[] root, byte[] request,
        Action responseBlocked, CancellationToken token) =>
        ExchangeAsync(endpoint, targetHost, root, request, null, null, responseBlocked, true, token);

    private static async Task<int> ExchangeAsync(IPEndPoint endpoint, string targetHost, byte[] root, byte[] request,
        Action? beforeWrite, Task? received, Action? responseBlocked, bool readResponse, CancellationToken token)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
        {
            throw new PlatformNotSupportedException("The private TLS probe requires Linux OpenSSL 3.");
        }

        using var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        await FdoSocketConnect.ConnectPortableAsync(socket, endpoint, token).ConfigureAwait(false);
        socket.Blocking = false;
        nint context = SSL_CTX_new(TLS_client_method());
        Require(context != 0, "allocate a context");
        nint tls = 0;
        try
        {
            nint store = SSL_CTX_get_cert_store(context);
            Require(store != 0, "open the private certificate store");
            LinuxPrivateChainProbe.AddTrustedRoot(store, root);
            SSL_CTX_set_verify(context, VerifyPeer, 0);
            Require(SSL_CTX_ctrl(context, SetMinimumProtocol, Tls12, 0) == 1, "set the minimum TLS version");

            tls = SSL_new(context);
            Require(tls != 0, "allocate a TLS session");
            Require(SSL_set_fd(tls, socket.Handle.ToInt32()) == 1, "bind the approved socket");
            Require(SSL_ctrl(tls, SetServerName, 0, targetHost) == 1, "set SNI");
            Require(SSL_set1_host(tls, targetHost) == 1, "set the verification name");
            byte[] protocols = "\bhttp/1.1"u8.ToArray();
            Require(SSL_set_alpn_protos(tls, protocols, (uint)protocols.Length) == 0, "offer HTTP/1.1");

            await RunAsync(socket, tls, () => SSL_connect(tls), token).ConfigureAwait(false);
            Require(SSL_get_verify_result(tls) == 0, "validate the exclusive-root chain");
            Require(NegotiatedHttp11(tls), "negotiate explicit HTTP/1.1 before writing");
            token.ThrowIfCancellationRequested();
            beforeWrite?.Invoke();
            GCHandle buffer = GCHandle.Alloc(request, GCHandleType.Pinned);
            try
            {
                nint address = buffer.AddrOfPinnedObject();
                int written = await RunAsync(socket, tls, () => SSL_write(tls, address, request.Length), token)
                    .ConfigureAwait(false);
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

            if (!readResponse)
            {
                return -1;
            }

            var response = new byte[1];
            int count = await RunAsync(socket, tls, () => SSL_read(tls, response, response.Length), token,
                readResponse: true, responseBlocked: responseBlocked).ConfigureAwait(false);
            return count == 0 ? -1 : response[0];
        }
        finally
        {
            if (tls != 0)
            {
                SSL_free(tls);
            }

            SSL_CTX_free(context);
        }
    }

    private static async Task<int> RunAsync(Socket socket, nint tls, Func<int> operation,
        CancellationToken token, bool readResponse = false, Action? responseBlocked = null)
    {
        while (true)
        {
            token.ThrowIfCancellationRequested();
            ERR_clear_error();
            int result = operation();
            if (result > 0)
            {
                return result;
            }

            int error = SSL_get_error(tls, result);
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

            responseBlocked?.Invoke();
            responseBlocked = null;
            SelectMode mode = error == WantRead ? SelectMode.SelectRead : SelectMode.SelectWrite;
            while (!socket.Poll(0, mode))
            {
                await Task.Delay(5, token).ConfigureAwait(false);
            }
        }
    }

    private static unsafe bool NegotiatedHttp11(nint tls)
    {
        SSL_get0_alpn_selected(tls, out byte* name, out uint size);
        return size == 8 && name != null && new ReadOnlySpan<byte>(name, 8).SequenceEqual("http/1.1"u8);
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
    private static extern int SSL_set_fd(nint tls, int fd);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint SSL_ctrl(nint tls, int command, nint value,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string data);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int SSL_set1_host(nint tls, [MarshalAs(UnmanagedType.LPUTF8Str)] string name);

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
}
