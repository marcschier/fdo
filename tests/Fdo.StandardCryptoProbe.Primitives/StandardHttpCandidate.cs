// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Transport.Http;

namespace Fdo.StandardCryptoProbe;

[UnsupportedOSPlatform("browser")]
internal static class StandardHttpCandidate
{
    public static HttpClient CreateClient() => new(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false,
    });

    public static HttpRequestMessage CreatePost(Uri uri, byte[] body) =>
        new(HttpMethod.Post, uri)
        {
            Version = HttpVersion.Version11,
            Headers = { ExpectContinue = false },
            Content = new ByteArrayContent(body) { Headers = { ContentType = new("application/cbor") } },
        };

    public static Task<HttpResponseMessage> SendAsync(
        HttpClient client, HttpRequestMessage request, CancellationToken token) =>
        client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);

    public static Task<Stream> OpenBodyAsync(HttpResponseMessage response) => response.Content.ReadAsStreamAsync();

    public static async Task<SslStream> OpenBoundHttp11Async(
        IPEndPoint endpoint, string targetHost, SslClientAuthenticationOptions options, CancellationToken token)
    {
        var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        SslStream? tls = null;
        bool authenticated = false;
        try
        {
            await FdoSocketConnect.ConnectPortableAsync(socket, endpoint, token).ConfigureAwait(false);
            tls = new SslStream(new NetworkStream(socket, ownsSocket: true));
            options.TargetHost = targetHost;
            options.ApplicationProtocols = [SslApplicationProtocol.Http11];
            await tls.AuthenticateAsClientAsync(options, token).ConfigureAwait(false);
            if (tls.NegotiatedApplicationProtocol != SslApplicationProtocol.Http11)
            {
                throw new AuthenticationException("The probe requires explicit HTTP/1.1 ALPN negotiation.");
            }

            authenticated = true;
            return tls;
        }
        finally
        {
            if (!authenticated)
            {
                if (tls is null)
                {
                    socket.Dispose();
                }
                else
                {
                    await tls.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
    }
}
