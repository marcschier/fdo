// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Rendezvous;

namespace Fdo.Transport.Http;

/// <summary>
/// Owns an HTTP client whose transport cannot automatically replay FDO requests
/// to redirect targets.
/// </summary>
[UnsupportedOSPlatform("browser")]
internal sealed class FdoHttpClient : IDisposable
{
    private readonly HttpMessageHandler _handler;
    private readonly HttpClient _client;
    private X509Certificate2? _trustAnchor;

    /// <summary>Creates a client with automatic redirects disabled.</summary>
    public FdoHttpClient()
        : this(new SocketsHttpHandler { AllowAutoRedirect = false })
    {
    }

    /// <summary>Creates the direct transport used by the paired role runners.</summary>
    /// <param name="privateTrust">The optional private CA trust settings for HTTPS.</param>
    /// <param name="tlsPins">Optional FDO 1.1 leaf pin, applied after normal certificate validation.</param>
    /// <param name="resolvedEndpoint">An optional host-selected address for this client.</param>
    /// <exception cref="NotSupportedException">An authority pin needs peer-chain evidence.</exception>
    public static FdoHttpClient CreatePaired(
        FdoHttpPrivateTrust? privateTrust = null, Fdo11RendezvousTlsPins? tlsPins = null,
        IPEndPoint? resolvedEndpoint = null)
    {
        if (tlsPins?.RequiresPeerAuthority == true)
        {
            throw new NotSupportedException("An FDO 1.1 authority pin requires peer-chain evidence from the host.");
        }

        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
        };
        X509Certificate2? anchor = null;
        bool transferred = false;
        try
        {
            if (resolvedEndpoint is not null)
            {
                handler.ConnectCallback = (_, token) => ConnectResolvedAsync(resolvedEndpoint, token);
            }

            if (privateTrust is not null)
            {
                anchor = privateTrust.OpenAnchor();
                var policy = new X509ChainPolicy
                {
                    TrustMode = X509ChainTrustMode.CustomRootTrust,
                    RevocationMode = X509RevocationMode.NoCheck,
                    DisableCertificateDownloads = true,
                };
                policy.CustomTrustStore.Add(anchor);
                policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
                handler.SslOptions.CertificateChainPolicy = policy;
            }

            if (tlsPins is not null)
            {
                handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                    errors == SslPolicyErrors.None && certificate is not null &&
                    tlsPins.MatchesServerLeaf(certificate.GetRawCertData());
            }

            var client = new FdoHttpClient(handler) { _trustAnchor = anchor };
            transferred = true;
            return client;
        }
        finally
        {
            if (!transferred)
            {
                handler.Dispose();
                anchor?.Dispose();
            }
        }
    }

    private static async ValueTask<Stream> ConnectResolvedAsync(
        IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        bool connected = false;
        try
        {
            socket.NoDelay = true;
#if NETSTANDARD2_1
            await FdoSocketConnect.ConnectPortableAsync(socket, endpoint, cancellationToken).ConfigureAwait(false);
#else
            await socket.ConnectAsync(endpoint, cancellationToken).ConfigureAwait(false);
#endif
            var stream = new NetworkStream(socket, ownsSocket: true);
            connected = true;
            return stream;
        }
        finally
        {
            if (!connected)
            {
                socket.Dispose();
            }
        }
    }

    /// <summary>
    /// Takes ownership of a handler chain ending in a SocketsHttpHandler or
    /// HttpClientHandler with automatic redirects disabled. Delegating handlers
    /// must neither follow redirects themselves nor replay requests to another
    /// address. Opaque terminal handlers and existing HttpClient instances are
    /// not accepted because their redirect policy cannot be inspected.
    /// </summary>
    /// <param name="handler">The host callbacks for this session.</param>
    public FdoHttpClient(HttpMessageHandler handler)
    {
        FdoGuard.ThrowIfNull(handler);
        ValidateHandler(handler);
        _handler = handler;
        _client = new HttpClient(handler);
    }

    /// <summary>Sends without buffering the response body.</summary>
    /// <param name="request">The request data for this exchange.</param>
    /// <param name="cancellationToken">A token that cancels the operation.</param>
    public Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ValidateHandler(_handler);
        return _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
    }

    /// <summary>Disposes the client and its handler chain.</summary>
    public void Dispose()
    {
        _client.Dispose();
        _trustAnchor?.Dispose();
    }

    private static void ValidateHandler(HttpMessageHandler handler)
    {
        var visited = new HashSet<HttpMessageHandler>();
        while (handler is DelegatingHandler delegating)
        {
            if (!visited.Add(handler))
            {
                throw new ArgumentException("The HTTP handler chain contains a cycle.", nameof(handler));
            }

            handler = delegating.InnerHandler
                ?? throw new ArgumentException("The HTTP handler chain has no terminal transport.", nameof(handler));
        }

        bool redirectsDisabled = handler switch
        {
            SocketsHttpHandler sockets => !sockets.AllowAutoRedirect,
            HttpClientHandler client => !client.AllowAutoRedirect,
            _ => throw new ArgumentException(
                "The HTTP handler chain must end in SocketsHttpHandler or HttpClientHandler.",
                nameof(handler)),
        };
        if (!redirectsDisabled)
        {
            throw new ArgumentException("Automatic HTTP redirects must be disabled before sending FDO messages.", nameof(handler));
        }
    }
}
