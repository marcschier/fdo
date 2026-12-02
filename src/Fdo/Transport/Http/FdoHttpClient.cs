// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
#if !NETSTANDARD2_1
using System.IO;
#endif
using System.Net;
using System.Net.Http;
using System.Net.Security;
#if !NETSTANDARD2_1
using System.Net.Sockets;
#endif
using System.Runtime.Versioning;
#if !NETSTANDARD2_1
using System.Security.Cryptography;
#endif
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
    private readonly HttpMessageHandler? _handler;
    private readonly HttpClient? _client;
#if NETSTANDARD2_1
    private readonly FdoStandardHttpExchange? _direct;
#else
    private X509Certificate2? _trustAnchor;
#endif

    /// <summary>Creates a client with automatic redirects disabled.</summary>
    public FdoHttpClient()
#if NETSTANDARD2_1
        : this(new HttpClientHandler { AllowAutoRedirect = false })
#else
        : this(new SocketsHttpHandler { AllowAutoRedirect = false })
#endif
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

#if NETSTANDARD2_1
        Func<ReadOnlyMemory<byte>, bool>? matchesLeafPin = tlsPins is null
            ? null : der => tlsPins.MatchesServerLeaf(der.Span);
        if (privateTrust is not null)
        {
            if (!FdoPlatform.IsLinux())
            {
                throw new PlatformNotSupportedException(
                    "Standard private CA HTTPS requires the Linux OpenSSL transport.");
            }

            using X509Certificate2 anchor = privateTrust.OpenAnchor();
            return new FdoHttpClient(new FdoStandardHttpExchange(resolvedEndpoint, anchor.RawData, matchesLeafPin));
        }

        var standard = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false };
        if (tlsPins is not null)
        {
            standard.ServerCertificateCustomValidationCallback = (_, certificate, _, errors) =>
                errors == SslPolicyErrors.None && certificate is not null &&
                tlsPins.MatchesServerLeaf(certificate.RawData);
        }

        return new FdoHttpClient(new FdoStandardHttpExchange(resolvedEndpoint, default, matchesLeafPin),
            standard, resolvedEndpoint);
#else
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
#endif
    }

#if NETSTANDARD2_1
    private readonly bool _allowPlatformHttps;

    private FdoHttpClient(FdoStandardHttpExchange direct) => _direct = direct;

    private FdoHttpClient(FdoStandardHttpExchange direct, HttpClientHandler handler, IPEndPoint? resolvedEndpoint)
        : this(handler)
    {
        _direct = direct;
        _allowPlatformHttps = resolvedEndpoint is null;
    }
#else
    private static async ValueTask<Stream> ConnectResolvedAsync(
        IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        bool connected = false;
        try
        {
            socket.NoDelay = true;
            await socket.ConnectAsync(endpoint, cancellationToken).ConfigureAwait(false);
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
#endif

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

    /// <summary>Sends one HTTP request; the direct transport enforces the body limit while reading.</summary>
    /// <param name="request">The request data for this exchange.</param>
    /// <param name="bodyLimit">The maximum response body size for the direct transport.</param>
    /// <param name="cancellationToken">A token that cancels the operation.</param>
    /// <exception cref="ArgumentOutOfRangeException">The body limit is outside the FDO message size range.</exception>
    /// <exception cref="PlatformNotSupportedException">
    /// The Standard transport cannot honor the HTTPS address policy.
    /// </exception>
    public Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, int bodyLimit, CancellationToken cancellationToken)
    {
        if (bodyLimit is < 1 or > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(bodyLimit));
        }

#if NETSTANDARD2_1
        if (_direct is not null &&
            (_client is null || request.RequestUri?.Scheme == Uri.UriSchemeHttp))
        {
            return _direct.SendAsync(request, bodyLimit, cancellationToken);
        }

        if (_direct is not null && !_allowPlatformHttps)
        {
            throw new PlatformNotSupportedException(
                "Standard HTTPS at an approved IP requires a private CA on Linux.");
        }
#endif
        ValidateHandler(_handler!);
        return _client!.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
    }

    /// <summary>Disposes the client and its handler chain.</summary>
    public void Dispose()
    {
        _client?.Dispose();
#if !NETSTANDARD2_1
        _trustAnchor?.Dispose();
#endif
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
#if !NETSTANDARD2_1
            SocketsHttpHandler sockets => !sockets.AllowAutoRedirect,
#endif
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
