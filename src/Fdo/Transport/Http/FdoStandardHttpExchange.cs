// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Fdo.Transport.Http;

[UnsupportedOSPlatform("browser")]
internal sealed class FdoStandardHttpExchange(
    IPEndPoint? resolvedEndpoint, ReadOnlyMemory<byte> root, Func<ReadOnlyMemory<byte>, bool>? matchesLeafPin)
{
    public async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, int bodyLimit, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (request.RequestUri is not { IsAbsoluteUri: true } target ||
            target.UserInfo.Length != 0 || target.Fragment.Length != 0 ||
            target.Scheme is not ("http" or "https") || request.Method != HttpMethod.Post ||
            request.Version != HttpVersion.Version11 || request.Content is not { } content ||
            content.Headers.ContentType?.MediaType != "application/cbor" ||
            content.Headers.ContentLength is not (>= 1 and <= ushort.MaxValue) ||
            request.Headers.TransferEncoding.Count != 0)
        {
            throw new InvalidOperationException("The direct transport requires a bounded HTTP/1.1 CBOR POST.");
        }

        bool tls = target.Scheme == Uri.UriSchemeHttps;
        if (tls != !root.IsEmpty || (!tls && matchesLeafPin is not null))
        {
            throw new InvalidOperationException(
                "The direct HTTPS transport requires a configured private trust anchor.");
        }

        if (resolvedEndpoint is not null && resolvedEndpoint.Port != target.Port)
        {
            throw new InvalidOperationException("The approved port does not match the request authority.");
        }

        string host = target.IdnHost;
        EndPoint endpoint = resolvedEndpoint ??
            (IPAddress.TryParse(host.Trim('[', ']'), out IPAddress? address)
                ? (EndPoint)new IPEndPoint(address, target.Port) : new DnsEndPoint(host, target.Port));
        if (target.HostNameType == UriHostNameType.IPv6)
        {
            host = host.Trim('[', ']');
        }

        string authority = target.HostNameType == UriHostNameType.IPv6 ? $"[{host}]" : host;
        if (!target.IsDefaultPort)
        {
            authority += ":" + target.Port.ToString(CultureInfo.InvariantCulture);
        }

        string token = "";
        if (request.Headers.TryGetValues("Authorization", out var values))
        {
            string[] authorization = values.ToArray();
            if (authorization.Length != 1 || string.IsNullOrWhiteSpace(authorization[0]) ||
                authorization[0].Any(character => character is < ' ' or > '~'))
            {
                throw new HttpRequestException("The FDO authorization field cannot be sent over direct HTTP.");
            }

            token = $"Authorization: {authorization[0]}\r\n";
        }

        byte[] body = await content.ReadAsByteArrayAsync().ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (body.Length != content.Headers.ContentLength)
        {
            throw new InvalidOperationException("The FDO request body differs from its declared length.");
        }

        byte[] headers = Encoding.ASCII.GetBytes(
            $"POST {target.PathAndQuery} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/cbor\r\n{token}" +
            $"Content-Length: {body.Length.ToString(CultureInfo.InvariantCulture)}\r\nConnection: close\r\n\r\n");
        byte[] wire = [.. headers, .. body];
        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(100));
        FdoBoundedHttpResponse.Response reply;
        try
        {
            if (tls)
            {
                reply = await FdoOpenSslTlsTransport.ExchangeHttpResponseAsync(
                    endpoint, host, root, wire, bodyLimit, deadline.Token, matchesLeafPin, ReadBody)
                    .ConfigureAwait(false);
            }
            else
            {
                using NetworkStream stream = await FdoSocketConnect.OpenPortableStreamAsync(endpoint, deadline.Token)
                    .ConfigureAwait(false);
                await stream.WriteAsync(wire, 0, wire.Length, deadline.Token).ConfigureAwait(false);
                reply = await FdoBoundedHttpResponse.ReadAsync(
                    (buffer, token) => stream.ReadAsync(buffer, 0, buffer.Length, token),
                    bodyLimit, deadline.Token, ReadBody).ConfigureAwait(false);
            }
        }
        catch (Exception exception) when (exception is AuthenticationException or SocketException or
            CryptographicException ||
            exception is IOException and not FdoBoundedHttpResponse.BodyLimitException)
        {
            throw new HttpRequestException("The direct FDO HTTP exchange failed.", exception);
        }

        var response = new HttpResponseMessage((HttpStatusCode)reply.StatusCode)
        {
            Content = new ByteArrayContent(reply.Body),
            RequestMessage = request,
            Version = reply.Version,
        };
        foreach (var header in reply.Headers)
        {
            if (header.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
            {
                response.Content.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
            else if (header.Key.Equals("Message-Type", StringComparison.OrdinalIgnoreCase) ||
                header.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase) ||
                header.Key.Equals("Location", StringComparison.OrdinalIgnoreCase))
            {
                response.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
        }

        return response;
    }

    private static bool ReadBody(int status) => status is 200 or 500;
}
#endif
