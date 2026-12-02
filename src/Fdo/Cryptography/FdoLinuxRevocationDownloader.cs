// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Runtime.Versioning;
using System.Threading;
using System.Threading.Tasks;

namespace Fdo.Cryptography;

[UnsupportedOSPlatform("browser")]
internal sealed class FdoLinuxRevocationDownloader : IDisposable
{
    private const int DefaultResponseLimit = 100 * 1024 * 1024;
    private readonly HttpClient _client;

    public FdoLinuxRevocationDownloader(int responseLimit = DefaultResponseLimit)
    {
        if (responseLimit <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(responseLimit));
        }

        _client = new HttpClient(new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
        })
        {
            MaxResponseContentBufferSize = responseLimit,
            Timeout = Timeout.InfiniteTimeSpan,
        };
    }

    public Task<byte[]> DownloadCrlAsync(Uri uri, TimeSpan budget, CancellationToken cancellationToken) =>
        DownloadAsync(uri, "application/pkix-crl", budget, cancellationToken);

    public Task<byte[]> DownloadOcspAsync(Uri uri, TimeSpan budget, CancellationToken cancellationToken) =>
        DownloadAsync(uri, "application/ocsp-response", budget, cancellationToken);

    public void Dispose() => _client.Dispose();

    private async Task<byte[]> DownloadAsync(
        Uri uri, string mediaType, TimeSpan budget, CancellationToken cancellationToken)
    {
        if (!FdoLinuxRevocationLocations.IsHttpResource(uri))
        {
            throw new ArgumentException("Expected an HTTP revocation resource without credentials or a fragment.",
                nameof(uri));
        }

        if (budget <= TimeSpan.Zero || budget.TotalMilliseconds > int.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(budget));
        }

        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(budget);
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(mediaType));

        // Buffer under HttpClient's cap and token so no uncancellable stream acquisition is needed.
        using HttpResponseMessage response = await _client.SendAsync(
            request, HttpCompletionOption.ResponseContentRead, deadline.Token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw new HttpRequestException($"The revocation resource returned HTTP {(int)response.StatusCode}.");
        }

        if (response.Content.Headers.ContentEncoding.Count != 0)
        {
            throw new InvalidDataException("A revocation resource must not use a content encoding.");
        }

        byte[] content = await response.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
        deadline.Token.ThrowIfCancellationRequested();
        return content.Length != 0
            ? content
            : throw new InvalidDataException("The revocation resource returned an empty body.");
    }
}
#endif
