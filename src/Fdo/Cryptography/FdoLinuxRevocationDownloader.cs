// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.Collections.Generic;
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
    private const int MaximumRedirects = 5;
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
        Uri current = uri;
        for (int redirects = 0; ; redirects++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, current);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(mediaType));

            // Buffer under HttpClient's cap and token so no uncancellable stream acquisition is needed.
            using HttpResponseMessage response = await _client.SendAsync(
                request, HttpCompletionOption.ResponseContentRead, deadline.Token).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.OK)
            {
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

            if ((int)response.StatusCode is not (300 or 301 or 302 or 303 or 307 or 308))
            {
                throw new HttpRequestException($"The revocation resource returned HTTP {(int)response.StatusCode}.");
            }

            if (redirects == MaximumRedirects)
            {
                throw new HttpRequestException("The revocation resource exceeded its redirect limit.");
            }

            current = ResolveRedirect(response, current, uri);
        }
    }

    private static Uri ResolveRedirect(HttpResponseMessage response, Uri current, Uri origin)
    {
        if (response.Headers.TryGetValues("Location", out IEnumerable<string>? values))
        {
            using IEnumerator<string> locations = values.GetEnumerator();
            if (locations.MoveNext() && !string.IsNullOrWhiteSpace(locations.Current) &&
                Uri.TryCreate(current, locations.Current, out Uri? next) && !locations.MoveNext() &&
                FdoLinuxRevocationLocations.IsHttpResource(next) && next.Port == origin.Port &&
                string.Equals(next.IdnHost, origin.IdnHost, StringComparison.OrdinalIgnoreCase))
            {
                return next;
            }
        }

        throw new HttpRequestException("A revocation redirect requires one HTTP Location at the original origin.");
    }
}
#endif
