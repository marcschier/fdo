// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Runtime.Versioning;
using System.Threading;
using System.Threading.Tasks;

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
}
