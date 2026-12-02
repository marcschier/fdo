// Copyright (c) marcschier. Licensed under the MIT License.

extern alias PortablePrimitives;

using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using PortablePrimitives::Fdo.Cryptography;

namespace Fdo.StandardCryptoProbe;

[UnsupportedOSPlatform("browser")]
public sealed class RevocationDownloaderTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task DownloadsExactBoundedEvidenceFromTheSelectedEndpoint(bool ocsp)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var downloader = new FdoLinuxRevocationDownloader(responseLimit: 3);
        Uri target = Resource(listener);
        Task<byte[]> download = ocsp
            ? downloader.DownloadOcspAsync(target, TimeSpan.FromSeconds(8), deadline.Token)
            : downloader.DownloadCrlAsync(target, TimeSpan.FromSeconds(8), deadline.Token);
        using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
        await using var stream = new NetworkStream(peer);
        string mediaType = ocsp ? "application/ocsp-response" : "application/pkix-crl";
        await VerifyRequestAsync(stream, mediaType, deadline.Token);
        await SendTextAsync(stream, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", deadline.Token);
        byte[] expected = [0x30, 0x01, 0x00];
        await stream.WriteAsync(expected, deadline.Token);
        await Assert.That((await download).AsSpan().SequenceEqual(expected)).IsTrue();
    }

    [Test]
    [Arguments("other-port")]
    [Arguments("other-host")]
    [Arguments("other-scheme")]
    [Arguments("credentials")]
    [Arguments("fragment")]
    [Arguments("duplicate")]
    public async Task RedirectRejectsInvalidOrCrossOriginLocationWithoutAnotherConnection(string scenario)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        using var other = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        other.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var downloader = new FdoLinuxRevocationDownloader(responseLimit: 3);
        Task<byte[]> download = downloader.DownloadCrlAsync(
            Resource(listener), TimeSpan.FromSeconds(8), deadline.Token);
        using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
        await using var stream = new NetworkStream(peer);
        await VerifyRequestAsync(stream, "application/pkix-crl", deadline.Token);
        string location = scenario switch
        {
            "other-port" => Resource(other).AbsoluteUri,
            "other-host" => new UriBuilder(Resource(listener)) { Host = "localhost" }.Uri.AbsoluteUri,
            "other-scheme" => $"https://{listener.LocalEndpoint}/status",
            "credentials" => $"http://fixture@{listener.LocalEndpoint}/status",
            "fragment" => "/renewed#fragment",
            "duplicate" => "/renewed\r\nLocation: /another",
            _ => throw new ArgumentOutOfRangeException(nameof(scenario)),
        };
        await SendRedirectAsync(stream, location, deadline.Token);
        HttpRequestException error = await RequireFailureAsync<HttpRequestException>(
            download.WaitAsync(deadline.Token));
        await Assert.That(error.Message)
            .IsEqualTo("A revocation redirect requires one HTTP Location at the original origin.");
        await Assert.That(listener.Pending()).IsFalse();
        await Assert.That(other.Pending()).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task SameOriginRedirectPreservesEvidenceGetAndUsesFinalResponse(bool ocsp)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var downloader = new FdoLinuxRevocationDownloader(responseLimit: 3);
        string mediaType = ocsp ? "application/ocsp-response" : "application/pkix-crl";
        Uri original = Resource(listener);
        Task<byte[]> download = ocsp
            ? downloader.DownloadOcspAsync(original, TimeSpan.FromSeconds(8), deadline.Token)
            : downloader.DownloadCrlAsync(original, TimeSpan.FromSeconds(8), deadline.Token);

        using (Socket peer = await listener.AcceptSocketAsync(deadline.Token))
        {
            await using var stream = new NetworkStream(peer);
            await VerifyRequestAsync(stream, mediaType, deadline.Token);
            const string next = "/fresh?fixture=2";
            await SendRedirectAsync(stream, ocsp ? new Uri(original, next).AbsoluteUri : next, deadline.Token);
        }

        using (Socket peer = await listener.AcceptSocketAsync(deadline.Token))
        {
            await using var stream = new NetworkStream(peer);
            await VerifyRequestAsync(stream, mediaType, deadline.Token, "/fresh?fixture=2");
            await SendTextAsync(stream, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", deadline.Token);
        }

        await Assert.That((await download.WaitAsync(deadline.Token)).AsSpan().SequenceEqual("abc"u8)).IsTrue();
        await Assert.That(listener.Pending()).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task SameOriginRedirectLimitAllowsFiveHopsButNotSix(bool tooMany)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var downloader = new FdoLinuxRevocationDownloader(responseLimit: 3);
        Task<byte[]> download = downloader.DownloadCrlAsync(
            Resource(listener), TimeSpan.FromSeconds(8), deadline.Token);
        for (int i = 0; i <= 5; i++)
        {
            using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
            await using var stream = new NetworkStream(peer);
            await VerifyRequestAsync(stream, "application/pkix-crl", deadline.Token);
            if (i == 5 && !tooMany)
            {
                await SendTextAsync(stream, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", deadline.Token);
            }
            else
            {
                await SendRedirectAsync(stream, "/status?fixture=1", deadline.Token);
            }
        }

        if (tooMany)
        {
            HttpRequestException error = await RequireFailureAsync<HttpRequestException>(
                download.WaitAsync(deadline.Token));
            await Assert.That(error.Message).IsEqualTo("The revocation resource exceeded its redirect limit.");
        }
        else
        {
            await Assert.That((await download.WaitAsync(deadline.Token)).AsSpan().SequenceEqual("abc"u8)).IsTrue();
        }

        await Assert.That(listener.Pending()).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RejectsEvidenceLargerThanTheBufferLimit(bool chunked)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var downloader = new FdoLinuxRevocationDownloader(responseLimit: 3);
        Task<byte[]> download = downloader.DownloadOcspAsync(Resource(listener), TimeSpan.FromSeconds(8),
            deadline.Token);
        using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
        await using var stream = new NetworkStream(peer);
        await VerifyRequestAsync(stream, "application/ocsp-response", deadline.Token);
        string response = chunked
            ? "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n1234\r\n0\r\n\r\n"
            : "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";
        await SendTextAsync(stream, response, deadline.Token);
        _ = await RequireFailureAsync<HttpRequestException>(download);
        await Assert.That(deadline.IsCancellationRequested).IsFalse();
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(true, false)]
    [Arguments(true, true)]
    public async Task CancelsAStalledResponseDuringHeaderOrBodyRead(bool body, bool redirected)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var caller = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        using var downloader = new FdoLinuxRevocationDownloader(responseLimit: 3);
        Task<byte[]> download = downloader.DownloadCrlAsync(Resource(listener), TimeSpan.FromSeconds(8), caller.Token);
        const string next = "/fresh";
        if (redirected)
        {
            using Socket first = await listener.AcceptSocketAsync(deadline.Token);
            await using var redirectedStream = new NetworkStream(first);
            await VerifyRequestAsync(redirectedStream, "application/pkix-crl", deadline.Token);
            await SendRedirectAsync(redirectedStream, next, deadline.Token);
        }

        using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
        await using var stream = new NetworkStream(peer);
        await VerifyRequestAsync(stream, "application/pkix-crl", deadline.Token,
            redirected ? next : "/status?fixture=1");
        if (body)
        {
            await SendTextAsync(stream, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n1", deadline.Token);
        }

        await Assert.That(download.IsCompleted).IsFalse();
        await caller.CancelAsync();
        _ = await RequireFailureAsync<OperationCanceledException>(download);
        await Assert.That(deadline.IsCancellationRequested).IsFalse();
        await Assert.That(listener.Pending()).IsFalse();
    }

    [Test]
    public async Task BudgetAlsoCancelsAnIncompleteBodyWithoutCallerCancellation()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var downloader = new FdoLinuxRevocationDownloader(responseLimit: 3);
        Task<byte[]> download = downloader.DownloadCrlAsync(
            Resource(listener), TimeSpan.FromSeconds(3), deadline.Token);
        using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
        await using var stream = new NetworkStream(peer);
        await VerifyRequestAsync(stream, "application/pkix-crl", deadline.Token);
        await SendTextAsync(stream, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n1", deadline.Token);
        _ = await RequireFailureAsync<OperationCanceledException>(download);
        await Assert.That(deadline.IsCancellationRequested).IsFalse();
    }

    private static Uri Resource(TcpListener listener) => new($"http://{listener.LocalEndpoint}/status?fixture=1");

    private static async Task VerifyRequestAsync(
        Stream stream, string mediaType, CancellationToken token, string target = "/status?fixture=1")
    {
        byte[] headers = new byte[4096];
        int length = 0;
        do
        {
            if (length == headers.Length)
            {
                throw new InvalidDataException("The revocation request exceeded the fixture header limit.");
            }

            await stream.ReadExactlyAsync(headers.AsMemory(length, 1), token);
            length++;
        }
        while (length < 4 || !headers.AsSpan(length - 4, 4).SequenceEqual("\r\n\r\n"u8));

        string fields = Encoding.ASCII.GetString(headers, 0, length);
        await Assert.That(fields.StartsWith($"GET {target} HTTP/1.1\r\n", StringComparison.Ordinal)).IsTrue();
        await Assert.That(fields.Contains($"\r\nAccept: {mediaType}\r\n", StringComparison.OrdinalIgnoreCase)).IsTrue();
    }

    private static ValueTask SendRedirectAsync(Stream stream, string location, CancellationToken token) =>
        SendTextAsync(stream, $"HTTP/1.1 302 Found\r\nLocation: {location}\r\n" +
            "Connection: close\r\nContent-Length: 0\r\n\r\n", token);

    private static ValueTask SendTextAsync(Stream stream, string text, CancellationToken token) =>
        stream.WriteAsync(Encoding.ASCII.GetBytes(text).AsMemory(), token);

    private static async Task<T> RequireFailureAsync<T>(Task download) where T : Exception
    {
        try
        {
            await download;
        }
        catch (T exception)
        {
            return exception;
        }

        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }
}
