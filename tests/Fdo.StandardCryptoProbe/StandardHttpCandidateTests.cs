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
using PortablePrimitives::Fdo.StandardCryptoProbe;

namespace Fdo.StandardCryptoProbe;

[UnsupportedOSPlatform("browser")]
public sealed class StandardHttpCandidateTests
{
    private static readonly byte[] s_postBody = [0x82, 0x01, 0x02];

    [Test]
    public async Task HttpClientHandlerSendsHttp11AndDoesNotReplayPostAfterPeerEof()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using HttpClient client = StandardHttpCandidate.CreateClient();
        using HttpRequestMessage request = CreatePost(listener);
        Task<HttpResponseMessage> sending = StandardHttpCandidate.SendAsync(client, request, deadline.Token);

        using (Socket peer = await listener.AcceptSocketAsync(deadline.Token))
        {
            await using var stream = new NetworkStream(peer);
            await VerifyRequestAsync(stream, deadline.Token);
        }

        await RequireFailureAsync<HttpRequestException>(sending);
        await Assert.That(listener.Pending()).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task HttpClientHandlerCancelsWhileWaitingForHeadersOrReadingBody(bool sendHeaders)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        using HttpClient client = StandardHttpCandidate.CreateClient();
        using HttpRequestMessage request = CreatePost(listener);
        Task<HttpResponseMessage> sending = StandardHttpCandidate.SendAsync(client, request, cancellation.Token);

        using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
        await using var connection = new NetworkStream(peer);
        await VerifyRequestAsync(connection, deadline.Token);
        if (sendHeaders)
        {
            await connection.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n"u8.ToArray(), deadline.Token);
            using HttpResponseMessage response = await sending;
            Task<Stream> opening = StandardHttpCandidate.OpenBodyAsync(response);
            await Assert.That(opening.IsCompletedSuccessfully).IsTrue();
            await using Stream body = await opening.WaitAsync(deadline.Token);
            Task read = body.ReadAsync(new byte[1].AsMemory(), cancellation.Token).AsTask();
            await Assert.That(read.IsCompleted).IsFalse();
            cancellation.Cancel();
            await RequireFailureAsync<OperationCanceledException>(read.WaitAsync(deadline.Token));
        }
        else
        {
            cancellation.Cancel();
            await RequireFailureAsync<OperationCanceledException>(sending.WaitAsync(deadline.Token));
        }

        await Assert.That(deadline.IsCancellationRequested).IsFalse();
        await Assert.That(listener.Pending()).IsFalse();
    }

    private static HttpRequestMessage CreatePost(TcpListener listener) =>
        StandardHttpCandidate.CreatePost(new Uri($"http://{listener.LocalEndpoint}/fdo/101/msg/30"), s_postBody);

    private static async Task VerifyRequestAsync(NetworkStream stream, CancellationToken token)
    {
        byte[] header = new byte[4096];
        int length = 0;
        do
        {
            if (length == header.Length)
            {
                throw new InvalidDataException("The request headers exceeded the fixture limit.");
            }

            await stream.ReadExactlyAsync(header.AsMemory(length, 1), token);
            length++;
        }
        while (length < 4 || !header.AsSpan(length - 4, 4).SequenceEqual("\r\n\r\n"u8));

        string fields = Encoding.ASCII.GetString(header, 0, length);
        await Assert.That(fields.StartsWith("POST /fdo/101/msg/30 HTTP/1.1\r\n", StringComparison.Ordinal)).IsTrue();
        await Assert.That(fields.Contains("\r\nContent-Length: 3\r\n", StringComparison.OrdinalIgnoreCase)).IsTrue();
        await Assert.That(fields.Contains("\r\nExpect:", StringComparison.OrdinalIgnoreCase)).IsFalse();
        byte[] body = new byte[s_postBody.Length];
        await stream.ReadExactlyAsync(body, token);
        await Assert.That(body.AsSpan().SequenceEqual(s_postBody)).IsTrue();
    }

    private static async Task RequireFailureAsync<T>(Task operation)
        where T : Exception
    {
        try
        {
            await operation;
        }
        catch (T)
        {
            return;
        }

        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }
}
