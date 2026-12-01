// Copyright (c) marcschier. Licensed under the MIT License.

#if FDO_STANDARD_CRYPTO_PROBE
extern alias PortablePrimitives;
#endif

using System;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Threading;
using System.Threading.Tasks;
#if FDO_STANDARD_CRYPTO_PROBE
using PortablePrimitives::Fdo.Transport.Http;
#else
using Fdo.Transport.Http;
#endif

namespace Fdo.Tests.Transport;

[UnsupportedOSPlatform("browser")]
public sealed class FdoSocketConnectTests
{
    [Test]
    public async Task PortableConnectUsesTheSelectedEndpoint()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        var endpoint = (IPEndPoint)listener.LocalEndpoint;

        await FdoSocketConnect.ConnectPortableAsync(client, endpoint, deadline.Token);
        using Socket peer = await listener.AcceptSocketAsync(deadline.Token);

        await Assert.That(client.RemoteEndPoint).IsEqualTo((EndPoint)endpoint);
        await Assert.That(peer.RemoteEndPoint).IsEqualTo(client.LocalEndPoint);
    }

    [Test]
    public async Task PortableConnectDoesNotStartWhenAlreadyCanceled()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        var canceled = new CancellationToken(canceled: true);

        OperationCanceledException error = await CaptureCancellationAsync(
            FdoSocketConnect.ConnectPortableAsync(client, (IPEndPoint)listener.LocalEndpoint, canceled).AsTask());

        await Assert.That(error.CancellationToken).IsEqualTo(canceled);
        await Assert.That(listener.Pending()).IsFalse();
    }

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public async Task PortableConnectCancelsAndClosesAnInFlightSocket()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start(0);
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var occupying = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await occupying.ConnectAsync(endpoint, deadline.Token);

        // Linux allows one unaccepted connection with backlog zero.
        using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        using var cancellation = new CancellationTokenSource();
        Task connection = FdoSocketConnect.ConnectPortableAsync(client, endpoint, cancellation.Token).AsTask();
        bool wasPending = !connection.IsCompleted;
        cancellation.Cancel();
        OperationCanceledException error = await CaptureCancellationAsync(connection.WaitAsync(deadline.Token));

        await Assert.That(wasPending).IsTrue();
        await Assert.That(error.CancellationToken).IsEqualTo(cancellation.Token);
        await Assert.That(client.SafeHandle.IsClosed).IsTrue();
    }

    private static async Task<OperationCanceledException> CaptureCancellationAsync(Task connection)
    {
        try
        {
            await connection;
        }
        catch (OperationCanceledException error)
        {
            return error;
        }

        throw new InvalidOperationException("The selected socket connection was not canceled.");
    }
}
