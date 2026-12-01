// Copyright (c) marcschier. Licensed under the MIT License.

using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Threading;
using System.Threading.Tasks;

namespace Fdo.Transport.Http;

[UnsupportedOSPlatform("browser")]
internal static class FdoSocketConnect
{
    public static async ValueTask ConnectPortableAsync(
        Socket socket, IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var args = new SocketAsyncEventArgs { RemoteEndPoint = endpoint };
        var completion = new TaskCompletionSource<SocketError>(TaskCreationOptions.RunContinuationsAsynchronously);
        args.Completed += (_, result) => completion.SetResult(result.SocketError);

        SocketError error;
        if (socket.ConnectAsync(args))
        {
            // Register after starting so cancellation cannot miss the pending connect.
            CancellationTokenRegistration registration = cancellationToken.Register(
                static state => Socket.CancelConnectAsync((SocketAsyncEventArgs)state!), args);
#if NETSTANDARD2_1
            using (registration)
#else
            await using (registration.ConfigureAwait(false))
#endif
            {
                error = await completion.Task.ConfigureAwait(false);
            }
        }
        else
        {
            error = args.SocketError;
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (error != SocketError.Success)
        {
            throw new SocketException((int)error);
        }
    }
}
