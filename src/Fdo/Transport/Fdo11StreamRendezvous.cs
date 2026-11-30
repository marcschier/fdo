// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.IO;
using System.Runtime.Versioning;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Rendezvous;
using Fdo.Serialization;

namespace Fdo.Transport;

/// <summary>Runs FDO 1.1 TO0 and TO1 over a dedicated reliable stream.</summary>
/// <remarks>
/// The host selects and opens the connection, authenticates any TLS peer, and
/// configures keepalives and timeouts. Close the stream after one run, whether
/// it succeeds or fails. The binding does not multiplex sessions or accept
/// HTTP authorization tokens on the stream.
/// </remarks>
[UnsupportedOSPlatform("browser")]
public static class Fdo11StreamRendezvous
{
    private const ushort Version = 101;

    /// <summary>Runs an Owner TO0 registration on the connected stream.</summary>
    /// <param name="owner">The version-101 Owner session for this exchange.</param>
    /// <param name="stream">The connected, host-owned duplex stream.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    public static ValueTask<uint> RunOwnerAsync(
        FdoOwnerRendezvousSession owner, Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(owner);
        RequireConnection(stream, owner.WireVersion);
        return owner.RunAsync(new ClientTransport(stream), cancellationToken);
    }

    /// <summary>Runs a Device TO1 lookup on the connected stream.</summary>
    /// <param name="device">The version-101 Device session for this exchange.</param>
    /// <param name="stream">The connected, host-owned duplex stream.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    public static ValueTask<FdoDeviceRendezvousResult> RunDeviceAsync(
        FdoDeviceRendezvousSession device, Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);
        RequireConnection(stream, device.WireVersion);
        return device.RunAsync(new ClientTransport(stream), cancellationToken);
    }

    /// <summary>Serves one TO0 registration or TO1 lookup and disposes its role session.</summary>
    /// <param name="server">A fresh version-101 session dedicated to this connection.</param>
    /// <param name="stream">The accepted, host-owned duplex stream.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    public static async ValueTask ServeAsync(
        FdoRendezvousServerSession server, Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(server);
        RequireConnection(stream, server.WireVersion);
        using (server)
        {
            if (server.FinalResponseHandoffConfirmed)
            {
                throw new InvalidOperationException("The Rendezvous session already completed.");
            }

            do
            {
                FdoCborCodec.StreamMessage request = await ReadAsync(stream, cancellationToken).ConfigureAwait(false);
                FdoRendezvousResponse response = await server.ProcessAsync(
                    Version, (FdoRendezvousMessageType)request.MessageType, request.Body, cancellationToken)
                    .ConfigureAwait(false);
                await WriteAsync(stream, (ushort)response.MessageType, response.EncodedBody, cancellationToken)
                    .ConfigureAwait(false);
                server.ConfirmResponseSent();
            }
            while (!server.FinalResponseHandoffConfirmed);
        }
    }

    private static void RequireConnection(Stream stream, ushort version)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (version != Version)
        {
            throw new NotSupportedException("The stream binding requires FDO version 101.");
        }

        if (!stream.CanRead || !stream.CanWrite)
        {
            throw new ArgumentException("The FDO connection requires a readable and writable stream.", nameof(stream));
        }
    }

    private static async ValueTask<FdoCborCodec.StreamMessage> ReadAsync(
        Stream stream, CancellationToken cancellationToken)
    {
        FdoCborCodec.StreamMessage message = await Fdo11StreamFraming.ReadAsync(stream, cancellationToken)
            .ConfigureAwait(false) ?? throw new EndOfStreamException("The FDO 1.1 connection closed during a turn.");
        if (message.EncodedToken is not null)
        {
            throw new CborContentException("A dedicated FDO 1.1 stream does not use HTTP authorization tokens.");
        }

        return message;
    }

    private static async ValueTask WriteAsync(
        Stream stream, ushort type, ReadOnlyMemory<byte> body, CancellationToken cancellationToken)
    {
        await Fdo11StreamFraming.WriteAsync(stream, type, null, body, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private sealed class ClientTransport(Stream stream) : IFdoRendezvousTransport
    {
        public async ValueTask<FdoRendezvousResponse> SendAsync(
            ushort protocolVersion, FdoRendezvousMessageType messageType,
            ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            RequireConnection(stream, protocolVersion);
            await WriteAsync(stream, (ushort)messageType, encodedBody, cancellationToken).ConfigureAwait(false);
            FdoCborCodec.StreamMessage response = await ReadAsync(stream, cancellationToken).ConfigureAwait(false);
            return new FdoRendezvousResponse(Version, (FdoRendezvousMessageType)response.MessageType, response.Body);
        }
    }
}
