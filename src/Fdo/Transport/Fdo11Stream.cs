// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.IO;
using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Enrollment;
using Fdo.Initialization;
using Fdo.Rendezvous;
using Fdo.Serialization;

namespace Fdo.Transport;

/// <summary>Runs one FDO 1.1 protocol session over a dedicated reliable stream.</summary>
/// <remarks>
/// The host selects and opens the connection, authenticates any TLS peer, and
/// configures keepalives and timeouts. Close the stream after one run, whether
/// it succeeds or fails. The binding does not multiplex sessions or accept
/// HTTP authorization tokens on the stream.
/// </remarks>
[UnsupportedOSPlatform("browser")]
public static class Fdo11Stream
{
    private const ushort Version = 101;

    /// <summary>Runs an Owner TO0 registration on the connected stream.</summary>
    /// <param name="owner">The version-101 Owner session for this exchange.</param>
    /// <param name="stream">The connected, host-owned duplex stream.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    public static ValueTask<uint> RunOwnerRendezvousAsync(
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
    public static ValueTask<FdoDeviceRendezvousResult> RunDeviceRendezvousAsync(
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
    /// <exception cref="InvalidOperationException">The Rendezvous session already completed.</exception>
    public static ValueTask ServeRendezvousAsync(
        FdoRendezvousServerSession server, Stream stream, CancellationToken cancellationToken = default) =>
        ServeRendezvousAsync(server, stream, TimeSpan.Zero, cancellationToken);

    /// <summary>Serves TO0 or TO1 and optionally waits for one Error after the final response.</summary>
    /// <param name="server">A fresh version-101 session dedicated to this connection.</param>
    /// <param name="stream">The accepted duplex stream. It must honor read cancellation.</param>
    /// <param name="finalErrorWindow">The maximum wait for a final Error, or zero to return immediately.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    /// <exception cref="InvalidOperationException">The Rendezvous session already completed.</exception>
    public static ValueTask ServeRendezvousAsync(
        FdoRendezvousServerSession server, Stream stream, TimeSpan finalErrorWindow,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(server);
        RequireConnection(stream, server.WireVersion);
        if (server.FinalResponseHandoffConfirmed)
        {
            throw new InvalidOperationException("The Rendezvous session already completed.");
        }

        return ServeAsync(stream, server, server.ConfirmResponseSent,
            async (request, token) =>
            {
                FdoRendezvousResponse response = await server.ProcessAsync(
                    Version, (FdoRendezvousMessageType)request.MessageType, request.Body, token)
                    .ConfigureAwait(false);
                bool final = response.MessageType is FdoRendezvousMessageType.AcceptOwner or
                    FdoRendezvousMessageType.Redirect;
                return new StreamResponse((ushort)response.MessageType, response.EncodedBody, final);
            }, allowPlainError: true, finalErrorWindow, cancellationToken);
    }

    /// <summary>Runs Device Initialize on a stream already authorized for manufacturing by the host.</summary>
    /// <param name="device">The version-101 Device initialization session.</param>
    /// <param name="stream">The connected, host-owned duplex stream.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    public static ValueTask<FdoDeviceInitializeCredential> RunDeviceInitializeAsync(
        FdoDeviceInitializeSession device, Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);
        RequireConnection(stream, device.WireVersion);
        return device.RunAsync(new ClientTransport(stream), cancellationToken);
    }

    /// <summary>Serves Device Initialize and disposes its role session.</summary>
    /// <param name="manufacturer">A fresh version-101 session dedicated to this connection.</param>
    /// <param name="stream">The accepted, host-owned duplex stream.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    /// <exception cref="InvalidOperationException">The Manufacturer session already completed.</exception>
    public static ValueTask ServeManufacturerAsync(
        FdoManufacturerInitializeSession manufacturer, Stream stream, CancellationToken cancellationToken = default) =>
        ServeManufacturerAsync(manufacturer, stream, TimeSpan.Zero, cancellationToken);

    /// <summary>Serves Device Initialize and optionally waits for one Error after Done.</summary>
    /// <param name="manufacturer">A fresh version-101 session dedicated to this connection.</param>
    /// <param name="stream">The accepted duplex stream. It must honor read cancellation.</param>
    /// <param name="finalErrorWindow">The maximum wait for a final Error, or zero to return immediately.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    /// <exception cref="InvalidOperationException">The Manufacturer session already completed.</exception>
    public static ValueTask ServeManufacturerAsync(
        FdoManufacturerInitializeSession manufacturer, Stream stream, TimeSpan finalErrorWindow,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(manufacturer);
        RequireConnection(stream, manufacturer.WireVersion);
        if (manufacturer.DoneHandoffConfirmed)
        {
            throw new InvalidOperationException("The Manufacturer session already completed.");
        }

        return ServeAsync(stream, manufacturer, manufacturer.ConfirmResponseSent,
            async (request, token) =>
            {
                FdoDeviceInitializeResponse response = await manufacturer.ProcessAsync(
                    Version, (FdoDeviceInitializeMessageType)request.MessageType, request.Body, token)
                    .ConfigureAwait(false);
                return new StreamResponse((ushort)response.MessageType, response.EncodedBody,
                    response.MessageType == FdoDeviceInitializeMessageType.Done);
            }, allowPlainError: true, finalErrorWindow, cancellationToken);
    }

    /// <summary>Runs the Device side of TO2 credential reuse.</summary>
    /// <param name="device">The version-101 reuse session.</param>
    /// <param name="stream">The connected, host-owned duplex stream.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    public static ValueTask RunDeviceReuseAsync(
        Fdo11DeviceReuseSession device, Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);
        RequireConnection(stream, Version);
        Fdo11RendezvousTlsPins? pins = device.BypassTlsPins;
        RequireBypassPins(stream, pins);
        return device.RunAsync(new ClientTransport(stream), pins, cancellationToken,
            Fdo11StreamFraming.MaxTokenlessTo2BodySize);
    }

    /// <summary>Runs the Device side of TO2 credential replacement.</summary>
    /// <param name="device">The version-101 replacement session.</param>
    /// <param name="stream">The connected, host-owned duplex stream.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    public static ValueTask RunDeviceReplacementAsync(
        Fdo11DeviceReplacementSession device, Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);
        RequireConnection(stream, Version);
        Fdo11RendezvousTlsPins? pins = device.BypassTlsPins;
        RequireBypassPins(stream, pins);
        return device.RunAsync(new ClientTransport(stream), pins, cancellationToken,
            Fdo11StreamFraming.MaxTokenlessTo2BodySize);
    }

    /// <summary>Serves the Owner side of TO2 credential reuse and disposes its role session.</summary>
    /// <param name="owner">A fresh version-101 session dedicated to this connection.</param>
    /// <param name="stream">The accepted, host-owned duplex stream.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    public static ValueTask ServeOwnerReuseAsync(
        Fdo11OwnerReuseSession owner, Stream stream, CancellationToken cancellationToken = default) =>
        ServeOwnerReuseAsync(owner, stream, TimeSpan.Zero, cancellationToken);

    /// <summary>Serves TO2 reuse and optionally waits for one protected Error after Done2.</summary>
    /// <param name="owner">A fresh version-101 session dedicated to this connection.</param>
    /// <param name="stream">The accepted duplex stream. It must honor read cancellation.</param>
    /// <param name="finalErrorWindow">The maximum wait for a final Error, or zero to return immediately.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    public static ValueTask ServeOwnerReuseAsync(
        Fdo11OwnerReuseSession owner, Stream stream, TimeSpan finalErrorWindow, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(owner);
        RequireConnection(stream, Version);
        return ServeAsync(stream, owner, null,
            (request, token) =>
            {
                token.ThrowIfCancellationRequested();
                return new ValueTask<StreamResponse>(To2Response(owner.Process(
                    Version, (FdoTo2MessageType)request.MessageType, request.Body,
                    Fdo11StreamFraming.MaxTokenlessTo2BodySize, Fdo11StreamFraming.MaxTokenlessTo2BodySize,
                    retainFinalError: finalErrorWindow > TimeSpan.Zero)));
            }, allowPlainError: false, finalErrorWindow, cancellationToken);
    }

    /// <summary>Serves the Owner side of TO2 replacement and disposes its role session.</summary>
    /// <param name="owner">A fresh version-101 session dedicated to this connection.</param>
    /// <param name="stream">The accepted, host-owned duplex stream.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    public static ValueTask ServeOwnerReplacementAsync(
        Fdo11OwnerReplacementSession owner, Stream stream, CancellationToken cancellationToken = default) =>
        ServeOwnerReplacementAsync(owner, stream, TimeSpan.Zero, cancellationToken);

    /// <summary>Serves TO2 replacement and optionally waits for one protected Error after Done2.</summary>
    /// <param name="owner">A fresh version-101 session dedicated to this connection.</param>
    /// <param name="stream">The accepted duplex stream. It must honor read cancellation.</param>
    /// <param name="finalErrorWindow">The maximum wait for a final Error, or zero to return immediately.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    public static ValueTask ServeOwnerReplacementAsync(
        Fdo11OwnerReplacementSession owner, Stream stream, TimeSpan finalErrorWindow,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(owner);
        RequireConnection(stream, Version);
        return ServeAsync(stream, owner, null,
            async (request, token) => To2Response(await owner.ProcessAsync(
                Version, (FdoTo2MessageType)request.MessageType, request.Body,
                Fdo11StreamFraming.MaxTokenlessTo2BodySize, Fdo11StreamFraming.MaxTokenlessTo2BodySize, token,
                retainFinalError: finalErrorWindow > TimeSpan.Zero)
                .ConfigureAwait(false)),
            allowPlainError: false, finalErrorWindow, cancellationToken);
    }

    private static StreamResponse To2Response(FdoOwnerResponse response) =>
        new((ushort)response.MessageType, response.EncodedBody,
            response.MessageType == FdoTo2MessageType.Done2);

    private static async ValueTask ServeAsync(
        Stream stream, IDisposable role, Action? confirm,
        Func<FdoCborCodec.StreamMessage, CancellationToken, ValueTask<StreamResponse>> handle,
        bool allowPlainError, TimeSpan finalErrorWindow, CancellationToken cancellationToken)
    {
        if (finalErrorWindow < TimeSpan.Zero || finalErrorWindow.TotalMilliseconds > int.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(finalErrorWindow));
        }

        using (role)
        {
            ushort? previousResponse = null;
            StreamResponse response;
            do
            {
                FdoCborCodec.StreamMessage request = await ReadAsync(stream, cancellationToken).ConfigureAwait(false);
                if (allowPlainError && request.MessageType == FdoMessageTypes.Error)
                {
                    throw ReadPeerError(request.Body, previousResponse, FdoTransportFailure.InvalidRequest);
                }

                response = await handle(request, cancellationToken).ConfigureAwait(false);
                if (response.Type == FdoMessageTypes.Error && response.Body.IsEmpty)
                {
                    throw new FdoTransportException(FdoTransportFailure.PeerError,
                        "The peer ended the FDO 1.1 stream exchange with an Error.");
                }

                await WriteAsync(stream, response.Type, response.Body, cancellationToken).ConfigureAwait(false);
                if (response.Type == FdoMessageTypes.Error)
                {
                    throw new FdoTransportException(FdoTransportFailure.InvalidRequest,
                        "The FDO 1.1 stream request was rejected and the server sent a terminal Error.");
                }

                confirm?.Invoke();
                previousResponse = response.Type;
            }
            while (!response.IsFinal);

            if (finalErrorWindow > TimeSpan.Zero)
            {
                FdoCborCodec.StreamMessage? report = await ReadFinalErrorAsync(
                    stream, finalErrorWindow, cancellationToken).ConfigureAwait(false);
                if (report is not null)
                {
                    if (allowPlainError)
                    {
                        throw ReadPeerError(report.Body, response.Type, FdoTransportFailure.InvalidRequest);
                    }

                    _ = await handle(report, cancellationToken).ConfigureAwait(false);
                    throw new FdoTransportException(FdoTransportFailure.PeerError,
                        "The peer reported an FDO 1.1 Error after Done2.");
                }
            }
        }
    }

    private static async ValueTask<FdoCborCodec.StreamMessage?> ReadFinalErrorAsync(
        Stream stream, TimeSpan window, CancellationToken cancellationToken)
    {
        using var deadline = new CancellationTokenSource(window);
        using var read = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token, cancellationToken);
        FdoCborCodec.StreamMessage? report;
        try
        {
            report = await Fdo11StreamFraming.ReadAsync(stream, read.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return null;
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (report is not null && (report.MessageType != FdoMessageTypes.Error || report.EncodedToken is not null))
        {
            throw new FdoTransportException(FdoTransportFailure.InvalidRequest,
                "Only a tokenless FDO 1.1 Error is accepted after the final response.");
        }

        return report;
    }

    private static FdoTransportException ReadPeerError(
        ReadOnlyMemory<byte> body, ushort? previous, FdoTransportFailure invalid)
    {
        FdoErrorMessageCodec.ErrorMessage error;
        try
        {
            error = new FdoErrorMessageCodec().DecodeFdo11(body);
        }
        catch (Exception exception) when (exception is CborContentException or NotSupportedException)
        {
            return new FdoTransportException(invalid, "The FDO 1.1 stream Error body is invalid.",
                innerException: exception);
        }

        if (error.PreviousMessageId != previous)
        {
            return new FdoTransportException(invalid, "The FDO 1.1 stream Error names the wrong preceding message.");
        }

        return new FdoTransportException(error.ErrorCode, error.PreviousMessageId);
    }

    private static void RequireBypassPins(Stream stream, Fdo11RendezvousTlsPins? pins)
    {
        if (pins is null)
        {
            return;
        }

        if (pins.RequiresPeerAuthority)
        {
            throw new NotSupportedException("An FDO 1.1 authority pin requires peer-chain evidence from the host.");
        }

        if (stream is not SslStream { IsAuthenticated: true, IsEncrypted: true, IsServer: false } tls ||
            tls.RemoteCertificate is not { } leaf || !pins.MatchesServerLeaf(leaf.GetRawCertData()))
        {
            throw new CryptographicException("The TLS stream does not satisfy the FDO 1.1 bypass certificate pin.");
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

    private readonly record struct StreamResponse(ushort Type, ReadOnlyMemory<byte> Body, bool IsFinal);

    private sealed class ClientTransport(Stream stream) :
        IFdoRendezvousTransport, IFdoDeviceInitializeTransport, IFdoDeviceTransport, IFdoDeviceErrorTransport,
        IFdo11ClearErrorTransport
    {
        public async ValueTask<FdoRendezvousResponse> SendAsync(
            ushort protocolVersion, FdoRendezvousMessageType messageType,
            ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            FdoCborCodec.StreamMessage response = await ExchangeAsync(
                protocolVersion, (ushort)messageType, encodedBody, allowPlainError: true, cancellationToken)
                .ConfigureAwait(false);
            return new FdoRendezvousResponse(Version, (FdoRendezvousMessageType)response.MessageType, response.Body);
        }

        public async ValueTask<FdoDeviceInitializeResponse> SendAsync(
            ushort protocolVersion, FdoDeviceInitializeMessageType messageType,
            ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            FdoCborCodec.StreamMessage response = await ExchangeAsync(
                protocolVersion, (ushort)messageType, encodedBody, allowPlainError: true, cancellationToken)
                .ConfigureAwait(false);
            return new FdoDeviceInitializeResponse(
                Version, (FdoDeviceInitializeMessageType)response.MessageType, response.Body);
        }

        public async ValueTask<FdoOwnerResponse> SendAsync(
            ushort protocolVersion, FdoTo2MessageType messageType,
            ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            FdoCborCodec.StreamMessage response = await ExchangeAsync(
                protocolVersion, (ushort)messageType, encodedBody, allowPlainError: false, cancellationToken)
                .ConfigureAwait(false);
            return new FdoOwnerResponse(Version, (FdoTo2MessageType)response.MessageType, response.Body);
        }

        private async ValueTask<FdoCborCodec.StreamMessage> ExchangeAsync(
            ushort version, ushort messageType, ReadOnlyMemory<byte> body, bool allowPlainError,
            CancellationToken cancellationToken)
        {
            RequireConnection(stream, version);
            await WriteAsync(stream, messageType, body, cancellationToken).ConfigureAwait(false);
            FdoCborCodec.StreamMessage response = await ReadAsync(stream, cancellationToken).ConfigureAwait(false);
            if (allowPlainError && response.MessageType == FdoMessageTypes.Error)
            {
                throw ReadPeerError(response.Body, messageType, FdoTransportFailure.InvalidResponse);
            }

            return response;
        }

        public ValueTask SendErrorAsync(
            ushort protocolVersion, ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            RequireConnection(stream, protocolVersion);
            return WriteAsync(stream, FdoMessageTypes.Error, encodedBody, cancellationToken);
        }

        public ValueTask SendClearErrorAsync(ReadOnlyMemory<byte> body, CancellationToken cancellationToken) =>
            SendErrorAsync(Version, body, cancellationToken);
    }
}
