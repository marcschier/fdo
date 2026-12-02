// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Cryptography;
using Fdo.Enrollment;
using Fdo.Initialization;
using Fdo.Ownership;
using Fdo.Serialization;
using Fdo.ServiceInfo;
using Fdo.Tests.Transport;
using Fdo.Transport;
using Fdo.Transport.Http;
using AuthenticationFixture = Fdo.Tests.Cryptography.FdoTo2OwnerDeviceAuthenticatorTests.Fixture;

namespace Fdo.Tests.Enrollment;

[UnsupportedOSPlatform("browser")]
public sealed class Fdo11OwnerErrorTests
{
    [Test]
    public async Task InitialHelloForAnUnknownDeviceReturnsResourceNotFound()
    {
        using var keys = new AuthenticationFixture();
        using Fdo11OwnerReuseSession owner = CreateOwner(keys, out ReadOnlyMemory<byte> guid);
        byte[] unknown = guid.ToArray();
        unknown[0] ^= 1;
        ReadOnlyMemory<byte> hello = Fdo11To2HelloCodec.Encode(new Fdo11To2HelloCodec.Hello(
            ushort.MaxValue, unknown, RandomNumberGenerator.GetBytes(16), FdoKeyExchangeSuite.Ecdh256,
            (int)FdoCoseAeadAlgorithm.A128Gcm, new Fdo11SignatureInfo((int)FdoCoseSignatureAlgorithm.ES256, default)));

        FdoOwnerResponse response = owner.Process(101, FdoTo2MessageType.HelloDevice11, hello);

        await Assert.That(response.MessageType).IsEqualTo(FdoTo2MessageType.Error);
        FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(response.EncodedBody);
        await Assert.That(error.ErrorCode).IsEqualTo((ushort)6);
        await Assert.That(error.PreviousMessageId).IsEqualTo((byte)FdoTo2MessageType.HelloDevice11);
        bool closed = false;
        try
        {
            _ = owner.Process(101, FdoTo2MessageType.HelloDevice11, hello);
        }
        catch (InvalidOperationException)
        {
            closed = true;
        }

        await Assert.That(closed).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task OwnerDistinguishesMalformedVoucherRequestFromWrongEntryOrder(bool malformed)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using Fdo11OwnerReuseSession owner = CreateOwner(keys, out ReadOnlyMemory<byte> guid, extended: true);
        ReadOnlyMemory<byte> hello = Fdo11To2HelloCodec.Encode(new Fdo11To2HelloCodec.Hello(
            ushort.MaxValue, guid, RandomNumberGenerator.GetBytes(16), FdoKeyExchangeSuite.Ecdh256,
            (int)FdoCoseAeadAlgorithm.A128Gcm, new Fdo11SignatureInfo((int)FdoCoseSignatureAlgorithm.ES256, default)));
        FdoOwnerResponse proof = owner.Process(101, FdoTo2MessageType.HelloDevice11, hello);
        await Assert.That(proof.MessageType).IsEqualTo(FdoTo2MessageType.ProveOVHdr11);

        ReadOnlyMemory<byte> body = malformed ? new byte[] { 0x80 } : FdoTo2VoucherEntryCodec.EncodeRequest(1);
        FdoOwnerResponse response = owner.Process(101, FdoTo2MessageType.GetOVNextEntry11, body);
        FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(response.EncodedBody);

        await Assert.That(response.MessageType).IsEqualTo(FdoTo2MessageType.Error);
        await Assert.That(error.PreviousMessageId).IsEqualTo((byte)FdoTo2MessageType.GetOVNextEntry11);
        await Assert.That(error.ErrorCode)
            .IsEqualTo(malformed ? FdoErrorCodes.MessageBodyError : FdoErrorCodes.InvalidMessageError);
    }

    [Test]
    public async Task InitialHelloRejectionSendsAnErrorWithoutAllocatingAToken()
    {
        using var keys = new AuthenticationFixture();
        using Fdo11OwnerReuseSession owner = CreateOwner(keys, out _);
        using var listener = new LoopbackHttpServer();
        using var binding = FdoHttpServerSession.ForFdo11OwnerReuse(owner);
        using FdoHttpClient client = FdoHttpClient.CreatePaired();
        var session = new FdoHttpClientSession(
            client, listener.Address, FdoProtocolKind.TransferOwnership2, FdoProtocolVersion.V11);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        FdoHttpServerResponse? sent = null;
        var serving = listener.ServeSessionAsync(binding, timeout.Token, transformResponse: response =>
        {
            sent = response;
            return response.EncodedBody;
        });
        IFdoDeviceTransport transport = session.CreateDeviceTransport();

        FdoOwnerResponse result = await transport.SendAsync(
            101, FdoTo2MessageType.HelloDevice11, new byte[] { 0x80 }, timeout.Token);
        var requests = await serving;

        await Assert.That(requests.Count).IsEqualTo(1);
        await Assert.That(sent!.StatusCode).IsEqualTo(500);
        await Assert.That(sent.Authorization).IsNull();
        await Assert.That(session.HasAuthorizationToken).IsFalse();
        await Assert.That(session.IsTerminated).IsTrue();
        await CheckErrorAsync(result.MessageType, result.EncodedBody, FdoTo2MessageType.HelloDevice11);
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(true, false)]
    [Arguments(false, true)]
    public async Task HttpSignatureRejectionSendsOneTerminalErrorButMalformedProofDoesNot(
        bool malformed, bool malformedExchange)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using ECDsa replacementKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using Fdo11OwnerReplacementSession owner = CreateReplacementOwner(keys, replacementKey, out var guid);
        using var binding = FdoHttpServerSession.ForFdo11OwnerReplacement(owner);

        ReadOnlyMemory<byte> hello = CreateHello(guid, RandomNumberGenerator.GetBytes(16));
        FdoHttpServerResponse reply = await SendAsync("/fdo/101/msg/60", hello, []);
        binding.ConfirmResponseSent();
        await Assert.That(reply.MessageType).IsEqualTo((ushort)FdoTo2MessageType.ProveOVHdr11);
        string token = reply.Authorization
            ?? throw new InvalidOperationException("The first response must issue a token.");
        ReadOnlyMemory<byte> invalidProof =
            CreateRejectedProof(malformed, guid, hello, reply.EncodedBody, malformedExchange);

        FdoTransportFailure? admissionFailure = null;
        try
        {
            _ = await SendAsync("/fdo/101/msg/64", invalidProof, ["Bearer wrong"]);
        }
        catch (FdoTransportException exception)
        {
            admissionFailure = exception.Failure;
        }

        await Assert.That(admissionFailure).IsEqualTo((FdoTransportFailure?)FdoTransportFailure.Authorization);
        Exception? failure = null;
        FdoHttpServerResponse? rejection = null;
        try
        {
            rejection = await SendAsync("/fdo/101/msg/64", invalidProof, [token]);
        }
        catch (Exception exception) when (exception is CborContentException or CryptographicException)
        {
            failure = exception;
        }

        if (malformed || malformedExchange)
        {
            await Assert.That(failure?.GetType())
                .IsEqualTo(malformed ? typeof(CborContentException) : typeof(CryptographicException));
            await Assert.That(rejection).IsNull();
        }
        else
        {
            await Assert.That(failure).IsNull();
            await Assert.That(rejection!.StatusCode).IsEqualTo(500);
            await Assert.That(rejection.Authorization).IsEqualTo(token);
            await Assert.That(rejection.EndsBinding).IsTrue();
            await CheckProofErrorAsync(rejection.MessageType, rejection.EncodedBody);
        }
        await Assert.That(binding.IsComplete).IsFalse();
        await Assert.That(owner.CommitStarted).IsFalse();
        await Assert.That(owner.CommittedReplacement).IsNull();

        bool closed = false;
        try
        {
            _ = await SendAsync("/fdo/101/msg/64", invalidProof, [token]);
        }
        catch (ObjectDisposedException)
        {
            closed = true;
        }

        await Assert.That(closed).IsTrue();

        async ValueTask<FdoHttpServerResponse> SendAsync(
            string path, ReadOnlyMemory<byte> bytes, string[] authorization)
        {
            await using var body = new MemoryStream(bytes.ToArray(), writable: false);
            return await binding.ProcessAsync(new FdoHttpServerRequest
            {
                Method = "POST",
                Target = path,
                AuthorizationValues = authorization,
                ContentTypeValues = ["application/cbor"],
                ContentLength = bytes.Length,
                Body = body,
            });
        }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task StreamSignatureRejectionSendsOneTerminalErrorButMalformedProofDoesNot(bool malformed)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using ECDsa replacementKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using Fdo11OwnerReplacementSession owner = CreateReplacementOwner(keys, replacementKey, out var guid);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port, timeout.Token);
        await using NetworkStream stream = client.GetStream();
        using TcpClient server = await listener.AcceptTcpClientAsync(timeout.Token);
        Task<Exception?> serving = ServeAsync();
        ReadOnlyMemory<byte> hello = CreateHello(guid, RandomNumberGenerator.GetBytes(16));
        FdoOwnerResponse proof = await new StreamDeviceTransport(stream).SendAsync(
            101, FdoTo2MessageType.HelloDevice11, hello, timeout.Token);
        await Assert.That(proof.MessageType).IsEqualTo(FdoTo2MessageType.ProveOVHdr11);
        await Fdo11StreamFraming.WriteAsync(stream, (ushort)FdoTo2MessageType.ProveDevice11,
            null, CreateRejectedProof(malformed, guid, hello, proof.EncodedBody), timeout.Token);

        FdoCborCodec.StreamMessage? response = await Fdo11StreamFraming.ReadAsync(stream, timeout.Token);
        Exception? failure = await serving;
        if (malformed)
        {
            await Assert.That(response).IsNull();
            await Assert.That(failure?.GetType()).IsEqualTo(typeof(CborContentException));
        }
        else
        {
            await Assert.That(response!.EncodedToken).IsNull();
            await CheckProofErrorAsync(response.MessageType, response.Body);
            await Assert.That((failure as FdoTransportException)?.Failure)
                .IsEqualTo((FdoTransportFailure?)FdoTransportFailure.InvalidRequest);
            await Assert.That(await Fdo11StreamFraming.ReadAsync(stream, timeout.Token)).IsNull();
        }
        await Assert.That(owner.CommitStarted).IsFalse();
        await Assert.That(owner.CommittedReplacement).IsNull();

        async Task<Exception?> ServeAsync()
        {
            await using NetworkStream peer = server.GetStream();
            try
            {
                await Fdo11Stream.ServeOwnerReplacementAsync(owner, peer, timeout.Token);
                return null;
            }
            catch (Exception exception) when (exception is CborContentException or FdoTransportException)
            {
                return exception;
            }
        }
    }

    private static async Task CheckProofErrorAsync(ushort type, ReadOnlyMemory<byte> body)
    {
        await Assert.That(type).IsEqualTo((ushort)FdoTo2MessageType.Error);
        FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(body);
        await Assert.That(error.ErrorCode).IsEqualTo(FdoErrorCodes.InvalidMessageError);
        await Assert.That(error.PreviousMessageId).IsEqualTo((byte)FdoTo2MessageType.ProveDevice11);
        await Assert.That(error.UntrustedDescription).IsEqualTo("FDO message 64 failed.");
        await Assert.That(error.CorrelationId.HasValue).IsTrue();
    }

    private static ReadOnlyMemory<byte> CreateHello(ReadOnlyMemory<byte> guid, ReadOnlyMemory<byte> nonce) =>
        Fdo11To2HelloCodec.Encode(new Fdo11To2HelloCodec.Hello(ushort.MaxValue, guid, nonce,
            FdoKeyExchangeSuite.Ecdh256, (int)FdoCoseAeadAlgorithm.A128Gcm,
            new Fdo11SignatureInfo((int)FdoCoseSignatureAlgorithm.ES256, default)));

    private static ReadOnlyMemory<byte> CreateRejectedProof(
        bool malformed, ReadOnlyMemory<byte> guid, ReadOnlyMemory<byte> hello, ReadOnlyMemory<byte> ownerProof,
        bool malformedExchange = false)
    {
        if (malformed)
        {
            return new byte[] { 0x80 };
        }

        Fdo11To2OwnerProofCodec.Candidate candidate = Fdo11To2OwnerProofCodec.DecodeCandidate(
            ownerProof, hello.Span, Fdo11To2HelloCodec.Decode(hello).Nonce.Span);
        using FdoEcdhKeyExchange exchange =
            FdoEcdhKeyExchange.Create(FdoKeyExchangeSuite.Ecdh256, FdoEcdhParty.Device);
        using ECDsa wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return Fdo11To2DeviceProofCodec.Sign(guid.Span, candidate.ProveDeviceNonce.Span,
            RandomNumberGenerator.GetBytes(16), malformedExchange ? [1] : exchange.ExportParameter(),
            wrongKey, FdoCoseSignatureAlgorithm.ES256);
    }

    [Test]
    [Arguments(0, false)]
    [Arguments(64, true)]
    public async Task OwnerUsesDefaultForVoucherProofAndDeviceLimitForSetup(int advertised, bool rejectSetup)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using Fdo11OwnerReuseSession owner = CreateOwner(keys, out ReadOnlyMemory<byte> guid);
        const ushort transportLimit = Fdo11StreamFraming.MaxTokenlessTo2BodySize;
        const FdoKeyExchangeSuite suite = FdoKeyExchangeSuite.Ecdh256;
        const FdoCoseSignatureAlgorithm signature = FdoCoseSignatureAlgorithm.ES256;
        byte[] nonce = RandomNumberGenerator.GetBytes(16);
        ReadOnlyMemory<byte> hello = Fdo11To2HelloCodec.Encode(new Fdo11To2HelloCodec.Hello(
            (ushort)advertised, guid, nonce, suite, (int)FdoCoseAeadAlgorithm.A128Gcm,
            new Fdo11SignatureInfo((int)signature, default)));

        FdoOwnerResponse proof = owner.Process(
            101, FdoTo2MessageType.HelloDevice11, hello, transportLimit, transportLimit);

        await Assert.That(proof.MessageType).IsEqualTo(FdoTo2MessageType.ProveOVHdr11);
        await Assert.That(proof.EncodedBody.Length > 64).IsTrue();
        Fdo11To2OwnerProofCodec.Candidate candidate = Fdo11To2OwnerProofCodec.DecodeCandidate(
            proof.EncodedBody, hello.Span, nonce);
        await Assert.That(candidate.MaxOwnerMessageSize).IsEqualTo(transportLimit);
        using FdoEcdhKeyExchange exchange = FdoEcdhKeyExchange.Create(suite, FdoEcdhParty.Device);
        ReadOnlyMemory<byte> deviceProof = Fdo11To2DeviceProofCodec.Sign(
            guid.Span, candidate.ProveDeviceNonce.Span, RandomNumberGenerator.GetBytes(16),
            exchange.ExportParameter(), keys.DeviceSigningKey, signature);
        FdoOwnerResponse? setup = null;
        bool rejected = false;
        try
        {
            setup = owner.Process(101, FdoTo2MessageType.ProveDevice11, deviceProof, transportLimit, transportLimit);
        }
        catch (CborContentException)
        {
            rejected = true;
        }

        await Assert.That(rejected).IsEqualTo(rejectSetup);
        await Assert.That(setup?.MessageType).IsEqualTo(
            rejectSetup ? null : (FdoTo2MessageType?)FdoTo2MessageType.SetupDevice11);
    }

    [Test]
    public async Task AuthenticatedReadyRejectionReturnsAProtectedError()
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using Fdo11OwnerReuseSession owner = CreateOwner(keys, out ReadOnlyMemory<byte> guid);
        using var listener = new LoopbackHttpServer();
        const ushort requestLimit = 4096;
        using var binding = FdoHttpServerSession.ForFdo11OwnerReuse(owner, requestLimit);
        using FdoHttpClient client = FdoHttpClient.CreatePaired();
        var session = new FdoHttpClientSession(
            client, listener.Address, FdoProtocolKind.TransferOwnership2, FdoProtocolVersion.V11);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var serving = listener.ServeSessionAsync(binding, timeout.Token);
        IFdoDeviceTransport transport = session.CreateDeviceTransport();
        var (opened, _) = await OpenChannelAsync(
            transport, guid, keys.DeviceSigningKey, requestLimit, timeout.Token);
        using IFdoTo2PairedChannel channel = opened;

        FdoOwnerResponse result = await transport.SendAsync(101, FdoTo2MessageType.DeviceServiceInfoReady11,
            channel.Seal(new byte[] { 0x80 }), timeout.Token);
        var requests = await serving;

        await Assert.That(requests.Count).IsEqualTo(3);
        await Assert.That(session.IsTerminated).IsTrue();
        byte[] error = channel.Open(result.EncodedBody);
        try
        {
            await CheckErrorAsync(result.MessageType, error, FdoTo2MessageType.DeviceServiceInfoReady11);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(error);
        }
    }

    [Test]
    [Arguments(true, FdoTo2MessageType.Done2, true)]
    [Arguments(true, FdoTo2MessageType.OwnerServiceInfo11, true)]
    [Arguments(true, FdoTo2MessageType.Done2, false)]
    [Arguments(false, FdoTo2MessageType.Done2, true)]
    public async Task HttpOwnerAcceptsOnlyAnOptedInProtectedErrorNamingDone2(
        bool retain, FdoTo2MessageType previous, bool protect)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using Fdo11OwnerReuseSession owner = CreateOwner(keys, out ReadOnlyMemory<byte> guid);
        using var listener = new LoopbackHttpServer();
        using var binding = FdoHttpServerSession.ForFdo11OwnerReuse(
            owner, ushort.MaxValue, "", acceptFinalError: retain);
        using FdoHttpClient client = FdoHttpClient.CreatePaired();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var session = new FdoHttpClientSession(
            client, listener.Address, FdoProtocolKind.TransferOwnership2, FdoProtocolVersion.V11);
        string? authorization = null;
        var serving = listener.ServeSessionAsync(binding, timeout.Token, transformResponse: response =>
        {
            authorization = response.Authorization;
            return response.EncodedBody;
        });
        IFdoDeviceTransport transport = session.CreateDeviceTransport();
        (IFdoTo2PairedChannel opened, ReadOnlyMemory<byte> ownerNonce) = await OpenChannelAsync(
            transport, guid, keys.DeviceSigningKey, ushort.MaxValue, timeout.Token);
        using IFdoTo2PairedChannel channel = opened;
        await CompleteExchangeAsync(transport, channel, ownerNonce, ushort.MaxValue, timeout.Token);
        await serving;
        ReadOnlyMemory<byte> error = new FdoErrorMessageCodec().Encode(
            FdoErrorCodes.InvalidMessageError, (byte)previous, 1);
        byte[] body = (protect ? channel.Seal(error) : error).ToArray();

        FdoHttpServerResponse? acknowledgment = null;
        Exception? rejected = null;
        try
        {
            acknowledgment = await SendErrorAsync();
        }
        catch (Exception exception) when (exception is InvalidOperationException or CborContentException or
            CryptographicException)
        {
            rejected = exception;
        }

        bool accepted = retain && protect && previous == FdoTo2MessageType.Done2;
        await Assert.That(acknowledgment is { StatusCode: 200, IsTerminal: true, EncodedBody.IsEmpty: true })
            .IsEqualTo(accepted);
        await Assert.That(rejected switch
        {
            null => accepted,
            InvalidOperationException => !retain,
            CborContentException or CryptographicException => retain && !accepted,
            _ => false,
        }).IsTrue();
        bool replayRejected = false;
        try
        {
            _ = await SendErrorAsync();
        }
        catch (InvalidOperationException)
        {
            replayRejected = true;
        }

        await Assert.That(replayRejected).IsTrue();
        await Assert.That(binding.IsComplete).IsTrue();

        async ValueTask<FdoHttpServerResponse> SendErrorAsync()
        {
            await using var stream = new MemoryStream(body, writable: false);
            return await binding.ProcessAsync(new FdoHttpServerRequest
            {
                Method = "POST",
                Target = "/fdo/101/msg/255",
                AuthorizationValues = [authorization ?? throw new InvalidOperationException("No authorization token.")],
                ContentTypeValues = ["application/cbor"],
                ContentLength = body.Length,
                Body = stream,
            }, timeout.Token);
        }
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(false, true)]
    [Arguments(true, true)]
    public async Task StreamOwnerReadsOneProtectedDone2ErrorWithoutReply(bool report, bool finishWriting)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using Fdo11OwnerReuseSession owner = CreateOwner(keys, out ReadOnlyMemory<byte> guid);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port, timeout.Token);
        await using NetworkStream stream = client.GetStream();
        using TcpClient server = await listener.AcceptTcpClientAsync(timeout.Token);
        Task<FdoTransportFailure?> serving = ServeAsync();
        var transport = new StreamDeviceTransport(stream);
        const ushort frameLimit = Fdo11StreamFraming.MaxTokenlessTo2BodySize;
        (IFdoTo2PairedChannel opened, ReadOnlyMemory<byte> ownerNonce) = await OpenChannelAsync(
            transport, guid, keys.DeviceSigningKey, frameLimit, timeout.Token);
        using IFdoTo2PairedChannel channel = opened;
        await CompleteExchangeAsync(transport, channel, ownerNonce, frameLimit, timeout.Token);
        if (report)
        {
            ReadOnlyMemory<byte> error = new FdoErrorMessageCodec().Encode(
                FdoErrorCodes.InvalidMessageError, (byte)FdoTo2MessageType.Done2, 1);
            await Fdo11StreamFraming.WriteAsync(
                stream, FdoMessageTypes.Error, null, channel.Seal(error), timeout.Token);
        }

        if (finishWriting)
        {
            client.Client.Shutdown(SocketShutdown.Send);
        }

        FdoTransportFailure? expected = report ? FdoTransportFailure.PeerError : null;
        await Assert.That(await serving).IsEqualTo(expected);
        await Assert.That(await Fdo11StreamFraming.ReadAsync(stream, timeout.Token)).IsNull();

        async Task<FdoTransportFailure?> ServeAsync()
        {
            await using NetworkStream peer = server.GetStream();
            try
            {
                TimeSpan window = finishWriting ? TimeSpan.FromSeconds(10) : TimeSpan.FromMilliseconds(100);
                await Fdo11Stream.ServeOwnerReuseAsync(owner, peer, window, timeout.Token);
                return null;
            }
            catch (FdoTransportException exception)
            {
                return exception.Failure;
            }
        }
    }

    private static async Task CompleteExchangeAsync(
        IFdoDeviceTransport transport, IFdoTo2PairedChannel channel, ReadOnlyMemory<byte> ownerNonce,
        ushort limit, CancellationToken cancellationToken)
    {
        var codec = new FdoTo2ServiceInfoCodec();
        FdoOwnerResponse ready = await transport.SendAsync(101, FdoTo2MessageType.DeviceServiceInfoReady11,
            channel.Seal(codec.EncodeFdo11DeviceReady(null, 1300)), cancellationToken);
        ushort? ownerLimit = codec.DecodeFdo11OwnerReady(channel.Open(ready.EncodedBody));
        var bounds = new Fdo11ServiceInfoExchange.Limits(ownerLimit ?? 1300, 1300, limit, limit,
            channel.GetSealedLength);
        using var info = new Fdo11ServiceInfoExchange.Device(
            ownerNonce, bounds, new FdoDeviceMetadata("test", "test", "1", "fixture", ":", "elf"));
        while (!info.IsDone)
        {
            FdoOwnerResponse reply = await transport.SendAsync(101, FdoTo2MessageType.DeviceServiceInfo11,
                channel.Seal(info.CreateDeviceMessage()), cancellationToken);
            info.ReceiveOwner(channel.Open(reply.EncodedBody));
        }

        FdoOwnerResponse done2 = await transport.SendAsync(101, FdoTo2MessageType.Done11,
            channel.Seal(FdoTo2CompletionCodec.EncodeFdo11Completion(ownerNonce)), cancellationToken);
        await Assert.That(done2.MessageType).IsEqualTo(FdoTo2MessageType.Done2);
        CryptographicOperations.ZeroMemory(channel.Open(done2.EncodedBody));
    }

    private sealed class StreamDeviceTransport(Stream stream) : IFdoDeviceTransport
    {
        public async ValueTask<FdoOwnerResponse> SendAsync(
            ushort protocolVersion, FdoTo2MessageType messageType,
            ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            await Fdo11StreamFraming.WriteAsync(stream, (ushort)messageType, null, encodedBody, cancellationToken);
            FdoCborCodec.StreamMessage response = await Fdo11StreamFraming.ReadAsync(stream, cancellationToken)
                ?? throw new EndOfStreamException("The fixture Owner did not respond.");
            return new FdoOwnerResponse(protocolVersion, (FdoTo2MessageType)response.MessageType, response.Body);
        }
    }

    private static async Task<(IFdoTo2PairedChannel Channel, ReadOnlyMemory<byte> OwnerNonce)> OpenChannelAsync(
        IFdoDeviceTransport transport, ReadOnlyMemory<byte> guid, ECDsa deviceKey,
        ushort expectedOwnerMessageSize, CancellationToken cancellationToken)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(16);
        const FdoKeyExchangeSuite suite = FdoKeyExchangeSuite.Ecdh256;
        const FdoCoseAeadAlgorithm cipher = FdoCoseAeadAlgorithm.A128Gcm;
        const FdoCoseSignatureAlgorithm signature = FdoCoseSignatureAlgorithm.ES256;
        ReadOnlyMemory<byte> hello = Fdo11To2HelloCodec.Encode(new Fdo11To2HelloCodec.Hello(
            ushort.MaxValue, guid, nonce, suite, (int)cipher, new Fdo11SignatureInfo((int)signature, default)));
        FdoOwnerResponse reply = await transport.SendAsync(
            101, FdoTo2MessageType.HelloDevice11, hello, cancellationToken);
        Fdo11To2OwnerProofCodec.Candidate proof = Fdo11To2OwnerProofCodec.DecodeCandidate(
            reply.EncodedBody, hello.Span, nonce);
        await Assert.That(proof.MaxOwnerMessageSize).IsEqualTo(expectedOwnerMessageSize);
        using FdoEcdhKeyExchange exchange = FdoEcdhKeyExchange.Create(suite, FdoEcdhParty.Device);
        byte[] setupNonce = RandomNumberGenerator.GetBytes(16);
        ReadOnlyMemory<byte> deviceProof = Fdo11To2DeviceProofCodec.Sign(
            guid.Span, proof.ProveDeviceNonce.Span, setupNonce, exchange.ExportParameter(), deviceKey, signature);
        FdoOwnerResponse setup = await transport.SendAsync(
            101, FdoTo2MessageType.ProveDevice11, deviceProof, cancellationToken);
        IFdoTo2PairedChannel channel = Fdo11To2Protection.Create(
            FdoTo2PairedRole.Device, cipher, exchange, proof.KeyExchange.Span);
        bool opened = false;
        try
        {
            await Assert.That(setup.MessageType).IsEqualTo(FdoTo2MessageType.SetupDevice11);
            CryptographicOperations.ZeroMemory(channel.Open(setup.EncodedBody));
            opened = true;
            return (channel, proof.ProveDeviceNonce);
        }
        finally
        {
            if (!opened)
            {
                channel.Dispose();
            }
        }
    }

    private static Fdo11OwnerReuseSession CreateOwner(
        AuthenticationFixture keys, out ReadOnlyMemory<byte> guid, bool extended = false)
    {
        ECDsa manufacturer = keys.Voucher.Manufacturer;
        ReadOnlyMemory<byte> voucher = CreateInitialVoucher(keys, out Fdo11VoucherHeader header);
        guid = header.DeviceGuid;
        if (extended)
        {
            ECDsa finalOwner = keys.Voucher.FinalOwner;
            FdoTransferredOwnershipVoucher transfer = FdoOwnershipVoucherTransfer.ExtendFdo11(
                voucher, manufacturer, finalOwner);
            return new Fdo11OwnerReuseSession(transfer.EncodedVoucher, finalOwner,
                header.ManufacturerKey, keys.RootCertificate.RawData, X509RevocationMode.NoCheck);
        }

        return Fdo11OwnerReuseSession.CreateForInitialOwner(voucher, manufacturer,
            header.ManufacturerKey, keys.RootCertificate.RawData, X509RevocationMode.NoCheck, 0);
    }

    private static Fdo11OwnerReplacementSession CreateReplacementOwner(
        AuthenticationFixture keys, ECDsa replacementKey, out ReadOnlyMemory<byte> guid)
    {
        ReadOnlyMemory<byte> voucher = CreateInitialVoucher(keys, out Fdo11VoucherHeader header);
        guid = header.DeviceGuid;
        return Fdo11OwnerReplacementSession.CreateForInitialOwner(voucher, keys.Voucher.Manufacturer,
            header.ManufacturerKey, keys.RootCertificate.RawData, X509RevocationMode.NoCheck,
            replacementKey, header.RendezvousInfo, new UnexpectedCommit(), 0);
    }

    private sealed class UnexpectedCommit : IFdoOwnerReplacementHandler
    {
        public ValueTask CommitAsync(FdoOwnerReplacementCommit replacement, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("A rejected proof must not reach the commit callback.");
    }

    private static ReadOnlyMemory<byte> CreateInitialVoucher(
        AuthenticationFixture keys, out Fdo11VoucherHeader header)
    {
        FdoManufacturerInitializeProposal proposal = FdoManufacturerInitializeProposal.CreateFdo11(
            "owner-error-fixture", keys.Voucher.Manufacturer, [keys.DeviceCertificate.RawData],
            Convert.FromHexString("8182810E82054A696C6F63616C686F7374"));
        header = Fdo11VoucherHeader.Decode(proposal.EncodedVoucherHeaderTag, new FdoCborCodec());
        var hmac = FdoHashValue.ComputeHmac(FdoHashAlgorithm.HmacSha256, keys.Voucher.Secret, header.Contents.Span);
        return Fdo11VoucherCodec.EncodeNew(
            header.EncodedTag, hmac, proposal.EncodedDeviceCertificateChain);
    }

    private static async Task CheckErrorAsync(
        FdoTo2MessageType responseType, ReadOnlyMemory<byte> body, FdoTo2MessageType expectedPrevious)
    {
        await Assert.That(responseType).IsEqualTo(FdoTo2MessageType.Error);
        FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(body);
        await Assert.That(error.ErrorCode).IsEqualTo(FdoErrorCodes.MessageBodyError);
        await Assert.That(error.PreviousMessageId).IsEqualTo((byte)expectedPrevious);
    }
}
