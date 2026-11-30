// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Cryptography;
using Fdo.Enrollment;
using Fdo.Initialization;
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
        var codec = new FdoTo2ServiceInfoCodec();
        FdoOwnerResponse ready = await transport.SendAsync(101, FdoTo2MessageType.DeviceServiceInfoReady11,
            channel.Seal(codec.EncodeFdo11DeviceReady(null, 1300)), timeout.Token);
        ushort? limit = codec.DecodeFdo11OwnerReady(channel.Open(ready.EncodedBody));
        var bounds = new Fdo11ServiceInfoExchange.Limits(limit ?? 1300, 1300, ushort.MaxValue, ushort.MaxValue,
            channel.GetSealedLength);
        using var info = new Fdo11ServiceInfoExchange.Device(
            ownerNonce, bounds, new FdoDeviceMetadata("test", "test", "1", "fixture", ":", "elf"));
        while (!info.IsDone)
        {
            FdoOwnerResponse reply = await transport.SendAsync(101, FdoTo2MessageType.DeviceServiceInfo11,
                channel.Seal(info.CreateDeviceMessage()), timeout.Token);
            info.ReceiveOwner(channel.Open(reply.EncodedBody));
        }

        FdoOwnerResponse done2 = await transport.SendAsync(101, FdoTo2MessageType.Done11,
            channel.Seal(FdoTo2CompletionCodec.EncodeFdo11Completion(ownerNonce)), timeout.Token);
        await serving;
        await Assert.That(done2.MessageType).IsEqualTo(FdoTo2MessageType.Done2);
        CryptographicOperations.ZeroMemory(channel.Open(done2.EncodedBody));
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

    private static Fdo11OwnerReuseSession CreateOwner(AuthenticationFixture keys, out ReadOnlyMemory<byte> guid)
    {
        ECDsa manufacturer = keys.Voucher.Manufacturer;
        FdoManufacturerInitializeProposal proposal = FdoManufacturerInitializeProposal.CreateFdo11(
            "owner-error-fixture", manufacturer, [keys.DeviceCertificate.RawData],
            Convert.FromHexString("8182810E82054A696C6F63616C686F7374"));
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(proposal.EncodedVoucherHeaderTag, new FdoCborCodec());
        var hmac = FdoHashValue.ComputeHmac(FdoHashAlgorithm.HmacSha256, keys.Voucher.Secret, header.Contents.Span);
        ReadOnlyMemory<byte> voucher = Fdo11VoucherCodec.EncodeNew(
            header.EncodedTag, hmac, proposal.EncodedDeviceCertificateChain);
        guid = header.DeviceGuid;
        return Fdo11OwnerReuseSession.CreateForInitialOwner(voucher, manufacturer,
            header.ManufacturerKey, keys.RootCertificate.RawData, X509RevocationMode.NoCheck, 0);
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
