// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Cryptography;
using Fdo.Enrollment;
using Fdo.Initialization;
using Fdo.Serialization;
using AuthenticationFixture = Fdo.Tests.Cryptography.FdoTo2OwnerDeviceAuthenticatorTests.Fixture;

namespace Fdo.Tests.ServiceInfo;

public sealed class Fdo11ServiceInfoRoleTests
{
    private const int BypassDirective = 1;
    private const string Module = "test.metadata";
    private static readonly FdoDeviceMetadata Devmod = new("linux", "x64", "1", "fixture", ":", "elf");
    private static readonly KeyValuePair<string, string>[] Fields =
        [new("profile", new string('x', 750)), new("region", new string('y', 750))];

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ReuseRolesRequireOptInAndDeliverMetadataAfterDone(bool optIn)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        (FdoDeviceInitializeCredential credential, Fdo11VoucherHeader header, ReadOnlyMemory<byte> voucher) =
            Provision(keys);
        var device = Fdo11DeviceReuseSession.CreateWithRendezvousBypass(
            credential, BypassDirective, keys.DeviceSigningKey, Devmod);
        using var owner = Fdo11OwnerReuseSession.CreateForInitialOwner(
            voucher, keys.Voucher.Manufacturer, header.ManufacturerKey, keys.RootCertificate.RawData,
            X509RevocationMode.NoCheck, BypassDirective);
        if (optIn)
        {
            KeyValuePair<string, string>[] fields = Fields.ToArray();
            device.AdvertiseServiceInfoMetadata(Module, fields);
            owner.RequestServiceInfoMetadata(Module);
            fields[0] = new("changed", "after configuration");
        }

        var transport = new RecordingTransport(
            (version, type, body, _) => ValueTask.FromResult(owner.Process(version, type, body)),
            () => owner.ReceivedServiceInfoMetadata is null);
        await device.RunAsync(transport);

        await Assert.That(transport.ServiceInfoRounds).IsEqualTo(optIn ? 3 : 1);
        await Assert.That(transport.MetadataHiddenDuringServiceInfo).IsTrue();
        await Assert.That(transport.SentDone2).IsTrue();
        await Assert.That(optIn
            ? owner.ReceivedServiceInfoMetadata?.SequenceEqual(Fields) == true
            : owner.ReceivedServiceInfoMetadata is null).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ReplacementRolesPublishMetadataOnlyAfterCommit(bool rejectCommit)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using ECDsa owner2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        (FdoDeviceInitializeCredential credential, Fdo11VoucherHeader header, ReadOnlyMemory<byte> voucher) =
            Provision(keys);
        var host = new ReplacementHost(rejectCommit);
        var device = Fdo11DeviceReplacementSession.CreateWithRendezvousBypass(
            credential, BypassDirective, keys.DeviceSigningKey, Devmod, host);
        using var owner = Fdo11OwnerReplacementSession.CreateForInitialOwner(
            voucher, keys.Voucher.Manufacturer, header.ManufacturerKey, keys.RootCertificate.RawData,
            X509RevocationMode.NoCheck, owner2, header.RendezvousInfo, host, BypassDirective);
        device.AdvertiseServiceInfoMetadata(Module, Fields);
        owner.RequestServiceInfoMetadata(Module);
        var transport = new RecordingTransport(owner.ProcessAsync, () => owner.ReceivedServiceInfoMetadata is null);
        bool rejected = false;
        try
        {
            await device.RunAsync(transport);
        }
        catch (InvalidOperationException failure) when (failure.Message == ReplacementHost.CommitRejected)
        {
            rejected = true;
        }

        await Assert.That(rejected).IsEqualTo(rejectCommit);
        await Assert.That(owner.CommitStarted && device.ActivationStarted).IsTrue();
        await Assert.That(transport.ServiceInfoRounds).IsEqualTo(3);
        await Assert.That(transport.MetadataHiddenDuringServiceInfo).IsTrue();
        await Assert.That(transport.SentDone2 && device.Done2Authenticated).IsEqualTo(!rejectCommit);
        await Assert.That(rejectCommit
            ? owner.ReceivedServiceInfoMetadata is null
            : owner.ReceivedServiceInfoMetadata?.SequenceEqual(Fields) == true).IsTrue();
    }

    private static (FdoDeviceInitializeCredential, Fdo11VoucherHeader, ReadOnlyMemory<byte>) Provision(
        AuthenticationFixture keys)
    {
        const string rendezvous = "828182054A696C6F63616C686F737482810E82054A696C6F63616C686F7374";
        FdoManufacturerInitializeProposal proposal = FdoManufacturerInitializeProposal.CreateFdo11(
            "service-info-fixture", keys.Voucher.Manufacturer, [keys.DeviceCertificate.RawData],
            Convert.FromHexString(rendezvous));
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(proposal.EncodedVoucherHeaderTag, new FdoCborCodec());
        var secret = new FixtureHmac(RandomNumberGenerator.GetBytes(32));
        FdoHashValue hmac = FdoHashValue.ComputeHmac(FdoHashAlgorithm.HmacSha256, secret.Bytes, header.Contents.Span);
        ReadOnlyMemory<byte> voucher = Fdo11VoucherCodec.EncodeNew(
            header.EncodedTag, hmac, proposal.EncodedDeviceCertificateChain);
        var credential = new FdoDeviceInitializeCredential(
            Guid.NewGuid(), 101, header.DeviceInfo, header.DeviceGuid, header.RendezvousInfo, header.EncodedTag,
            FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, header.ManufacturerKey.Span),
            FdoDeviceHmacAlgorithm.HmacSha256, secret);
        return (credential, header, voucher);
    }

    private sealed class FixtureHmac(byte[] bytes) : IFdoDeviceInitializeHmacSecret
    {
        public byte[] Bytes => bytes;
        public FdoDeviceHmacAlgorithm Algorithm => FdoDeviceHmacAlgorithm.HmacSha256;
        public int KeySizeInBytes => bytes.Length;

        public ValueTask<ReadOnlyMemory<byte>> ComputeAsync(
            ReadOnlyMemory<byte> encodedHeaderContents, CancellationToken cancellationToken) =>
            ValueTask.FromResult<ReadOnlyMemory<byte>>(HMACSHA256.HashData(bytes, encodedHeaderContents.Span));
    }

    private sealed class ReplacementHost(bool rejectCommit) :
        IFdoDeviceReplacementHandler, IFdoOwnerReplacementHandler
    {
        public const string CommitRejected = "Test host rejected replacement.";

        public ValueTask<IFdoDeviceInitializeHmacSecret> ReserveSecretAsync(
            FdoDeviceReplacementProposal proposal, CancellationToken cancellationToken) =>
            ValueTask.FromResult<IFdoDeviceInitializeHmacSecret>(new FixtureHmac(RandomNumberGenerator.GetBytes(32)));

        public ValueTask StageAsync(FdoDeviceReplacementCredential credential, CancellationToken cancellationToken) =>
            ValueTask.CompletedTask;

        public ValueTask ActivateAsync(
            FdoDeviceReplacementCredential credential, CancellationToken cancellationToken) =>
            ValueTask.CompletedTask;

        public ValueTask CommitAsync(FdoOwnerReplacementCommit replacement, CancellationToken cancellationToken) =>
            rejectCommit ? throw new InvalidOperationException(CommitRejected) : ValueTask.CompletedTask;
    }

    private sealed class RecordingTransport(
        Func<ushort, FdoTo2MessageType, ReadOnlyMemory<byte>, CancellationToken, ValueTask<FdoOwnerResponse>> process,
        Func<bool> metadataHidden) : IFdoDeviceTransport
    {
        public int ServiceInfoRounds { get; private set; }
        public bool MetadataHiddenDuringServiceInfo { get; private set; } = true;
        public bool SentDone2 { get; private set; }

        public async ValueTask<FdoOwnerResponse> SendAsync(
            ushort protocolVersion, FdoTo2MessageType messageType,
            ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            FdoOwnerResponse response = await process(protocolVersion, messageType, encodedBody, cancellationToken);
            if (messageType == FdoTo2MessageType.DeviceServiceInfo11)
            {
                ServiceInfoRounds++;
                MetadataHiddenDuringServiceInfo &= metadataHidden();
            }

            SentDone2 |= response.MessageType == FdoTo2MessageType.Done2;
            return response;
        }
    }
}
