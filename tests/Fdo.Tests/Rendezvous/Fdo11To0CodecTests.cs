// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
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
using Fdo.Rendezvous;
using Fdo.Serialization;
using Fdo.Tests.Recovery;
using Fdo.Tests.Serialization;
using Fdo.Tests.Transport;
using Fdo.Transport;
using Fdo.Transport.Http;
using AuthenticationFixture = Fdo.Tests.Cryptography.FdoTo2OwnerDeviceAuthenticatorTests.Fixture;

namespace Fdo.Tests.Rendezvous;

[UnsupportedOSPlatform("browser")]
public sealed class Fdo11To0CodecTests
{
    private const string Header = "582186186550000102030405060708090A0B0C0D0E0F81818203410060830A014100F6";
    private const string HmacBytes = "58200000000000000000000000000000000000000000000000000000000000000000";
    private const string VoucherFields = Header + "8205" + HmacBytes + "F6";
    private const string VoucherPrefix = "851865" + VoucherFields;
    private const string Sign1 = "D28440A041804101";

    [Test]
    [Arguments(false, false)]
    [Arguments(true, false)]
    [Arguments(false, true)]
    [Arguments(true, true)]
    public async Task CurrentOwnerCertificateMustChainToTheIndependentAnchorWhenConfigured(bool trusted, bool useRsa)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using RSA? rsaManufacturer = useRsa ? RSA.Create(2048) : null;
        using RSA? rsaOwner = useRsa ? RSA.Create(2048) : null;
        using ECDsa authorityKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ca = new CertificateRequest("CN=Test Owner CA", authorityKey, HashAlgorithmName.SHA256);
        ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        ca.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 anchor = ca.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        CertificateRequest leaf = rsaOwner is null
            ? new CertificateRequest("CN=Test Owner", keys.Voucher.FinalOwner, HashAlgorithmName.SHA256)
            : new CertificateRequest("CN=Test Owner", rsaOwner, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leaf.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        X509KeyUsageFlags usage = X509KeyUsageFlags.DigitalSignature;
        if (rsaOwner is not null)
        {
            usage |= X509KeyUsageFlags.KeyEncipherment;
        }

        leaf.CertificateExtensions.Add(new X509KeyUsageExtension(usage, true));
        using X509Certificate2 certificate = leaf.Create(anchor.SubjectName,
            X509SignatureGenerator.CreateForECDsa(authorityKey), now.AddHours(-1), now.AddHours(1), [1, 2, 3]);
        const string initialName = "CN=Test Initial Owner";
        CertificateRequest initial = rsaManufacturer is null
            ? new CertificateRequest(initialName, keys.Voucher.Manufacturer, HashAlgorithmName.SHA256)
            : new CertificateRequest(initialName, rsaManufacturer, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 initialCertificate = initial.CreateSelfSigned(now.AddHours(-1), now.AddHours(1));
        var trust = new Fdo11OwnerCertificateTrust(
            trusted ? anchor.RawData : keys.RootCertificate.RawData, X509RevocationMode.NoCheck);
        byte[] routes = Convert.FromHexString("8182810E82054A696C6F63616C686F7374");
        FdoManufacturerInitializeProposal proposal = rsaManufacturer is null
            ? FdoManufacturerInitializeProposal.CreateFdo11WithOwnerCertificateChain(
                "owner-chain-fixture", [initialCertificate.RawData], [keys.DeviceCertificate.RawData], routes)
            : FdoManufacturerInitializeProposal.CreateFdo11WithRsaOwnerCertificateChain(
                "owner-chain-fixture", [initialCertificate.RawData], [keys.DeviceCertificate.RawData], routes);
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(proposal.EncodedVoucherHeaderTag, new FdoCborCodec());
        var secret = new FixtureHmac();
        FdoHashValue hmac = FdoHashValue.ComputeHmac(FdoHashAlgorithm.HmacSha256, secret.Bytes, header.Contents.Span);
        ReadOnlyMemory<byte> manufactured = Fdo11VoucherCodec.EncodeNew(
            header.EncodedTag, hmac, proposal.EncodedDeviceCertificateChain);
        FdoTransferredOwnershipVoucher voucher = rsaManufacturer is null
            ? FdoOwnershipVoucherTransfer.ExtendFdo11WithCertificateChain(
                manufactured, keys.Voucher.Manufacturer, [certificate.RawData])
            : FdoOwnershipVoucherTransfer.ExtendFdo11WithRsaCertificateChain(
                manufactured, rsaManufacturer, [certificate.RawData]);
        var fixture = new RendezvousFixture(keys) { TrustedManufacturerKey = header.ManufacturerKey };
        using var server = fixture.CreateServer(
            FdoRendezvousProtocol.OwnerRegistration, version: 101, ownerCertificateTrust: trust);
        var registration = new FdoOwnerRendezvousSession(new FdoOwnerRendezvousOptions
        {
            ProtocolVersion = 101,
            UseProvisionalPairedProfile = false,
            EncodedVoucherHeaderTag = voucher.EncodedVoucherHeaderTag,
            EncodedVoucherHeaderHmac = voucher.EncodedVoucherHeaderHmac,
            EncodedVoucherEntries = voucher.EncodedVoucherEntries,
            EncodedDeviceCertificateChain = voucher.EncodedDeviceCertificateChain,
            TrustedManufacturerKey = header.ManufacturerKey,
            DeviceTrustAnchor = keys.RootCertificate.RawData,
            DeviceRevocationMode = X509RevocationMode.NoCheck,
            OwnerSigningKey = (AsymmetricAlgorithm?)rsaOwner ?? keys.Voucher.FinalOwner,
            OwnerAddress = fixture.Address,
            WaitSeconds = 120,
        });
        RendezvousFixture.TestTransport registrationTransport = fixture.CreateTransport(server);
        uint? accepted = null;
        try
        {
            accepted = await registration.RunAsync(registrationTransport);
        }
        catch (CborContentException) when (!trusted)
        {
            FdoErrorMessageCodec.ErrorMessage error =
                new FdoErrorMessageCodec().DecodeFdo11(registrationTransport.Messages[^1].Body);
            await Assert.That(error.ErrorCode).IsEqualTo(FdoErrorCodes.InvalidOwnershipVoucher);
        }

        await Assert.That(accepted).IsEqualTo(trusted ? (uint?)120 : null);
        await Assert.That(fixture.Store.Writes).IsEqualTo(trusted ? 1 : 0);

        var credential = new FdoDeviceInitializeCredential(
            Guid.NewGuid(), 101, header.DeviceInfo, header.DeviceGuid, header.RendezvousInfo, header.EncodedTag,
            FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, header.ManufacturerKey.Span),
            FdoDeviceHmacAlgorithm.HmacSha256, secret);
        var metadata = new FdoDeviceMetadata("linux", "x64", "1", "fixture", ":", "elf");
        var device = Fdo11DeviceReuseSession.CreateWithRendezvousBypass(credential, 0, keys.DeviceSigningKey, metadata);
        device.SetOwnerCertificateTrust(trust);
        using Fdo11OwnerReuseSession owner = rsaOwner is null
            ? new Fdo11OwnerReuseSession(voucher.EncodedVoucher, keys.Voucher.FinalOwner,
                header.ManufacturerKey, keys.RootCertificate.RawData, X509RevocationMode.NoCheck)
            : new Fdo11OwnerReuseSession(voucher.EncodedVoucher, rsaOwner,
                header.ManufacturerKey, keys.RootCertificate.RawData, X509RevocationMode.NoCheck);
        int proofs = 0;
        var transport = new ReuseTransport((version, type, body, _) =>
        {
            if (type == FdoTo2MessageType.ProveDevice11)
            {
                proofs++;
            }

            return ValueTask.FromResult(owner.Process(version, type, body));
        }, false);

        bool rejected = false;
        try
        {
            await device.RunAsync(transport);
        }
        catch (CryptographicException) when (!trusted)
        {
            rejected = true;
        }

        await Assert.That(rejected).IsEqualTo(!trusted);
        await Assert.That(proofs).IsEqualTo(trusted ? 1 : 0);
        await Assert.That(device.Done2Authenticated).IsEqualTo(trusted);
    }

    [Test]
    public async Task StreamDeviceAdvertisesOnlyBodiesThatFitTheTo2Envelope()
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Fdo11DeviceReuseSession device = CreateBypassFixture(keys, pin: null).CreateDevice();
        ushort? advertised = null;
        FdoTransportFailure? failure = await RunConnectionAsync(null,
            async (stream, token) =>
            {
                FdoCborCodec.StreamMessage request = await Fdo11StreamFraming.ReadAsync(stream, token)
                    ?? throw new InvalidOperationException("The Device did not send Hello.");
                await Assert.That(request.MessageType).IsEqualTo((ushort)FdoTo2MessageType.HelloDevice11);
                advertised = Fdo11To2HelloCodec.Decode(request.Body).MaxDeviceMessageSize;
                ReadOnlyMemory<byte> error = new FdoErrorMessageCodec().Encode(
                    6, (byte)request.MessageType, correlationId: 7);
                await Fdo11StreamFraming.WriteAsync(stream, 255, null, error, token);
            },
            async (stream, token) =>
            {
                try
                {
                    await Fdo11Stream.RunDeviceReuseAsync(device, stream, token);
                    return (FdoTransportFailure?)null;
                }
                catch (FdoTransportException exception)
                {
                    return exception.Failure;
                }
            }, timeout.Token);

        await Assert.That(advertised).IsEqualTo((ushort?)Fdo11StreamFraming.MaxTokenlessTo2BodySize);
        await Assert.That(failure).IsEqualTo((FdoTransportFailure?)FdoTransportFailure.PeerError);
        await Assert.That(device.Done2Authenticated).IsFalse();
    }

    [Test]
    public async Task PinnedBypassRequiresHostEvidenceForTheInstalledAuthorityPin()
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using var listener = new LoopbackHttpServer();
        FdoHashValue leafPin = FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, keys.DeviceCertificate.RawData);
        FdoHashValue authorityPin = FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, keys.RootCertificate.RawData);
        var fixture = CreateBypassFixture(keys, leafPin, authorityPin);
        _ = FdoRendezvousInfo.ReadFdo11BypassDirective(fixture.Header.RendezvousInfo, 0,
            out Fdo11RendezvousTlsPins? pins);
        await Assert.That(pins?.RequiresPeerAuthority).IsEqualTo((bool?)true);
        Fdo11DeviceReuseSession device = fixture.CreateDevice();
        using var owner = Fdo11OwnerReuseSession.CreateForInitialOwner(
            fixture.Voucher, keys.Voucher.Manufacturer, fixture.Header.ManufacturerKey, keys.RootCertificate.RawData,
            X509RevocationMode.NoCheck, 0);
        int sends = 0;
        var transport = new ReuseTransport((version, type, body, _) =>
        {
            sends++;
            return ValueTask.FromResult(owner.Process(version, type, body));
        }, false);

        bool rejectedHttps = false;
        try
        {
            Uri address = new UriBuilder(listener.Address) { Scheme = "https" }.Uri;
            await FdoHttp.RunFdo11DeviceReuseAsync(device, address,
                new FdoHttpPrivateTrust(keys.RootCertificate.RawData), CancellationToken.None);
        }
        catch (NotSupportedException)
        {
            rejectedHttps = true;
        }

        await Assert.That(rejectedHttps).IsTrue();
        await Assert.That(listener.HasPendingConnection).IsFalse();
        bool rejectedMissingAuthority = false;
        try
        {
            await device.RunWithAuthenticatedBypassPeerAsync(transport, keys.DeviceCertificate, []);
        }
        catch (CryptographicException)
        {
            rejectedMissingAuthority = true;
        }

        await Assert.That(rejectedMissingAuthority).IsTrue();
        await Assert.That(sends).IsEqualTo(0);

        // Model the evidence supplied by a host that can distinguish the wire chain from local trust.
        await device.RunWithAuthenticatedBypassPeerAsync(transport, keys.DeviceCertificate, [keys.RootCertificate]);
        await Assert.That(device.Done2Authenticated).IsTrue();
    }

    [Test]
    public async Task PinnedBypassRejectsPlainHttpAndUnvalidatedDeviceTransport()
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using var listener = new LoopbackHttpServer();
        FdoHashValue pin = FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, keys.DeviceCertificate.RawData);
        Fdo11DeviceReuseSession device = CreateBypassFixture(keys, pin).CreateDevice();
        int sends = 0;
        var unvalidated = new ReuseTransport((_, _, _, _) =>
        {
            sends++;
            throw new InvalidOperationException("The transport should not be used.");
        }, false);

        bool rejectedHttp = false;
        try
        {
            await FdoHttp.RunFdo11DeviceReuseAsync(device, listener.Address);
        }
        catch (ArgumentException)
        {
            rejectedHttp = true;
        }

        bool rejectedCustom = false;
        try
        {
            await device.RunAsync(unvalidated);
        }
        catch (NotSupportedException)
        {
            rejectedCustom = true;
        }

        await Assert.That(rejectedHttp && rejectedCustom).IsTrue();
        await Assert.That(listener.HasPendingConnection).IsFalse();
        await Assert.That(sends).IsEqualTo(0);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task PinnedBypassChecksTheLeafOfTheAuthenticatedOwnerConnection(bool useHttp)
    {
        if (!OperatingSystem.IsLinux() || !FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using var tls = new StreamTlsFixture();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        FdoHashValue wrong = FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, tls.RootCertificate.RawData);
        Fdo11DeviceReuseSession rejected = CreateBypassFixture(keys, wrong).CreateDevice();
        FdoHashValue leaf = FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, tls.ServerCertificate.RawData);
        var fixture = CreateBypassFixture(keys, leaf);
        Fdo11DeviceReuseSession device = fixture.CreateDevice();
        using var owner = Fdo11OwnerReuseSession.CreateForInitialOwner(
            fixture.Voucher, keys.Voucher.Manufacturer, fixture.Header.ManufacturerKey, keys.RootCertificate.RawData,
            X509RevocationMode.NoCheck, 0);

        if (useHttp)
        {
            using var listener = new LoopbackHttpServer();
            Uri address = new UriBuilder(listener.Address) { Scheme = "https", Host = "localhost" }.Uri;
            var trust = new FdoHttpPrivateTrust(tls.RootCertificate.RawData);
            await CheckHttpsRejectedAsync(rejected, address, trust);
            await CheckHttpsRejectedAsync(fixture.CreateDevice(), address, null);
            Uri wrongName = new UriBuilder(address) { Host = "wrong-owner.invalid" }.Uri;
            await CheckHttpsRejectedAsync(fixture.CreateDevice(), wrongName, trust);

            bool refused = false;
            try
            {
                await FdoHttp.RunFdo11DeviceReuseAsync(
                    fixture.CreateDevice(), address, IPAddress.IPv6Loopback, trust, timeout.Token);
            }
            catch (FdoTransportException exception) when (exception.Failure == FdoTransportFailure.Network)
            {
                refused = true;
            }

            await Assert.That(refused).IsTrue();
            await Assert.That(listener.HasPendingConnection).IsFalse();

            using var binding = FdoHttpServerSession.ForFdo11OwnerReuse(owner);
            string? authority = null;
            Task<IReadOnlyList<RecordedRequest>> serving =
                listener.ServeSessionAsync(binding, timeout.Token, serverCertificate: tls.ServerCertificate,
                    onHost: host => authority = host);
            await FdoHttp.RunFdo11DeviceReuseAsync(device, address, IPAddress.Loopback, trust, timeout.Token);
            await serving;
            await Assert.That(binding.IsComplete).IsTrue();
            await Assert.That(authority).IsEqualTo(address.Authority);

            async Task CheckHttpsRejectedAsync(
                Fdo11DeviceReuseSession session, Uri endpoint, FdoHttpPrivateTrust? privateTrust)
            {
                Task<bool> received = listener.AcceptTlsOnceAsync(tls.ServerCertificate, timeout.Token);
                bool rejectedConnection = false;
                try
                {
                    await FdoHttp.RunFdo11DeviceReuseAsync(
                        session, endpoint, IPAddress.Loopback, privateTrust, timeout.Token);
                }
                catch (FdoTransportException exception) when (exception.Failure == FdoTransportFailure.Network)
                {
                    rejectedConnection = true;
                }

                await Assert.That(rejectedConnection).IsTrue();
                await Assert.That(await received).IsFalse();
            }
        }
        else
        {
            int firstByte = -1;
            bool refused = await RunConnectionAsync(tls,
                async (stream, token) => firstByte = await stream.ReadAsync(new byte[1], token),
                async (stream, token) =>
                {
                    try
                    {
                        await Fdo11Stream.RunDeviceReuseAsync(rejected, stream, token);
                        return false;
                    }
                    catch (CryptographicException)
                    {
                        return true;
                    }
                }, timeout.Token);
            await Assert.That(refused).IsTrue();
            await Assert.That(firstByte).IsEqualTo(0);

            await RunConnectionAsync(tls,
                (stream, token) => Fdo11Stream.ServeOwnerReuseAsync(owner, stream, token),
                async (stream, token) =>
                {
                    await Fdo11Stream.RunDeviceReuseAsync(device, stream, token);
                    return device.Done2Authenticated;
                }, timeout.Token);
        }

        await Assert.That(device.Done2Authenticated).IsTrue();
    }

    private static (Func<Fdo11DeviceReuseSession> CreateDevice, ReadOnlyMemory<byte> Voucher, Fdo11VoucherHeader Header)
        CreateBypassFixture(AuthenticationFixture keys, FdoHashValue? pin, FdoHashValue? authorityPin = null)
    {
        var secret = new FixtureHmac();
        List<FdoRendezvousInfoTests.Instruction> directive =
        [
            new(14, [0xF6]),
            new(2, Convert.FromHexString("447F000001")),
        ];
        if (pin is not null)
        {
            directive.Add(new FdoRendezvousInfoTests.Instruction(6, pin.Encode().ToArray()));
        }

        if (authorityPin is not null)
        {
            directive.Add(new FdoRendezvousInfoTests.Instruction(7, authorityPin.Encode().ToArray()));
        }

        FdoManufacturerInitializeProposal proposal = FdoManufacturerInitializeProposal.CreateFdo11(
            "pinned-bypass", keys.Voucher.Manufacturer, [keys.DeviceCertificate.RawData],
            FdoRendezvousInfoTests.Info(directive.ToArray()));
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(proposal.EncodedVoucherHeaderTag, new FdoCborCodec());
        var hmac = FdoHashValue.ComputeHmac(FdoHashAlgorithm.HmacSha256, secret.Bytes, header.Contents.Span);
        ReadOnlyMemory<byte> voucher = Fdo11VoucherCodec.EncodeNew(header.EncodedTag, hmac,
            proposal.EncodedDeviceCertificateChain);
        var credential = new FdoDeviceInitializeCredential(
            Guid.NewGuid(), 101, header.DeviceInfo, header.DeviceGuid, header.RendezvousInfo, header.EncodedTag,
            FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, header.ManufacturerKey.Span),
            FdoDeviceHmacAlgorithm.HmacSha256, secret);
        var metadata = new FdoDeviceMetadata("linux", "x64", "1", "fixture", ":", "elf");
        return (CreateDevice, voucher, header);

        Fdo11DeviceReuseSession CreateDevice() =>
            Fdo11DeviceReuseSession.CreateWithRendezvousBypass(credential, 0, keys.DeviceSigningKey, metadata);
    }

    [Test]
    [Arguments(false, "spki")]
    [Arguments(true, "spki")]
    [Arguments(false, "x5chain")]
    [Arguments(true, "x5chain")]
    [Arguments(false, "cose")]
    [Arguments(true, "cose")]
    public async Task HostAuthorizedBypassCompletesOnlyWithAnInstalledBypassDirective(
        bool zeroEntries, string ownerEncoding)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        byte[] routes = Convert.FromHexString("828182054A696C6F63616C686F737482810E82054A696C6F63616C686F7374");
        FdoManufacturerInitializeProposal proposal;
        if (ownerEncoding == "x5chain")
        {
            var request = new CertificateRequest("CN=FDO bypass Owner", keys.Voucher.Manufacturer,
                HashAlgorithmName.SHA256);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            using X509Certificate2 certificate = request.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(1));
            proposal = FdoManufacturerInitializeProposal.CreateFdo11WithOwnerCertificateChain(
                "bypass-fixture", [certificate.RawData], [keys.DeviceCertificate.RawData], routes);
        }
        else if (ownerEncoding == "cose")
        {
            proposal = FdoManufacturerInitializeProposal.CreateFdo11WithCoseKey(
                "bypass-fixture", keys.Voucher.Manufacturer, [keys.DeviceCertificate.RawData], routes);
        }
        else
        {
            proposal = FdoManufacturerInitializeProposal.CreateFdo11(
                "bypass-fixture", keys.Voucher.Manufacturer, [keys.DeviceCertificate.RawData], routes);
        }
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(proposal.EncodedVoucherHeaderTag, new FdoCborCodec());
        var secret = new FixtureHmac();
        var hmac = FdoHashValue.ComputeHmac(FdoHashAlgorithm.HmacSha256, secret.Bytes, header.Contents.Span);
        ReadOnlyMemory<byte> original = Fdo11VoucherCodec.EncodeNew(
            header.EncodedTag, hmac, proposal.EncodedDeviceCertificateChain);
        FdoTransferredOwnershipVoucher voucher;
        if (ownerEncoding == "x5chain")
        {
            var request = new CertificateRequest("CN=FDO bypass next Owner", keys.Voucher.FinalOwner,
                HashAlgorithmName.SHA256);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            using X509Certificate2 certificate = request.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(1));
            voucher = FdoOwnershipVoucherTransfer.ExtendFdo11WithCertificateChain(
                original, keys.Voucher.Manufacturer, [certificate.RawData]);
        }
        else
        {
            voucher = ownerEncoding == "cose"
                ? FdoOwnershipVoucherTransfer.ExtendFdo11WithCoseKey(
                    original, keys.Voucher.Manufacturer, keys.Voucher.FinalOwner)
                : FdoOwnershipVoucherTransfer.ExtendFdo11(
                    original, keys.Voucher.Manufacturer, keys.Voucher.FinalOwner);
        }
        var credential = new FdoDeviceInitializeCredential(
            Guid.NewGuid(), 101, header.DeviceInfo, header.DeviceGuid, header.RendezvousInfo, header.EncodedTag,
            FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, header.ManufacturerKey.Span),
            FdoDeviceHmacAlgorithm.HmacSha256, secret);
        var metadata = new FdoDeviceMetadata("linux", "x64", "1", "fixture", ":", "elf");
        await Assert.That(Rejects<ArgumentException>(() => Fdo11DeviceReuseSession.CreateWithRendezvousBypass(
            credential, 0, keys.DeviceSigningKey, metadata))).IsTrue();

        var device = Fdo11DeviceReuseSession.CreateWithRendezvousBypass(
            credential, 1, keys.DeviceSigningKey, metadata);
        using var owner = zeroEntries
            ? Fdo11OwnerReuseSession.CreateForInitialOwner(original, keys.Voucher.Manufacturer,
                header.ManufacturerKey, keys.RootCertificate.RawData, X509RevocationMode.NoCheck, 1)
            : new Fdo11OwnerReuseSession(voucher.EncodedVoucher, keys.Voucher.FinalOwner,
                header.ManufacturerKey, keys.RootCertificate.RawData, X509RevocationMode.NoCheck);
        var transport = new ReuseTransport((version, type, body, _) =>
            ValueTask.FromResult(owner.Process(version, type, body)), false);

        await device.RunAsync(transport);

        await Assert.That(transport.SentDone2).IsTrue();
        await Assert.That(transport.VoucherEntryRequests).IsEqualTo(zeroEntries ? 0 : 1);
        if (!zeroEntries && ownerEncoding == "cose")
        {
            _ = await RegisterAndDiscoverCoseOwnerAsync(
                keys, voucher, credential, header.ManufacturerKey, keys.Voucher.FinalOwner);
        }

        if (zeroEntries)
        {
            await Assert.That(Rejects(() => Fdo11To0Codec.EncodeOwnerSignData(original, 120, new byte[16], 1)))
                .IsTrue();
            await Assert.That(RejectsCrypto(() => Fdo11OwnerReuseSession.CreateForInitialOwner(
                original, keys.Voucher.FinalOwner, header.ManufacturerKey, keys.RootCertificate.RawData,
                X509RevocationMode.NoCheck, 1))).IsTrue();
            await CheckInitialOwnerReplacementAsync(credential, keys, original, header, metadata);
            await CheckOwnerErrorProtectionAsync(credential, keys, original, header, metadata);
            await CheckProtectedReuseRejectionAsync(credential, keys, original, header, metadata);
        }
    }

    private static async Task<FdoDeviceRendezvousResult> RegisterAndDiscoverCoseOwnerAsync(
        AuthenticationFixture keys, FdoTransferredOwnershipVoucher voucher, FdoDeviceInitializeCredential credential,
        ReadOnlyMemory<byte> manufacturerKey, ECDsa ownerKey)
    {
        var codec = new FdoPublicKeyCodec();
        var fixture = new RendezvousFixture(keys) { TrustedManufacturerKey = manufacturerKey };
        using var registrar = fixture.CreateServer(FdoRendezvousProtocol.OwnerRegistration, version: 101);
        var registration = new FdoOwnerRendezvousSession(new FdoOwnerRendezvousOptions
        {
            ProtocolVersion = 101,
            UseProvisionalPairedProfile = false,
            EncodedVoucherHeaderTag = voucher.EncodedVoucherHeaderTag,
            EncodedVoucherHeaderHmac = voucher.EncodedVoucherHeaderHmac,
            EncodedVoucherEntries = voucher.EncodedVoucherEntries,
            EncodedDeviceCertificateChain = voucher.EncodedDeviceCertificateChain,
            TrustedManufacturerKey = manufacturerKey,
            DeviceTrustAnchor = keys.RootCertificate.RawData,
            DeviceRevocationMode = X509RevocationMode.NoCheck,
            OwnerSigningKey = ownerKey,
            OwnerAddress = fixture.Address,
            WaitSeconds = 120,
        });
        await registration.RunAsync(fixture.CreateTransport(registrar));
        using var resolver = fixture.CreateServer(FdoRendezvousProtocol.DeviceLookup, version: 101);
        var lookup = new FdoDeviceRendezvousSession(new FdoDeviceRendezvousOptions
        {
            ProtocolVersion = 101,
            DeviceGuid = credential.DeviceGuid,
            AttestationKey = keys.DeviceSigningKey,
            UseProvisionalPairedProfile = false,
        });
        FdoDeviceRendezvousResult result = await lookup.RunAsync(fixture.CreateTransport(resolver));
        FdoRendezvousRegistration stored = fixture.Store.LastWritten!;
        await Assert.That(stored.EncodedManufacturerKey.Span.SequenceEqual(manufacturerKey.Span)).IsTrue();
        await Assert.That(stored.EncodedOwnerKey.Span.SequenceEqual(
            codec.EncodeFdo11CoseKey(ownerKey).Span)).IsTrue();
        await Assert.That(result.SignedRedirect.Span.SequenceEqual(stored.SignedRedirect.Span)).IsTrue();
        return result;
    }

    private static async Task CheckOwnerErrorProtectionAsync(
        FdoDeviceInitializeCredential credential, AuthenticationFixture keys, ReadOnlyMemory<byte> original,
        Fdo11VoucherHeader header, FdoDeviceMetadata metadata)
    {
        var device = Fdo11DeviceReuseSession.CreateWithRendezvousBypass(
            credential, 1, keys.DeviceSigningKey, metadata);
        FdoTransportFailure? failure = null;
        try
        {
            await device.RunAsync(new ReuseTransport(
                (version, type, _, _) => ValueTask.FromResult(PlainError(version, type)), false));
        }
        catch (FdoTransportException exception)
        {
            failure = exception.Failure;
        }

        await Assert.That(failure).IsEqualTo((FdoTransportFailure?)FdoTransportFailure.PeerError);

        using var owner = Fdo11OwnerReuseSession.CreateForInitialOwner(original, keys.Voucher.Manufacturer,
            header.ManufacturerKey, keys.RootCertificate.RawData, X509RevocationMode.NoCheck, 1);
        var host = new ReplacementFixture();
        var secondDevice = Fdo11DeviceReplacementSession.CreateWithRendezvousBypass(
            credential, 1, keys.DeviceSigningKey, metadata, host);
        var unprotected = new ReuseTransport((version, type, body, _) => ValueTask.FromResult(
            type == FdoTo2MessageType.ProveDevice11 ? PlainError(version, type) : owner.Process(version, type, body)),
            false);
        bool rejected = false;
        try
        {
            await secondDevice.RunAsync(unprotected);
        }
        catch (CborContentException)
        {
            rejected = true;
        }

        await Assert.That(rejected).IsTrue();
        await Assert.That(unprotected.DeviceServiceInfoRequests).IsEqualTo(0);
        await Assert.That(secondDevice.StagedReplacement).IsNull();
        await Assert.That(secondDevice.ActivationStarted).IsFalse();

        ReadOnlyMemory<byte> deviceError = new FdoErrorMessageCodec().Encode(
            100, (byte)FdoTo2MessageType.ProveOVHdr11, correlationId: 7);
        FdoOwnerResponse acknowledgment = owner.Process(101, FdoTo2MessageType.Error, deviceError);
        await Assert.That(acknowledgment.MessageType).IsEqualTo(FdoTo2MessageType.Error);
        await Assert.That(acknowledgment.EncodedBody.IsEmpty).IsTrue();
        await Assert.That(Rejects<InvalidOperationException>(() =>
            owner.Process(101, FdoTo2MessageType.Error, deviceError))).IsTrue();

        using var lateOwner = Fdo11OwnerReuseSession.CreateForInitialOwner(original, keys.Voucher.Manufacturer,
            header.ManufacturerKey, keys.RootCertificate.RawData, X509RevocationMode.NoCheck, 1);
        var lateDevice = Fdo11DeviceReuseSession.CreateWithRendezvousBypass(
            credential, 1, keys.DeviceSigningKey, metadata);
        var lateTransport = new ReuseTransport((version, type, body, _) => ValueTask.FromResult(
            type == FdoTo2MessageType.DeviceServiceInfoReady11
                ? new FdoOwnerResponse(version, FdoTo2MessageType.Error,
                    new FdoErrorMessageCodec().Encode(101, (byte)type, correlationId: 7))
                : lateOwner.Process(version, type, body)), false);
        rejected = false;
        try
        {
            await lateDevice.RunAsync(lateTransport);
        }
        catch (CborContentException)
        {
            rejected = true;
        }

        await Assert.That(rejected).IsTrue();
        await Assert.That(lateTransport.DeviceServiceInfoRequests).IsEqualTo(0);
    }

    private static async Task CheckProtectedReuseRejectionAsync(
        FdoDeviceInitializeCredential credential, AuthenticationFixture keys, ReadOnlyMemory<byte> original,
        Fdo11VoucherHeader header, FdoDeviceMetadata metadata)
    {
        using var owner = Fdo11OwnerReuseSession.CreateForInitialOwner(original, keys.Voucher.Manufacturer,
            header.ManufacturerKey, keys.RootCertificate.RawData, X509RevocationMode.NoCheck, 1);
        var host = new ReplacementFixture();
        var device = Fdo11DeviceReplacementSession.CreateWithRendezvousBypass(
            credential, 1, keys.DeviceSigningKey, metadata, host);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var listener = new LoopbackHttpServer();
        using FdoHttpServerSession binding = FdoHttpServerSession.ForFdo11OwnerReuse(owner);
        var serving = listener.ServeSessionAsync(binding, timeout.Token);

        bool rejected = false;
        try
        {
            await FdoHttp.RunFdo11DeviceReplacementAsync(device, listener.Address, timeout.Token);
        }
        catch (FdoCredentialReuseDeniedException)
        {
            rejected = true;
        }

        var requests = await serving;
        await Assert.That(rejected).IsTrue();
        await Assert.That(requests.Count).IsEqualTo(3);
        await Assert.That(requests[^1].Uri!.AbsolutePath).IsEqualTo("/fdo/101/msg/255");
        await Assert.That(requests[^1].Authorization == requests[1].Authorization &&
            !string.IsNullOrEmpty(requests[1].Authorization)).IsTrue();
        await Assert.That(new CborReader(requests[^1].Body).ReadTag()).IsEqualTo((CborTag)16);
        await Assert.That(device.StagedReplacement).IsNull();
        await Assert.That(device.ActivationStarted).IsFalse();
    }

    private static FdoOwnerResponse PlainError(ushort version, FdoTo2MessageType previous) =>
        new(version, FdoTo2MessageType.Error, new FdoErrorMessageCodec().Encode(100, (byte)previous, correlationId: 7));

    private static async Task CheckInitialOwnerReplacementAsync(
        FdoDeviceInitializeCredential credential, AuthenticationFixture keys, ReadOnlyMemory<byte> original,
        Fdo11VoucherHeader header, FdoDeviceMetadata metadata)
    {
        using ECDsa owner2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var host = new ReplacementFixture();
        using var owner = Fdo11OwnerReplacementSession.CreateForInitialOwner(
            original, keys.Voucher.Manufacturer, header.ManufacturerKey, keys.RootCertificate.RawData,
            X509RevocationMode.NoCheck, owner2, header.RendezvousInfo, host, 1);
        var device = Fdo11DeviceReplacementSession.CreateWithRendezvousBypass(
            credential, 1, keys.DeviceSigningKey, metadata, host);
        var transport = new ReuseTransport(owner.ProcessAsync, false);

        await device.RunAsync(transport);

        await Assert.That(transport.VoucherEntryRequests).IsEqualTo(0);
        await Assert.That(device.TryGetCompletedCredential(out _)).IsTrue();
        await Assert.That(owner.CommittedReplacement).IsNotNull();
    }

    [Test]
    [Arguments(21, FdoTransportFailure.PeerError)]
    [Arguments(20, FdoTransportFailure.InvalidRequest)]
    public async Task StreamRegistrationClosesWithoutAnsweringAnError(
        int previousMessage, FdoTransportFailure expectedFailure)
    {
        using var keys = new AuthenticationFixture();
        var fixture = new RendezvousFixture(keys);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var registrar = fixture.CreateServer(FdoRendezvousProtocol.OwnerRegistration, version: 101);
        FdoTransportFailure? failure = null;

        ushort? reply = await RunConnectionAsync(null,
            async (stream, token) =>
            {
                try
                {
                    await Fdo11Stream.ServeRendezvousAsync(registrar, stream, token);
                }
                catch (FdoTransportException exception)
                {
                    failure = exception.Failure;
                }
            },
            async (stream, token) =>
            {
                await Fdo11StreamFraming.WriteAsync(
                    stream, FdoMessageTypes.TO0Hello, null, Fdo11To0Codec.EncodeHello(), token);
                FdoCborCodec.StreamMessage? ack = await Fdo11StreamFraming.ReadAsync(stream, token);
                await Assert.That(ack?.MessageType).IsEqualTo((ushort?)FdoMessageTypes.TO0HelloAck);
                ReadOnlyMemory<byte> body = new FdoErrorMessageCodec().Encode(
                    100, (byte)previousMessage, correlationId: 7);
                await Fdo11StreamFraming.WriteAsync(stream, FdoMessageTypes.Error, null, body, token);
                return (await Fdo11StreamFraming.ReadAsync(stream, token))?.MessageType;
            }, timeout.Token);

        await Assert.That(failure).IsEqualTo((FdoTransportFailure?)expectedFailure);
        await Assert.That(reply).IsNull();
        await Assert.That(fixture.Store.Writes).IsEqualTo(0);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task Fdo11LookupReturnsResourceNotFoundForMissingOrExpiredRegistration(bool expired)
    {
        using var keys = new AuthenticationFixture();
        var fixture = new RendezvousFixture(keys);
        if (expired)
        {
            ReadOnlyMemory<byte> opaque = new byte[] { 0x80 };
            await fixture.Store.StoreAsync(new FdoRendezvousRegistration(
                Guid.NewGuid(), keys.Voucher.Guid, keys.Voucher.ManufacturerKey, opaque, opaque, opaque,
                fixture.Clock.Now), CancellationToken.None);
        }

        using var resolver = fixture.CreateServer(FdoRendezvousProtocol.DeviceLookup, version: 101);
        using var binding = FdoHttpServerSession.ForRendezvous(resolver);
        ReadOnlyMemory<byte> hello = Fdo11To1Codec.EncodeHello(
            keys.Voucher.Guid, new Fdo11SignatureInfo(-7, default));
        await using var body = new MemoryStream(hello.ToArray(), writable: false);
        FdoHttpServerResponse response = await binding.ProcessAsync(new FdoHttpServerRequest
        {
            Method = "POST",
            Target = "/fdo/101/msg/30",
            ContentTypeValues = ["application/cbor"],
            ContentLength = hello.Length,
            Body = body,
        });
        FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(response.EncodedBody);

        await Assert.That(response.MessageType).IsEqualTo((ushort)255);
        await Assert.That(response.StatusCode).IsEqualTo(500);
        await Assert.That(response.Authorization).IsNull();
        await Assert.That(response.IsTerminal).IsTrue();
        await Assert.That(error.ErrorCode).IsEqualTo((ushort)6);
        await Assert.That(error.PreviousMessageId).IsEqualTo((byte)30);
        await Assert.That(fixture.Store.Reads).IsEqualTo(1);
        await Assert.That(resolver.FinalResponseHandoffConfirmed).IsFalse();
    }

    [Test]
    [Arguments(false, FdoTransportFailure.PeerError)]
    [Arguments(true, FdoTransportFailure.InvalidResponse)]
    public async Task Fdo11HttpDeviceLookupChecksErrorCorrelation(
        bool wrongPrevious, FdoTransportFailure expectedFailure)
    {
        using var keys = new AuthenticationFixture();
        var fixture = new RendezvousFixture(keys);
        using var listener = new LoopbackHttpServer();
        using var binding = FdoHttpServerSession.ForRendezvous(
            fixture.CreateServer(FdoRendezvousProtocol.DeviceLookup, version: 101));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var serving = listener.ServeSessionAsync(binding, timeout.Token, transformResponse: response =>
            wrongPrevious
                ? new FdoErrorMessageCodec().Encode(6, (byte)FdoMessageTypes.TO1ProveToRV, correlationId: 7)
                : response.EncodedBody);
        var device = new FdoDeviceRendezvousSession(new FdoDeviceRendezvousOptions
        {
            ProtocolVersion = 101,
            DeviceGuid = keys.Voucher.Guid,
            AttestationKey = keys.DeviceSigningKey,
            UseProvisionalPairedProfile = false,
        });
        FdoTransportFailure? failure = null;
        try
        {
            await FdoHttp.RunDeviceRendezvousAsync(device, listener.Address, 8192, timeout.Token);
        }
        catch (FdoTransportException exception)
        {
            failure = exception.Failure;
        }

        await Assert.That(failure).IsEqualTo((FdoTransportFailure?)expectedFailure);
        await Assert.That((await serving).Count).IsEqualTo(1);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task Fdo11DeviceReportsMalformedRendezvousResponseWithTheNegotiatedToken(bool final)
    {
        using var keys = new AuthenticationFixture();
        const string token = "Bearer fixture";
        byte[] ack = final
            ? Fdo11To1Codec.EncodeHelloAck(new byte[16], new Fdo11SignatureInfo(-7, default)).ToArray()
            : [0x80];
        var handler = new ScriptedHandler().Respond(_ => Reply(31, ack));
        if (final)
        {
            handler.Respond(_ => Reply(33, [0x80]));
        }

        handler.Respond(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([]) });
        using var client = new FdoHttpClient(handler);
        var session = new FdoHttpClientSession(
            client, new Uri("http://127.0.0.1:8080/"), FdoProtocolKind.TransferOwnership1, FdoProtocolVersion.V11);
        var device = new FdoDeviceRendezvousSession(new FdoDeviceRendezvousOptions
        {
            ProtocolVersion = 101,
            DeviceGuid = keys.Voucher.Guid,
            AttestationKey = keys.DeviceSigningKey,
            UseProvisionalPairedProfile = false,
        });
        bool rejected = false;
        try
        {
            await device.RunAsync(session.CreateRendezvousTransport());
        }
        catch (CborContentException)
        {
            rejected = true;
        }

        await Assert.That(rejected).IsTrue();
        await Assert.That(handler.Requests.Count).IsEqualTo(final ? 3 : 2);
        RecordedRequest report = handler.Requests[^1];
        await Assert.That(report.Uri!.AbsolutePath).IsEqualTo("/fdo/101/msg/255");
        await Assert.That(report.Authorization).IsEqualTo(token);
        FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(report.Body);
        await Assert.That(error.ErrorCode).IsEqualTo((ushort)100);
        await Assert.That(error.PreviousMessageId).IsEqualTo(final ? (byte)33 : (byte)31);
        await Assert.That(session.IsTerminated).IsTrue();

        static HttpResponseMessage Reply(ushort type, byte[] body)
        {
            HttpResponseMessage response = ScriptedHandler.Message(type, body, token);
            response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/cbor");
            return response;
        }
    }

    [Test]
    public async Task DeviceStreamLookupReportsThePeerErrorWithoutSendingAnotherMessage()
    {
        using var keys = new AuthenticationFixture();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var device = new FdoDeviceRendezvousSession(new FdoDeviceRendezvousOptions
        {
            ProtocolVersion = 101,
            DeviceGuid = keys.Voucher.Guid,
            AttestationKey = keys.DeviceSigningKey,
            UseProvisionalPairedProfile = false,
        });
        ushort? reply = null;

        FdoTransportFailure? failure = await RunConnectionAsync(null,
            async (stream, token) =>
            {
                FdoCborCodec.StreamMessage? hello = await Fdo11StreamFraming.ReadAsync(stream, token);
                await Assert.That(hello?.MessageType).IsEqualTo((ushort?)FdoMessageTypes.TO1HelloRV);
                ReadOnlyMemory<byte> body = new FdoErrorMessageCodec().Encode(
                    6, (byte)FdoMessageTypes.TO1HelloRV, correlationId: 7);
                await Fdo11StreamFraming.WriteAsync(stream, FdoMessageTypes.Error, null, body, token);
                reply = (await Fdo11StreamFraming.ReadAsync(stream, token))?.MessageType;
            },
            async (stream, token) =>
            {
                try
                {
                    await Fdo11Stream.RunDeviceRendezvousAsync(device, stream, token);
                    return (FdoTransportFailure?)null;
                }
                catch (FdoTransportException exception)
                {
                    return exception.Failure;
                }
            }, timeout.Token);

        await Assert.That(failure).IsEqualTo((FdoTransportFailure?)FdoTransportFailure.PeerError);
        await Assert.That(reply).IsNull();
    }

    [Test]
    public async Task HttpErrorAcknowledgmentEndsTheVersion101RegistrationWithoutWriting()
    {
        using var keys = new AuthenticationFixture();
        var fixture = new RendezvousFixture(keys);
        using var listener = new LoopbackHttpServer();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var binding = FdoHttpServerSession.ForRendezvous(
            fixture.CreateServer(FdoRendezvousProtocol.OwnerRegistration, version: 101));
        var serving = listener.ServeSessionAsync(binding, timeout.Token);
        using FdoHttpClient client = FdoHttpClient.CreatePaired();
        var session = new FdoHttpClientSession(
            client, listener.Address, FdoProtocolKind.TransferOwnership0, FdoProtocolVersion.V11);

        FdoHttpResponse hello = await session.SendAsync(
            FdoMessageTypes.TO0Hello, Fdo11To0Codec.EncodeHello(), timeout.Token);
        ReadOnlyMemory<byte> error = new FdoErrorMessageCodec().Encode(
            100, (byte)FdoMessageTypes.TO0HelloAck, correlationId: 7);
        await session.SendErrorAsync(error, timeout.Token);
        var requests = await serving;

        await Assert.That(hello.MessageType).IsEqualTo(FdoMessageTypes.TO0HelloAck);
        await Assert.That(requests.Count).IsEqualTo(2);
        await Assert.That(requests[1].Uri!.AbsolutePath).IsEqualTo("/fdo/101/msg/255");
        await Assert.That(!string.IsNullOrEmpty(requests[1].Authorization)).IsTrue();
        await Assert.That(session.IsTerminated).IsTrue();
        await Assert.That(fixture.Store.Writes).IsEqualTo(0);
    }

    [Test]
    [Arguments(true, false, 5)]
    [Arguments(false, false, 4)]
    [Arguments(false, true, 101)]
    public async Task OwnerSignClassifiesInvalidGuidAndOnlyAuthenticatedBoundIpFields(
        bool invalidGuid, bool wrongBinding, int expectedCode)
    {
        using var keys = new AuthenticationFixture();
        var fixture = new RendezvousFixture(keys);
        FdoManufacturerInitializeProposal proposal = FdoManufacturerInitializeProposal.CreateFdo11(
            "to0-error", keys.Voucher.Manufacturer, [keys.DeviceCertificate.RawData],
            Convert.FromHexString("818182054A696C6F63616C686F7374"));
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(proposal.EncodedVoucherHeaderTag, new FdoCborCodec());
        var hmac = FdoHashValue.ComputeHmac(FdoHashAlgorithm.HmacSha256, keys.Voucher.Secret, header.Contents.Span);
        ReadOnlyMemory<byte> original = Fdo11VoucherCodec.EncodeNew(
            header.EncodedTag, hmac, proposal.EncodedDeviceCertificateChain);
        FdoTransferredOwnershipVoucher voucher =
            FdoOwnershipVoucherTransfer.ExtendFdo11(original, keys.Voucher.Manufacturer, keys.Voucher.FinalOwner);
        using var server = fixture.CreateServer(FdoRendezvousProtocol.OwnerRegistration, version: 101);
        FdoRendezvousResponse hello = await server.ProcessAsync(
            101, FdoRendezvousMessageType.OwnerHello, Fdo11To0Codec.EncodeHello());
        server.ConfirmResponseSent();
        ReadOnlyMemory<byte> nonce = Fdo11To0Codec.ReadHelloAck(hello.EncodedBody);
        ReadOnlyMemory<byte> encodedVoucher = invalidGuid
            ? ShortenVoucherGuid(voucher.EncodedVoucher, header.Contents) : voucher.EncodedVoucher;
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(3);
        writer.WriteEncodedValue(encodedVoucher.Span);
        writer.WriteUInt32(120);
        writer.WriteByteString(nonce.Span);
        writer.WriteEndArray();
        byte[] data = writer.Encode();
        byte[] addresses = Convert.FromHexString("81844101F6185001");
        ReadOnlyMemory<byte> redirect = new FdoCoseSign1Codec().Sign(
            FdoSignatureOperation.TO0OwnerSign, FdoCoseSignatureAlgorithm.ES256, keys.Voucher.FinalOwner,
            EncodeRedirectPayload(addresses, wrongBinding ? new byte[] { 0x80 } : data), FdoProtocolVersion.V11);
        writer.Reset();
        writer.WriteStartArray(2);
        writer.WriteByteString(data);
        writer.WriteEncodedValue(redirect.Span);
        writer.WriteEndArray();

        FdoRendezvousResponse reply = await server.ProcessAsync(
            101, FdoRendezvousMessageType.OwnerSign, writer.Encode());

        await Assert.That(reply.MessageType).IsEqualTo(FdoRendezvousMessageType.Error);
        FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(reply.EncodedBody);
        await Assert.That(error.ErrorCode).IsEqualTo((ushort)expectedCode);
        await Assert.That(error.PreviousMessageId).IsEqualTo((byte)FdoRendezvousMessageType.OwnerSign);
        await Assert.That(fixture.Store.Writes).IsEqualTo(0);
    }

    private static byte[] ShortenVoucherGuid(ReadOnlyMemory<byte> voucher, ReadOnlyMemory<byte> header)
    {
        var fields = new CborReader(header, CborConformanceMode.Canonical);
        _ = fields.ReadStartArray();
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(6);
        writer.WriteEncodedValue(fields.ReadEncodedValue().Span);
        writer.WriteByteString(fields.ReadDefiniteLengthByteString().Span[..15]);
        for (int i = 0; i < 4; i++)
        {
            writer.WriteEncodedValue(fields.ReadEncodedValue().Span);
        }

        writer.WriteEndArray();
        byte[] shortenedHeader = writer.Encode();
        writer.Reset();
        var envelope = new CborReader(voucher, CborConformanceMode.Canonical);
        _ = envelope.ReadStartArray();
        writer.WriteStartArray(5);
        writer.WriteEncodedValue(envelope.ReadEncodedValue().Span);
        envelope.SkipValue();
        writer.WriteByteString(shortenedHeader);
        for (int i = 0; i < 3; i++)
        {
            writer.WriteEncodedValue(envelope.ReadEncodedValue().Span);
        }

        writer.WriteEndArray();
        return writer.Encode();
    }

    [Test]
    [Arguments(2048, true, false, false)]
    [Arguments(2048, false, false, false)]
    [Arguments(3072, false, false, false)]
    [Arguments(2048, true, true, false)]
    [Arguments(3072, false, true, false)]
    [Arguments(2048, false, false, true)]
    [Arguments(3072, false, false, true)]
    [Arguments(2048, false, true, true)]
    [Arguments(3072, false, true, true)]
    public async Task RsaVoucherOwnerRegistersAndOnboardsAnEcdsaDevice(
        int keyBits, bool restricted, bool cose, bool pss)
    {
        using var keys = new AuthenticationFixture();
        using RSA manufacturerKey = RSA.Create(keyBits);
        using RSA ownerKey = RSA.Create(keyBits);
        byte[] routes = Convert.FromHexString("818182054A696C6F63616C686F7374");
        FdoManufacturerInitializeProposal proposal = (pss, cose) switch
        {
            (true, true) => FdoManufacturerInitializeProposal.CreateFdo11WithCoseRsaPssKey(
                "rsa-owner", manufacturerKey, [keys.DeviceCertificate.RawData], routes),
            (true, false) => FdoManufacturerInitializeProposal.CreateFdo11RsaPss(
                "rsa-owner", manufacturerKey, [keys.DeviceCertificate.RawData], routes),
            (_, true) => FdoManufacturerInitializeProposal.CreateFdo11WithCoseRsaKey(
                "rsa-owner", manufacturerKey, [keys.DeviceCertificate.RawData], routes, restricted),
            _ => FdoManufacturerInitializeProposal.CreateFdo11Rsa(
                "rsa-owner", manufacturerKey, [keys.DeviceCertificate.RawData], routes, restricted),
        };
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(proposal.EncodedVoucherHeaderTag, new FdoCborCodec());
        var secret = new FixtureHmac();
        var hmac = FdoHashValue.ComputeHmac(FdoHashAlgorithm.HmacSha256, secret.Bytes, header.Contents.Span);
        ReadOnlyMemory<byte> original = Fdo11VoucherCodec.EncodeNew(
            header.EncodedTag, hmac, proposal.EncodedDeviceCertificateChain);
        FdoTransferredOwnershipVoucher voucher = (pss, cose) switch
        {
            (true, true) => FdoOwnershipVoucherTransfer.ExtendFdo11WithCoseRsaPssKey(
                original, manufacturerKey, ownerKey),
            (_, true) => FdoOwnershipVoucherTransfer.ExtendFdo11WithCoseRsaKey(
                original, manufacturerKey, ownerKey, restricted),
            _ => FdoOwnershipVoucherTransfer.ExtendFdo11Rsa(original, manufacturerKey, ownerKey),
        };
        var fixture = new RendezvousFixture(keys) { TrustedManufacturerKey = header.ManufacturerKey };
        var owner = new FdoOwnerRendezvousSession(new FdoOwnerRendezvousOptions
        {
            ProtocolVersion = 101,
            UseProvisionalPairedProfile = false,
            EncodedVoucherHeaderTag = voucher.EncodedVoucherHeaderTag,
            EncodedVoucherHeaderHmac = voucher.EncodedVoucherHeaderHmac,
            EncodedVoucherEntries = voucher.EncodedVoucherEntries,
            EncodedDeviceCertificateChain = voucher.EncodedDeviceCertificateChain,
            TrustedManufacturerKey = header.ManufacturerKey,
            DeviceTrustAnchor = keys.RootCertificate.RawData,
            DeviceRevocationMode = X509RevocationMode.NoCheck,
            OwnerSigningKey = ownerKey,
            OwnerAddress = fixture.Address,
            WaitSeconds = 120,
        });
        using var server = fixture.CreateServer(FdoRendezvousProtocol.OwnerRegistration, version: 101);

        uint accepted = await owner.RunAsync(fixture.CreateTransport(server));

        await Assert.That(accepted).IsEqualTo(120u);
        await Assert.That(fixture.Store.Writes).IsEqualTo(1);
        FdoRendezvousRegistration registered = fixture.Store.LastWritten!;
        var codec = new FdoPublicKeyCodec();
        ReadOnlyMemory<byte> expected = (pss, cose) switch
        {
            (true, true) => codec.EncodeFdo11RsaPssCoseKey(ownerKey),
            (true, false) => codec.EncodeFdo11RsaPss(ownerKey),
            (_, true) => codec.EncodeFdo11CoseKey(ownerKey, restricted),
            _ => codec.EncodeRsa(ownerKey, restricted),
        };
        await Assert.That(registered.EncodedOwnerKey.Span.SequenceEqual(expected.Span)).IsTrue();
        if (FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm) && (!pss || OperatingSystem.IsLinux()))
        {
            await CheckRsaTo2Async(keys, ownerKey, header, voucher, registered, secret, restricted, pss);
        }
    }

    private static async Task CheckRsaTo2Async(
        AuthenticationFixture keys, RSA ownerKey, Fdo11VoucherHeader header, FdoTransferredOwnershipVoucher voucher,
        FdoRendezvousRegistration registered, FixtureHmac secret, bool restricted, bool pss)
    {
        var credential = new FdoDeviceInitializeCredential(
            Guid.NewGuid(), 101, header.DeviceInfo, header.DeviceGuid, header.RendezvousInfo, header.EncodedTag,
            FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, header.ManufacturerKey.Span),
            FdoDeviceHmacAlgorithm.HmacSha256, secret);
        FdoDeviceRendezvousResult redirect =
            FdoDeviceRendezvousResult.FromFdo11Blob(header.DeviceGuid, registered.SignedRedirect);
        var metadata = new FdoDeviceMetadata("linux", "x64", "1", "fixture", ":", "elf");
        FdoKeyExchangeSuite expected = (pss, ownerKey.KeySize) switch
        {
            (true, 2048) => FdoKeyExchangeSuite.DhkexId14,
            (true, _) => FdoKeyExchangeSuite.DhkexId15,
            (_, 2048) => FdoKeyExchangeSuite.Asymkex2048,
            _ => FdoKeyExchangeSuite.Asymkex3072,
        };
        using var owner = new Fdo11OwnerReuseSession(voucher.EncodedVoucher, ownerKey, header.ManufacturerKey,
            keys.RootCertificate.RawData, X509RevocationMode.NoCheck);
        var transport = new ReuseTransport((version, type, body, _) =>
            ValueTask.FromResult(owner.Process(version, type, body)), false);
        var device = new Fdo11DeviceReuseSession(credential, redirect, keys.DeviceSigningKey, metadata);
        await device.RunAsync(transport);
        await Assert.That(transport.OfferedExchange).IsEqualTo((FdoKeyExchangeSuite?)expected);
        await Assert.That(transport.SentDone2).IsTrue();

        if (!pss && OperatingSystem.IsLinux())
        {
            await CheckDhReuseAsync(keys, ownerKey, header, voucher, registered, credential, metadata);
        }

        using RSA owner2 = RSA.Create(ownerKey.KeySize);
        var host = new ReplacementFixture();
        using var replacementOwner = new Fdo11OwnerReplacementSession(voucher.EncodedVoucher, ownerKey,
            header.ManufacturerKey, keys.RootCertificate.RawData, X509RevocationMode.NoCheck,
            owner2, header.RendezvousInfo, host, restricted);
        FdoDeviceRendezvousResult nextRedirect =
            FdoDeviceRendezvousResult.FromFdo11Blob(header.DeviceGuid, registered.SignedRedirect);
        var replacement = new Fdo11DeviceReplacementSession(
            credential, nextRedirect, keys.DeviceSigningKey, metadata, host);
        await replacement.RunAsync(new ReuseTransport(replacementOwner.ProcessAsync, false));
        await Assert.That(replacement.TryGetCompletedCredential(out _)).IsTrue();
        Fdo11VoucherCodec.Voucher committed =
            Fdo11VoucherCodec.Decode(replacementOwner.CommittedReplacement!.EncodedVoucher, 0, 0);
        var codec = new FdoPublicKeyCodec();
        ReadOnlyMemory<byte> expectedOwner2 = pss
            ? codec.EncodeFdo11RsaPss(owner2) : codec.EncodeRsa(owner2, restricted);
        await Assert.That(committed.Header.ManufacturerKey.Span.SequenceEqual(expectedOwner2.Span)).IsTrue();
    }

    private static async Task CheckDhReuseAsync(
        AuthenticationFixture keys, RSA ownerKey, Fdo11VoucherHeader header, FdoTransferredOwnershipVoucher voucher,
        FdoRendezvousRegistration registered, FdoDeviceInitializeCredential credential, FdoDeviceMetadata metadata)
    {
        FdoKeyExchangeSuite expected = ownerKey.KeySize == 2048
            ? FdoKeyExchangeSuite.DhkexId14 : FdoKeyExchangeSuite.DhkexId15;
        using var owner = new Fdo11OwnerReuseSession(voucher.EncodedVoucher, ownerKey, header.ManufacturerKey,
            keys.RootCertificate.RawData, X509RevocationMode.NoCheck);
        FdoDeviceRendezvousResult redirect =
            FdoDeviceRendezvousResult.FromFdo11Blob(header.DeviceGuid, registered.SignedRedirect);
        var device = new Fdo11DeviceReuseSession(credential, redirect, keys.DeviceSigningKey, metadata,
            Fdo11CipherSuite.A128Gcm, useFiniteFieldDh: true);
        var transport = new ReuseTransport((version, type, body, _) =>
            ValueTask.FromResult(owner.Process(version, type, body)), false);

        await device.RunAsync(transport);

        await Assert.That(transport.OfferedExchange).IsEqualTo((FdoKeyExchangeSuite?)expected);
        await Assert.That(transport.SentDone2).IsTrue();
    }

    [Test]
    public Task CompletesProvisioningAndReplacementOverTcp() =>
        CheckLiveConnectionsAsync(useTls: false);

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public Task CompletesProvisioningAndReplacementOverAuthenticatedTls() =>
        CheckLiveConnectionsAsync(useTls: true);

    [Test]
    public Task ClosesVersion101HttpOwnerBindingAfterDone2() =>
        CheckLiveConnectionsAsync(useTls: false, useHttpTo2: true);

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public Task HttpsOwnerRequiresTheConfiguredPrivateCa() =>
        CheckLiveConnectionsAsync(useTls: true, useHttpTo2: true);

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public Task HttpsRendezvousRequiresBothNormalTrustAndTheConfiguredLeafPin() =>
        CheckLiveConnectionsAsync(useTls: true, usePinnedLookup: true);

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public Task HttpsRegistrationUsesOnlyTheApprovedBoundAddressAndKeepsTheDnsAuthority() =>
        CheckLiveConnectionsAsync(useTls: true, useBoundOwner: true);

#if FDO_NATIVE_TRANSPORT_PROBE
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ReplacementRequiresDone2OverStandardNativeTls(bool dropDone2)
    {
        const string host = "standard-fdo-owner.invalid";
        const int limit = 8192;
        using var listener = new LoopbackHttpServer();
        var address = new UriBuilder(Uri.UriSchemeHttps, host, listener.Address.Port).Uri;
        using X509Certificate2 root = StandardNativeHttpProbe.CreateRoot();
        using X509Certificate2 certificate = StandardNativeHttpProbe.CreateServerCertificate(root, host);
        var signedAddress = new FdoRendezvousAddress(IPAddress.Loopback.GetAddressBytes(), host,
            checked((ushort)address.Port), FdoRendezvousTransportProtocol.Https);
        await CheckLiveConnectionsAsync(useTls: false,
            replacementProbe: new ReplacementWireProbe(signedAddress, RunReplacementAsync, ExpectDone2: !dropDone2));

        async Task RunReplacementAsync(
            Fdo11OwnerReplacementSession owner, Fdo11DeviceReplacementSession device, CancellationToken token)
        {
            using var binding = FdoHttpServerSession.ForFdo11OwnerReplacement(owner, limit);
            var authorities = new List<string?>();
            Task<IReadOnlyList<RecordedRequest>> serving = listener.ServeSessionAsync(
                binding, token, dropResponseFor: dropDone2 ? (ushort)FdoTo2MessageType.Done11 : null,
                transformResponse: response =>
                {
                    if (response.MessageType == (ushort)FdoTo2MessageType.Done2 &&
                        (binding.IsComplete || owner.CommittedReplacement is null))
                    {
                        throw new InvalidOperationException("Done2 must follow commit and precede HTTP handoff.");
                    }

                    return response.EncodedBody;
                }, serverCertificate: certificate, onHost: authorities.Add, offerHttp11Alpn: true);
            using var http = new FdoHttpClient(new StandardNativeHttpProbe.Handler(address, root.RawData, limit));
            var transport = new FdoHttpClientSession(
                http, address, FdoProtocolKind.TransferOwnership2, FdoProtocolVersion.V11, limit);
            FdoTransportException? failure = null;
            try
            {
                await Task.WhenAll(serving, device.RunAsync(transport.CreateDeviceTransport(), token).AsTask());
            }
            catch (FdoTransportException exception) when (dropDone2)
            {
                failure = exception;
            }

            IReadOnlyList<RecordedRequest> requests = await serving;
            FdoTransportFailure? expectedFailure = dropDone2 ? FdoTransportFailure.Network : null;
            await Assert.That(failure?.Failure).IsEqualTo(expectedFailure);
            await Assert.That(binding.IsComplete).IsEqualTo(!dropDone2);
            await Assert.That(device.Done2Authenticated).IsEqualTo(!dropDone2);
            if (dropDone2)
            {
                await Assert.That(transport.IsTerminated).IsTrue();
            }

            await Assert.That(requests[0].Uri!.AbsolutePath).IsEqualTo("/fdo/101/msg/60");
            await Assert.That(requests[0].Authorization).IsNull();
            await Assert.That(requests[^1].Uri!.AbsolutePath).IsEqualTo("/fdo/101/msg/70");
            await Assert.That(requests.Count(request => request.Uri!.AbsolutePath == "/fdo/101/msg/70")).IsEqualTo(1);
            await Assert.That(new CborReader(requests[^1].Body).ReadTag()).IsEqualTo((CborTag)16);
            string? authorization = requests[1].Authorization;
            await Assert.That(authorization?.StartsWith("Bearer ", StringComparison.Ordinal) == true).IsTrue();
            await Assert.That(requests.Skip(1).All(request => request.Authorization == authorization)).IsTrue();
            await Assert.That(authorities.Count).IsEqualTo(requests.Count);
            await Assert.That(authorities.All(authority => authority == address.Authority)).IsTrue();
            await Assert.That(listener.HasPendingConnection).IsFalse();
        }
    }
#endif

    private sealed record ReplacementWireProbe(FdoRendezvousAddress Address,
        Func<Fdo11OwnerReplacementSession, Fdo11DeviceReplacementSession, CancellationToken, Task> RunAsync,
        bool ExpectDone2);

    private static async Task CheckLiveConnectionsAsync(
        bool useTls, bool useHttpTo2 = false, bool usePinnedLookup = false, bool useBoundOwner = false,
        ReplacementWireProbe? replacementProbe = null)
    {
        using var keys = new AuthenticationFixture();
        var fixture = new RendezvousFixture(keys);
        if (replacementProbe is not null)
        {
            fixture.Address = replacementProbe.Address;
        }

        FdoManufacturerInitializeProposal proposal = FdoManufacturerInitializeProposal.CreateFdo11(
            "stream-fixture", keys.Voucher.Manufacturer, [keys.DeviceCertificate.RawData],
            Convert.FromHexString("818182054A696C6F63616C686F7374"));
        using StreamTlsFixture? tls = useTls ? new StreamTlsFixture() : null;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var host = new StreamManufacturingFixture(proposal);
        using var manufacturer = new FdoManufacturerInitializeSession(new FdoManufacturerInitializeOptions
        {
            ProtocolVersion = 101,
            Handler = host,
            UseVoucherHeaderHmac = true,
        });
        var initialize = new FdoDeviceInitializeSession(new FdoDeviceInitializeOptions
        {
            ProtocolVersion = 101,
            Handler = host,
            AttestationKey = keys.DeviceSigningKey,
            UseVoucherHeaderHmac = true,
        });
        FdoDeviceInitializeCredential credential = await RunConnectionAsync(tls,
            (stream, token) => Fdo11Stream.ServeManufacturerAsync(manufacturer, stream, token),
            (stream, token) => Fdo11Stream.RunDeviceInitializeAsync(initialize, stream, token), timeout.Token);
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(proposal.EncodedVoucherHeaderTag, new FdoCborCodec());
        FdoTransferredOwnershipVoucher voucher = FdoOwnershipVoucherTransfer.ExtendFdo11(
            host.Voucher!.EncodedVoucher, keys.Voucher.Manufacturer, keys.Voucher.FinalOwner);
        var tcp = new FdoRendezvousAddress(null, "owner.example.test", 8042, FdoRendezvousTransportProtocol.Tcp);
        var bareTls = new FdoRendezvousAddress(null, "owner.example.test", 8442, FdoRendezvousTransportProtocol.Tls);
        FdoOwnerRendezvousSession CreateOwner() => new(new FdoOwnerRendezvousOptions
        {
            ProtocolVersion = 101,
            UseProvisionalPairedProfile = false,
            EncodedVoucherHeaderTag = voucher.EncodedVoucherHeaderTag,
            EncodedVoucherHeaderHmac = voucher.EncodedVoucherHeaderHmac,
            EncodedVoucherEntries = voucher.EncodedVoucherEntries,
            EncodedDeviceCertificateChain = voucher.EncodedDeviceCertificateChain,
            TrustedManufacturerKey = header.ManufacturerKey,
            DeviceTrustAnchor = keys.RootCertificate.RawData,
            DeviceRevocationMode = X509RevocationMode.NoCheck,
            OwnerSigningKey = keys.Voucher.FinalOwner,
            OwnerAddress = fixture.Address,
            AdditionalOwnerAddresses = [tcp, bareTls],
            WaitSeconds = 120,
        });
        FdoDeviceRendezvousSession CreateDevice() => new(new FdoDeviceRendezvousOptions
        {
            ProtocolVersion = 101,
            DeviceGuid = credential.DeviceGuid,
            AttestationKey = keys.DeviceSigningKey,
            UseProvisionalPairedProfile = false,
        });
        using var registrar = fixture.CreateServer(FdoRendezvousProtocol.OwnerRegistration, version: 101);
        uint accepted = useBoundOwner
            ? await CheckBoundRegistrationAsync(tls!, registrar, CreateOwner, timeout.Token)
            : await RunConnectionAsync(tls,
                (stream, token) => Fdo11Stream.ServeRendezvousAsync(registrar, stream, token),
                (stream, token) => Fdo11Stream.RunOwnerRendezvousAsync(CreateOwner(), stream, token), timeout.Token);
        using var resolver = fixture.CreateServer(FdoRendezvousProtocol.DeviceLookup, version: 101);
        FdoDeviceRendezvousResult result = usePinnedLookup
            ? await CheckPinnedLookupAsync(tls!, resolver, CreateDevice, timeout.Token)
            : await RunConnectionAsync(tls,
                (stream, token) => Fdo11Stream.ServeRendezvousAsync(resolver, stream, token),
                (stream, token) => Fdo11Stream.RunDeviceRendezvousAsync(CreateDevice(), stream, token), timeout.Token);

        await Assert.That(initialize.InstalledCredential == credential).IsTrue();
        await Assert.That(manufacturer.DoneHandoffConfirmed).IsTrue();
        await Assert.That(accepted).IsEqualTo(120u);
        await Assert.That(fixture.Store.Writes).IsEqualTo(1);
        await Assert.That(registrar.FinalResponseHandoffConfirmed).IsTrue();
        await Assert.That(resolver.FinalResponseHandoffConfirmed).IsTrue();
        await Assert.That(result.SignedRedirect.Span.SequenceEqual(fixture.Store.LastWritten!.SignedRedirect.Span))
            .IsTrue();
        await Assert.That(result.CandidateAddresses.Count).IsEqualTo(3);
        await Assert.That(result.CandidateAddresses[0].Protocol).IsEqualTo(FdoRendezvousTransportProtocol.Https);
        await Assert.That(result.CandidateAddresses[1].Protocol).IsEqualTo(FdoRendezvousTransportProtocol.Tcp);
        await Assert.That(result.CandidateAddresses[1].Port).IsEqualTo(tcp.Port);
        await Assert.That(result.CandidateAddresses[2].Protocol).IsEqualTo(FdoRendezvousTransportProtocol.Tls);
        await Assert.That(result.CandidateAddresses[2].Port).IsEqualTo(bareTls.Port);
        if (FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            await CheckLiveReplacementAsync(
                tls, keys, voucher, header, credential, result, useHttpTo2, replacementProbe, timeout.Token);
        }
        else if (replacementProbe is not null)
        {
            throw new InvalidOperationException("The Standard transport replacement probe requires AES-128-GCM.");
        }
    }

    private static async Task<uint> CheckBoundRegistrationAsync(
        StreamTlsFixture tls, FdoRendezvousServerSession registrar, Func<FdoOwnerRendezvousSession> createOwner,
        CancellationToken cancellationToken)
    {
        using var listener = new LoopbackHttpServer();
        using var binding = FdoHttpServerSession.ForRendezvous(registrar);
        ulong port = (ulong)listener.Address.Port;
        byte[] encoded = FdoRendezvousInfoTests.Info(
            [FdoRendezvousInfoTests.Dns("localhost"), FdoRendezvousInfoTests.Unsigned(4, port)]);
        var addresses = new[] { IPAddress.Parse("127.0.0.3"), IPAddress.Parse("127.0.0.2"), IPAddress.Loopback };
        FdoRendezvousDirectiveSet routes = FdoRendezvousInfo.ParseFdo11Directives(
            encoded, FdoRendezvousProtocol.OwnerRegistration).BindDnsAddresses(_ => addresses);
        var plan = new FdoRendezvousAttemptPlan(routes,
            new FdoRendezvousAttemptPlanOptions { MaxAttempts = 3, Deadline = DateTimeOffset.MaxValue });
        var trust = new FdoHttpPrivateTrust(tls.RootCertificate.RawData);
        var approved = new List<IPAddress?>();

        FdoRendezvousStepResult<uint> declined = await StepAsync(allow: false);
        await Assert.That(declined.Reported).IsEqualTo(FdoRendezvousAttemptResult.Declined);
        FdoRendezvousStepResult<uint> unavailable = await StepAsync(allow: true);
        await Assert.That(unavailable.Reported).IsEqualTo(FdoRendezvousAttemptResult.Uncertain);
        await Assert.That(listener.HasPendingConnection).IsFalse();
        plan.Reconcile(FdoRendezvousAttemptResult.Failed);

        string? authority = null;
        var serving = listener.ServeSessionAsync(binding, cancellationToken, serverCertificate: tls.ServerCertificate,
            onHost: host => authority = host);
        FdoRendezvousStepResult<uint> registered = await StepAsync(allow: true);
        await Assert.That(registered.Reported).IsEqualTo(FdoRendezvousAttemptResult.Succeeded);
        await Assert.That((await serving).Count).IsEqualTo(2);
        await Assert.That(approved.SequenceEqual(addresses)).IsTrue();
        await Assert.That(authority).IsEqualTo($"localhost:{listener.Address.Port}");
        return registered.Value;

        ValueTask<FdoRendezvousStepResult<uint>> StepAsync(bool allow) => FdoHttp.RunOwnerRendezvousStepAsync(
            plan, createOwner, attempt =>
            {
                approved.Add(attempt.Candidate.ResolvedAddress);
                return allow;
            }, ushort.MaxValue, cancellationToken, trust);
    }

    private static async Task<FdoDeviceRendezvousResult> CheckPinnedLookupAsync(
        StreamTlsFixture tls, FdoRendezvousServerSession resolver, Func<FdoDeviceRendezvousSession> createDevice,
        CancellationToken cancellationToken)
    {
        using var listener = new LoopbackHttpServer();
        var trust = new FdoHttpPrivateTrust(tls.RootCertificate.RawData);
        FdoHashValue leaf = FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, tls.ServerCertificate.RawData);
        FdoHashValue authority = FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, tls.RootCertificate.RawData);
        FdoRendezvousAttemptPlan MakePlan(
            FdoHashValue pin, FdoHashValue? authorityPin = null, string? resolvedName = null)
        {
            var fields = new List<FdoRendezvousInfoTests.Instruction>
            {
                resolvedName is null ? new(2, Convert.FromHexString("447F000001"))
                    : FdoRendezvousInfoTests.Dns(resolvedName),
                new(3, EncodePort(listener.Address.Port)),
                new(6, pin.Encode().ToArray()),
            };
            if (authorityPin is not null)
            {
                fields.Add(new FdoRendezvousInfoTests.Instruction(7, authorityPin.Encode().ToArray()));
            }

            FdoRendezvousDirectiveSet directives = FdoRendezvousInfo.ParseFdo11Directives(
                FdoRendezvousInfoTests.Info(fields.ToArray()), FdoRendezvousProtocol.DeviceLookup);
            if (resolvedName is not null)
            {
                directives = directives.BindDeviceDnsAddresses(_ => [IPAddress.Loopback]);
            }

            return new FdoRendezvousAttemptPlan(
                directives,
                new FdoRendezvousAttemptPlanOptions { MaxAttempts = 1, Deadline = DateTimeOffset.MaxValue });
        }

        Task<bool> wrongLeafReceived = listener.AcceptTlsOnceAsync(tls.ServerCertificate, cancellationToken);
        var wrongLeaf = await FdoHttp.RunDeviceRendezvousStepAsync(
            MakePlan(authority), createDevice, _ => true, 8192, cancellationToken, trust);
        await Assert.That(await wrongLeafReceived).IsFalse();
        await Assert.That(wrongLeaf.Reported).IsEqualTo((FdoRendezvousAttemptResult?)FdoRendezvousAttemptResult.Failed);

        Task<bool> noTrustReceived = listener.AcceptTlsOnceAsync(tls.ServerCertificate, cancellationToken);
        var noTrust = await FdoHttp.RunDeviceRendezvousStepAsync(
            MakePlan(leaf), createDevice, _ => true, 8192, cancellationToken);
        await Assert.That(await noTrustReceived).IsFalse();
        await Assert.That(noTrust.Reported).IsEqualTo((FdoRendezvousAttemptResult?)FdoRendezvousAttemptResult.Failed);

        Task<bool> wrongNameReceived = listener.AcceptTlsOnceAsync(tls.ServerCertificate, cancellationToken);
        var wrongName = await FdoHttp.RunDeviceRendezvousStepAsync(
            MakePlan(leaf, resolvedName: "wrong.invalid"), createDevice, _ => true, 8192, cancellationToken, trust);
        await Assert.That(await wrongNameReceived).IsFalse();
        await Assert.That(wrongName.Reported).IsEqualTo((FdoRendezvousAttemptResult?)FdoRendezvousAttemptResult.Failed);

        var needsHost = await FdoHttp.RunDeviceRendezvousStepAsync(
            MakePlan(leaf, authority), createDevice, _ => true, 8192, cancellationToken, trust);
        await Assert.That(needsHost.Error is NotSupportedException).IsTrue();
        await Assert.That(listener.HasPendingConnection).IsFalse();
        Fdo11RendezvousTlsPins pins = MakePlan(leaf, authority).Next().Attempt!.Candidate.TlsPins!;
        await Assert.That(pins.Matches(tls.ServerCertificate, [tls.RootCertificate])).IsTrue();
        await Assert.That(pins.Matches(tls.ServerCertificate, [tls.ServerCertificate])).IsFalse();

        using var binding = FdoHttpServerSession.ForRendezvous(resolver);
        var serving = listener.ServeSessionAsync(binding, cancellationToken, serverCertificate: tls.ServerCertificate);
        var step = await FdoHttp.RunDeviceRendezvousStepAsync(
            MakePlan(leaf, resolvedName: "localhost"), createDevice, _ => true, 8192, cancellationToken, trust);
        await serving;
        await Assert.That(step.HasValue).IsTrue();
        return step.Value!;
    }

    private static byte[] EncodePort(int port)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteInt32(port);
        return writer.Encode();
    }

    private static async Task CheckLiveReplacementAsync(
        StreamTlsFixture? tls, AuthenticationFixture keys, FdoTransferredOwnershipVoucher voucher,
        Fdo11VoucherHeader header, FdoDeviceInitializeCredential credential, FdoDeviceRendezvousResult redirect,
        bool useHttp, ReplacementWireProbe? replacementProbe, CancellationToken cancellationToken)
    {
        using ECDsa owner2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var host = new ReplacementFixture();
        var device = new Fdo11DeviceReplacementSession(credential, redirect, keys.DeviceSigningKey,
            new FdoDeviceMetadata("linux", "x64", "1", "fixture", ":", "elf"), host);
        using var owner = new Fdo11OwnerReplacementSession(voucher.EncodedVoucher, keys.Voucher.FinalOwner,
            header.ManufacturerKey, keys.RootCertificate.RawData, X509RevocationMode.NoCheck,
            owner2, header.RendezvousInfo, host);
        if (replacementProbe is not null)
        {
            await replacementProbe.RunAsync(owner, device, cancellationToken);
        }
        else if (useHttp)
        {
            await CheckHttpReplacementAsync(owner, device, tls, cancellationToken);
        }
        else
        {
            await RunConnectionAsync(tls,
                (stream, token) => Fdo11Stream.ServeOwnerReplacementAsync(owner, stream, token),
                async (stream, token) =>
                {
                    await Fdo11Stream.RunDeviceReplacementAsync(device, stream, token);
                    return device.Done2Authenticated;
                }, cancellationToken);
        }

        if (device.ActivatedReplacement is not { } activated || owner.CommittedReplacement is not { } commit)
        {
            throw new InvalidOperationException("The exchange did not activate and commit a replacement.");
        }

        await Assert.That(host.Commits).IsEqualTo(1);
        await Assert.That(activated.Proposal.ReplacementDeviceGuid.Span
            .SequenceEqual(commit.ReplacementDeviceGuid.Span)).IsTrue();
        await Assert.That(activated.Proposal.EncodedVoucherHeaderTag.Span
            .SequenceEqual(commit.EncodedVoucherHeaderTag.Span)).IsTrue();
        await Assert.That(activated.Proposal.ReplacementDeviceGuid.Span.SequenceEqual(credential.DeviceGuid.Span))
            .IsFalse();
        Fdo11VoucherHeader completedHeader = Fdo11VoucherHeader.Decode(
            activated.Proposal.EncodedVoucherHeaderTag, new FdoCborCodec());
        ReadOnlyMemory<byte> hmac = await activated.VoucherHmacSecret.ComputeAsync(
            completedHeader.Contents, cancellationToken);
        await Assert.That(hmac.Span.SequenceEqual(FdoHashValue.Decode(commit.EncodedVoucherHeaderHmac).Value))
            .IsTrue();
        bool completed = device.TryGetCompletedCredential(out FdoDeviceInitializeCredential? forResale);
        bool expectDone2 = replacementProbe?.ExpectDone2 ?? true;
        await Assert.That(device.Done2Authenticated).IsEqualTo(expectDone2);
        await Assert.That(completed).IsEqualTo(expectDone2);
        if (expectDone2)
        {
            await Assert.That(forResale!.DeviceGuid.Span.SequenceEqual(commit.ReplacementDeviceGuid.Span)).IsTrue();
        }
        else
        {
            await Assert.That(forResale).IsNull();
        }
    }

    private static async Task CheckHttpReplacementAsync(
        Fdo11OwnerReplacementSession owner, Fdo11DeviceReplacementSession device, StreamTlsFixture? tls,
        CancellationToken cancellationToken)
    {
        using var listener = new LoopbackHttpServer();
        Uri address = new UriBuilder(listener.Address)
        {
            Scheme = tls is null ? "http" : "https",
            Host = tls is null ? "owner.invalid" : "localhost",
        }.Uri;
        if (tls is not null)
        {
            await CheckUntrustedHttpsAsync(listener, address, tls.ServerCertificate, cancellationToken);
        }

        using FdoHttpServerSession binding = FdoHttpServerSession.ForFdo11OwnerReplacement(owner);
        string? authority = null;
        var serving = listener.ServeSessionAsync(binding, cancellationToken, transformResponse: response =>
        {
            if (response.MessageType == (ushort)FdoTo2MessageType.Done2 &&
                (binding.IsComplete || owner.CommittedReplacement is null))
            {
                throw new InvalidOperationException("Done2 must follow commit and precede HTTP handoff confirmation.");
            }

            return response.EncodedBody;
        }, serverCertificate: tls?.ServerCertificate, onHost: host => authority = host);
        FdoHttpPrivateTrust? trust = tls is null ? null : new FdoHttpPrivateTrust(tls.RootCertificate.RawData);
        await Task.WhenAll(serving, FdoHttp.RunFdo11DeviceReplacementAsync(
            device, address, IPAddress.Loopback, trust, cancellationToken).AsTask());
        var requests = await serving;
        await Assert.That(binding.IsComplete).IsTrue();
        await Assert.That(authority).IsEqualTo(address.Authority);
        await Assert.That(requests[0].Uri!.AbsolutePath).IsEqualTo("/fdo/101/msg/60");
        await Assert.That(requests[0].Authorization).IsNull();
        await Assert.That(requests[^1].Uri!.AbsolutePath).IsEqualTo("/fdo/101/msg/70");
        await Assert.That(requests[^1].Authorization == requests[1].Authorization &&
            !string.IsNullOrEmpty(requests[1].Authorization)).IsTrue();
    }

    private static async Task CheckUntrustedHttpsAsync(
        LoopbackHttpServer listener, Uri address, X509Certificate2 certificate, CancellationToken cancellationToken)
    {
        Task<bool> requestArrived = listener.AcceptTlsOnceAsync(certificate, cancellationToken);
        using FdoHttpClient untrusted = FdoHttpClient.CreatePaired(
            resolvedEndpoint: new IPEndPoint(IPAddress.Loopback, address.Port));
        var session = new FdoHttpClientSession(
            untrusted, address, FdoProtocolKind.TransferOwnership2, FdoProtocolVersion.V11);
        FdoTransportException? rejected = null;
        try
        {
            await session.CreateDeviceTransport().SendAsync(
                101, FdoTo2MessageType.HelloDevice11, new byte[] { 0x80 }, cancellationToken);
        }
        catch (FdoTransportException exception)
        {
            rejected = exception;
        }

        await Assert.That(rejected?.Failure).IsEqualTo((FdoTransportFailure?)FdoTransportFailure.Network);
        await Assert.That(await requestArrived).IsFalse();
    }

    private sealed class StreamTlsFixture : IDisposable
    {
        private readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly ECDsa _serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        public StreamTlsFixture()
        {
            DateTimeOffset notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
            DateTimeOffset notAfter = notBefore.AddHours(1);
            var ca = new CertificateRequest("CN=FDO stream fixture CA", _rootKey, HashAlgorithmName.SHA256);
            ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            ca.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
            RootCertificate = ca.CreateSelfSigned(notBefore, notAfter);

            var request = new CertificateRequest("CN=localhost", _serverKey, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                [new Oid("1.3.6.1.5.5.7.3.1")], false));
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("localhost");
            san.AddIpAddress(IPAddress.Loopback);
            request.CertificateExtensions.Add(san.Build());
            using X509Certificate2 certificate = request.Create(
                RootCertificate, notBefore.AddMinutes(1), notAfter.AddMinutes(-1), [1, 2, 3, 6]);
            ServerCertificate = certificate.CopyWithPrivateKey(_serverKey);
        }

        public X509Certificate2 RootCertificate { get; }
        public X509Certificate2 ServerCertificate { get; }

        public void Dispose()
        {
            ServerCertificate.Dispose();
            RootCertificate.Dispose();
            _serverKey.Dispose();
            _rootKey.Dispose();
        }
    }

    private static async Task<T> RunConnectionAsync<T>(
        StreamTlsFixture? tls, Func<Stream, CancellationToken, ValueTask> server,
        Func<Stream, CancellationToken, ValueTask<T>> client, CancellationToken cancellationToken)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Task serving = ServeAsync(listener, server, tls, cancellationToken);
        Task<T> running = ConnectAsync((IPEndPoint)listener.LocalEndpoint, tls, client, cancellationToken);
        await Task.WhenAll(serving, running);
        return await running;
    }

    private static async Task ServeAsync(
        TcpListener listener, Func<Stream, CancellationToken, ValueTask> server, StreamTlsFixture? tls,
        CancellationToken cancellationToken)
    {
        using TcpClient connection = await listener.AcceptTcpClientAsync(cancellationToken);
        await using NetworkStream network = connection.GetStream();
        await using var secure = tls is null ? null : new SslStream(network, leaveInnerStreamOpen: true);
        if (secure is not null)
        {
            await secure.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = tls!.ServerCertificate,
            }, cancellationToken);
        }

        await server((Stream?)secure ?? network, cancellationToken);
    }

    private static async Task<T> ConnectAsync<T>(
        IPEndPoint endpoint, StreamTlsFixture? tls, Func<Stream, CancellationToken, ValueTask<T>> client,
        CancellationToken cancellationToken)
    {
        using var connection = new TcpClient();
        await connection.ConnectAsync(endpoint.Address, endpoint.Port, cancellationToken);
        await using NetworkStream network = connection.GetStream();
        await using var secure = tls is null ? null : new SslStream(network, leaveInnerStreamOpen: true);
        if (secure is not null)
        {
            var policy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = X509RevocationMode.NoCheck,
                DisableCertificateDownloads = true,
            };
            policy.CustomTrustStore.Add(tls!.RootCertificate);
            await secure.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                CertificateChainPolicy = policy,
            }, cancellationToken);
        }

        return await client((Stream?)secure ?? network, cancellationToken);
    }

    [Test]
    [Arguments(256, 384, false)]
    [Arguments(384, 256, false)]
    [Arguments(256, 384, true)]
    [Arguments(384, 256, true)]
    public async Task UsesTheVoucherOwnerCurveForEcdhIndependentlyOfDeviceAttestation(
        int deviceBits, int ownerBits, bool compressedManufacturerKey)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture(deviceBits,
            deviceBits == 256 ? FdoKeyExchangeSuite.Ecdh256 : FdoKeyExchangeSuite.Ecdh384);
        ECCurve ownerCurve = ownerBits == 256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384;
        using ECDsa manufacturerKey = ECDsa.Create(ownerCurve);
        using ECDsa ownerKey = ECDsa.Create(ownerCurve);
        var codec = new FdoPublicKeyCodec();
        ECPoint point = manufacturerKey.ExportParameters(false).Q;
        ReadOnlyMemory<byte> manufacturerAnchor = compressedManufacturerKey
            ? FdoPublicKeyCodecTests.EncodeCompressedEc2(ownerBits, point.X, (point.Y![^1] & 1) != 0)
            : codec.Encode(manufacturerKey);
        (ReadOnlyMemory<byte> headerTag, ReadOnlyMemory<byte> chain) = FdoInitializationFields.CreateProposal(
            "mixed-curves", manufacturerAnchor, [keys.DeviceCertificate.RawData],
            Convert.FromHexString("818182054A696C6F63616C686F7374"), protocolVersion: 101);
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(headerTag, new FdoCborCodec());
        var secret = new FixtureHmac(new byte[64], FdoDeviceHmacAlgorithm.HmacSha384);
        var hmac = FdoHashValue.ComputeHmac(FdoHashAlgorithm.HmacSha384, secret.Bytes, header.Contents.Span);
        ReadOnlyMemory<byte> initialVoucher = Fdo11VoucherCodec.EncodeNew(header.EncodedTag, hmac, chain);
        FdoTransferredOwnershipVoucher voucher = compressedManufacturerKey
            ? FdoOwnershipVoucherTransfer.ExtendFdo11WithCoseKey(initialVoucher, manufacturerKey, ownerKey)
            : FdoOwnershipVoucherTransfer.ExtendFdo11(initialVoucher, manufacturerKey, ownerKey);
        var credential = new FdoDeviceInitializeCredential(
            Guid.NewGuid(), 101, header.DeviceInfo, header.DeviceGuid, header.RendezvousInfo, header.EncodedTag,
            FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha384, manufacturerAnchor.Span),
            FdoDeviceHmacAlgorithm.HmacSha384, secret);
        FdoDeviceRendezvousResult redirect;
        if (compressedManufacturerKey)
        {
            redirect = await RegisterAndDiscoverCoseOwnerAsync(
                keys, voucher, credential, manufacturerAnchor, ownerKey);
        }
        else
        {
            var address = new FdoRendezvousAddress(null, "owner.local", 8080, FdoRendezvousTransportProtocol.Http);
            ReadOnlyMemory<byte> to0 = Fdo11To0Codec.EncodeOwnerSignData(voucher.EncodedVoucher, 120, new byte[16], 1);
            ReadOnlyMemory<byte> signed = Fdo11To0Codec.SignRedirect(
                Fdo11To0Codec.EncodeAddress(address), to0, ownerKey,
                ownerBits == 256 ? FdoCoseSignatureAlgorithm.ES256 : FdoCoseSignatureAlgorithm.ES384,
                FdoHashAlgorithm.Sha384);
            redirect = FdoDeviceRendezvousResult.FromFdo11Blob(header.DeviceGuid, signed);
        }

        using var owner = new Fdo11OwnerReuseSession(voucher.EncodedVoucher, ownerKey, manufacturerAnchor,
            keys.RootCertificate.RawData, X509RevocationMode.NoCheck);
        var transport = new ReuseTransport((version, type, body, _) =>
            ValueTask.FromResult(owner.Process(version, type, body)), false);
        var device = new Fdo11DeviceReuseSession(credential, redirect, keys.DeviceSigningKey,
            new FdoDeviceMetadata("linux", "x64", "1", "fixture", ":", "elf"));

        await device.RunAsync(transport);

        FdoKeyExchangeSuite expected = ownerBits == 256 ? FdoKeyExchangeSuite.Ecdh256 : FdoKeyExchangeSuite.Ecdh384;
        await Assert.That(header.ManufacturerKey.Span.SequenceEqual(manufacturerAnchor.Span)).IsTrue();
        await Assert.That(transport.OfferedExchange).IsEqualTo((FdoKeyExchangeSuite?)expected);
        await Assert.That(transport.SentDone2 && device.Done2Authenticated).IsTrue();
    }

    [Test]
    [Arguments(false, false, false, false, Fdo11CipherSuite.A128Gcm)]
    [Arguments(false, true, false, false, Fdo11CipherSuite.A128Gcm)]
    [Arguments(true, false, false, false, Fdo11CipherSuite.A128Gcm)]
    [Arguments(false, false, true, false, Fdo11CipherSuite.A128Gcm)]
    [Arguments(false, true, true, false, Fdo11CipherSuite.A128Gcm)]
    [Arguments(false, false, false, true, Fdo11CipherSuite.A128Gcm)]
    [Arguments(false, false, false, false, Fdo11CipherSuite.A256Gcm)]
    [Arguments(false, false, true, false, Fdo11CipherSuite.A256Gcm)]
    [Arguments(false, false, false, false, Fdo11CipherSuite.AesCcm16_128_128)]
    [Arguments(false, false, false, false, Fdo11CipherSuite.AesCcm16_128_256)]
    [Arguments(false, false, false, false, Fdo11CipherSuite.AesCcm64_128_128)]
    [Arguments(false, false, false, false, Fdo11CipherSuite.AesCcm64_128_256)]
    [Arguments(false, false, false, false, Fdo11CipherSuite.AesCbc128HmacSha256)]
    [Arguments(false, false, false, false, Fdo11CipherSuite.AesCbc256HmacSha384)]
    [Arguments(false, true, true, false, Fdo11CipherSuite.AesCbc256HmacSha384)]
    [Arguments(false, false, false, false, Fdo11CipherSuite.AesCtr128HmacSha256)]
    [Arguments(false, false, false, false, Fdo11CipherSuite.AesCtr256HmacSha384)]
    public async Task CertificateBackedTo0PersistsOnlyWhenTheOwnerBindsTheServerNonce(
        bool replaceChallenge, bool tamperDone2, bool replaceCredential, bool splitInventory,
        Fdo11CipherSuite cipher)
    {
        using var keys = new AuthenticationFixture();
        var fixture = new RendezvousFixture(keys);
        FdoManufacturerInitializeProposal proposal = FdoManufacturerInitializeProposal.CreateFdo11(
            "device", keys.Voucher.Manufacturer, [keys.DeviceCertificate.RawData],
            Convert.FromHexString("818182054A696C6F63616C686F7374"));
        var cbor = new FdoCborCodec();
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(proposal.EncodedVoucherHeaderTag, cbor);
        var secret = new FixtureHmac();
        var hmac = FdoHashValue.ComputeHmac(FdoHashAlgorithm.HmacSha256, secret.Bytes, header.Contents.Span);
        ReadOnlyMemory<byte> initialVoucher = Fdo11VoucherCodec.EncodeNew(
            proposal.EncodedVoucherHeaderTag, hmac, proposal.EncodedDeviceCertificateChain);
        FdoTransferredOwnershipVoucher transferred = FdoOwnershipVoucherTransfer.ExtendFdo11(
            initialVoucher, keys.Voucher.Manufacturer, keys.Voucher.FinalOwner);
        await Assert.That(Rejects(() => FdoOwnershipVoucherTransfer.Extend(
            initialVoucher, keys.Voucher.Manufacturer, keys.Voucher.FinalOwner))).IsTrue();
        using var server = fixture.CreateServer(FdoRendezvousProtocol.OwnerRegistration, version: 101);
        var owner = new FdoOwnerRendezvousSession(new FdoOwnerRendezvousOptions
        {
            ProtocolVersion = 101,
            UseProvisionalPairedProfile = false,
            EncodedVoucherHeaderTag = transferred.EncodedVoucherHeaderTag,
            EncodedVoucherHeaderHmac = transferred.EncodedVoucherHeaderHmac,
            EncodedVoucherEntries = transferred.EncodedVoucherEntries,
            EncodedDeviceCertificateChain = transferred.EncodedDeviceCertificateChain,
            TrustedManufacturerKey = header.ManufacturerKey,
            DeviceTrustAnchor = keys.RootCertificate.RawData,
            DeviceRevocationMode = X509RevocationMode.NoCheck,
            OwnerSigningKey = keys.Voucher.FinalOwner,
            OwnerAddress = fixture.Address,
            WaitSeconds = 300,
        });
        RendezvousFixture.TestTransport transport = fixture.CreateTransport(server);
        if (replaceChallenge)
        {
            transport.Change = message =>
            {
                if (message.Type != FdoRendezvousMessageType.OwnerHelloAck)
                {
                    return message;
                }

                byte[] nonce = Fdo11To0Codec.ReadHelloAck(message.Body).ToArray();
                nonce[0] ^= 1;
                return message with { Body = Fdo11To0Codec.EncodeHelloAck(nonce) };
            };
        }

        uint? accepted = null;
        try
        {
            accepted = await owner.RunAsync(transport);
        }
        catch (CborContentException) when (replaceChallenge)
        {
            RendezvousFixture.TestMessage rejection = transport.Messages[^1];
            await Assert.That(rejection.Type).IsEqualTo(FdoRendezvousMessageType.Error);
            FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(rejection.Body);
            await Assert.That(error.ErrorCode).IsEqualTo(FdoErrorCodes.InvalidMessageError);
            await Assert.That(error.PreviousMessageId).IsEqualTo((byte)FdoRendezvousMessageType.OwnerSign);
        }

        await Assert.That(accepted).IsEqualTo(replaceChallenge ? (uint?)null : 120u);
        await Assert.That(fixture.Store.Writes).IsEqualTo(replaceChallenge ? 0 : 1);
        if (!replaceChallenge)
        {
            FdoRendezvousRegistration stored = fixture.Store.LastWritten!;
            ReadOnlyMemory<byte> storedGuid = stored.DeviceGuid;
            await Assert.That(storedGuid.Span.SequenceEqual(header.DeviceGuid.Span)).IsTrue();

            using var lookup = fixture.CreateServer(FdoRendezvousProtocol.DeviceLookup, version: 101);
            FdoRendezvousResponse ack = await lookup.ProcessAsync(101, FdoRendezvousMessageType.DeviceHello,
                Fdo11To1Codec.EncodeHello(storedGuid.Span, new Fdo11SignatureInfo(-7, default)));
            lookup.ConfirmResponseSent();
            Fdo11To1Codec.HelloAck challenge = Fdo11To1Codec.ReadHelloAck(ack.EncodedBody);
            ReadOnlyMemory<byte> proof = Fdo11To1Codec.EncodeEcdsaProof(
                storedGuid.Span, challenge.Nonce.Span, keys.DeviceSigningKey, FdoCoseSignatureAlgorithm.ES256);
            FdoRendezvousResponse redirect = await lookup.ProcessAsync(
                101, FdoRendezvousMessageType.ProveToRendezvous, proof);
            lookup.ConfirmResponseSent();
            await Assert.That(redirect.ProtocolVersion).IsEqualTo((ushort)101);
            await Assert.That(redirect.MessageType).IsEqualTo(FdoRendezvousMessageType.Redirect);
            await Assert.That(redirect.EncodedBody.Span.SequenceEqual(stored.SignedRedirect.Span)).IsTrue();

            using var secondLookup = fixture.CreateServer(FdoRendezvousProtocol.DeviceLookup, version: 101);
            var device = new FdoDeviceRendezvousSession(new FdoDeviceRendezvousOptions
            {
                ProtocolVersion = 101,
                DeviceGuid = storedGuid,
                AttestationKey = keys.DeviceSigningKey,
                UseProvisionalPairedProfile = false,
            });
            FdoDeviceRendezvousResult result = await device.RunAsync(fixture.CreateTransport(secondLookup));
            await Assert.That(result.ProtocolVersion).IsEqualTo((ushort)101);
            await Assert.That(result.CandidateAddress.DnsName).IsEqualTo(fixture.Address.DnsName);
            await Assert.That(result.CandidateAddress.Port).IsEqualTo(fixture.Address.Port);
            await Assert.That(result.SignedRedirect.Span.SequenceEqual(stored.SignedRedirect.Span)).IsTrue();
            await CheckRejectedProofAsync(fixture, storedGuid, keys.DeviceSigningKey);
            await CheckProtectedExchangeAsync(keys, transferred, header, result, secret, tamperDone2,
                replaceCredential, splitInventory, cipher);
        }
    }

    private static async Task CheckRejectedProofAsync(
        RendezvousFixture fixture, ReadOnlyMemory<byte> guid, ECDsa deviceKey)
    {
        using var lookup = fixture.CreateServer(FdoRendezvousProtocol.DeviceLookup, version: 101);
        FdoRendezvousResponse ack = await lookup.ProcessAsync(101, FdoRendezvousMessageType.DeviceHello,
            Fdo11To1Codec.EncodeHello(guid.Span, new Fdo11SignatureInfo(-7, default)));
        lookup.ConfirmResponseSent();
        byte[] nonce = Fdo11To1Codec.ReadHelloAck(ack.EncodedBody).Nonce.ToArray();
        nonce[0] ^= 1;
        ReadOnlyMemory<byte> proof = Fdo11To1Codec.EncodeEcdsaProof(
            guid.Span, nonce, deviceKey, FdoCoseSignatureAlgorithm.ES256);

        FdoRendezvousResponse rejection = await lookup.ProcessAsync(
            101, FdoRendezvousMessageType.ProveToRendezvous, proof);
        lookup.ConfirmResponseSent();

        await Assert.That(rejection.MessageType).IsEqualTo(FdoRendezvousMessageType.Error);
        FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(rejection.EncodedBody);
        await Assert.That(error.ErrorCode).IsEqualTo(FdoErrorCodes.InvalidMessageError);
        await Assert.That(error.PreviousMessageId).IsEqualTo((byte)FdoRendezvousMessageType.ProveToRendezvous);
        await Assert.That(lookup.FinalResponseHandoffConfirmed).IsFalse();
    }

    private static async Task CheckProtectedExchangeAsync(
        AuthenticationFixture keys, FdoTransferredOwnershipVoucher transferred, Fdo11VoucherHeader header,
        FdoDeviceRendezvousResult result, FixtureHmac secret, bool tamperDone2, bool replaceCredential,
        bool splitInventory, Fdo11CipherSuite cipher)
    {
        if (!FdoTo2CipherSuites.IsSupported((FdoCoseAeadAlgorithm)cipher))
        {
            return;
        }

        var credential = new FdoDeviceInitializeCredential(
            Guid.NewGuid(), 101, header.DeviceInfo, header.DeviceGuid, header.RendezvousInfo, header.EncodedTag,
            FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, header.ManufacturerKey.Span),
            FdoDeviceHmacAlgorithm.HmacSha256, secret);
        if (replaceCredential)
        {
            await CheckReplacementAsync(keys, transferred, header, result, credential, tamperDone2, cipher);
            return;
        }

        string deviceName = splitInventory ? new string('d', 1200) : "fixture";
        var device = new Fdo11DeviceReuseSession(credential, result, keys.DeviceSigningKey,
            new FdoDeviceMetadata("linux", "x64", "1", deviceName, ":", "elf"), cipher);
        using var owner = new Fdo11OwnerReuseSession(
            transferred.EncodedVoucher, keys.Voucher.FinalOwner, header.ManufacturerKey,
            keys.RootCertificate.RawData, X509RevocationMode.NoCheck);
        var transport = new ReuseTransport((version, type, body, _) =>
            ValueTask.FromResult(owner.Process(version, type, body)), tamperDone2);
        bool completed = false;
        try
        {
            await device.RunAsync(transport);
            completed = true;
        }
        catch (CryptographicException) when (tamperDone2)
        {
        }

        await Assert.That(transport.OfferedCipher).IsEqualTo((int?)cipher);
        await Assert.That(transport.SetupTag).IsEqualTo(ExpectedSetupTag(cipher));
        await Assert.That(transport.DeviceServiceInfoRequests).IsEqualTo(splitInventory ? 2 : 1);
        await Assert.That(transport.SentDone2).IsTrue();
        await Assert.That(completed).IsEqualTo(!tamperDone2);
    }

    private static async Task CheckReplacementAsync(
        AuthenticationFixture keys, FdoTransferredOwnershipVoucher transferred, Fdo11VoucherHeader header,
        FdoDeviceRendezvousResult result, FdoDeviceInitializeCredential credential, bool tamperDone2,
        Fdo11CipherSuite cipher)
    {
        using ECDsa owner2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var deviceJournal = new DurableRoleJournal();
        using var ownerJournal = new DurableRoleJournal();
        DurableRoleJournal.Writer deviceWriter = deviceJournal.FenceAndOpen();
        DurableRoleJournal.Writer ownerWriter = ownerJournal.FenceAndOpen();
        var host = new ReplacementFixture(deviceWriter, ownerWriter);
        using var owner = new Fdo11OwnerReplacementSession(
            transferred.EncodedVoucher, keys.Voucher.FinalOwner, header.ManufacturerKey,
            keys.RootCertificate.RawData, X509RevocationMode.NoCheck, owner2, header.RendezvousInfo, host);
        var device = new Fdo11DeviceReplacementSession(credential, result, keys.DeviceSigningKey,
            new FdoDeviceMetadata("linux", "x64", "1", "fixture", ":", "elf"), host, cipher);
        var transport = new ReuseTransport(owner.ProcessAsync, tamperDone2);
        try
        {
            await device.RunAsync(transport);
        }
        catch (CryptographicException) when (tamperDone2)
        {
        }

        await Assert.That(transport.OfferedCipher).IsEqualTo((int?)cipher);
        await Assert.That(transport.SetupTag).IsEqualTo(ExpectedSetupTag(cipher));
        await Assert.That(transport.SentDone2).IsTrue();
        await Assert.That(device.Done2Authenticated).IsEqualTo(!tamperDone2);
        await Assert.That(device.ActivatedReplacement).IsNotNull();
        FdoOwnerReplacementCommit committed = owner.CommittedReplacement!;
        Fdo11VoucherCodec.Voucher voucher = Fdo11VoucherCodec.Decode(committed.EncodedVoucher, 0, 0);
        ReadOnlyMemory<byte> stagedTag = device.ActivatedReplacement!.Proposal.EncodedVoucherHeaderTag;
        await Assert.That(voucher.Header.EncodedTag.Span.SequenceEqual(stagedTag.Span)).IsTrue();
        await Assert.That(voucher.Header.DeviceGuid.Span.SequenceEqual(header.DeviceGuid.Span)).IsFalse();
        bool available = device.TryGetCompletedCredential(out FdoDeviceInitializeCredential? completed);
        await Assert.That(available).IsEqualTo(!tamperDone2);
        if (completed is not null)
        {
            deviceWriter.Record(
                completed.RunId, "done2", Convert.ToHexString(completed.EncodedVoucherHeaderTag.Span), 2);
        }

        deviceJournal.FenceAndOpen();
        ownerJournal.FenceAndOpen();
        await Assert.That(Rejects<InvalidOperationException>(() =>
            deviceWriter.Record(device.RunId, "done2", Convert.ToHexString(stagedTag.Span), 2))).IsTrue();
        await Assert.That(Rejects<InvalidOperationException>(() =>
            ownerWriter.Record(
                committed.RunId, "commit", Convert.ToHexString(committed.EncodedVoucher.Span), 0))).IsTrue();
        DurableRoleJournal.Effect[] deviceRecords = deviceJournal.ReadEffects();
        DurableRoleJournal.Effect[] ownerRecords = ownerJournal.ReadEffects();
        await Assert.That(deviceRecords.Length).IsEqualTo(tamperDone2 ? 2 : 3);
        await Assert.That(ownerRecords.Length).IsEqualTo(1);
        await Assert.That(Array.TrueForAll(deviceRecords, record => record.RunId == device.RunId)).IsTrue();
        await Assert.That(ownerRecords[0].RunId).IsEqualTo(owner.RunId);
        byte[] retainedVoucher = ReadEffect(ownerRecords, "commit");
        FdoDeviceInitializeCredential? recovered = await Fdo11ReplacementRecovery.RehydrateAuthorizedAsync(
            deviceRecords[0].RunId, ReadEffect(deviceRecords, "stage"), ReadEffect(deviceRecords, "activate"),
            ReadEffect(deviceRecords, "done2"), retainedVoucher, host.ReopenSecret());
        await Assert.That(recovered is not null).IsEqualTo(!tamperDone2);
        if (recovered is not null)
        {
            await Assert.That(ReferenceEquals(recovered.VoucherHmacSecret, completed!.VoucherHmacSecret)).IsFalse();
            await CheckResaleAsync(keys, owner2, retainedVoucher, voucher.Header, recovered);
        }

        static byte[] ReadEffect(DurableRoleJournal.Effect[] records, string operation) =>
            Array.Find(records, record => record.Operation == operation) is { } effect
                ? Convert.FromHexString(effect.Input) : [];
    }

    private static CborTag? ExpectedSetupTag(Fdo11CipherSuite cipher) =>
        cipher is Fdo11CipherSuite.AesCbc128HmacSha256 or Fdo11CipherSuite.AesCbc256HmacSha384 or
            Fdo11CipherSuite.AesCtr128HmacSha256 or Fdo11CipherSuite.AesCtr256HmacSha384
            ? (CborTag)17 : (CborTag)16;

    private static async Task CheckResaleAsync(
        AuthenticationFixture keys, ECDsa owner2, ReadOnlyMemory<byte> replacementVoucher,
        Fdo11VoucherHeader header, FdoDeviceInitializeCredential credential)
    {
        using ECDsa buyer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        FdoTransferredOwnershipVoucher sold = FdoOwnershipVoucherTransfer.ExtendFdo11(
            replacementVoucher, owner2, buyer);
        var fixture = new RendezvousFixture(keys) { TrustedManufacturerKey = header.ManufacturerKey };
        using var registrar = fixture.CreateServer(FdoRendezvousProtocol.OwnerRegistration, version: 101);
        var registration = new FdoOwnerRendezvousSession(new FdoOwnerRendezvousOptions
        {
            ProtocolVersion = 101,
            UseProvisionalPairedProfile = false,
            EncodedVoucherHeaderTag = sold.EncodedVoucherHeaderTag,
            EncodedVoucherHeaderHmac = sold.EncodedVoucherHeaderHmac,
            EncodedVoucherEntries = sold.EncodedVoucherEntries,
            EncodedDeviceCertificateChain = sold.EncodedDeviceCertificateChain,
            TrustedManufacturerKey = header.ManufacturerKey,
            DeviceTrustAnchor = keys.RootCertificate.RawData,
            DeviceRevocationMode = X509RevocationMode.NoCheck,
            OwnerSigningKey = buyer,
            OwnerAddress = fixture.Address,
            WaitSeconds = 120,
        });
        await registration.RunAsync(fixture.CreateTransport(registrar));
        using var resolver = fixture.CreateServer(FdoRendezvousProtocol.DeviceLookup, version: 101);
        var lookup = new FdoDeviceRendezvousSession(new FdoDeviceRendezvousOptions
        {
            ProtocolVersion = 101,
            DeviceGuid = credential.DeviceGuid,
            AttestationKey = keys.DeviceSigningKey,
            UseProvisionalPairedProfile = false,
        });
        FdoDeviceRendezvousResult redirect = await lookup.RunAsync(fixture.CreateTransport(resolver));
        using var owner = new Fdo11OwnerReuseSession(
            sold.EncodedVoucher, buyer, header.ManufacturerKey, keys.RootCertificate.RawData,
            X509RevocationMode.NoCheck);
        var transport = new ReuseTransport((version, type, body, _) =>
            ValueTask.FromResult(owner.Process(version, type, body)), false);
        var device = new Fdo11DeviceReuseSession(credential, redirect, keys.DeviceSigningKey,
            new FdoDeviceMetadata("linux", "x64", "1", "fixture", ":", "elf"));

        await device.RunAsync(transport);

        await Assert.That(transport.SentDone2).IsTrue();
    }

    private sealed class StreamManufacturingFixture(FdoManufacturerInitializeProposal proposal) :
        IFdoManufacturerInitializeHandler, IFdoDeviceInitializeHandler
    {
        private readonly FixtureHmac _secret = new();
        private FdoDeviceInitializeCredential? _staged;
        public FdoManufacturerInitializeVoucher? Voucher { get; private set; }

        public ValueTask<IFdoDeviceInitializeHmacSecret> AuthorizeAndReserveAsync(
            Guid runId, IFdoDeviceInitializeTransport transport, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult<IFdoDeviceInitializeHmacSecret>(_secret);
        }

        public ValueTask<FdoManufacturerInitializeProposal> AuthorizeAndPrepareAsync(
            FdoManufacturerInitializeRequest request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(proposal);
        }

        public ValueTask PersistVoucherAsync(
            FdoManufacturerInitializeVoucher voucher, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Voucher = voucher;
            return ValueTask.CompletedTask;
        }

        public ValueTask StageAsync(FdoDeviceInitializeCredential credential, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _staged = credential;
            return ValueTask.CompletedTask;
        }

        public ValueTask InstallAsync(FdoDeviceInitializeCredential credential, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!ReferenceEquals(_staged, credential))
            {
                throw new InvalidOperationException("The stream credential does not match the staged credential.");
            }

            return ValueTask.CompletedTask;
        }
    }

    private sealed class ReplacementFixture(
        DurableRoleJournal.Writer? deviceWriter = null, DurableRoleJournal.Writer? ownerWriter = null) :
        IFdoDeviceReplacementHandler, IFdoOwnerReplacementHandler
    {
        private readonly FixtureHmac _secret = new(RandomNumberGenerator.GetBytes(32));
        private FdoDeviceReplacementCredential? _staged;
        private bool _activated;

        public int Commits { get; private set; }

        public ValueTask<IFdoDeviceInitializeHmacSecret> ReserveSecretAsync(
            FdoDeviceReplacementProposal proposal, CancellationToken cancellationToken) =>
            ValueTask.FromResult<IFdoDeviceInitializeHmacSecret>(_secret);

        public ValueTask StageAsync(FdoDeviceReplacementCredential credential, CancellationToken cancellationToken)
        {
            deviceWriter?.Record(credential.Proposal.RunId, "stage",
                Convert.ToHexString(credential.Proposal.EncodedVoucherHeaderTag.Span), 0);
            _staged = credential;
            return ValueTask.CompletedTask;
        }

        public ValueTask ActivateAsync(
            FdoDeviceReplacementCredential credential, CancellationToken cancellationToken)
        {
            _activated = ReferenceEquals(_staged, credential);
            if (_activated)
            {
                deviceWriter?.Record(credential.Proposal.RunId, "activate",
                    Convert.ToHexString(credential.Proposal.EncodedVoucherHeaderTag.Span), 1);
            }

            return ValueTask.CompletedTask;
        }

        public ValueTask CommitAsync(FdoOwnerReplacementCommit replacement, CancellationToken cancellationToken)
        {
            if (!_activated || !_staged!.Proposal.EncodedVoucherHeaderTag.Span
                    .SequenceEqual(replacement.EncodedVoucherHeaderTag.Span))
            {
                throw new InvalidOperationException("Device activation must precede the matching Owner commit.");
            }

            Commits++;
            ownerWriter?.Record(replacement.RunId, "commit", Convert.ToHexString(replacement.EncodedVoucher.Span), 0);
            return ValueTask.CompletedTask;
        }

        public FixtureHmac ReopenSecret() => new((byte[])_secret.Bytes.Clone());
    }

    private sealed class FixtureHmac(
        byte[]? bytes = null, FdoDeviceHmacAlgorithm algorithm = FdoDeviceHmacAlgorithm.HmacSha256)
        : IFdoDeviceInitializeHmacSecret
    {
        public byte[] Bytes { get; } = bytes ?? new byte[32];
        public FdoDeviceHmacAlgorithm Algorithm => algorithm;
        public int KeySizeInBytes => Bytes.Length;

        public ValueTask<ReadOnlyMemory<byte>> ComputeAsync(
            ReadOnlyMemory<byte> encodedHeaderContents, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult<ReadOnlyMemory<byte>>(Algorithm == FdoDeviceHmacAlgorithm.HmacSha384
                ? HMACSHA384.HashData(Bytes, encodedHeaderContents.Span)
                : HMACSHA256.HashData(Bytes, encodedHeaderContents.Span));
        }
    }

    private sealed class ReuseTransport(
        Func<ushort, FdoTo2MessageType, ReadOnlyMemory<byte>, CancellationToken, ValueTask<FdoOwnerResponse>> process,
        bool tamperDone2) : IFdoDeviceTransport
    {
        public bool SentDone2 { get; private set; }
        public int VoucherEntryRequests { get; private set; }
        public int DeviceServiceInfoRequests { get; private set; }
        public int? OfferedCipher { get; private set; }
        public FdoKeyExchangeSuite? OfferedExchange { get; private set; }
        public CborTag? SetupTag { get; private set; }

        public async ValueTask<FdoOwnerResponse> SendAsync(
            ushort protocolVersion, FdoTo2MessageType messageType,
            ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (messageType == FdoTo2MessageType.HelloDevice11)
            {
                Fdo11To2HelloCodec.Hello hello = Fdo11To2HelloCodec.Decode(encodedBody);
                OfferedCipher = hello.CipherSuite;
                OfferedExchange = hello.KeyExchangeSuite;
            }

            if (messageType == FdoTo2MessageType.DeviceServiceInfo11)
            {
                DeviceServiceInfoRequests++;
            }

            if (messageType == FdoTo2MessageType.GetOVNextEntry11)
            {
                VoucherEntryRequests++;
            }

            FdoOwnerResponse response = await process(protocolVersion, messageType, encodedBody, cancellationToken);
            if (response.MessageType == FdoTo2MessageType.SetupDevice11)
            {
                SetupTag = new CborReader(response.EncodedBody).ReadTag();
            }

            if (response.MessageType == FdoTo2MessageType.Done2)
            {
                SentDone2 = true;
                if (tamperDone2)
                {
                    byte[] changed = response.EncodedBody.ToArray();
                    changed[^1] ^= 1;
                    response = new FdoOwnerResponse(response.ProtocolVersion, response.MessageType, changed);
                }
            }

            return response;
        }
    }

    [Test]
    public async Task HelloHasNoCapabilityFieldsAndRejectsModernHello()
    {
        await Assert.That(Convert.ToHexString(Fdo11To0Codec.EncodeHello().Span)).IsEqualTo("80");
        Fdo11To0Codec.ReadHello(Convert.FromHexString("80"));
        await Assert.That(Rejects(() => Fdo11To0Codec.ReadHello(Convert.FromHexString("82410480")))).IsTrue();
    }

    [Test]
    public async Task HelloAckPreservesTheExactNonceInAOneFieldBody()
    {
        const string nonceHex = "000102030405060708090A0B0C0D0E0F";
        const string ackHex = "8150" + nonceHex;
        var nonce = Convert.FromHexString(nonceHex);
        await Assert.That(Convert.ToHexString(Fdo11To0Codec.EncodeHelloAck(nonce).Span)).IsEqualTo(ackHex);
        await Assert.That(Convert.ToHexString(Fdo11To0Codec.ReadHelloAck(Convert.FromHexString(ackHex)).Span))
            .IsEqualTo(nonceHex);
        await Assert.That(Rejects(() => Fdo11To0Codec.ReadHelloAck(Convert.FromHexString("814100")))).IsTrue();
        await Assert.That(Rejects(() =>
            Fdo11To0Codec.ReadHelloAck(Convert.FromHexString("8341048050" + nonceHex)))).IsTrue();
    }

    [Test]
    public async Task AcceptOwnerUsesUint32AndCannotExceedTheRequestedWait()
    {
        await Assert.That(Convert.ToHexString(Fdo11To0Codec.EncodeAcceptOwner(uint.MaxValue).Span))
            .IsEqualTo("811AFFFFFFFF");
        await Assert.That(Fdo11To0Codec.ReadAcceptOwner(Convert.FromHexString("811AFFFFFFFF"), uint.MaxValue))
            .IsEqualTo(uint.MaxValue);
        await Assert.That(Fdo11To0Codec.ReadAcceptOwner(Convert.FromHexString("8100"), 1)).IsEqualTo(0u);
        await Assert.That(Rejects(() => Fdo11To0Codec.ReadAcceptOwner(Convert.FromHexString("8102"), 1))).IsTrue();
        await Assert.That(Rejects(() =>
            Fdo11To0Codec.ReadAcceptOwner(Convert.FromHexString("811B0000000100000000"), uint.MaxValue))).IsTrue();
    }

    [Test]
    public async Task OwnerSignRetainsTheExactBoundDataAndSignedRedirect()
    {
        const string voucher = VoucherPrefix + "81" + Sign1;
        const string data = "83" + voucher + "185A50000102030405060708090A0B0C0D0E0F";
        const string redirect = Sign1;
        const string nonce = "000102030405060708090A0B0C0D0E0F";
        ReadOnlyMemory<byte> encodedData = Fdo11To0Codec.EncodeOwnerSignData(
            Convert.FromHexString(voucher), 90, Convert.FromHexString(nonce), maxVoucherEntries: 1);
        await Assert.That(Convert.ToHexString(encodedData.Span)).IsEqualTo(data);
        byte[] wire = CreateOwnerSign(data, redirect);
        ReadOnlyMemory<byte> encoded = Fdo11To0Codec.EncodeOwnerSign(
            encodedData, Convert.FromHexString(redirect), maxVoucherEntries: 1);
        await Assert.That(encoded.Span.SequenceEqual(wire)).IsTrue();
        Fdo11To0Codec.OwnerSign result = Fdo11To0Codec.ReadOwnerSign(wire, maxVoucherEntries: 1);
        Array.Fill(wire, (byte)0);

        await Assert.That(Convert.ToHexString(result.EncodedData.Span)).IsEqualTo(data);
        await Assert.That(Convert.ToHexString(result.EncodedVoucher.Span)).IsEqualTo(voucher);
        await Assert.That(Convert.ToHexString(result.EncodedRedirect.Span)).IsEqualTo(redirect);
        await Assert.That(Convert.ToHexString(result.Nonce.Span)).IsEqualTo(nonce);
        await Assert.That(result.WaitSeconds).IsEqualTo(90u);
    }

    [Test]
    [Arguments("8518C8" + VoucherFields + "81" + Sign1, Sign1)]
    [Arguments(VoucherPrefix + "80", Sign1)]
    [Arguments(VoucherPrefix + "82" + Sign1 + Sign1, Sign1)]
    [Arguments(VoucherPrefix + "81" + Sign1, "8440A041804101")]
    [Arguments(VoucherPrefix + "81" + Sign1, "D284408041804101")]
    public async Task OwnerSignRejectsOtherVoucherVersionsEntryBoundsAndMalformedRedirects(
        string voucher, string redirect)
    {
        byte[] wire = CreateOwnerSign("83" + voucher + "015000000000000000000000000000000000", redirect);
        await Assert.That(Rejects(() => Fdo11To0Codec.ReadOwnerSign(wire, maxVoucherEntries: 1))).IsTrue();
    }

    [Test]
    public async Task PersistedVoucherAllowsZeroEntriesButRequiresAKeyedHmacAndMatchingChainPresence()
    {
        ReadOnlyMemory<byte> encoded = Fdo11VoucherCodec.EncodeNew(
            Convert.FromHexString(Header),
            new FdoHashValue(FdoHashAlgorithm.HmacSha256, new byte[32]),
            Convert.FromHexString("F6"));
        await Assert.That(Convert.ToHexString(encoded.Span)).IsEqualTo(VoucherPrefix + "80");
        Fdo11VoucherCodec.Voucher voucher = Fdo11VoucherCodec.Decode(
            Convert.FromHexString(VoucherPrefix + "80"), minEntries: 0, maxEntries: 0);
        await Assert.That(voucher.Entries.Count).IsEqualTo(0);
        await Assert.That(Convert.ToHexString(voucher.Header.EncodedTag.Span)).IsEqualTo(Header);
        await Assert.That(Convert.ToHexString(voucher.EncodedCertificateChain.Span)).IsEqualTo("F6");
        await Assert.That(Rejects(() => Fdo11VoucherCodec.Decode(
            Convert.FromHexString("851865" + Header + "822F" + HmacBytes + "F680"), 0, 0))).IsTrue();
        await Assert.That(Rejects(() => Fdo11VoucherCodec.Decode(
            Convert.FromHexString("851865" + Header + "8205" + HmacBytes + "81410180"), 0, 0))).IsTrue();
        await Assert.That(Rejects(() => Fdo11VoucherCodec.EncodeNew(
            Convert.FromHexString(Header),
            new FdoHashValue(FdoHashAlgorithm.Sha256, new byte[32]),
            Convert.FromHexString("F6")))).IsTrue();
    }

    [Test]
    [Arguments(-16, "039058C6F2C0CB492C533B0A4D14EF77CC0F78ABCCCED5287D84A1A2011CFB81")]
    [Arguments(-43, "86229DC6D2FFBEAC7380744154AA700291C064352A0DBDC77B9ED3F2C8E1DAC4DC325867D39DDFF1D2629B7A393D47F6")]
    public async Task VoucherChainDigestUsesCertificateContentsInTheirWireOrder(int algorithm, string digest)
    {
        byte[] header = Convert.FromHexString(Header);
        var digestValue = new FdoHashValue((FdoHashAlgorithm)algorithm, Convert.FromHexString(digest));
        var writer = new CborWriter();
        byte[] contents = new byte[header[1] - 1 + digestValue.Encode().Length];
        header.AsSpan(2, header[1] - 1).CopyTo(contents);
        digestValue.Encode().Span.CopyTo(contents.AsSpan(header[1] - 1));
        writer.WriteByteString(contents);
        byte[] wrappedHeader = writer.Encode();
        var hmac = new FdoHashValue(FdoHashAlgorithm.HmacSha256, new byte[32]);
        Fdo11VoucherCodec.Voucher VoucherWithChain(string chain) => Fdo11VoucherCodec.Decode(
            Fdo11VoucherCodec.EncodeNew(wrappedHeader, hmac, Convert.FromHexString(chain)), 0, 0);

        Fdo11VoucherCodec.VerifyCertificateChainHash(VoucherWithChain("824101420203"));
        Fdo11VoucherCodec.VerifyCertificateChainHash(VoucherWithChain("8143010203"));
        bool rejected = false;
        try
        {
            Fdo11VoucherCodec.VerifyCertificateChainHash(VoucherWithChain("824202034101"));
        }
        catch (CryptographicException)
        {
            rejected = true;
        }

        await Assert.That(rejected).IsTrue();
    }

    [Test]
    public async Task RedirectVerificationUsesEmptyAadAndBindsTheExactTo0Data()
    {
        const string dataHex = "83" + VoucherPrefix + "81" + Sign1 + "015000000000000000000000000000000000";
        byte[] data = Convert.FromHexString(dataHex);
        ReadOnlyMemory<byte> addresses = Fdo11To0Codec.EncodeAddress(
            new FdoRendezvousAddress(null, "localhost", 80, FdoRendezvousTransportProtocol.Http));
        const string httpAddressesHex = "8184F6696C6F63616C686F7374185003";
        await Assert.That(Convert.ToHexString(addresses.Span)).IsEqualTo(httpAddressesHex);
        byte[] payload = EncodeRedirectPayload(addresses.Span, data);
        using ECDsa owner = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var codec = new FdoCoseSign1Codec();
        ReadOnlyMemory<byte> signed = Fdo11To0Codec.SignRedirect(
            addresses, data, owner, FdoCoseSignatureAlgorithm.ES256, FdoHashAlgorithm.Sha256);
        ReadOnlyMemory<byte> verifiedPayload = codec.Verify(
            FdoSignatureOperation.TO0OwnerSign, FdoCoseSignatureAlgorithm.ES256, owner, signed, FdoProtocolVersion.V11);
        await Assert.That(verifiedPayload.Span.SequenceEqual(payload)).IsTrue();
        Fdo11To0Codec.OwnerSign message = Fdo11To0Codec.ReadOwnerSign(
            Fdo11To0Codec.EncodeOwnerSign(data, signed, maxVoucherEntries: 1), maxVoucherEntries: 1);
        ReadOnlyMemory<byte> verifiedAddresses = Fdo11To0Codec.VerifyRedirect(
            message, owner, FdoCoseSignatureAlgorithm.ES256, FdoHashAlgorithm.Sha256);
        await Assert.That(Convert.ToHexString(verifiedAddresses.Span)).IsEqualTo(httpAddressesHex);
        await Assert.That(Convert.ToHexString(FdoCoseSigningInput.CreateToBeSigned(
            FdoSignatureOperation.TO0OwnerSign, Convert.FromHexString("A10126"), Convert.FromHexString("80"),
            FdoProtocolVersion.V11))).IsEqualTo("846A5369676E61747572653143A10126404180");

        data[^1] = 1;
        var altered = message with { EncodedData = data };
        await Assert.That(RejectsCrypto(() => Fdo11To0Codec.VerifyRedirect(
            altered, owner, FdoCoseSignatureAlgorithm.ES256, FdoHashAlgorithm.Sha256))).IsTrue();
        await Assert.That(RejectsCrypto(() => codec.Verify(
            FdoSignatureOperation.TO0OwnerSign, FdoCoseSignatureAlgorithm.ES256, owner, signed))).IsTrue();
        ReadOnlyMemory<byte> modernSignature = codec.Sign(
            FdoSignatureOperation.TO0OwnerSign, FdoCoseSignatureAlgorithm.ES256, owner, payload);
        await Assert.That(RejectsCrypto(() => Fdo11To0Codec.VerifyRedirect(
            message with { EncodedRedirect = modernSignature }, owner,
            FdoCoseSignatureAlgorithm.ES256, FdoHashAlgorithm.Sha256))).IsTrue();
    }

    [Test]
    public async Task Fdo11VoucherChainBindsTheExactPreviousEntryAndNeverAcceptsModernAad()
    {
        using ECDsa manufacturer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa intermediate = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa owner = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var keys = new FdoPublicKeyCodec();
        var signatures = new FdoCoseSign1Codec();
        byte[] guid = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        var writer = new CborWriter();
        writer.WriteStartArray(6);
        writer.WriteInt32(101);
        writer.WriteByteString(guid);
        writer.WriteEncodedValue(Convert.FromHexString("818182054A696C6F63616C686F7374"));
        writer.WriteTextString("device");
        writer.WriteEncodedValue(keys.Encode(manufacturer).Span);
        writer.WriteNull();
        writer.WriteEndArray();
        byte[] header = writer.Encode();
        writer.Reset();
        writer.WriteByteString(header);
        byte[] tag = writer.Encode();
        ReadOnlyMemory<byte> hmac = new FdoHashValue(FdoHashAlgorithm.HmacSha256, new byte[32]).Encode();
        byte[] firstLink = new byte[header.Length + hmac.Length];
        header.CopyTo(firstLink, 0);
        hmac.Span.CopyTo(firstLink.AsSpan(header.Length));
        byte[] headerInfo = new byte[guid.Length + 6];
        guid.CopyTo(headerInfo, 0);
        "device"u8.CopyTo(headerInfo.AsSpan(guid.Length));

        ReadOnlyMemory<byte> firstPayload = EntryPayload(firstLink, intermediate);
        ReadOnlyMemory<byte> first = Sign(firstPayload, manufacturer, FdoProtocolVersion.V11);
        ReadOnlyMemory<byte> second = Sign(EntryPayload(first.Span, owner), intermediate, FdoProtocolVersion.V11);
        using var verifier = new FdoOwnershipVoucherChainVerifier(tag, hmac, 2, version: FdoProtocolVersion.V11);
        verifier.AppendEntry(0, first);
        verifier.AppendEntry(1, second);
        await Assert.That(verifier.CompleteInternalConsistency(keys.Encode(owner)))
            .IsEqualTo((FdoHashAlgorithm?)FdoHashAlgorithm.Sha256);

        using var mixed = new FdoOwnershipVoucherChainVerifier(tag, hmac, 2, version: FdoProtocolVersion.V11);
        await Assert.That(RejectsCrypto(() =>
            mixed.AppendEntry(0, Sign(firstPayload, manufacturer, FdoProtocolVersion.V20)))).IsTrue();

        using var wrongLink = new FdoOwnershipVoucherChainVerifier(tag, hmac, 2, version: FdoProtocolVersion.V11);
        wrongLink.AppendEntry(0, first);
        ReadOnlyMemory<byte> wrongEntry = Sign(
            EntryPayload(firstPayload.Span, owner), intermediate, FdoProtocolVersion.V11);
        await Assert.That(RejectsCrypto(() => wrongLink.AppendEntry(1, wrongEntry)))
            .IsTrue();

        ReadOnlyMemory<byte> EntryPayload(ReadOnlySpan<byte> link, ECDsa nextKey)
        {
            var entry = new CborWriter();
            entry.WriteStartArray(4);
            entry.WriteEncodedValue(FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, link).Encode().Span);
            entry.WriteEncodedValue(FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, headerInfo).Encode().Span);
            entry.WriteNull();
            entry.WriteEncodedValue(keys.Encode(nextKey).Span);
            entry.WriteEndArray();
            return entry.Encode();
        }

        ReadOnlyMemory<byte> Sign(ReadOnlyMemory<byte> payload, ECDsa key, FdoProtocolVersion version) =>
            signatures.Sign(FdoSignatureOperation.OVEntry, FdoCoseSignatureAlgorithm.ES256, key, payload, version);
    }

    [Test]
    public async Task Fdo11LookupRetainsCoapAndCoapsWithTheirOwnDefaultPorts()
    {
        byte[] data = [0x80];
        using ECDsa owner = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(2);
        WriteAddress("coap.example", 4);
        WriteAddress("secure.example", 6);
        writer.WriteEndArray();
        ReadOnlyMemory<byte> signed = Fdo11To0Codec.SignRedirect(
            writer.Encode(), data, owner, FdoCoseSignatureAlgorithm.ES256, FdoHashAlgorithm.Sha256);

        FdoDeviceRendezvousResult result = FdoDeviceRendezvousResult.FromFdo11Blob(new byte[16], signed);

        await Assert.That(result.SignedRedirect.Span.SequenceEqual(signed.Span)).IsTrue();
        await Assert.That(result.CandidateAddresses.Count).IsEqualTo(2);
        await Assert.That(result.CandidateAddresses[0].Protocol).IsEqualTo(FdoRendezvousTransportProtocol.Coap);
        await Assert.That(result.CandidateAddresses[0].Port).IsEqualTo((ushort)5683);
        await Assert.That(result.CandidateAddresses[1].Protocol).IsEqualTo(FdoRendezvousTransportProtocol.Coaps);
        await Assert.That(result.CandidateAddresses[1].Port).IsEqualTo((ushort)5684);

        void WriteAddress(string dns, uint protocol)
        {
            writer.WriteStartArray(4);
            writer.WriteNull();
            writer.WriteTextString(dns);
            writer.WriteNull();
            writer.WriteUInt32(protocol);
            writer.WriteEndArray();
        }
    }

    [Test]
    [Arguments("80")]
    [Arguments("8184F6F6185001")]
    [Arguments("81844101F6185001")]
    [Arguments("8184F6696C6F63616C686F73740001")]
    [Arguments("8184F6696C6F63616C686F7374F607")]
    [Arguments("8185F6696C6F63616C686F7374F603F6")]
    public async Task RedirectRejectsInvalidAddressesEvenWithAValidOwnerSignature(string addresses)
    {
        const string dataHex = "83" + VoucherPrefix + "81" + Sign1 + "015000000000000000000000000000000000";
        byte[] data = Convert.FromHexString(dataHex);
        using ECDsa owner = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var codec = new FdoCoseSign1Codec();
        ReadOnlyMemory<byte> signed = codec.Sign(
            FdoSignatureOperation.TO0OwnerSign, FdoCoseSignatureAlgorithm.ES256, owner,
            EncodeRedirectPayload(Convert.FromHexString(addresses), data), FdoProtocolVersion.V11);
        Fdo11To0Codec.OwnerSign message = Fdo11To0Codec.ReadOwnerSign(
            Fdo11To0Codec.EncodeOwnerSign(data, signed, maxVoucherEntries: 1), maxVoucherEntries: 1);

        await Assert.That(Rejects(() => Fdo11To0Codec.VerifyRedirect(
            message, owner, FdoCoseSignatureAlgorithm.ES256, FdoHashAlgorithm.Sha256))).IsTrue();
    }

    private static byte[] EncodeRedirectPayload(ReadOnlySpan<byte> addresses, ReadOnlySpan<byte> data)
    {
        var writer = new CborWriter();
        writer.WriteStartArray(2);
        writer.WriteEncodedValue(addresses);
        writer.WriteEncodedValue(FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, data).Encode().Span);
        writer.WriteEndArray();
        return writer.Encode();
    }

    private static bool RejectsCrypto(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (CryptographicException)
        {
            return true;
        }
    }

    private static byte[] CreateOwnerSign(string data, string redirect)
    {
        var writer = new CborWriter();
        writer.WriteStartArray(2);
        writer.WriteByteString(Convert.FromHexString(data));
        writer.WriteEncodedValue(Convert.FromHexString(redirect));
        writer.WriteEndArray();
        return writer.Encode();
    }

    private static bool Rejects(Action action) => Rejects<CborContentException>(action);

    private static bool Rejects<TException>(Action action) where TException : Exception
    {
        try
        {
            action();
            return false;
        }
        catch (TException)
        {
            return true;
        }
    }
}
