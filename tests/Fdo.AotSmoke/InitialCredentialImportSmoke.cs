// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Enrollment;
using Fdo.Initialization;
using Fdo.Ownership;
using Fdo.Rendezvous;

namespace Fdo.Tests.Initialization;

/// <summary>Public-API fixture also compiled outside the repository against the exact Standard package.</summary>
[UnsupportedOSPlatform("browser")]
internal static class InitialCredentialImportSmoke
{
    internal static async Task RunAsync()
    {
        foreach (int bits in new[] { 256, 384 })
        {
            using var fixture = new Fixture(bits, bits, certificateManufacturer: bits == 384);
            await fixture.InitializeAsync().ConfigureAwait(false);
            using OpaqueHandle reopened = fixture.Reopen();
            FdoDeviceInitializeCredential imported = fixture.Import(reopened);
            Require(reopened.Calls == 0 && fixture.Effects == 7,
                "Import invoked HMAC, DI transport or persistence.");
            await fixture.RunReuseAsync(imported, reopened).ConfigureAwait(false);
        }

        using var rejected = new Fixture();
        await rejected.InitializeAsync().ConfigureAwait(false);
        using OpaqueHandle wrong = rejected.Reopen(wrongSecret: true);
        FdoDeviceInitializeCredential acceptedMetadata = rejected.Import(wrong);
        Require(wrong.Calls == 0, "Import tried to authenticate secret metadata.");
        await rejected.RunReuseAsync(acceptedMetadata, wrong, wrongSecret: true).ConfigureAwait(false);
        using OpaqueHandle correct = rejected.Reopen();
        await rejected.RunReuseAsync(rejected.Import(correct), correct, corruptDone2: true).ConfigureAwait(false);
        await rejected.RunReuseAsync(rejected.Import(correct), correct, wrongVersion: true).ConfigureAwait(false);
        Console.WriteLine("FDO 1.1 initial import: reopened opaque handle, TO1/TO2 reuse, " +
            "wrong-secret/Done2/version rejection passed; installed credential unchanged.");
    }

    internal static void Require(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }

    internal sealed class Fixture : IDisposable, IFdoDeviceInitializeHandler,
        IFdoManufacturerInitializeHandler, IFdoDeviceInitializeTransport
    {
        /// <summary>Two ordered directives, including a non-default RVDelaysec.</summary>
        internal static readonly byte[] Routes =
            Convert.FromHexString("828282054A696C6F63616C686F7374820D41078182054A696C6F63616C686F7374");
        private readonly byte[] _secret;
        private readonly ECDsa _ca = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly ECDsa _owner;
        private readonly X509Certificate2 _anchor;
        private readonly X509Certificate2 _leaf;
        private readonly X509Certificate2 _manufacturerCertificate;
        private readonly X509Certificate2? _ownerCertificate;
        private readonly FdoManufacturerInitializeProposal _proposal;
        private readonly OpaqueHandle _diHandle;
        private FdoManufacturerInitializeSession? _manufacturer;
        private FdoManufacturerInitializeVoucher? _voucher;
        private FdoDeviceInitializeCredential? _staged;
        private FdoDeviceInitializeCredential? _installed;

        internal Fixture(int deviceBits = 256, int manufacturerBits = 256,
            bool certificateManufacturer = false, bool includeRootCertificate = true)
        {
            DeviceKey = ECDsa.Create(Curve(deviceBits));
            ManufacturerKey = ECDsa.Create(Curve(manufacturerBits));
            _owner = ECDsa.Create(Curve(manufacturerBits));
            Algorithm = deviceBits == 384 || manufacturerBits == 384
                ? FdoDeviceHmacAlgorithm.HmacSha384 : FdoDeviceHmacAlgorithm.HmacSha256;
            _secret = RandomNumberGenerator.GetBytes(Algorithm == FdoDeviceHmacAlgorithm.HmacSha256 ? 32 : 64);
            _diHandle = Reopen();
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var ca = new CertificateRequest("CN=Initial import fixture CA", _ca, HashAlgorithmName.SHA256);
            ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            ca.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
            _anchor = ca.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
            var leaf = new CertificateRequest("CN=Initial import Device", DeviceKey, Hash(deviceBits));
            leaf.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            leaf.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            _leaf = leaf.Create(_anchor.SubjectName, X509SignatureGenerator.CreateForECDsa(_ca),
                now.AddHours(-1), now.AddHours(1), [1, 2, 3]);
            var manufacturer = new CertificateRequest("CN=Initial import Manufacturer", ManufacturerKey,
                Hash(manufacturerBits));
            _manufacturerCertificate = manufacturer.CreateSelfSigned(now.AddHours(-1), now.AddHours(1));
            if (certificateManufacturer)
            {
                var owner = new CertificateRequest("CN=Initial import Owner", _owner, Hash(manufacturerBits));
                _ownerCertificate = owner.CreateSelfSigned(now.AddHours(-1), now.AddHours(1));
            }

            ReadOnlyMemory<byte>[] chain = includeRootCertificate
                ? [_leaf.RawData, _anchor.RawData] : [_leaf.RawData];
            _proposal = certificateManufacturer
                ? FdoManufacturerInitializeProposal.CreateFdo11WithOwnerCertificateChain(
                    "persisted-initial-device", [_manufacturerCertificate.RawData], chain, Routes)
                : FdoManufacturerInitializeProposal.CreateFdo11WithCoseKey(
                    "persisted-initial-device", ManufacturerKey, chain, Routes);
        }

        internal ECDsa DeviceKey { get; }
        internal ECDsa ManufacturerKey { get; }
        internal FdoDeviceHmacAlgorithm Algorithm { get; }
        internal Guid RecordId { get; } = new("01234567-89ab-cdef-0123-456789abcdef");
        internal byte[] Header { get; private set; } = [];
        internal byte[] GuidBytes { get; private set; } = [];
        internal byte[] ManufacturerHash { get; private set; } = [];
        internal byte[] Chain => _proposal.EncodedDeviceCertificateChain.ToArray();
        internal byte[] Leaf => _leaf.RawData;
        internal byte[] Anchor => _anchor.RawData;
        internal int Effects { get; private set; }
        internal int LastProofs { get; private set; }
        internal bool LastDone2 { get; private set; }
        internal bool LastCompleted { get; private set; }
        internal int LastHelloCount { get; private set; }
        internal FdoDeviceInitializeCredential Installed => _installed ??
            throw new InvalidOperationException("Run real DI first.");

        internal async Task InitializeAsync()
        {
            _manufacturer = new FdoManufacturerInitializeSession(new FdoManufacturerInitializeOptions
            {
                ProtocolVersion = 101,
                Handler = this,
                UseVoucherHeaderHmac = true,
            });
            var device = new FdoDeviceInitializeSession(new FdoDeviceInitializeOptions
            {
                ProtocolVersion = 101,
                AttestationKey = DeviceKey,
                Handler = this,
                UseVoucherHeaderHmac = true,
            });
            FdoDeviceInitializeCredential result = await device.RunAsync(this).ConfigureAwait(false);
            Require(ReferenceEquals(result, _installed) && _voucher is not null,
                "DI did not persist and install the paired credential.");
            // Model a protected host record, not another constructor path or synthesized header.
            Header = result.EncodedVoucherHeaderTag.ToArray();
            GuidBytes = result.DeviceGuid.ToArray();
            ManufacturerHash = result.EncodedManufacturerKeyHash.ToArray();
        }

        internal OpaqueHandle Reopen(bool wrongSecret = false)
        {
            byte[] copy = (byte[])_secret.Clone();
            if (wrongSecret)
            {
                copy[0] ^= 1;
            }

            return new OpaqueHandle(copy, Algorithm);
        }

        internal Fdo11InitialDeviceCredentialOptions Options(
            IFdoDeviceInitializeHmacSecret handle,
            byte[]? header = null, byte[]? guid = null, byte[]? digest = null, byte[]? chain = null,
            ECDsa? key = null, Guid? recordId = null)
        {
            return new Fdo11InitialDeviceCredentialOptions
            {
                ProvisioningRecordId = recordId ?? RecordId,
                EncodedVoucherHeaderTag = header ?? Header,
                ExpectedDeviceGuid = guid ?? GuidBytes,
                EncodedExpectedManufacturerKeyHash = digest ?? ManufacturerHash,
                EncodedDeviceCertificateChain = chain ?? Chain,
                AttestationKey = key ?? DeviceKey,
                HmacSecret = handle,
            };
        }

        internal FdoDeviceInitializeCredential Import(IFdoDeviceInitializeHmacSecret handle)
        {
            FdoDeviceInitializeCredential imported = Fdo11InitialDeviceCredential.ImportAuthorized(Options(handle));
            Require(imported.EncodedVoucherHeaderTag.Span.SequenceEqual(Header) &&
                imported.DeviceGuid.Span.SequenceEqual(GuidBytes) &&
                imported.EncodedManufacturerKeyHash.Span.SequenceEqual(ManufacturerHash) &&
                imported.EncodedRendezvousInfo.Span.SequenceEqual(Routes) &&
                imported.DeviceInfo == "persisted-initial-device" && imported.VoucherHmacAlgorithm == Algorithm,
                "Import changed exact persisted provisioning material.");
            return imported;
        }

        internal async Task RunReuseAsync(FdoDeviceInitializeCredential credential, OpaqueHandle handle,
            bool wrongSecret = false, bool corruptDone2 = false, bool wrongVersion = false)
        {
            int callsBefore = handle.Calls;
            byte[] savedHeader = credential.EncodedVoucherHeaderTag.ToArray();
            byte[] savedGuid = credential.DeviceGuid.ToArray();
            byte[] savedHash = credential.EncodedManufacturerKeyHash.ToArray();
            byte[] savedRv = credential.EncodedRendezvousInfo.ToArray();
            Require(credential.RunId == RecordId && credential.Active && credential.ProtocolVersion == 101 &&
                ReferenceEquals(credential.VoucherHmacSecret, handle) &&
                !ReferenceEquals(Installed.VoucherHmacSecret, handle),
                "Import did not retain the reopened handle or record identity.");
            FdoTransferredOwnershipVoucher sold = _ownerCertificate is { } ownerCertificate
                ? FdoOwnershipVoucherTransfer.ExtendFdo11WithCertificateChain(
                    _voucher!.EncodedVoucher, ManufacturerKey, [ownerCertificate.RawData])
                : FdoOwnershipVoucherTransfer.ExtendFdo11WithCoseKey(
                    _voucher!.EncodedVoucher, ManufacturerKey, _owner);
            ReadOnlyMemory<byte> manufacturerKey = ReadHeaderFields(savedHeader)[4];
            var store = new Store();
            var address = new FdoRendezvousAddress(
                new byte[] { 192, 0, 2, 1 }, "owner.example.test", 8443, FdoRendezvousTransportProtocol.Https);
            var serverOptions = new FdoRendezvousServerOptions
            {
                ProtocolVersion = 101,
                TrustedManufacturerKey = manufacturerKey,
                DeviceTrustAnchor = _anchor.RawData,
                DeviceRevocationMode = X509RevocationMode.NoCheck,
                RegistrationStore = store,
                MaxWaitSeconds = 120,
                TimeProvider = new FixtureClock(DateTimeOffset.UtcNow),
                UseProvisionalPairedProfile = false,
            };
            using (var registrationServer = new FdoRendezvousServerSession(
                serverOptions, FdoRendezvousProtocol.OwnerRegistration))
            {
                var registration = new FdoOwnerRendezvousSession(new FdoOwnerRendezvousOptions
                {
                    ProtocolVersion = 101,
                    EncodedVoucherHeaderTag = sold.EncodedVoucherHeaderTag,
                    EncodedVoucherHeaderHmac = sold.EncodedVoucherHeaderHmac,
                    EncodedVoucherEntries = sold.EncodedVoucherEntries,
                    EncodedDeviceCertificateChain = sold.EncodedDeviceCertificateChain,
                    TrustedManufacturerKey = manufacturerKey,
                    DeviceTrustAnchor = _anchor.RawData,
                    DeviceRevocationMode = X509RevocationMode.NoCheck,
                    OwnerSigningKey = _owner,
                    OwnerAddress = address,
                    WaitSeconds = 120,
                    UseProvisionalPairedProfile = false,
                });
                uint wait = await registration.RunAsync(new RendezvousTransport(registrationServer))
                    .ConfigureAwait(false);
                Require(wait == 120 && store.Writes == 1, "Version-101 TO0 registration failed.");
            }

            using var lookupServer = new FdoRendezvousServerSession(serverOptions, FdoRendezvousProtocol.DeviceLookup);
            var lookup = new FdoDeviceRendezvousSession(new FdoDeviceRendezvousOptions
            {
                ProtocolVersion = 101,
                DeviceGuid = credential.DeviceGuid,
                AttestationKey = DeviceKey,
                UseProvisionalPairedProfile = false,
            });
            var lookupTransport = new RendezvousTransport(lookupServer);
            FdoDeviceRendezvousResult redirect = await lookup.RunAsync(lookupTransport).ConfigureAwait(false);
            Require(redirect.ProtocolVersion == 101 && lookupTransport.Calls == 2 && store.Reads > 0 &&
                redirect.CandidateAddress.DnsName == address.DnsName &&
                redirect.CandidateAddress.Port == address.Port &&
                redirect.CandidateAddress.Protocol == address.Protocol &&
                redirect.CandidateAddress.IpAddress!.Value.Span.SequenceEqual(address.IpAddress!.Value.Span),
                "Certificate-backed TO1 did not return the registered Owner.");

            // Explicit host approval of reuse and the candidate; no bypass or version fallback.
            var device = new Fdo11DeviceReuseSession(credential, redirect, DeviceKey,
                new FdoDeviceMetadata("test", "test", "1", "fixture", ":", "elf"));
            using var owner = new Fdo11OwnerReuseSession(sold.EncodedVoucher, _owner,
                manufacturerKey, _anchor.RawData, X509RevocationMode.NoCheck);
            var transport = new To2Transport(owner, corruptDone2, wrongVersion);
            LastCompleted = false;
            bool rejected = false;
            try
            {
                await device.RunAsync(transport).ConfigureAwait(false);
                LastCompleted = true; // RunAsync returns only after authenticating Done2.
            }
            catch (CryptographicException) when (wrongSecret || corruptDone2)
            {
                rejected = true;
            }
            catch (CborContentException) when (wrongVersion)
            {
                rejected = true;
            }

            LastProofs = transport.Proofs;
            LastDone2 = transport.Done2;
            LastHelloCount = transport.Hellos;
            Require(rejected == (wrongSecret || corruptDone2 || wrongVersion),
                "TO2 completion/rejection did not match the selected fault.");
            Require(transport.Proofs == (wrongSecret || wrongVersion ? 0 : 1) &&
                transport.Done2 == (!wrongSecret && !wrongVersion) && transport.Hellos == 1,
                "The Device proved itself before verification, or Done2 was not exercised.");
            Require(handle.Calls == callsBefore + (wrongVersion ? 0 : 1),
                "TO2 did not defer voucher HMAC verification to the reopened handle.");
            if (!wrongVersion)
            {
                byte[] contents = new CborReader(savedHeader).ReadByteString();
                Require(handle.LastInput.AsSpan().SequenceEqual(contents),
                    "Voucher HMAC input included a wrapper or changed the exact header contents.");
            }

            Require(credential.Active && credential.ProtocolVersion == 101 && credential.RunId == RecordId &&
                credential.DeviceInfo == "persisted-initial-device" && credential.VoucherHmacAlgorithm == Algorithm &&
                credential.EncodedVoucherHeaderTag.Span.SequenceEqual(savedHeader) &&
                credential.DeviceGuid.Span.SequenceEqual(savedGuid) &&
                credential.EncodedManufacturerKeyHash.Span.SequenceEqual(savedHash) &&
                credential.EncodedRendezvousInfo.Span.SequenceEqual(savedRv) &&
                ReferenceEquals(credential.VoucherHmacSecret, handle) && Effects == 7 &&
                Installed.EncodedVoucherHeaderTag.Span.SequenceEqual(savedHeader),
                "Reuse/rejection changed the installed credential or invoked persistence/DI.");
        }

        internal static byte[][] ReadHeaderFields(ReadOnlyMemory<byte> header)
        {
            var reader = new CborReader(new CborReader(header).ReadByteString());
            Require(reader.ReadStartArray() == 6, "Expected six header fields.");
            var fields = new byte[6][];
            for (int i = 0; i < fields.Length; i++)
            {
                fields[i] = reader.ReadEncodedValue().ToArray();
            }

            reader.ReadEndArray();
            return fields;
        }

        internal static byte[] ReplaceHeaderField(ReadOnlyMemory<byte> header, int field, ReadOnlySpan<byte> value)
        {
            byte[][] fields = ReadHeaderFields(header);
            fields[field] = value.ToArray();
            var writer = new CborWriter();
            writer.WriteStartArray(6);
            foreach (byte[] bytes in fields)
            {
                writer.WriteEncodedValue(bytes);
            }

            writer.WriteEndArray();
            byte[] contents = writer.Encode();
            writer.Reset();
            writer.WriteByteString(contents);
            return writer.Encode();
        }

        public ValueTask<IFdoDeviceInitializeHmacSecret> AuthorizeAndReserveAsync(
            Guid runId, IFdoDeviceInitializeTransport transport, CancellationToken cancellationToken)
        {
            Require(ReferenceEquals(transport, this) && _installed is null, "Unauthorized/repeated DI.");
            Effects++;
            return ValueTask.FromResult<IFdoDeviceInitializeHmacSecret>(_diHandle);
        }

        public ValueTask StageAsync(FdoDeviceInitializeCredential credential, CancellationToken cancellationToken)
        {
            Effects++;
            _staged = credential;
            return ValueTask.CompletedTask;
        }

        public ValueTask InstallAsync(FdoDeviceInitializeCredential credential, CancellationToken cancellationToken)
        {
            Require(ReferenceEquals(_staged, credential) && _voucher is not null,
                "DI installed before voucher persistence.");
            Effects++;
            _installed = credential;
            return ValueTask.CompletedTask;
        }

        public ValueTask<FdoManufacturerInitializeProposal> AuthorizeAndPrepareAsync(
            FdoManufacturerInitializeRequest request, CancellationToken cancellationToken)
        {
            Effects++;
            return ValueTask.FromResult(_proposal);
        }

        public ValueTask PersistVoucherAsync(
            FdoManufacturerInitializeVoucher voucher, CancellationToken cancellationToken)
        {
            Effects++;
            _voucher = voucher;
            return ValueTask.CompletedTask;
        }

        public async ValueTask<FdoDeviceInitializeResponse> SendAsync(ushort protocolVersion,
            FdoDeviceInitializeMessageType messageType, ReadOnlyMemory<byte> encodedBody,
            CancellationToken cancellationToken)
        {
            Effects++;
            Require(protocolVersion == 101, "DI switched versions.");
            FdoDeviceInitializeResponse response = await _manufacturer!.ProcessAsync(
                protocolVersion, messageType, encodedBody, cancellationToken).ConfigureAwait(false);
            _manufacturer.ConfirmResponseSent();
            return response;
        }

        public void Dispose()
        {
            _manufacturer?.Dispose();
            _diHandle.Dispose();
            CryptographicOperations.ZeroMemory(_secret);
            DeviceKey.Dispose();
            ManufacturerKey.Dispose();
            _owner.Dispose();
            _leaf.Dispose();
            _anchor.Dispose();
            _manufacturerCertificate.Dispose();
            _ownerCertificate?.Dispose();
            _ca.Dispose();
        }

        private static ECCurve Curve(int bits) =>
            bits == 256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384;
        private static HashAlgorithmName Hash(int bits) =>
            bits == 256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384;
    }

    /// <summary>Non-exporting secret handle reopened independently through the fixture host store.</summary>
    /// <param name="secret">The fixture store's protected secret copy.</param>
    /// <param name="algorithm">The algorithm declared by the store.</param>
    internal sealed class OpaqueHandle(byte[] secret, FdoDeviceHmacAlgorithm algorithm)
        : IFdoDeviceInitializeHmacSecret, IDisposable
    {
        internal int Calls { get; private set; }
        internal byte[] LastInput { get; private set; } = [];
        internal bool Disposed { get; private set; }
        internal FdoDeviceHmacAlgorithm? DeclaredAlgorithm { get; set; }
        internal int? DeclaredSize { get; set; }
        public FdoDeviceHmacAlgorithm Algorithm => DeclaredAlgorithm ?? algorithm;
        public int KeySizeInBytes => DeclaredSize ?? secret.Length;

        public ValueTask<ReadOnlyMemory<byte>> ComputeAsync(
            ReadOnlyMemory<byte> encodedHeaderContents, CancellationToken cancellationToken)
        {
            ObjectDisposedException.ThrowIf(Disposed, this);
            cancellationToken.ThrowIfCancellationRequested();
            Calls++;
            LastInput = encodedHeaderContents.ToArray();
            return ValueTask.FromResult<ReadOnlyMemory<byte>>(algorithm == FdoDeviceHmacAlgorithm.HmacSha256
                ? HMACSHA256.HashData(secret, encodedHeaderContents.Span)
                : HMACSHA384.HashData(secret, encodedHeaderContents.Span));
        }

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(secret);
            Disposed = true;
        }
    }

    private sealed class FixtureClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class Store : IFdoRendezvousRegistrationStore
    {
        private FdoRendezvousRegistration? _registration;
        internal int Writes { get; private set; }
        internal int Reads { get; private set; }
        public ValueTask StoreAsync(FdoRendezvousRegistration registration, CancellationToken cancellationToken)
        {
            Writes++;
            _registration = registration;
            return ValueTask.CompletedTask;
        }

        public ValueTask<FdoRendezvousRegistration?> FindAsync(
            ReadOnlyMemory<byte> deviceGuid, CancellationToken cancellationToken)
        {
            Reads++;
            return ValueTask.FromResult(_registration is { } stored &&
                stored.DeviceGuid.Span.SequenceEqual(deviceGuid.Span) ? stored : null);
        }
    }

    private sealed class RendezvousTransport(FdoRendezvousServerSession server) : IFdoRendezvousTransport
    {
        internal int Calls { get; private set; }
        public async ValueTask<FdoRendezvousResponse> SendAsync(ushort protocolVersion,
            FdoRendezvousMessageType messageType, ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            Require(protocolVersion == 101, "Rendezvous automatically switched versions.");
            Calls++;
            FdoRendezvousResponse response = await server.ProcessAsync(
                protocolVersion, messageType, encodedBody, cancellationToken: cancellationToken).ConfigureAwait(false);
            Require(response.ProtocolVersion == 101, "Rendezvous replied with another version.");
            server.ConfirmResponseSent();
            return response;
        }
    }

    private sealed class To2Transport(Fdo11OwnerReuseSession owner, bool corruptDone2, bool wrongVersion)
        : IFdoDeviceTransport
    {
        internal int Proofs { get; private set; }
        internal int Hellos { get; private set; }
        internal bool Done2 { get; private set; }
        public ValueTask<FdoOwnerResponse> SendAsync(ushort protocolVersion, FdoTo2MessageType messageType,
            ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            Require(protocolVersion == 101, "TO2 automatically switched versions.");
            if (messageType == FdoTo2MessageType.HelloDevice11)
            {
                Hellos++;
            }

            if (messageType == FdoTo2MessageType.ProveDevice11)
            {
                Proofs++;
            }

            // Error reporting is a terminal message, not another attempt with a different version.
            if ((ushort)messageType == 255)
            {
                return ValueTask.FromResult(new FdoOwnerResponse(101, messageType, encodedBody));
            }

            FdoOwnerResponse response = owner.Process(protocolVersion, messageType, encodedBody);
            Require(response.ProtocolVersion == 101, "Owner replied with another version.");
            if (wrongVersion)
            {
                return ValueTask.FromResult(new FdoOwnerResponse(200, response.MessageType, response.EncodedBody));
            }

            if (response.MessageType == FdoTo2MessageType.Done2)
            {
                Done2 = true;
                if (corruptDone2)
                {
                    byte[] damaged = response.EncodedBody.ToArray();
                    damaged[^1] ^= 1;
                    response = new FdoOwnerResponse(101, response.MessageType, damaged);
                }
            }

            return ValueTask.FromResult(response);
        }
    }
}
