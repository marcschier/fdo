// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Enrollment;
using Fdo.Initialization;
using Fdo.Ownership;
using Fdo.Rendezvous;
using Fdo.Serialization;
using Fdo.Transport.Http;

namespace Fdo.PeerProbe;

internal static partial class Program
{
    private const string ReverseDeviceInfo = "fdo-go-device-fixture";

    private enum RsaPssEncoding
    {
        None = 0,
        Spki = 1,
        CoseKey = 2,
    }

    private static async Task<int> RunReverseDeviceInitializeAsync(
        Uri address, bool runLookup, bool runReuse, string? replacementExchange, bool useEcCoseKey,
        int? provisionedDeviceKeySize, RsaPssEncoding pssEncoding, CancellationToken cancellationToken)
    {
        const string credentialPath = "reverse-device.cbor";
        bool useCoseKey = useEcCoseKey || pssEncoding == RsaPssEncoding.CoseKey;
        string phase = provisionedDeviceKeySize.HasValue ? "provision" : "DI";
        string? exchange = provisionedDeviceKeySize switch
        {
            256 => "ECDH384",
            384 => "ECDH256",
            null => replacementExchange,
            _ => throw new ArgumentOutOfRangeException(nameof(provisionedDeviceKeySize)),
        };
        try
        {
            using ECDsa caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using AsymmetricAlgorithm manufacturerKey = CreateReverseOwnerKey(exchange);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var authority = new CertificateRequest("CN=FDO Go Device fixture CA", caKey, HashAlgorithmName.SHA256);
            authority.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            authority.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
            using X509Certificate2 ca = authority.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(1));
            byte[] rendezvousInfo = EncodeReverseDeviceRendezvous(address);
            using HttpListener listener = StartReverseListener(address);
            if (provisionedDeviceKeySize is int deviceKeySize)
            {
                if (manufacturerKey is not ECDsa ecKey || ecKey.KeySize == deviceKeySize)
                {
                    throw new InvalidOperationException("Expected different Device and Manufacturer curves.");
                }

                FdoManufacturerInitializeVoucher seeded = await ProvisionReverseMixedCredentialAsync(
                    credentialPath, ecKey, ca, now, rendezvousInfo, deviceKeySize, cancellationToken)
                    .ConfigureAwait(false);
                Console.WriteLine("version=101 phase=provision outcome=complete " +
                    $"device-key=P-{deviceKeySize} manufacturer-key=P-{ecKey.KeySize}");
                phase = "TO2";
                await RunReverseDeviceLookupAsync(listener, address, seeded, ecKey, ca, now, credentialPath,
                    exchange, runReuse, deviceKeySize, RsaPssEncoding.None, cancellationToken).ConfigureAwait(false);
                return 0;
            }

            var station = new RegistrationStation(request =>
                PrepareGoDeviceVoucher(request, manufacturerKey, ca, rendezvousInfo, now, useCoseKey, pssEncoding));
            var manufacturer = new FdoManufacturerInitializeSession(new FdoManufacturerInitializeOptions
            {
                ProtocolVersion = 101,
                Handler = station,
                MaxMessageSize = MaxMessageSize,
                UseVoucherHeaderHmac = true
            });
            using var binding = FdoHttpServerSession.ForManufacturer(manufacturer, MaxMessageSize);
            (FdoHttpServerResponse done, _) = await ExchangeReverseAsync(listener, binding,
                token => RunGoPeerAsync(token, "client", "-di", address.AbsoluteUri, "-di-key", "ec256",
                    "-di-key-enc", useCoseKey ? "cose" : "x509", "-blob", credentialPath), cancellationToken)
                .ConfigureAwait(false);
            FdoManufacturerInitializeVoucher? voucher = station.Voucher;
            if (done.MessageType != (ushort)FdoDeviceInitializeMessageType.Done ||
                !manufacturer.VoucherPersistenceStarted || !manufacturer.DoneHandoffConfirmed ||
                voucher is null || !ReferenceEquals(voucher, manufacturer.PersistedVoucher))
            {
                throw new InvalidOperationException(".NET Manufacturer did not retain the Go Device's voucher.");
            }

            var keys = new FdoPublicKeyCodec();
            ReadOnlyMemory<byte> manufacturerPublicKey = useCoseKey && manufacturerKey is ECDsa ec
                ? keys.EncodeFdo11CoseKey(ec) : EncodeReverseOwnerKey(manufacturerKey, pssEncoding);
            await VerifyGoDeviceCredentialAsync(credentialPath, voucher.DeviceGuid, voucher.EncodedVoucherHeaderTag,
                voucher.EncodedVoucherHeaderHmac, manufacturerPublicKey, rendezvousInfo,
                cancellationToken).ConfigureAwait(false);
            Console.WriteLine(
                "version=101 phase=DI outcome=complete device=go manufacturer=dotnet credential=installed");
            if (runLookup || runReuse || replacementExchange is not null)
            {
                phase = runReuse || replacementExchange is not null ? "TO2" : "TO1";
                await RunReverseDeviceLookupAsync(listener, address, voucher, manufacturerKey, ca, now, credentialPath,
                    replacementExchange, runReuse, 256, pssEncoding, cancellationToken).ConfigureAwait(false);
            }

            return 0;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            Console.Error.WriteLine($"version=101 phase={phase} outcome=rejected reason={exception.GetType().Name}");
            Console.Error.WriteLine(exception.Message);
            return 1;
        }
    }

    private static async Task<FdoManufacturerInitializeVoucher> ProvisionReverseMixedCredentialAsync(
        string credentialPath, ECDsa manufacturerKey, X509Certificate2 ca, DateTimeOffset now,
        ReadOnlyMemory<byte> rendezvousInfo, int deviceKeySize, CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new PlatformNotSupportedException("The Go peer provisioning fixture requires Linux.");
        }

        using ECDsa deviceKey = ECDsa.Create(deviceKeySize == 256
            ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest("CN=FDO Go Device fixture", deviceKey, HashAlgorithmName.SHA256);
        using X509Certificate2 certificate = IssueReverseDeviceCertificate(request.PublicKey, ca, now);
        var station = new RegistrationStation(_ => FdoManufacturerInitializeProposal.CreateFdo11(
            ReverseDeviceInfo, manufacturerKey, [certificate.RawData], rendezvousInfo));
        using var manufacturer = new FdoManufacturerInitializeSession(new FdoManufacturerInitializeOptions
        {
            ProtocolVersion = 101,
            Handler = station,
            MaxMessageSize = MaxMessageSize,
            UseVoucherHeaderHmac = true,
        });
        var transport = new StationTransport(manufacturer);
        FdoDeviceInitializeResponse reply = await transport.SendAsync(
            101, FdoDeviceInitializeMessageType.AppStart, new byte[] { 0x81, 0x41, 0xf6 }, cancellationToken)
            .ConfigureAwait(false);
        if (reply.MessageType != FdoDeviceInitializeMessageType.SetCredentials ||
            manufacturer.PreparedProposal is not { } proposal)
        {
            throw new InvalidOperationException("The Manufacturer did not prepare the fixture voucher.");
        }

        byte[] secret = RandomNumberGenerator.GetBytes(64);
        var writer = new CborWriter(CborConformanceMode.Canonical);
        try
        {
            var header = new CborReader(proposal.EncodedVoucherHeaderTag, CborConformanceMode.Canonical);
            writer.WriteStartArray(1);
            writer.WriteStartArray(2);
            writer.WriteInt32(6); // HMAC-SHA384
            writer.WriteByteString(HMACSHA384.HashData(secret, header.ReadDefiniteLengthByteString().Span));
            writer.WriteEndArray();
            writer.WriteEndArray();
            FdoDeviceInitializeResponse done = await transport.SendAsync(
                101, FdoDeviceInitializeMessageType.SetHmac, writer.Encode(), cancellationToken)
                .ConfigureAwait(false);
            if (done.MessageType != FdoDeviceInitializeMessageType.Done ||
                !manufacturer.DoneHandoffConfirmed || station.Voucher is not { } voucher ||
                !ReferenceEquals(voucher, manufacturer.PersistedVoucher))
            {
                throw new InvalidOperationException("The Manufacturer did not accept the fixture HMAC.");
            }

            writer.Reset();
            writer.WriteStartArray(8);
            writer.WriteBoolean(true);
            writer.WriteUInt32(101);
            writer.WriteTextString(ReverseDeviceInfo);
            writer.WriteByteString(voucher.DeviceGuid.Span);
            writer.WriteEncodedValue(rendezvousInfo.Span);
            writer.WriteStartArray(2);
            writer.WriteInt32(-43); // SHA-384
            writer.WriteByteString(SHA384.HashData(EncodeReverseOwnerKey(manufacturerKey).Span));
            writer.WriteEndArray();
            writer.WriteByteString(secret);
            byte[] pkcs8 = deviceKey.ExportPkcs8PrivateKey();
            try
            {
                writer.WriteByteString(pkcs8);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }

            writer.WriteEndArray();
            byte[] blob = writer.Encode();
            try
            {
                await using var file = new FileStream(credentialPath, new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                });
                await file.WriteAsync(blob, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(blob);
            }

            return voucher;
        }
        finally
        {
            writer.Reset();
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    private static async Task RunReverseDeviceLookupAsync(
        HttpListener listener, Uri address, FdoManufacturerInitializeVoucher original,
        AsymmetricAlgorithm manufacturerKey, X509Certificate2 trustAnchor, DateTimeOffset now,
        string credentialPath, string? replacementExchange, bool runReuse, int deviceKeySize,
        RsaPssEncoding pssEncoding, CancellationToken cancellationToken)
    {
        const uint lifetime = 120;
        using AsymmetricAlgorithm ownerKey = CreateReverseOwnerKey(replacementExchange);
        FdoTransferredOwnershipVoucher voucher = (manufacturerKey, ownerKey) switch
        {
            (ECDsa manufacturer, ECDsa ownerSigning) =>
                FdoOwnershipVoucherTransfer.ExtendFdo11(original.EncodedVoucher, manufacturer, ownerSigning),
            (RSA manufacturer, RSA ownerSigning) when pssEncoding == RsaPssEncoding.CoseKey =>
                FdoOwnershipVoucherTransfer.ExtendFdo11WithCoseRsaPssKey(
                    original.EncodedVoucher, manufacturer, ownerSigning),
            (RSA manufacturer, RSA ownerSigning) =>
                FdoOwnershipVoucherTransfer.ExtendFdo11Rsa(original.EncodedVoucher, manufacturer, ownerSigning),
            _ => throw new InvalidOperationException("The fixture Owner and Manufacturer key types do not match."),
        };
        ReadOnlyMemory<byte> manufacturerPublicKey = EncodeReverseOwnerKey(manufacturerKey, pssEncoding);
        var store = new ReverseRegistrationStore();
        var options = new FdoRendezvousServerOptions
        {
            ProtocolVersion = 101,
            TrustedManufacturerKey = manufacturerPublicKey,
            DeviceTrustAnchor = trustAnchor.RawData,
            DeviceRevocationMode = X509RevocationMode.NoCheck,
            RegistrationStore = store,
            MaxWaitSeconds = lifetime,
            MaxVoucherEntries = 1,
            MaxMessageSize = MaxMessageSize,
            TimeProvider = new FixtureClock(now),
            UseProvisionalPairedProfile = false,
        };
        var owner = new FdoOwnerRendezvousSession(new FdoOwnerRendezvousOptions
        {
            ProtocolVersion = 101,
            EncodedVoucherHeaderTag = voucher.EncodedVoucherHeaderTag,
            EncodedVoucherHeaderHmac = voucher.EncodedVoucherHeaderHmac,
            EncodedVoucherEntries = voucher.EncodedVoucherEntries,
            EncodedDeviceCertificateChain = voucher.EncodedDeviceCertificateChain,
            TrustedManufacturerKey = manufacturerPublicKey,
            DeviceTrustAnchor = trustAnchor.RawData,
            DeviceRevocationMode = X509RevocationMode.NoCheck,
            OwnerSigningKey = ownerKey,
            OwnerAddress = new FdoRendezvousAddress(IPAddress.Loopback.GetAddressBytes(), null,
                (ushort)address.Port, FdoRendezvousTransportProtocol.Http),
            WaitSeconds = lifetime,
            MaxMessageSize = MaxMessageSize,
            UseProvisionalPairedProfile = false,
        });
        using var registrar = new FdoRendezvousServerSession(options, FdoRendezvousProtocol.OwnerRegistration);
        using var registrarBinding = FdoHttpServerSession.ForRendezvous(registrar, MaxMessageSize);
        (_, uint wait) = await ExchangeReverseAsync(listener, registrarBinding,
            token => FdoHttp.RunOwnerRendezvousAsync(owner, address, MaxMessageSize, token).AsTask(),
            cancellationToken).ConfigureAwait(false);
        FdoRendezvousRegistration registered = store.Registration
            ?? throw new InvalidOperationException("The .NET Owner did not register the Go Device.");
        if (wait != lifetime || !registrar.FinalResponseHandoffConfirmed ||
            !registered.DeviceGuid.Span.SequenceEqual(original.DeviceGuid.Span))
        {
            throw new InvalidOperationException("The .NET Owner registration did not match the Go Device.");
        }

        using var resolver = new FdoRendezvousServerSession(options, FdoRendezvousProtocol.DeviceLookup);
        using var resolverBinding = FdoHttpServerSession.ForRendezvous(resolver, MaxMessageSize);
        if (runReuse)
        {
            if (ownerKey is not ECDsa reuseKey)
            {
                throw new InvalidOperationException("The reuse fixture requires an ECDSA Owner.");
            }

            await RunReverseDeviceReuseAsync(listener, resolverBinding, registered, voucher, reuseKey,
                trustAnchor, credentialPath, deviceKeySize, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (replacementExchange is not null)
        {
            await RunReverseDeviceReplacementAsync(listener, resolverBinding, registered, voucher, ownerKey,
                replacementExchange, trustAnchor, address, credentialPath, pssEncoding, cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        (FdoHttpServerResponse redirect, string output) = await ExchangeReverseAsync(listener, resolverBinding,
            token => RunGoPeerAsync(token, "client", "-blob", credentialPath, "-rv-only", "-kex", "ECDH256"),
            cancellationToken).ConfigureAwait(false);
        if (!resolver.FinalResponseHandoffConfirmed ||
            redirect.MessageType != (ushort)FdoRendezvousMessageType.Redirect ||
            !redirect.EncodedBody.Span.SequenceEqual(registered.SignedRedirect.Span) ||
            !output.Contains("TO1 Blob:", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("The Go Device did not retrieve the registered .NET Owner redirect.");
        }

        Console.WriteLine("version=101 phase=TO1 outcome=complete device=go rendezvous=dotnet");
    }

    private static async Task RunReverseDeviceReuseAsync(
        HttpListener listener, FdoHttpServerSession resolver, FdoRendezvousRegistration registration,
        FdoTransferredOwnershipVoucher voucher, ECDsa ownerKey, X509Certificate2 trustAnchor,
        string credentialPath, int deviceKeySize, CancellationToken cancellationToken)
    {
        byte[] before = await HashCredentialAsync().ConfigureAwait(false);
        using var owner = new Fdo11OwnerReuseSession(voucher.EncodedVoucher, ownerKey,
            registration.EncodedManufacturerKey, trustAnchor.RawData, X509RevocationMode.NoCheck);
        using var binding = FdoHttpServerSession.ForFdo11OwnerReuse(owner, MaxMessageSize);
        string exchange = ownerKey.KeySize == 384 ? "ECDH384" : "ECDH256";
        (FdoHttpServerResponse done, string output) = await ExchangeReverseAsync(
            token => ServeReverseDeviceTo2Async(listener, resolver, registration, binding, token),
            token => RunGoPeerAsync(requireNoTo2Error: true,
                ["client", "-blob", credentialPath, "-kex", exchange, "-cipher", "A128GCM"], token),
            cancellationToken).ConfigureAwait(false);
        byte[] after = await HashCredentialAsync().ConfigureAwait(false);
        if (done.MessageType != (ushort)FdoTo2MessageType.Done2 || !binding.IsComplete ||
            !output.Contains("Credential not updated", StringComparison.Ordinal) ||
            !before.AsSpan().SequenceEqual(after))
        {
            throw new InvalidOperationException("The Go Device and .NET Owner did not complete credential reuse.");
        }

        Console.WriteLine("version=101 phase=TO2 outcome=complete device=go owner=dotnet credential=reused " +
            $"device-key=P-{deviceKeySize} current-owner-key=P-{ownerKey.KeySize} exchange={exchange}");

        async Task<byte[]> HashCredentialAsync()
        {
            await using FileStream file = File.OpenRead(credentialPath);
            if (file.Length is <= 0 or > MaxMessageSize)
            {
                throw new InvalidOperationException("The Go Device credential file is empty or too large.");
            }

            return await SHA256.HashDataAsync(file, cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task RunReverseDeviceReplacementAsync(
        HttpListener listener, FdoHttpServerSession resolver, FdoRendezvousRegistration registration,
        FdoTransferredOwnershipVoucher voucher, AsymmetricAlgorithm ownerKey, string exchange,
        X509Certificate2 trustAnchor, Uri address, string credentialPath, RsaPssEncoding pssEncoding,
        CancellationToken cancellationToken)
    {
        using AsymmetricAlgorithm replacementKey = CreateReverseOwnerKey(exchange);
        bool useRsaPss = pssEncoding != RsaPssEncoding.None;
        var nextAddress = new UriBuilder(address) { Port = address.Port == 8081 ? 8080 : 8081 };
        byte[] rendezvousInfo = EncodeReverseDeviceRendezvous(nextAddress.Uri);
        var commit = new ReverseReplacementCommit();
        using var owner = new Fdo11OwnerReplacementSession(voucher.EncodedVoucher, ownerKey,
            registration.EncodedManufacturerKey, trustAnchor.RawData, X509RevocationMode.NoCheck,
            replacementKey, rendezvousInfo, commit,
            restrictedReplacementRsa: !useRsaPss && IsRestrictedRsa(replacementKey));
        using var binding = FdoHttpServerSession.ForFdo11OwnerReplacement(owner, MaxMessageSize);
        (FdoHttpServerResponse done, string output) = await ExchangeReverseAsync(
            token => ServeReverseDeviceTo2Async(listener, resolver, registration, binding, token),
            token => RunGoPeerAsync(token, "client", "-blob", credentialPath, "-kex", exchange, "-cipher", "A128GCM"),
            cancellationToken).ConfigureAwait(false);
        FdoOwnerReplacementCommit persisted = commit.Voucher
            ?? throw new InvalidOperationException("The .NET Owner did not commit a replacement voucher.");
        if (done.MessageType != (ushort)FdoTo2MessageType.Done2 || !binding.IsComplete ||
            !owner.CommitStarted || !ReferenceEquals(persisted, owner.CommittedReplacement) ||
            !persisted.PreviousDeviceGuid.Span.SequenceEqual(registration.DeviceGuid.Span) ||
            persisted.ReplacementDeviceGuid.Span.SequenceEqual(registration.DeviceGuid.Span) ||
            !output.Contains("Success", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("The Go Device and .NET Owner did not complete replacement.");
        }

        await VerifyGoDeviceCredentialAsync(credentialPath, persisted.ReplacementDeviceGuid,
            persisted.EncodedVoucherHeaderTag, persisted.EncodedVoucherHeaderHmac,
            EncodeReverseOwnerKey(replacementKey, useRsaPss ? RsaPssEncoding.Spki : RsaPssEncoding.None),
            rendezvousInfo, cancellationToken).ConfigureAwait(false);
        string keyType = ownerKey switch
        {
            RSA rsa when useRsaPss => $"RSAPSS-{rsa.KeySize}",
            RSA { KeySize: 2048 } => "RSA2048RESTR",
            RSA rsa => $"RSAPKCS-{rsa.KeySize}",
            _ => $"P-{ownerKey.KeySize}",
        };
        string encoding = pssEncoding == RsaPssEncoding.CoseKey ? " owner-encoding=COSE_Key" : "";
        Console.WriteLine("version=101 phase=TO2 outcome=complete device=go owner=dotnet credential=replaced " +
            $"device-key=P-256 current-owner-key={keyType} exchange={exchange}{encoding}");
    }

    private static async Task<FdoHttpServerResponse> ServeReverseDeviceTo2Async(
        HttpListener listener, FdoHttpServerSession resolver, FdoRendezvousRegistration registration,
        FdoHttpServerSession binding, CancellationToken cancellationToken)
    {
        FdoHttpServerResponse redirect = await ServeReversePeerAsync(listener, resolver, cancellationToken)
            .ConfigureAwait(false);
        if (redirect.MessageType != (ushort)FdoRendezvousMessageType.Redirect ||
            !redirect.EncodedBody.Span.SequenceEqual(registration.SignedRedirect.Span))
        {
            throw new InvalidOperationException("TO1 returned a different redirect from the registered voucher.");
        }

        return await ServeReversePeerAsync(listener, binding, cancellationToken, maxRequests: 16).ConfigureAwait(false);
    }

    private static FdoManufacturerInitializeProposal PrepareGoDeviceVoucher(
        FdoManufacturerInitializeRequest request, AsymmetricAlgorithm manufacturerKey, X509Certificate2 ca,
        ReadOnlyMemory<byte> rendezvousInfo, DateTimeOffset now, bool useCoseKey, RsaPssEncoding pssEncoding)
    {
        var reader = new CborReader(request.EncodedDeviceMfgInfo ?? throw new CborContentException("Missing CSR."),
            CborConformanceMode.Canonical);
        // The pinned Go example sends its custom AppStart fields before the DER CSR.
        if (request.ProtocolVersion != 101 || reader.ReadStartArray() != 5 ||
            reader.ReadInt32() != 10 || reader.ReadInt32() != (useCoseKey ? 3 : 1) ||
            !long.TryParse(reader.ReadTextString(), NumberStyles.None, CultureInfo.InvariantCulture, out _) ||
            reader.ReadTextString() != "gotest")
        {
            throw new CborContentException("Unexpected Go Device manufacturing information.");
        }

        ReadOnlyMemory<byte> csr = reader.ReadDefiniteLengthByteString();
        reader.ReadEndArray();
        CertificateRequest proof = CertificateRequest.LoadSigningRequest(
            csr.Span, HashAlgorithmName.SHA256, out int consumed);
        if (consumed != csr.Length)
        {
            throw new CryptographicException("The Go Device CSR contains trailing data.");
        }

        using ECDsa key = proof.PublicKey.GetECDsaPublicKey()
            ?? throw new CryptographicException("The Go Device CSR must contain an ECDSA public key.");
        if (key.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
        {
            throw new CryptographicException("The Go Device CSR must use P-256.");
        }

        using X509Certificate2 certificate = IssueReverseDeviceCertificate(proof.PublicKey, ca, now);
        return (manufacturerKey, useCoseKey) switch
        {
            (ECDsa ec, true) => FdoManufacturerInitializeProposal.CreateFdo11WithCoseKey(
                ReverseDeviceInfo, ec, [certificate.RawData], rendezvousInfo),
            (ECDsa ec, false) => FdoManufacturerInitializeProposal.CreateFdo11(
                ReverseDeviceInfo, ec, [certificate.RawData], rendezvousInfo),
            (RSA rsa, true) when pssEncoding == RsaPssEncoding.CoseKey =>
                FdoManufacturerInitializeProposal.CreateFdo11WithCoseRsaPssKey(
                    ReverseDeviceInfo, rsa, [certificate.RawData], rendezvousInfo),
            (RSA rsa, false) when pssEncoding == RsaPssEncoding.Spki =>
                FdoManufacturerInitializeProposal.CreateFdo11RsaPss(
                    ReverseDeviceInfo, rsa, [certificate.RawData], rendezvousInfo),
            (RSA rsa, false) => FdoManufacturerInitializeProposal.CreateFdo11Rsa(
                ReverseDeviceInfo, rsa, [certificate.RawData], rendezvousInfo, restricted: IsRestrictedRsa(rsa)),
            _ => throw new InvalidOperationException("The fixture does not support this Manufacturer key encoding."),
        };
    }

    private static X509Certificate2 IssueReverseDeviceCertificate(PublicKey publicKey, X509Certificate2 ca,
        DateTimeOffset now)
    {
        var leaf = new CertificateRequest(
            new X500DistinguishedName("CN=FDO Go Device fixture"), publicKey, HashAlgorithmName.SHA256);
        leaf.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leaf.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        return leaf.Create(ca, now.AddMinutes(-4), now.AddMinutes(55), RandomNumberGenerator.GetBytes(16));
    }

    private static AsymmetricAlgorithm CreateReverseOwnerKey(string? exchange) => exchange switch
    {
        "ASYMKEX2048" or "DHKEXid14" => RSA.Create(2048),
        "ASYMKEX3072" or "DHKEXid15" => RSA.Create(3072),
        "ECDH384" => ECDsa.Create(ECCurve.NamedCurves.nistP384),
        "ECDH256" or null => ECDsa.Create(ECCurve.NamedCurves.nistP256),
        _ => throw new ArgumentOutOfRangeException(nameof(exchange)),
    };

    private static ReadOnlyMemory<byte> EncodeReverseOwnerKey(
        AsymmetricAlgorithm key, RsaPssEncoding pssEncoding = RsaPssEncoding.None)
    {
        var codec = new FdoPublicKeyCodec();
        return key switch
        {
            ECDsa ec => codec.Encode(ec),
            RSA rsa when pssEncoding == RsaPssEncoding.CoseKey => codec.EncodeFdo11RsaPssCoseKey(rsa),
            RSA rsa when pssEncoding == RsaPssEncoding.Spki => codec.EncodeFdo11RsaPss(rsa),
            RSA rsa => codec.EncodeRsa(rsa, restricted: IsRestrictedRsa(rsa)),
            _ => throw new ArgumentOutOfRangeException(nameof(key)),
        };
    }

    private static bool IsRestrictedRsa(AsymmetricAlgorithm key) => key is RSA { KeySize: 2048 };

    private static byte[] EncodeReverseDeviceRendezvous(Uri address)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(1);
        writer.WriteStartArray(3);
        var value = new CborWriter(CborConformanceMode.Canonical);
        value.WriteByteString(IPAddress.Loopback.GetAddressBytes());
        WriteInstruction(2);
        value.WriteUInt32((uint)address.Port);
        WriteInstruction(3);
        value.WriteUInt32(1);
        WriteInstruction(12);
        writer.WriteEndArray();
        writer.WriteEndArray();
        return writer.Encode();

        void WriteInstruction(int variable)
        {
            writer.WriteStartArray(2);
            writer.WriteInt32(variable);
            writer.WriteByteString(value.Encode());
            writer.WriteEndArray();
            value.Reset();
        }
    }

    private static async Task VerifyGoDeviceCredentialAsync(
        string path, ReadOnlyMemory<byte> guid, ReadOnlyMemory<byte> headerTag,
        ReadOnlyMemory<byte> encodedHmac, ReadOnlyMemory<byte> manufacturerPublicKey,
        ReadOnlyMemory<byte> rendezvousInfo, CancellationToken cancellationToken)
    {
        await using FileStream file = File.OpenRead(path);
        long length = file.Length;
        if (length is <= 0 or > MaxMessageSize)
        {
            throw new InvalidOperationException("The Go Device credential file is empty or too large.");
        }

        var blob = new byte[(int)length];
        try
        {
            await file.ReadExactlyAsync(blob.AsMemory(), cancellationToken).ConfigureAwait(false);
            var reader = new CborReader(blob, CborConformanceMode.Canonical);
            // Go flattens the embedded DeviceCredential fields into its on-disk blob.
            if (reader.ReadStartArray() != 8 || !reader.ReadBoolean() || reader.ReadUInt32() != 101 ||
                reader.ReadTextString() != ReverseDeviceInfo ||
                !reader.ReadDefiniteLengthByteString().Span.SequenceEqual(guid.Span) ||
                !reader.ReadEncodedValue().Span.SequenceEqual(rendezvousInfo.Span) ||
                reader.ReadStartArray() != 2 || reader.ReadInt32() != -16 ||
                !reader.ReadDefiniteLengthByteString().Span.SequenceEqual(SHA256.HashData(manufacturerPublicKey.Span)))
            {
                throw new InvalidOperationException("The installed Go Device credential does not match the voucher.");
            }

            reader.ReadEndArray();
            ReadOnlyMemory<byte> secret = reader.ReadDefiniteLengthByteString();
            reader.SkipValue(); // The private key remains opaque to the probe.
            reader.ReadEndArray();
            var header = new CborReader(headerTag, CborConformanceMode.Canonical);
            var hmac = new CborReader(encodedHmac, CborConformanceMode.Canonical);
            if (secret.Length != 32 || hmac.ReadStartArray() != 2 || hmac.ReadInt32() != 5 ||
                !CryptographicOperations.FixedTimeEquals(hmac.ReadDefiniteLengthByteString().Span,
                    HMACSHA256.HashData(secret.Span, header.ReadDefiniteLengthByteString().Span)))
            {
                throw new CryptographicException("The installed credential does not reproduce the voucher HMAC.");
            }

            hmac.ReadEndArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blob);
        }
    }

    private sealed class ReverseReplacementCommit : IFdoOwnerReplacementHandler
    {
        public FdoOwnerReplacementCommit? Voucher { get; private set; }

        public ValueTask CommitAsync(FdoOwnerReplacementCommit replacement, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Voucher is not null)
            {
                throw new InvalidOperationException("The fixture permits exactly one replacement commit.");
            }

            Voucher = replacement;
            return ValueTask.CompletedTask;
        }
    }
}
