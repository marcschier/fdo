// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
#if NET8_0
using System.IO;
#endif
using System.Linq;
#if FDO_WINDOWS_SYMCRYPT_WIRE_PEER
using System.Runtime.InteropServices;
#endif
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
#if FDO_WINDOWS_SYMCRYPT_WIRE_PEER
using Fdo.Cryptography;
#endif
using Fdo.Enrollment;
using Fdo.Initialization;
using Fdo.Ownership;
using Fdo.Rendezvous;
using Fdo.Serialization;
using Fdo.Transport;
using Fdo.Transport.Http;

namespace Fdo.PeerProbe;

internal static partial class Program
{
    private const ushort MaxMessageSize = 16384;
    private const string FixtureHost = "rvserver.local";

#if NET8_0
    private static void VerifyStandardAssembly()
    {
        string? expected = Environment.GetEnvironmentVariable("FDO_PEER_STANDARD_SHA256");
        var assembly = typeof(FdoDeviceInitializeSession).Assembly;
        using FileStream asset = File.OpenRead(assembly.Location);
        string actual = Convert.ToHexString(SHA256.HashData(asset));
#if FDO_WINDOWS_SYMCRYPT_WIRE_PEER
        string architecture = RuntimeInformation.ProcessArchitecture.ToString();
        string? expectedArchitecture = Environment.GetEnvironmentVariable("FDO_WINDOWS_DH_ARCHITECTURE");
        if (!OperatingSystem.IsWindows() || assembly.GetName().Name != "Fdo.WindowsDhPrototype" ||
            !string.Equals(architecture, expectedArchitecture, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "The Windows peer requires the separate Standard DH prototype on the requested architecture.");
        }
#endif
        if (Environment.Version.Major != 8 || !string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("The .NET 8 peer probe did not load the expected Standard DLL.");
        }

#if FDO_WINDOWS_SYMCRYPT_WIRE_PEER
        Console.WriteLine($"Loaded test-only Windows {architecture} DH prototype: {actual}");
        string path = Environment.GetEnvironmentVariable("FDO_STANDARD_SYMCRYPT_PROVIDER")
            ?? throw new InvalidOperationException("The Windows Go peer probe requires a provisioned SymCrypt DLL.");
        string digest = Environment.GetEnvironmentVariable("FDO_STANDARD_SYMCRYPT_SHA256")
            ?? throw new InvalidOperationException("The Windows Go peer probe requires a SymCrypt digest.");
        FdoWindowsFiniteFieldDh.Configure(path, digest);
#else
        Console.WriteLine($"Loaded packed netstandard2.1/Fdo.dll: {actual}");
#endif
    }
#endif

    private static async Task<int> Main(string[] args)
    {
#if NET8_0
        VerifyStandardAssembly();
#endif
#if FDO_WINDOWS_SYMCRYPT_WIRE_PEER
        if (args is not [_, "--fdo11-replace-dh14-reverse" or "--fdo11-replace-dh15-reverse"])
        {
            throw new ArgumentException("The Windows peer probe accepts only the two FDO 1.1 DH fixtures.",
                nameof(args));
        }
#endif
        bool fdo11DiOnly = args.Length == 2 && args[1] == "--fdo11-di";
        bool fdo11DiCoseReverse = args.Length == 2 && args[1] == "--fdo11-di-cose-reverse";
        bool fdo11DiReverse = fdo11DiCoseReverse || (args.Length == 2 && args[1] == "--fdo11-di-reverse");
        bool fdo11LookupReverse = args.Length == 2 && args[1] == "--fdo11-to1-reverse";
        int? provisionedDeviceKeySize = args.Length == 2 ? args[1] switch
        {
            "--fdo11-reuse-mixed-reverse" => 256,
            "--fdo11-reuse-mixed-inverse-reverse" => 384,
            _ => null,
        } : null;
        bool fdo11ReuseReverse = provisionedDeviceKeySize is not null ||
            (args.Length == 2 && args[1] == "--fdo11-reuse-reverse");
        string? reverseExchange = args.Length == 2 ? args[1] switch
        {
            "--fdo11-replace-reverse" => "ECDH256",
            "--fdo11-replace-mixed-reverse" => "ECDH384",
            "--fdo11-replace-rsa-reverse" => "ASYMKEX2048",
            "--fdo11-replace-rsa3072-reverse" => "ASYMKEX3072",
            "--fdo11-replace-dh14-reverse" => "DHKEXid14",
            "--fdo11-replace-dh15-reverse" => "DHKEXid15",
            "--fdo11-replace-pss256-reverse" or "--fdo11-replace-pss256-cose-reverse" => "DHKEXid14",
            "--fdo11-replace-pss384-reverse" or "--fdo11-replace-pss384-cose-reverse" => "DHKEXid15",
            _ => null,
        } : null;
        RsaPssEncoding pssEncoding = args.Length == 2 ? args[1] switch
        {
            "--fdo11-replace-pss256-reverse" or "--fdo11-replace-pss384-reverse" => RsaPssEncoding.Spki,
            "--fdo11-replace-pss256-cose-reverse" or "--fdo11-replace-pss384-cose-reverse" => RsaPssEncoding.CoseKey,
            _ => RsaPssEncoding.None,
        } : RsaPssEncoding.None;
        bool fdo11ReplaceReverse = reverseExchange is not null;
        bool fdo11Register = args.Length == 2 && args[1] == "--fdo11-to0";
        bool fdo11RsaChainReverse = args.Length == 2 && args[1] == "--fdo11-to0-rsa-chain-reverse";
        bool fdo11RsaRegisterReverse = fdo11RsaChainReverse ||
            (args.Length == 2 && args[1] == "--fdo11-to0-rsa-reverse");
        bool fdo11RegisterReverse = fdo11RsaRegisterReverse || (args.Length == 2 && args[1] == "--fdo11-to0-reverse");
        bool fdo11Lookup = args.Length == 2 && args[1] == "--fdo11-to1";
        bool fdo11Reuse = args.Length == 2 && args[1] == "--fdo11-reuse";
        bool fdo11ReplaceGcm256 = args.Length == 2 && args[1] == "--fdo11-replace-gcm256";
        bool fdo11ReplaceAsym = args.Length == 2 && args[1] == "--fdo11-replace-asym";
        bool fdo11ReplaceDh = args.Length == 2 && args[1] == "--fdo11-replace-dh";
        bool fdo11Replace = args.Length == 2 &&
            (args[1] == "--fdo11-replace" || fdo11ReplaceGcm256 || fdo11ReplaceAsym || fdo11ReplaceDh);
        bool fdo11 = fdo11DiOnly || fdo11DiReverse || fdo11LookupReverse || fdo11Register || fdo11RegisterReverse ||
            fdo11Lookup || fdo11Reuse || fdo11Replace || fdo11ReplaceReverse || fdo11ReuseReverse;
        if ((args.Length != 1 && !fdo11) || !Uri.TryCreate(args[0], UriKind.Absolute, out Uri? address) ||
            address.Scheme != Uri.UriSchemeHttp || address.Host != "127.0.0.1" ||
            address.UserInfo.Length != 0 || address.PathAndQuery != "/" || address.Fragment.Length != 0)
        {
            Console.Error.WriteLine(
                "Usage: Fdo.PeerProbe <loopback URL> " +
                "[--fdo11-di|--fdo11-di-reverse|--fdo11-di-cose-reverse|--fdo11-to0|--fdo11-to0-reverse|" +
                "--fdo11-to0-rsa-reverse|--fdo11-to0-rsa-chain-reverse|--fdo11-to1|--fdo11-to1-reverse|" +
                "--fdo11-reuse|--fdo11-reuse-reverse|--fdo11-reuse-mixed-reverse|--fdo11-reuse-mixed-inverse-reverse|" +
                "--fdo11-replace|--fdo11-replace-gcm256|--fdo11-replace-asym|--fdo11-replace-dh|" +
                "--fdo11-replace-reverse|--fdo11-replace-mixed-reverse|--fdo11-replace-rsa-reverse|" +
                "--fdo11-replace-rsa3072-reverse|--fdo11-replace-dh14-reverse|--fdo11-replace-dh15-reverse|" +
                "--fdo11-replace-pss256-reverse|--fdo11-replace-pss384-reverse|" +
                "--fdo11-replace-pss256-cose-reverse|--fdo11-replace-pss384-cose-reverse]");
            return 2;
        }

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        if (fdo11DiReverse || fdo11LookupReverse || fdo11ReplaceReverse || fdo11ReuseReverse)
        {
            return await RunReverseDeviceInitializeAsync(address, fdo11LookupReverse, fdo11ReuseReverse,
                reverseExchange, fdo11DiCoseReverse, provisionedDeviceKeySize, pssEncoding, timeout.Token)
                .ConfigureAwait(false);
        }

        if (fdo11Register || fdo11RegisterReverse)
        {
            return await RunRegistrationProbeAsync(
                address, fdo11RegisterReverse, fdo11RsaRegisterReverse, fdo11RsaChainReverse, timeout.Token)
                .ConfigureAwait(false);
        }

        using ECDsa attestationKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa enrollmentKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        // The fixture advertises this alias, but the probe never resolves it.
        var advertisedAddress = new UriBuilder(address) { Host = FixtureHost }.Uri;
        using var host = new DeviceHost(address, advertisedAddress);
        var attestationRequest = new CertificateRequest(
            "CN=FDO peer fixture", attestationKey, HashAlgorithmName.SHA256);
        var enrollmentRequest = new CertificateRequest(
            "CN=FDO peer enrollment", enrollmentKey, HashAlgorithmName.SHA256);
        int fixtureOwnerKeyType = fdo11ReplaceAsym || fdo11ReplaceDh ? 1 : 10;
        var di = new FdoDeviceInitializeSession(new FdoDeviceInitializeOptions
        {
            ProtocolVersion = fdo11 ? (ushort)101 : (ushort)200,
            AttestationKey = attestationKey,
            Handler = host,
            EncodedDeviceMfgInfo = EncodeManufacturingInfo(attestationRequest.CreateSigningRequest(),
                fixtureOwnerKeyType),
            MaxMessageSize = MaxMessageSize,
            UseVoucherHeaderHmac = true
        });

        string phase = "DI";
        try
        {
            FdoDeviceInitializeCredential credential = await FdoHttp.RunDeviceInitializeAsync(
                di, address, MaxMessageSize, timeout.Token).ConfigureAwait(false);
            if (fdo11)
            {
                if (credential.ProtocolVersion != 101 || !di.DoneReceived || di.InstalledCredential != credential)
                {
                    throw new InvalidOperationException("The FDO 1.1 fixture credential was not installed.");
                }

                Console.WriteLine("version=101 phase=DI outcome=complete");
                if (fdo11DiOnly)
                {
                    return 0;
                }
            }
            else
            {
                Console.WriteLine("phase=DI outcome=complete");
            }
            phase = "TO1";
            var lookup = new FdoDeviceRendezvousSession(new FdoDeviceRendezvousOptions
            {
                ProtocolVersion = credential.ProtocolVersion,
                DeviceGuid = credential.DeviceGuid,
                AttestationKey = attestationKey,
                MaxMessageSize = MaxMessageSize,
                UseProvisionalPairedProfile = true
            });
            FdoDeviceRendezvousResult result = await FdoHttp.RunDeviceRendezvousAsync(
                lookup, address, MaxMessageSize, timeout.Token).ConfigureAwait(false);
            FdoRendezvousAddress candidate = result.CandidateAddress;
            if (candidate.Protocol != FdoRendezvousTransportProtocol.Http ||
                candidate.IpAddress is not null ||
                !string.Equals(candidate.DnsName, FixtureHost, StringComparison.OrdinalIgnoreCase) ||
                candidate.Port != address.Port)
            {
                throw new InvalidOperationException("The redirect does not match the authorized loopback peer.");
            }

            if (fdo11)
            {
                if (result.ProtocolVersion != 101 || result.SignedRedirect.IsEmpty)
                {
                    throw new InvalidOperationException("The peer did not return a signed FDO 1.1 redirect.");
                }

                Console.WriteLine("version=101 phase=TO1 outcome=complete");
                if (fdo11Reuse)
                {
                    phase = "TO2";
                    var reuse = new Fdo11DeviceReuseSession(credential, result, attestationKey,
                        new FdoDeviceMetadata("linux", "x64", "1", "fdo-peer", ":", "elf"));
                    await FdoHttp.RunFdo11DeviceReuseAsync(reuse, address, timeout.Token).ConfigureAwait(false);
                    Console.WriteLine("version=101 phase=TO2 outcome=complete disposition=reuse");
                }
                else if (fdo11Replace)
                {
                    phase = "TO2";
                    Fdo11CipherSuite cipher = fdo11ReplaceGcm256
                        ? Fdo11CipherSuite.A256Gcm
                        : Fdo11CipherSuite.A128Gcm;
                    using var replacementHost = new ReplacementHost();
                    var replacement = new Fdo11DeviceReplacementSession(credential, result, attestationKey,
                        new FdoDeviceMetadata("linux", "x64", "1", "fdo-peer", ":", "elf"), replacementHost, cipher,
                        useFiniteFieldDh: fdo11ReplaceDh);
                    await FdoHttp.RunFdo11DeviceReplacementAsync(replacement, address, timeout.Token)
                        .ConfigureAwait(false);
                    if (!replacement.Done2Authenticated || replacement.ActivatedReplacement is null)
                    {
                        throw new InvalidOperationException("The replacement run did not activate and authenticate.");
                    }

                    string exchange = args[1] switch
                    {
                        "--fdo11-replace-dh" => "DHKEXid14",
                        "--fdo11-replace-asym" => "ASYMKEX2048",
                        _ => "ECDH256",
                    };
                    Console.WriteLine("version=101 phase=TO2 outcome=complete disposition=replacement " +
                        $"cipher={cipher} exchange={exchange}");
                }

                return 0;
            }

            Console.WriteLine("phase=TO1 outcome=complete");
            phase = "TO2";
            using var device = new FdoDeviceSession(new FdoDeviceSessionOptions
            {
                DeviceGuid = credential.DeviceGuid,
                EncodedManufacturerKeyHash = credential.EncodedManufacturerKeyHash,
                VoucherHmacAlgorithm = credential.VoucherHmacAlgorithm,
                VoucherHmacSecretHandle = credential.VoucherHmacSecret,
                AttestationKey = attestationKey,
                CertificateSigningRequest = enrollmentRequest.CreateSigningRequest(),
                KeyExchangeSuite = FdoPairedKeyExchangeSuite.Ecdh256,
                CipherSuite = FdoPairedCipherSuite.A256Gcm,
                AllowRendezvousBypass = false,
                RendezvousResult = result,
                AllowCredentialReuse = true,
                UseProvisionalPairedProfile = true,
                MaxMessageSize = MaxMessageSize,
                MaxOwnerServiceInfoSize = 4096,
                Metadata = new FdoDeviceMetadata("linux", "x64", "1", "fdo-peer", ":", "elf"),
                EnrollmentHandler = host
            });
            await FdoHttp.RunDeviceAsync(device, address, MaxMessageSize, timeout.Token).ConfigureAwait(false);
            if (!device.DoneAckAuthenticated || !host.EnrollmentInstalled)
            {
                throw new InvalidOperationException("The enrolled credential was not installed.");
            }

            Console.WriteLine("phase=TO2 outcome=complete");
            return 0;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            Console.Error.WriteLine($"phase={phase} outcome=rejected reason={exception.GetType().Name}");
            if ((fdo11Reuse || fdo11Replace) && exception is FdoTransportException transportFailure)
            {
                Console.Error.WriteLine(
                    $"failure={transportFailure.Failure} status={(int?)transportFailure.StatusCode} " +
                    $"detail={transportFailure.Message}");
            }

            Console.Error.WriteLine(
                $"di-staged={di.CredentialStaged} di-set-hmac={di.SetHmacSendStarted} di-done={di.DoneReceived}");
            return 1;
        }
    }

    private static async Task<int> RunRegistrationProbeAsync(
        Uri address, bool reverse, bool restrictedRsa, bool rsaChain, CancellationToken cancellationToken)
    {
        const string ownerDns = "fdo-to0-owner.local";
        string phase = "local DI";
        try
        {
            using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa deviceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa manufacturerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa ownerKey = reverse ? ECDsa.Create() : ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using RSA? rsaManufacturer = restrictedRsa ? RSA.Create(2048) : null;
            using RSA? rsaOwner = restrictedRsa ? RSA.Create() : null;
            if (reverse)
            {
                phase = "Go Owner key";
                string publicKey = await RunGoOwnerAsync(cancellationToken, "-print-owner-public",
                    restrictedRsa ? "RSA2048RESTR" : "SECP256R1")
                    .ConfigureAwait(false);
                if (rsaOwner is not null)
                {
                    rsaOwner.ImportFromPem(publicKey);
                }
                else
                {
                    ownerKey.ImportFromPem(publicKey);
                }

                phase = "local DI";
            }

            DateTimeOffset now = DateTimeOffset.UtcNow;
            var ca = new CertificateRequest("CN=FDO TO0 fixture CA", rootKey, HashAlgorithmName.SHA256);
            ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            ca.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
            using X509Certificate2 root = ca.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(1));
            var leaf = new CertificateRequest("CN=FDO TO0 fixture Device", deviceKey, HashAlgorithmName.SHA256);
            leaf.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            leaf.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            using X509Certificate2 certificate = leaf.Create(
                root, now.AddMinutes(-4), now.AddMinutes(55), RandomNumberGenerator.GetBytes(16));
            using X509Certificate2? manufacturerCertificate = rsaChain && rsaManufacturer is not null
                ? IssueRsaCertificate(rsaManufacturer, "CN=FDO fixture initial Owner") : null;
            using X509Certificate2? ownerCertificate = rsaChain && rsaOwner is not null
                ? IssueRsaCertificate(rsaOwner, "CN=FDO fixture Go Owner") : null;
            if (rsaChain && (manufacturerCertificate is null || ownerCertificate is null))
            {
                throw new InvalidOperationException("The RSA X5CHAIN fixture requires both Owner certificates.");
            }

            byte[] routes = Convert.FromHexString("818182054A696C6F63616C686F7374");
            FdoManufacturerInitializeProposal proposal = (manufacturerCertificate, rsaManufacturer) switch
            {
                ({ } cert, _) => FdoManufacturerInitializeProposal.CreateFdo11WithRsaOwnerCertificateChain(
                    "fdo-to0-fixture", [cert.RawData, root.RawData], [certificate.RawData], routes, restricted: true),
                (_, { } rsa) => FdoManufacturerInitializeProposal.CreateFdo11Rsa(
                    "fdo-to0-fixture", rsa, [certificate.RawData], routes, restricted: true),
                _ => FdoManufacturerInitializeProposal.CreateFdo11(
                    "fdo-to0-fixture", manufacturerKey, [certificate.RawData], routes),
            };
            var station = new RegistrationStation(_ => proposal);
            using var manufacturer = new FdoManufacturerInitializeSession(new FdoManufacturerInitializeOptions
            {
                ProtocolVersion = 101,
                Handler = station,
                UseVoucherHeaderHmac = true,
            });
            var transport = new StationTransport(manufacturer);
            using var host = new DeviceHost(address, address, transport);
            var initialize = new FdoDeviceInitializeSession(new FdoDeviceInitializeOptions
            {
                ProtocolVersion = 101,
                AttestationKey = deviceKey,
                Handler = host,
                UseVoucherHeaderHmac = true,
            });
            FdoDeviceInitializeCredential credential =
                await initialize.RunAsync(transport, cancellationToken).ConfigureAwait(false);
            FdoManufacturerInitializeVoucher created = station.Voucher
                ?? throw new InvalidOperationException("The local manufacturer did not retain the voucher.");
            var keys = new FdoPublicKeyCodec();
            FdoTransferredOwnershipVoucher voucher;
            ReadOnlyMemory<byte> trustedManufacturerKey;
            ReadOnlyMemory<byte> encodedOwnerKey;
            if (manufacturerCertificate is not null && ownerCertificate is not null && rsaManufacturer is not null)
            {
                voucher = FdoOwnershipVoucherTransfer.ExtendFdo11WithRsaCertificateChain(
                    created.EncodedVoucher, rsaManufacturer, [ownerCertificate.RawData, root.RawData],
                    restricted: true);
                trustedManufacturerKey = keys.EncodeFdo11RsaCertificateChain(
                    [manufacturerCertificate.RawData, root.RawData], restricted: true);
                encodedOwnerKey = keys.EncodeFdo11RsaCertificateChain(
                    [ownerCertificate.RawData, root.RawData], restricted: true);
            }
            else if (rsaManufacturer is not null && rsaOwner is not null)
            {
                voucher = FdoOwnershipVoucherTransfer.ExtendFdo11Rsa(created.EncodedVoucher, rsaManufacturer, rsaOwner);
                trustedManufacturerKey = keys.EncodeRsa(rsaManufacturer, restricted: true);
                encodedOwnerKey = keys.EncodeRsa(rsaOwner, restricted: true);
            }
            else
            {
                voucher = FdoOwnershipVoucherTransfer.ExtendFdo11(created.EncodedVoucher, manufacturerKey, ownerKey);
                trustedManufacturerKey = keys.Encode(manufacturerKey);
                encodedOwnerKey = keys.Encode(ownerKey);
            }

            if (reverse)
            {
                phase = "reverse TO0/TO1";
                await RunReverseRegistrationAsync(address, voucher, credential.DeviceGuid, deviceKey, encodedOwnerKey,
                    trustedManufacturerKey, root.RawData, now, rsaChain, cancellationToken).ConfigureAwait(false);
                return 0;
            }

            phase = "TO0";
            var registration = new FdoOwnerRendezvousSession(new FdoOwnerRendezvousOptions
            {
                ProtocolVersion = 101,
                UseProvisionalPairedProfile = false,
                EncodedVoucherHeaderTag = voucher.EncodedVoucherHeaderTag,
                EncodedVoucherHeaderHmac = voucher.EncodedVoucherHeaderHmac,
                EncodedVoucherEntries = voucher.EncodedVoucherEntries,
                EncodedDeviceCertificateChain = voucher.EncodedDeviceCertificateChain,
                TrustedManufacturerKey = trustedManufacturerKey,
                DeviceTrustAnchor = root.RawData,
                DeviceRevocationMode = X509RevocationMode.NoCheck,
                OwnerSigningKey = ownerKey,
                OwnerAddress = new FdoRendezvousAddress(null, ownerDns, (ushort)address.Port,
                    FdoRendezvousTransportProtocol.Http),
                WaitSeconds = 120,
            });
            uint ttl = await FdoHttp.RunOwnerRendezvousAsync(registration, address, MaxMessageSize, cancellationToken)
                .ConfigureAwait(false);
            if (ttl != 120)
            {
                throw new InvalidOperationException("The Go Rendezvous returned an unexpected registration lifetime.");
            }

            Console.WriteLine("version=101 phase=TO0 outcome=complete");
            phase = "TO1 after TO0";
            var lookup = new FdoDeviceRendezvousSession(new FdoDeviceRendezvousOptions
            {
                ProtocolVersion = 101,
                DeviceGuid = credential.DeviceGuid,
                AttestationKey = deviceKey,
                UseProvisionalPairedProfile = false,
            });
            FdoDeviceRendezvousResult result = await FdoHttp.RunDeviceRendezvousAsync(
                lookup, address, MaxMessageSize, cancellationToken).ConfigureAwait(false);
            FdoRendezvousAddress candidate = result.CandidateAddress;
            if (result.ProtocolVersion != 101 || result.SignedRedirect.IsEmpty ||
                candidate.Protocol != FdoRendezvousTransportProtocol.Http || candidate.IpAddress is not null ||
                candidate.DnsName != ownerDns || candidate.Port != address.Port)
            {
                throw new InvalidOperationException("The Go Rendezvous did not return the registered Owner redirect.");
            }

            Console.WriteLine("version=101 phase=TO1 outcome=complete registration=wire");
            return 0;

            X509Certificate2 IssueRsaCertificate(RSA key, string name)
            {
                var request = new CertificateRequest(name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
                return request.Create(root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey),
                    now.AddMinutes(-4), now.AddMinutes(55), RandomNumberGenerator.GetBytes(16));
            }
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            Console.Error.WriteLine($"phase={phase} outcome=rejected reason={exception.GetType().Name}");
            if (exception is FdoTransportException transportFailure)
            {
                Console.Error.WriteLine(
                    $"failure={transportFailure.Failure} status={(int?)transportFailure.StatusCode}");
            }

            if (reverse)
            {
                Console.Error.WriteLine(exception.Message);
            }

            return 1;
        }
    }

    private static byte[] EncodeManufacturingInfo(ReadOnlySpan<byte> csr, int ownerKeyType)
    {
        // Go's custom DeviceMfgInfo selects the voucher key separately from the DER attestation CSR.
        var writer = new CborWriter();
        writer.WriteStartArray(5);
        writer.WriteInt32(ownerKeyType);
        writer.WriteInt32(1);
        writer.WriteTextString("fdo-peer-1");
        writer.WriteTextString("fdo-peer");
        writer.WriteByteString(csr);
        writer.WriteEndArray();
        return writer.Encode();
    }

    private sealed class ReplacementHost :
        IFdoDeviceReplacementHandler, IFdoDeviceInitializeHmacSecret, IDisposable
    {
        private readonly byte[] _secret = RandomNumberGenerator.GetBytes(32);
        private FdoDeviceReplacementCredential? _staged;

        public FdoDeviceHmacAlgorithm Algorithm => FdoDeviceHmacAlgorithm.HmacSha256;
        public int KeySizeInBytes => _secret.Length;

        public ValueTask<IFdoDeviceInitializeHmacSecret> ReserveSecretAsync(
            FdoDeviceReplacementProposal proposal, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (proposal.PreviousDeviceGuid.Span.SequenceEqual(proposal.ReplacementDeviceGuid.Span))
            {
                throw new InvalidOperationException("The fixture requires a new Device GUID.");
            }

            return ValueTask.FromResult<IFdoDeviceInitializeHmacSecret>(this);
        }

        public ValueTask StageAsync(FdoDeviceReplacementCredential credential, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _staged = credential;
            return ValueTask.CompletedTask;
        }

        public ValueTask ActivateAsync(FdoDeviceReplacementCredential credential, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!ReferenceEquals(_staged, credential))
            {
                throw new InvalidOperationException("The replacement does not match the staged credential.");
            }

            return ValueTask.CompletedTask;
        }

        public ValueTask<ReadOnlyMemory<byte>> ComputeAsync(
            ReadOnlyMemory<byte> encodedHeaderContents, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult<ReadOnlyMemory<byte>>(HMACSHA256.HashData(_secret, encodedHeaderContents.Span));
        }

        public void Dispose() => CryptographicOperations.ZeroMemory(_secret);
    }

    private sealed class RegistrationStation(
        Func<FdoManufacturerInitializeRequest, FdoManufacturerInitializeProposal> prepare) :
        IFdoManufacturerInitializeHandler
    {
        public FdoManufacturerInitializeVoucher? Voucher { get; private set; }

        public ValueTask<FdoManufacturerInitializeProposal> AuthorizeAndPrepareAsync(
            FdoManufacturerInitializeRequest request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(prepare(request));
        }

        public ValueTask PersistVoucherAsync(
            FdoManufacturerInitializeVoucher voucher, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Voucher = voucher;
            return ValueTask.CompletedTask;
        }
    }

    private sealed class StationTransport(FdoManufacturerInitializeSession manufacturer) : IFdoDeviceInitializeTransport
    {
        public async ValueTask<FdoDeviceInitializeResponse> SendAsync(
            ushort protocolVersion, FdoDeviceInitializeMessageType messageType,
            ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            FdoDeviceInitializeResponse response = await manufacturer.ProcessAsync(
                protocolVersion, messageType, encodedBody, cancellationToken).ConfigureAwait(false);
            manufacturer.ConfirmResponseSent();
            return response;
        }
    }

    private sealed class DeviceHost(
        Uri address, Uri advertisedAddress, IFdoDeviceInitializeTransport? station = null) :
        IFdoDeviceInitializeHandler,
        IFdoDeviceInitializeHmacSecret,
        IFdoDeviceEnrollmentHandler,
        IDisposable
    {
        private readonly byte[] _hmac = RandomNumberGenerator.GetBytes(32);
        private FdoDeviceInitializeCredential? _staged;
        private FdoDeviceEnrollment? _validated;

        public FdoDeviceHmacAlgorithm Algorithm => FdoDeviceHmacAlgorithm.HmacSha256;

        public int KeySizeInBytes => _hmac.Length;

        public bool EnrollmentInstalled { get; private set; }

        public ValueTask<IFdoDeviceInitializeHmacSecret> AuthorizeAndReserveAsync(
            Guid runId, IFdoDeviceInitializeTransport transport, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            bool authorized = station is null
                ? transport is IFdoHttpPeer peer && peer.BaseAddress == address
                : ReferenceEquals(station, transport);
            if (!authorized)
            {
                throw new InvalidOperationException("Only the isolated peer may act as the manufacturing station.");
            }

            return ValueTask.FromResult<IFdoDeviceInitializeHmacSecret>(this);
        }

        public ValueTask StageAsync(FdoDeviceInitializeCredential credential, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (credential.ProtocolVersion == 200 &&
                !FdoRendezvousInfo.Parse(credential.EncodedRendezvousInfo, FdoRendezvousProtocol.DeviceLookup)
                    .Any(candidate => candidate.BaseAddress == advertisedAddress))
            {
                throw new InvalidOperationException("The credential does not advertise the loopback Rendezvous peer.");
            }

            _staged = credential;
            return ValueTask.CompletedTask;
        }

        public ValueTask InstallAsync(FdoDeviceInitializeCredential credential, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!ReferenceEquals(_staged, credential))
            {
                throw new InvalidOperationException("The staged credential does not match.");
            }

            return ValueTask.CompletedTask;
        }

        public ValueTask<ReadOnlyMemory<byte>> ComputeAsync(
            ReadOnlyMemory<byte> encodedHeaderContents, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult<ReadOnlyMemory<byte>>(HMACSHA256.HashData(_hmac, encodedHeaderContents.Span));
        }

        public ValueTask ValidateCertificateAsync(FdoDeviceEnrollment enrollment, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
#if NET8_0
            byte[] der = enrollment.Certificate.ToArray();
            if (X509Certificate2.GetCertContentType(der) != X509ContentType.Cert)
            {
                throw new CryptographicException("Expected a single issued certificate.");
            }

            using var certificate = new X509Certificate2(der);
            if (!certificate.RawData.AsSpan().SequenceEqual(der))
            {
                throw new CryptographicException("Expected the exact DER bytes of the issued certificate.");
            }
#else
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(enrollment.Certificate.Span);
#endif
            CertificateRequest request = CertificateRequest.LoadSigningRequest(
                enrollment.CertificateSigningRequest.ToArray(), HashAlgorithmName.SHA256);
            if (!certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan()
                    .SequenceEqual(request.PublicKey.ExportSubjectPublicKeyInfo()))
            {
                throw new CryptographicException("The synthetic enrollment key does not match the CSR.");
            }

            _validated = enrollment;
            return ValueTask.CompletedTask;
        }

        public ValueTask InstallAsync(FdoDeviceEnrollment enrollment, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!ReferenceEquals(_validated, enrollment))
            {
                throw new InvalidOperationException("The synthetic enrollment was not validated.");
            }

            EnrollmentInstalled = true;
            return ValueTask.CompletedTask;
        }

        public void Dispose() => CryptographicOperations.ZeroMemory(_hmac);
    }
}
