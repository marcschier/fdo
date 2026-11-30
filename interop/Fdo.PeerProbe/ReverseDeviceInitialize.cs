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
using Fdo.Initialization;
using Fdo.Serialization;
using Fdo.Transport.Http;

namespace Fdo.PeerProbe;

internal static partial class Program
{
    private const string ReverseDeviceInfo = "fdo-go-device-fixture";

    private static async Task<int> RunReverseDeviceInitializeAsync(Uri address, CancellationToken cancellationToken)
    {
        const string credentialPath = "reverse-device.cbor";
        try
        {
            using ECDsa caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa manufacturerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var authority = new CertificateRequest("CN=FDO Go Device fixture CA", caKey, HashAlgorithmName.SHA256);
            authority.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            authority.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
            using X509Certificate2 ca = authority.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(1));
            byte[] rendezvousInfo = EncodeReverseDeviceRendezvous(address);
            var station = new RegistrationStation(request =>
                PrepareGoDeviceVoucher(request, manufacturerKey, ca, rendezvousInfo, now));
            var manufacturer = new FdoManufacturerInitializeSession(new FdoManufacturerInitializeOptions
            {
                ProtocolVersion = 101,
                Handler = station,
                MaxMessageSize = MaxMessageSize,
                UseVoucherHeaderHmac = true
            });
            using var binding = FdoHttpServerSession.ForManufacturer(manufacturer, MaxMessageSize);
            using HttpListener listener = StartReverseListener(address);
            (FdoHttpServerResponse done, _) = await ExchangeReverseAsync(listener, binding,
                token => RunGoPeerAsync(token, "client", "-di", address.AbsoluteUri, "-di-key", "ec256",
                    "-blob", credentialPath), cancellationToken).ConfigureAwait(false);
            FdoManufacturerInitializeVoucher? voucher = station.Voucher;
            if (done.MessageType != (ushort)FdoDeviceInitializeMessageType.Done ||
                !manufacturer.VoucherPersistenceStarted || !manufacturer.DoneHandoffConfirmed ||
                voucher is null || !ReferenceEquals(voucher, manufacturer.PersistedVoucher))
            {
                throw new InvalidOperationException(".NET Manufacturer did not retain the Go Device's voucher.");
            }

            ReadOnlyMemory<byte> manufacturerPublicKey = new FdoPublicKeyCodec().Encode(manufacturerKey);
            await VerifyGoDeviceCredentialAsync(credentialPath, voucher, manufacturerPublicKey, rendezvousInfo,
                cancellationToken).ConfigureAwait(false);
            Console.WriteLine(
                "version=101 phase=DI outcome=complete device=go manufacturer=dotnet credential=installed");
            return 0;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            Console.Error.WriteLine($"version=101 phase=DI outcome=rejected reason={exception.GetType().Name}");
            Console.Error.WriteLine(exception.Message);
            return 1;
        }
    }

    private static FdoManufacturerInitializeProposal PrepareGoDeviceVoucher(
        FdoManufacturerInitializeRequest request, ECDsa manufacturerKey, X509Certificate2 ca,
        ReadOnlyMemory<byte> rendezvousInfo, DateTimeOffset now)
    {
        var reader = new CborReader(request.EncodedDeviceMfgInfo ?? throw new CborContentException("Missing CSR."),
            CborConformanceMode.Canonical);
        // The pinned Go example sends its custom AppStart fields before the DER CSR.
        if (request.ProtocolVersion != 101 || reader.ReadStartArray() != 5 ||
            reader.ReadInt32() != 10 || reader.ReadInt32() != 1 ||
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

        var leaf = new CertificateRequest(
            new X500DistinguishedName("CN=FDO Go Device fixture"), proof.PublicKey, HashAlgorithmName.SHA256);
        leaf.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leaf.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        using X509Certificate2 certificate = leaf.Create(
            ca, now.AddMinutes(-4), now.AddMinutes(55), RandomNumberGenerator.GetBytes(16));
        return FdoManufacturerInitializeProposal.CreateFdo11(
            ReverseDeviceInfo, manufacturerKey, [certificate.RawData], rendezvousInfo);
    }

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
        string path, FdoManufacturerInitializeVoucher voucher, ReadOnlyMemory<byte> manufacturerPublicKey,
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
                !reader.ReadDefiniteLengthByteString().Span.SequenceEqual(voucher.DeviceGuid.Span) ||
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
            var header = new CborReader(voucher.EncodedVoucherHeaderTag, CborConformanceMode.Canonical);
            var hmac = new CborReader(voucher.EncodedVoucherHeaderHmac, CborConformanceMode.Canonical);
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
}
