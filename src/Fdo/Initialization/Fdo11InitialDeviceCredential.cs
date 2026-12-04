// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Fdo.Cryptography;
using Fdo.Enrollment;
using Fdo.Serialization;
using Fdo.Transport;

namespace Fdo.Initialization;

/// <summary>Trusted host inputs for an already installed initial FDO 1.1 Device credential.</summary>
public sealed class Fdo11InitialDeviceCredentialOptions
{
    /// <summary>A nonempty local provisioning-record identifier, used only for correlation as RunId.</summary>
    public required Guid ProvisioningRecordId { get; init; }

    /// <summary>The exact provisioned voucher header, including its CBOR byte-string wrapper.</summary>
    public required ReadOnlyMemory<byte> EncodedVoucherHeaderTag { get; init; }

    /// <summary>The independently trusted 16-byte Device GUID in wire order, not Guid.ToByteArray order.</summary>
    public required ReadOnlyMemory<byte> ExpectedDeviceGuid { get; init; }

    /// <summary>The independently trusted encoded FDO manufacturer key Hash, including its algorithm.</summary>
    public required ReadOnlyMemory<byte> EncodedExpectedManufacturerKeyHash { get; init; }

    /// <summary>The exact provisioned leaf-first voucher certificate array, including its CBOR wrapper.</summary>
    public required ReadOnlyMemory<byte> EncodedDeviceCertificateChain { get; init; }

    /// <summary>The host-owned attestation key. Only its public identity is inspected.</summary>
    public required ECDsa AttestationKey { get; init; }

    /// <summary>The reopened host-owned secret handle from the same authorized provisioning record.</summary>
    public required IFdoDeviceInitializeHmacSecret HmacSecret { get; init; }
}

/// <summary>Imports an already installed initial FDO 1.1 Device credential from authorized host records.</summary>
[UnsupportedOSPlatform("browser")]
public static class Fdo11InitialDeviceCredential
{
    /// <summary>Checks identity consistency and snapshots the exact installed initial credential.</summary>
    /// <remarks>
    /// <para>
    /// Before calling, the host must verify the record's integrity, provenance and current installed
    /// status, bind it and both key handles to this Device, and fence stale or concurrent updates.
    /// Keep that authorization and fencing in force through use. The record ID is only correlation:
    /// neither it nor the header proves DI completion or distinguishes initial provisioning from replacement.
    /// This method must not replace the separate completed-replacement recovery contract.
    /// </para>
    /// <para>
    /// The returned Active value represents an already installed credential, not an installation by this
    /// method. Import performs no network, persistence, DI callbacks, HMAC computation or signing.
    /// Certificate checks bind public identity, not PKI trust or possession of a private key. Secret
    /// metadata does not authenticate the protected key; TO2 must still verify the voucher HMAC and Owner.
    /// Rendezvous structure is checked without admitting directives or destinations. The host retains
    /// ownership of both handles, keeps them alive through the role, and owns their persistence and disposal.
    /// </para>
    /// </remarks>
    /// <param name="options">The authorized provisioning material and independent identity anchors.</param>
    /// <returns>A snapshot representing the already installed initial credential.</returns>
    /// <exception cref="ArgumentException">A required identity or handle size is invalid.</exception>
    /// <exception cref="CborContentException">
    /// The version-101 provisioning encodings are invalid or incomplete.
    /// </exception>
    /// <exception cref="NotSupportedException">A provisioned key format or algorithm is unsupported.</exception>
    /// <exception cref="CryptographicException">
    /// The independent identities, chain digest or handle algorithm do not match.
    /// </exception>
    public static FdoDeviceInitializeCredential ImportAuthorized(Fdo11InitialDeviceCredentialOptions options)
    {
        FdoGuard.ThrowIfNull(options);
        FdoGuard.ThrowIfNull(options.AttestationKey);
        FdoGuard.ThrowIfNull(options.HmacSecret);
        if (options.ProvisioningRecordId == Guid.Empty)
        {
            throw new ArgumentException("The provisioning-record identifier must be nonempty.", nameof(options));
        }

        if (options.ExpectedDeviceGuid.Length != 16)
        {
            throw new ArgumentException(
                "The independently trusted Device GUID must contain 16 wire-order bytes.", nameof(options));
        }

        var cbor = new FdoCborCodec();
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(options.EncodedVoucherHeaderTag, cbor);
        if (!CryptographicOperations.FixedTimeEquals(header.DeviceGuid.Span, options.ExpectedDeviceGuid.Span))
        {
            throw new CryptographicException("The provisioned Device GUID does not match the independent identity.");
        }

        FdoHashValue chainHash = header.CertificateChainHash
            ?? throw new CborContentException(
                "An initial certificate-backed credential requires a certificate-chain digest.");
        IReadOnlyList<ReadOnlyMemory<byte>> certificates = Fdo11VoucherCodec.VerifyCertificateChainHash(
            options.EncodedDeviceCertificateChain, chainHash);
        int deviceKeyType = FdoInitializationFields.GetDeviceKeyType(certificates);
        var keys = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        using X509Certificate2 leaf = FdoDerEncoding.LoadCertificate(certificates[0]);
        using ECDsa leafKey = leaf.GetECDsaPublicKey()
            ?? throw new CryptographicException("The Device certificate must contain an ECDSA public key.");
        using FdoPublicKeyCodec.DecodedKey deviceKey = keys.Decode(keys.Encode(leafKey));
        using FdoPublicKeyCodec.DecodedKey localKey = keys.Decode(keys.Encode(options.AttestationKey));
        if (!deviceKey.HasSamePublicKey(localKey))
        {
            throw new CryptographicException("The Device certificate does not match the local attestation key.");
        }

        using FdoPublicKeyCodec.DecodedKey manufacturer = keys.Decode(header.ManufacturerKey);
        FdoDeviceHmacAlgorithm algorithm = FdoInitializationFields.SelectHmac(deviceKeyType, manufacturer.KeyType);
        FdoInitializationFields.ValidateHmacSecretHandle(options.HmacSecret, algorithm);
        FdoHashValue expected = FdoHashValue.Decode(options.EncodedExpectedManufacturerKeyHash);
        if (!expected.MatchesDigest(FdoInitializationFields.DigestAlgorithm(algorithm), header.ManufacturerKey.Span))
        {
            throw new CryptographicException(
                "The exact provisioned manufacturer key does not match the independent digest.");
        }

        return new FdoDeviceInitializeCredential(
            options.ProvisioningRecordId, FdoProtocolVersion.V11.Value, header.DeviceInfo,
            header.DeviceGuid, header.RendezvousInfo, header.EncodedTag, expected, algorithm, options.HmacSecret);
    }
}
