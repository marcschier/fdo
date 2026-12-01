// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Fdo.Cryptography;
using Fdo.Serialization;
using Fdo.Transport;

namespace Fdo.Ownership;

/// <summary>Extends or restores a checked Ownership Voucher.</summary>
[UnsupportedOSPlatform("browser")]
public static class FdoOwnershipVoucherTransfer
{
    /// <summary>
    /// Extends a canonical FDO 2.0 voucher to the supplied Owner key.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The host must authorize the exact input voucher and the new Owner key.
    /// It retains the signing key and must keep it available without concurrent
    /// use for this call. The result is not persisted by the library.
    /// </para>
    /// <para>
    /// This operation checks the certificate-chain hash and all transfer entries,
    /// binding the signing key to the final current Owner. It does not validate certificate
    /// trust or the Device-held header HMAC. The new key uses
    /// SubjectPublicKeyInfo, and the Owner key types must match.
    /// </para>
    /// </remarks>
    /// <param name="encodedZeroEntryVoucher">The retained encoded voucher, with or without prior entries.</param>
    /// <param name="currentOwnerSigningKey">The private key for the voucher's current Owner.</param>
    /// <param name="approvedNewOwnerPublicKey">The public key the host approved for this transfer.</param>
    /// <returns>The extended voucher and its exact components for a paired Owner.</returns>
    public static FdoTransferredOwnershipVoucher Extend(
        ReadOnlyMemory<byte> encodedZeroEntryVoucher,
        ECDsa currentOwnerSigningKey,
        ECDsa approvedNewOwnerPublicKey) =>
        ExtendCore(encodedZeroEntryVoucher, currentOwnerSigningKey, approvedNewOwnerPublicKey);

    /// <summary>Extends a certificate-backed FDO 1.1 voucher to an approved ECDSA Owner key.</summary>
    /// <remarks>
    /// Use this overload when the manufacturer key uses SPKI. The host must authorize the voucher
    /// and the new key. This method does not persist the result.
    /// </remarks>
    /// <param name="encodedVoucher">The original version-101 voucher, with or without prior entries.</param>
    /// <param name="currentOwnerSigningKey">The private key of the current voucher Owner.</param>
    /// <param name="approvedNewOwnerPublicKey">The approved public key of the new Owner.</param>
    public static FdoTransferredOwnershipVoucher ExtendFdo11(
        ReadOnlyMemory<byte> encodedVoucher,
        ECDsa currentOwnerSigningKey,
        ECDsa approvedNewOwnerPublicKey) =>
        ExtendCore(encodedVoucher, currentOwnerSigningKey, approvedNewOwnerPublicKey,
            protocolVersion: FdoProtocolVersion.V11);

    /// <summary>Extends a certificate-backed FDO 1.1 voucher to an approved RSA Owner key.</summary>
    /// <remarks>The host must authorize the voucher and the new key. RSA key type and size remain unchanged.</remarks>
    /// <param name="encodedVoucher">The original version-101 voucher, with or without prior entries.</param>
    /// <param name="currentOwnerSigningKey">The private key of the current voucher Owner.</param>
    /// <param name="approvedNewOwnerPublicKey">The approved public key of the new Owner.</param>
    public static FdoTransferredOwnershipVoucher ExtendFdo11Rsa(
        ReadOnlyMemory<byte> encodedVoucher, RSA currentOwnerSigningKey, RSA approvedNewOwnerPublicKey) =>
        ExtendCore(encodedVoucher, currentOwnerSigningKey, approvedNewOwnerPublicKey,
            protocolVersion: FdoProtocolVersion.V11);

    /// <summary>Extends a voucher to the approved ECDSA key of a leaf-first DER certificate chain.</summary>
    /// <param name="encodedVoucher">The exact bytes of the ownership voucher.</param>
    /// <param name="currentOwnerSigningKey">The private key of the current voucher Owner.</param>
    /// <param name="approvedNewOwnerCertificates">
    /// The approved new Owner certificate chain, starting with the leaf.
    /// </param>
    /// <remarks>
    /// The new voucher entry retains the exact certificates using FDO X5CHAIN.
    /// The caller authorizes the leaf key and any use of attached certificates.
    /// This does not establish certificate trust or support a CA Owner.
    /// </remarks>
    public static FdoTransferredOwnershipVoucher ExtendWithCertificateChain(
        ReadOnlyMemory<byte> encodedVoucher, ECDsa currentOwnerSigningKey,
        IReadOnlyList<ReadOnlyMemory<byte>> approvedNewOwnerCertificates) =>
        ExtendCore(encodedVoucher, currentOwnerSigningKey, null,
            new FdoPublicKeyCodec().EncodeCertificateChain(approvedNewOwnerCertificates));

    /// <summary>Extends an FDO 1.1 voucher to an approved leaf-first ECDSA certificate chain.</summary>
    /// <remarks>
    /// The manufacturer key must use X5CHAIN. The caller authorizes the leaf key and attached certificates.
    /// This operation preserves the supplied certificates but does not establish their trust.
    /// </remarks>
    /// <param name="encodedVoucher">The retained version-101 voucher.</param>
    /// <param name="currentOwnerSigningKey">The private key of the current voucher Owner.</param>
    /// <param name="approvedNewOwnerCertificates">The approved new Owner chain, starting with the leaf.</param>
    public static FdoTransferredOwnershipVoucher ExtendFdo11WithCertificateChain(
        ReadOnlyMemory<byte> encodedVoucher, ECDsa currentOwnerSigningKey,
        IReadOnlyList<ReadOnlyMemory<byte>> approvedNewOwnerCertificates) =>
        ExtendCore(encodedVoucher, currentOwnerSigningKey, null,
            new FdoPublicKeyCodec().EncodeCertificateChain(approvedNewOwnerCertificates), FdoProtocolVersion.V11);

    /// <summary>Extends a version-101 X5CHAIN voucher to an approved RSA Owner certificate chain.</summary>
    /// <remarks>The host authorizes the leaf and its chain. Encoding does not establish trust.</remarks>
    /// <param name="encodedVoucher">The retained version-101 voucher.</param>
    /// <param name="currentOwnerSigningKey">The private RSA key of the current voucher Owner.</param>
    /// <param name="approvedNewOwnerCertificates">The approved new RSA Owner chain, starting with the leaf.</param>
    /// <param name="restricted">Selects RSA2048RESTR for a PKCS#1 key. The voucher key type must match.</param>
    public static FdoTransferredOwnershipVoucher ExtendFdo11WithRsaCertificateChain(
        ReadOnlyMemory<byte> encodedVoucher, RSA currentOwnerSigningKey,
        IReadOnlyList<ReadOnlyMemory<byte>> approvedNewOwnerCertificates, bool restricted = false) =>
        ExtendCore(encodedVoucher, currentOwnerSigningKey, null,
            new FdoPublicKeyCodec().EncodeFdo11RsaCertificateChain(approvedNewOwnerCertificates, restricted),
            FdoProtocolVersion.V11);

    /// <summary>Extends an FDO 1.1 voucher to an approved ECDSA key encoded as a COSE EC2 key.</summary>
    /// <remarks>The manufacturer key must use the same COSE key format.</remarks>
    /// <param name="encodedVoucher">The retained version-101 voucher.</param>
    /// <param name="currentOwnerSigningKey">The private key of the current voucher Owner.</param>
    /// <param name="approvedNewOwnerPublicKey">The approved public key of the next Owner.</param>
    public static FdoTransferredOwnershipVoucher ExtendFdo11WithCoseKey(
        ReadOnlyMemory<byte> encodedVoucher, ECDsa currentOwnerSigningKey, ECDsa approvedNewOwnerPublicKey) =>
        ExtendCore(encodedVoucher, currentOwnerSigningKey, null,
            new FdoPublicKeyCodec().EncodeFdo11CoseKey(approvedNewOwnerPublicKey), FdoProtocolVersion.V11);

    /// <summary>Extends an FDO 1.1 voucher to an approved RSA key encoded as a COSE_Key.</summary>
    /// <remarks>The manufacturer key must use the same COSE key format.</remarks>
    /// <param name="encodedVoucher">The retained version-101 voucher.</param>
    /// <param name="currentOwnerSigningKey">The private key of the current voucher Owner.</param>
    /// <param name="approvedNewOwnerPublicKey">The approved public key of the next Owner.</param>
    /// <param name="restricted">Selects RSA2048RESTR instead of RSAPKCS. The voucher key type must match.</param>
    public static FdoTransferredOwnershipVoucher ExtendFdo11WithCoseRsaKey(
        ReadOnlyMemory<byte> encodedVoucher, RSA currentOwnerSigningKey, RSA approvedNewOwnerPublicKey,
        bool restricted = false) =>
        ExtendCore(encodedVoucher, currentOwnerSigningKey, null,
            new FdoPublicKeyCodec().EncodeFdo11CoseKey(approvedNewOwnerPublicKey, restricted), FdoProtocolVersion.V11);

    /// <summary>Extends a version-101 RSA-PSS COSE_Key voucher to an approved signing-only Owner.</summary>
    /// <param name="encodedVoucher">The retained version-101 voucher.</param>
    /// <param name="currentOwnerSigningKey">The private RSA-PSS key of the current voucher Owner.</param>
    /// <param name="approvedNewOwnerPublicKey">The approved signing-only public key of the next Owner.</param>
    public static FdoTransferredOwnershipVoucher ExtendFdo11WithCoseRsaPssKey(
        ReadOnlyMemory<byte> encodedVoucher, RSA currentOwnerSigningKey, RSA approvedNewOwnerPublicKey) =>
        ExtendCore(encodedVoucher, currentOwnerSigningKey, null,
            new FdoPublicKeyCodec().EncodeFdo11RsaPssCoseKey(approvedNewOwnerPublicKey), FdoProtocolVersion.V11);

    /// <summary>Restores the first signed voucher prefix for an Owner to whom the Device was returned.</summary>
    /// <remarks>
    /// The host must authorize the exact return, verify that the Device still uses this voucher credential,
    /// and control the approved Owner key. This method checks the whole return chain and its certificate-chain
    /// digest, not Device certificate trust or the Device-held HMAC. It does not persist or activate anything.
    /// A return to the original manufacturer key produces a zero-entry voucher.
    /// </remarks>
    /// <param name="encodedReturnedVoucher">The version-101 voucher with the signed transfer back to the Owner.</param>
    /// <param name="expectedDeviceGuid">The independently known 16-byte Device GUID in wire order.</param>
    /// <param name="trustedManufacturerKey">The independently trusted, encoded FDO manufacturer key.</param>
    /// <param name="approvedOwnerKey">The approved recipient's encoded FDO public key.</param>
    /// <exception cref="ArgumentException">The expected Device GUID is not 16 bytes.</exception>
    /// <exception cref="CryptographicException">
    /// The voucher does not match the Device, manufacturer, or previously authorized return recipient.
    /// </exception>
    public static FdoTransferredOwnershipVoucher RestoreFdo11ReturnedVoucher(
        ReadOnlyMemory<byte> encodedReturnedVoucher, ReadOnlyMemory<byte> expectedDeviceGuid,
        ReadOnlyMemory<byte> trustedManufacturerKey, ReadOnlyMemory<byte> approvedOwnerKey)
    {
        if (expectedDeviceGuid.Length != 16)
        {
            throw new ArgumentException("The expected Device GUID must contain 16 bytes.", nameof(expectedDeviceGuid));
        }

        Fdo11VoucherCodec.Voucher voucher = Fdo11VoucherCodec.Decode(encodedReturnedVoucher, 1, byte.MaxValue);
        Fdo11VoucherHeader header = voucher.Header;
        if (!CryptographicOperations.FixedTimeEquals(header.DeviceGuid.Span, expectedDeviceGuid.Span) ||
            !CryptographicOperations.FixedTimeEquals(header.ManufacturerKey.Span, trustedManufacturerKey.Span))
        {
            throw new CryptographicException(
                "The returned voucher does not match the expected Device and manufacturer.");
        }

        using FdoPublicKeyCodec.DecodedKey owner = new FdoPublicKeyCodec(allowFdo11CoseKey: true)
            .Decode(approvedOwnerKey);
        using var verifier = new FdoOwnershipVoucherChainVerifier(
            header.EncodedTag, voucher.EncodedHeaderHmac, voucher.Entries.Count, version: FdoProtocolVersion.V11);
        verifier.CheckDeviceCertificateChain(voucher.EncodedCertificateChain);
        int prefixCount = verifier.CurrentOwnerMatches(owner) ? 0 : -1;
        for (int i = 0; i < voucher.Entries.Count; i++)
        {
            verifier.AppendEntry(i, voucher.Entries[i]);
            if (prefixCount < 0 && verifier.CurrentOwnerMatches(owner))
            {
                prefixCount = i + 1;
            }
        }

        verifier.CompleteInternalConsistency(owner.Encoded);
        if (prefixCount < 0 || prefixCount >= voucher.Entries.Count)
        {
            throw new CryptographicException("The signed chain did not return to a previous Owner.");
        }

        var prefix = new ReadOnlyMemory<byte>[prefixCount];
        for (int i = 0; i < prefix.Length; i++)
        {
            prefix[i] = voucher.Entries[i];
        }

        ReadOnlyMemory<byte> restored = Fdo11VoucherCodec.Encode(
            header.EncodedTag, FdoHashValue.Decode(voucher.EncodedHeaderHmac), voucher.EncodedCertificateChain, prefix);
        return new FdoTransferredOwnershipVoucher(
            restored, header.EncodedTag, voucher.EncodedHeaderHmac, voucher.EncodedCertificateChain, prefix);
    }

    /// <summary>Extends an Ownership Voucher to an approved RSA Owner key.</summary>
    /// <remarks>
    /// The host must authorize the voucher and new key. RSA key type and size
    /// must remain consistent throughout the chain. This does not establish
    /// Device certificate trust or verify the Device-held header HMAC.
    /// </remarks>
    /// <param name="encodedZeroEntryVoucher">The retained encoded voucher, with or without prior entries.</param>
    /// <param name="currentOwnerSigningKey">The private key for the voucher's current Owner.</param>
    /// <param name="approvedNewOwnerPublicKey">The public key the host approved for this transfer.</param>
    /// <returns>The extended voucher and its exact components for a paired Owner.</returns>
    public static FdoTransferredOwnershipVoucher ExtendRsa(
        ReadOnlyMemory<byte> encodedZeroEntryVoucher,
        RSA currentOwnerSigningKey,
        RSA approvedNewOwnerPublicKey) =>
        ExtendCore(encodedZeroEntryVoucher, currentOwnerSigningKey, approvedNewOwnerPublicKey);

    private static FdoTransferredOwnershipVoucher ExtendCore(
        ReadOnlyMemory<byte> encodedZeroEntryVoucher,
        AsymmetricAlgorithm currentOwnerSigningKey,
        AsymmetricAlgorithm? approvedNewOwnerPublicKey,
        ReadOnlyMemory<byte>? encodedNewOwnerPublicKey = null,
        FdoProtocolVersion? protocolVersion = null)
    {
        ArgumentNullException.ThrowIfNull(currentOwnerSigningKey);
        if (encodedNewOwnerPublicKey is null)
        {
            ArgumentNullException.ThrowIfNull(approvedNewOwnerPublicKey);
        }

        var cbor = new FdoCborCodec();
        var reader = new CborReader(cbor.ValidateAndCopy(encodedZeroEntryVoucher), CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != 5)
        {
            throw new CborContentException("An Ownership Voucher must contain five fields.");
        }

        ReadOnlyMemory<byte> version = reader.ReadEncodedValue();
        var versionReader = new CborReader(version, CborConformanceMode.Canonical);
        FdoProtocolVersion expectedVersion = protocolVersion ?? FdoProtocolVersion.V20;
        if (versionReader.PeekState() != CborReaderState.UnsignedInteger ||
            versionReader.ReadUInt64() != expectedVersion.Value)
        {
            throw new CborContentException("The Ownership Voucher does not match the selected protocol version.");
        }

        ReadOnlyMemory<byte> headerTag = reader.ReadEncodedValue();
        ReadOnlyMemory<byte> encodedHmac = reader.ReadEncodedValue();
        ReadOnlyMemory<byte> certificateChain = reader.ReadEncodedValue();
        if (reader.PeekState() != CborReaderState.StartArray)
        {
            throw new CborContentException("The Ownership Voucher must contain a transfer-entry array.");
        }

        int entryCount = reader.ReadStartArray()
            ?? throw new CborContentException("The transfer-entry array must have a definite length.");
        if (entryCount >= byte.MaxValue)
        {
            throw new CborContentException("The extended Ownership Voucher would exceed the transfer-entry limit.");
        }

        var entries = new List<ReadOnlyMemory<byte>>(entryCount + 1);
        long entryBytes = 0;
        for (int i = 0; i < entryCount; i++)
        {
            ReadOnlyMemory<byte> priorEntry = reader.ReadEncodedValue();
            entries.Add(priorEntry);
            entryBytes += priorEntry.Length;
        }

        reader.ReadEndArray();
        reader.ReadEndArray();

        ReadOnlyMemory<byte> headerContents;
        ReadOnlyMemory<byte> manufacturerKey;
        byte[] headerInfo;
        if (expectedVersion == FdoProtocolVersion.V11)
        {
            Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(headerTag, cbor);
            headerContents = header.Contents;
            manufacturerKey = header.ManufacturerKey;
            headerInfo = FdoOwnershipVoucherHeader.CreateHeaderInfo(header.DeviceGuid.Span, header.DeviceInfo);
        }
        else
        {
            FdoOwnershipVoucherHeader header = FdoOwnershipVoucherHeader.Decode(headerTag, cbor);
            headerContents = header.Contents;
            manufacturerKey = header.ManufacturerKey;
            headerInfo = header.CreateHeaderInfo();
        }

        FdoHashValue hmac = FdoHashValue.Decode(encodedHmac);
        FdoHashAlgorithm digest = hmac.Algorithm switch
        {
            FdoHashAlgorithm.HmacSha256 => FdoHashAlgorithm.Sha256,
            FdoHashAlgorithm.HmacSha384 => FdoHashAlgorithm.Sha384,
            _ => throw new CborContentException("An Ownership Voucher header requires an HMAC."),
        };
        var keys = new FdoPublicKeyCodec(allowFdo11CoseKey: expectedVersion == FdoProtocolVersion.V11);
        using FdoPublicKeyCodec.DecodedKey originalOwner = keys.Decode(manufacturerKey);
        using FdoPublicKeyCodec.DecodedKey signingKey =
            keys.Decode(keys.EncodeOwnerKey(currentOwnerSigningKey, originalOwner.KeyType));
        using FdoPublicKeyCodec.DecodedKey newOwner =
            keys.Decode(encodedNewOwnerPublicKey ?? keys.EncodeOwnerKey(approvedNewOwnerPublicKey!, originalOwner.KeyType));
        if (originalOwner.KeyType != newOwner.KeyType || originalOwner.Algorithm != newOwner.Algorithm)
        {
            throw new CryptographicException("The new Owner key type and algorithm must match the voucher's current Owner.");
        }

        if (expectedVersion == FdoProtocolVersion.V11 && originalOwner.KeyEncoding != newOwner.KeyEncoding)
        {
            throw new CryptographicException("The FDO 1.1 Owner key encoding must match the manufacturer key.");
        }

        using (var original = new FdoOwnershipVoucherChainVerifier(
                   headerTag, encodedHmac, entryCount, version: expectedVersion))
        {
            original.CheckDeviceCertificateChain(certificateChain);
            for (int i = 0; i < entryCount; i++)
            {
                original.AppendEntry(i, entries[i]);
            }

            digest = original.CompleteInternalConsistency(signingKey.Encoded) ?? digest;
        }

        ReadOnlyMemory<byte> previous = entryCount == 0
            ? FdoOwnershipVoucherHeader.CreateInitialEntryHashInput(headerContents.Span, encodedHmac.Span)
            : entries[^1];
        FdoHashValue previousHash = FdoHashValue.ComputeDigest(digest, previous.Span);
        FdoHashValue headerInfoHash = FdoHashValue.ComputeDigest(digest, headerInfo);
        var payloadWriter = new CborWriter(CborConformanceMode.Canonical);
        payloadWriter.WriteStartArray(4);
        payloadWriter.WriteEncodedValue(previousHash.Encode().Span);
        payloadWriter.WriteEncodedValue(headerInfoHash.Encode().Span);
        payloadWriter.WriteNull();
        payloadWriter.WriteEncodedValue(newOwner.Encoded.Span);
        payloadWriter.WriteEndArray();

        var signatures = new FdoCoseSign1Codec();
        ReadOnlyMemory<byte> entry = signatures.Sign(
            FdoSignatureOperation.OVEntry, originalOwner.Algorithm,
            currentOwnerSigningKey, payloadWriter.Encode(), expectedVersion);
        entries.Add(entry);
        using (var extended = new FdoOwnershipVoucherChainVerifier(
                   headerTag, encodedHmac, entries.Count, version: expectedVersion))
        {
            for (int i = 0; i < entries.Count; i++)
            {
                extended.AppendEntry(i, entries[i]);
            }

            extended.CompleteInternalConsistency(newOwner.Encoded);
        }

        long encodedLength = 1L + version.Length + headerTag.Length + encodedHmac.Length +
            certificateChain.Length + FdoCborCodec.GetHeaderSize((ulong)entries.Count) + entryBytes + entry.Length;
        if (encodedLength > ushort.MaxValue)
        {
            throw new CborContentException("The extended Ownership Voucher exceeds the byte limit.");
        }

        var writer = new CborWriter(CborConformanceMode.Canonical, initialCapacity: (int)encodedLength);
        writer.WriteStartArray(5);
        writer.WriteEncodedValue(version.Span);
        writer.WriteEncodedValue(headerTag.Span);
        writer.WriteEncodedValue(encodedHmac.Span);
        writer.WriteEncodedValue(certificateChain.Span);
        writer.WriteStartArray(entries.Count);
        foreach (ReadOnlyMemory<byte> retainedEntry in entries)
        {
            writer.WriteEncodedValue(retainedEntry.Span);
        }
        writer.WriteEndArray();
        writer.WriteEndArray();
        ReadOnlyMemory<byte> voucher = cbor.ValidateAndCopy(writer.Encode());
        return new FdoTransferredOwnershipVoucher(voucher, headerTag, encodedHmac, certificateChain, entries);
    }
}

/// <summary>An extended or restored Ownership Voucher and the components needed by the paired Owner.</summary>
public sealed class FdoTransferredOwnershipVoucher
{
    private readonly byte[] _voucher;
    private readonly byte[] _headerTag;
    private readonly byte[] _headerHmac;
    private readonly byte[] _certificateChain;
    private readonly byte[][] _entries;

    internal FdoTransferredOwnershipVoucher(
        ReadOnlyMemory<byte> voucher,
        ReadOnlyMemory<byte> headerTag,
        ReadOnlyMemory<byte> headerHmac,
        ReadOnlyMemory<byte> certificateChain,
        IReadOnlyList<ReadOnlyMemory<byte>> entries)
    {
        _voucher = voucher.ToArray();
        _headerTag = headerTag.ToArray();
        _headerHmac = headerHmac.ToArray();
        _certificateChain = certificateChain.ToArray();
        _entries = new byte[entries.Count][];
        for (int i = 0; i < entries.Count; i++)
        {
            _entries[i] = entries[i].ToArray();
        }
    }

    /// <summary>The complete encoded voucher with all signed entries.</summary>
    public ReadOnlyMemory<byte> EncodedVoucher => (byte[])_voucher.Clone();

    /// <summary>The original encoded voucher header, including its byte-string wrapper.</summary>
    public ReadOnlyMemory<byte> EncodedVoucherHeaderTag => (byte[])_headerTag.Clone();

    /// <summary>The original encoded voucher header HMAC.</summary>
    public ReadOnlyMemory<byte> EncodedVoucherHeaderHmac => (byte[])_headerHmac.Clone();

    /// <summary>The original encoded Device attestation certificate chain.</summary>
    public ReadOnlyMemory<byte> EncodedDeviceCertificateChain => (byte[])_certificateChain.Clone();

    /// <summary>All signed transfer entries in their original order, suitable for the paired Owner.</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> EncodedVoucherEntries
    {
        get
        {
            var entries = new ReadOnlyMemory<byte>[_entries.Length];
            for (int i = 0; i < entries.Length; i++)
            {
                entries[i] = (byte[])_entries[i].Clone();
            }

            return Array.AsReadOnly(entries);
        }
    }
}
