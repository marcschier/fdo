// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Security.Cryptography;
using Fdo.Cryptography;
using Fdo.Transport;

namespace Fdo.Serialization;

/// <summary>Reads and writes persisted FDO 1.1 vouchers without authenticating them.</summary>
internal static class Fdo11VoucherCodec
{
    private static readonly FdoCborCodec Cbor = new();

    /// <summary>Encodes the zero-entry voucher retained by the manufacturer at the end of DI.</summary>
    /// <param name="encodedHeaderTag">The exact device-approved header and its byte-string wrapper.</param>
    /// <param name="headerHmac">The HMAC returned by the Device.</param>
    /// <param name="encodedCertificateChain">The ordered certificate array or CBOR null for EPID.</param>
    public static ReadOnlyMemory<byte> EncodeNew(
        ReadOnlyMemory<byte> encodedHeaderTag, FdoHashValue headerHmac, ReadOnlyMemory<byte> encodedCertificateChain) =>
        Encode(encodedHeaderTag, headerHmac, encodedCertificateChain, Array.Empty<ReadOnlyMemory<byte>>());

    public static ReadOnlyMemory<byte> Encode(
        ReadOnlyMemory<byte> encodedHeaderTag, FdoHashValue headerHmac, ReadOnlyMemory<byte> encodedCertificateChain,
        IReadOnlyList<ReadOnlyMemory<byte>> entries)
    {
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(encodedHeaderTag, Cbor);
        RequireHmac(headerHmac);
        ReadOnlyMemory<byte> hmac = headerHmac.Encode();
        ReadOnlyMemory<byte> chain = Cbor.ValidateAndCopy(encodedCertificateChain);
        ValidateChainEnvelope(chain, header.CertificateChainHash is not null);
        if (entries.Count > byte.MaxValue)
        {
            throw new CborContentException("The Ownership Voucher entry count exceeds the supported limit.");
        }

        var ownedEntries = new ReadOnlyMemory<byte>[entries.Count];
        long length = 3L + FdoCborCodec.GetHeaderSize((ulong)ownedEntries.Length) +
            header.EncodedTag.Length + hmac.Length + chain.Length;
        for (int i = 0; i < ownedEntries.Length; i++)
        {
            ReadOnlyMemory<byte> entry = Cbor.ValidateAndCopy(entries[i]);
            RequireEntry(new CborReader(entry, CborConformanceMode.Canonical));
            ownedEntries[i] = entry;
            length += entry.Length;
            if (length > ushort.MaxValue)
            {
                throw new CborContentException("The Ownership Voucher exceeds the encoded byte limit.");
            }
        }

        if (length > ushort.MaxValue)
        {
            throw new CborContentException("The Ownership Voucher exceeds the encoded byte limit.");
        }

        var writer = new CborWriter(CborConformanceMode.Canonical, initialCapacity: (int)length);
        writer.WriteStartArray(5);
        writer.WriteUInt32(FdoProtocolVersion.V11.Value);
        writer.WriteEncodedValue(header.EncodedTag.Span);
        writer.WriteEncodedValue(hmac.Span);
        writer.WriteEncodedValue(chain.Span);
        writer.WriteStartArray(ownedEntries.Length);
        foreach (ReadOnlyMemory<byte> entry in ownedEntries)
        {
            writer.WriteEncodedValue(entry.Span);
        }

        writer.WriteEndArray();
        writer.WriteEndArray();
        return Cbor.ValidateAndCopy(writer.Encode());
    }

    public static Voucher Decode(ReadOnlyMemory<byte> encoded, int minEntries, int maxEntries)
    {
        if (minEntries < 0 || maxEntries < minEntries)
        {
            throw new ArgumentOutOfRangeException(nameof(maxEntries), "The voucher entry range is invalid.");
        }

        ReadOnlyMemory<byte> owned = Cbor.ValidateAndCopy(encoded);
        var reader = new CborReader(owned, CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != 5 ||
            reader.PeekState() != CborReaderState.UnsignedInteger ||
            reader.ReadUInt64() != FdoProtocolVersion.V11.Value)
        {
            throw new CborContentException("An Ownership Voucher must contain five FDO 1.1 fields.");
        }

        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(reader.ReadEncodedValue(), Cbor);
        ReadOnlyMemory<byte> encodedHmac = reader.ReadEncodedValue();
        RequireHmac(FdoHashValue.Decode(encodedHmac));
        ReadOnlyMemory<byte> chain = reader.ReadEncodedValue();
        ValidateChainEnvelope(chain, header.CertificateChainHash is not null);
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() is not int count ||
            count < minEntries || count > maxEntries)
        {
            throw new CborContentException("The Ownership Voucher entry count is not permitted.");
        }

        var entries = new ReadOnlyMemory<byte>[count];
        for (int i = 0; i < entries.Length; i++)
        {
            RequireEntry(reader);
            entries[i] = reader.ReadEncodedValue();
        }

        reader.ReadEndArray();
        reader.ReadEndArray();
        return new Voucher(header, encodedHmac, chain, Array.AsReadOnly(entries));
    }

    private static void RequireEntry(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.Tag || reader.PeekTag() != (CborTag)18)
        {
            throw new CborContentException("An Ownership Voucher entry must carry a COSE_Sign1 tag.");
        }
    }

    private static void RequireHmac(FdoHashValue hash)
    {
        if (!hash.IsHmac)
        {
            throw new CborContentException("The Ownership Voucher header HMAC must use a keyed algorithm.");
        }
    }

    /// <summary>
    /// Verifies the encoded chain against the digest in the independently authenticated header.
    /// This does not validate the certificates or their trust.
    /// </summary>
    /// <param name="voucher">A structurally valid voucher with an authenticated header.</param>
    /// <exception cref="InvalidOperationException">The header does not carry a certificate-chain digest.</exception>
    public static void VerifyCertificateChainHash(Voucher voucher)
    {
        FdoHashValue? expected = voucher.Header.CertificateChainHash;
        if (expected is null)
        {
            throw new InvalidOperationException("The Ownership Voucher does not carry a certificate-chain digest.");
        }

        VerifyCertificateChainHash(voucher.EncodedCertificateChain, expected);
    }

    internal static IReadOnlyList<ReadOnlyMemory<byte>> VerifyCertificateChainHash(
        ReadOnlyMemory<byte> encodedChain, FdoHashValue expected)
    {
        IReadOnlyList<ReadOnlyMemory<byte>> certificates = ReadChain(
            Cbor.ValidateAndCopy(encodedChain), hasHash: true);
        FdoHashValue actual = FdoCertificateChainHash.ComputeCertificates(expected.Algorithm, certificates);
        if (!CryptographicOperations.FixedTimeEquals(actual.Value, expected.Value))
        {
            throw new CryptographicException("The Device certificate chain does not match the voucher header.");
        }

        return certificates;
    }

    private static void ValidateChainEnvelope(ReadOnlyMemory<byte> chain, bool hasHash)
    {
        _ = ReadChain(chain, hasHash);
    }

    internal static ReadOnlyMemory<byte>[] ReadDeviceCertificates(ReadOnlyMemory<byte> encodedChain) =>
        ReadChain(Cbor.ValidateAndCopy(encodedChain), hasHash: true);

    private static ReadOnlyMemory<byte>[] ReadChain(ReadOnlyMemory<byte> chain, bool hasHash)
    {
        var reader = new CborReader(chain, CborConformanceMode.Canonical);
        if (reader.PeekState() == CborReaderState.Null)
        {
            if (hasHash)
            {
                throw new CborContentException("The voucher contains a certificate-chain hash without a chain.");
            }

            return Array.Empty<ReadOnlyMemory<byte>>();
        }

        if (!hasHash || reader.PeekState() != CborReaderState.StartArray ||
            reader.ReadStartArray() is not int count || count == 0)
        {
            throw new CborContentException("The voucher needs a nonempty certificate array and its hash.");
        }

        var certificates = new ReadOnlyMemory<byte>[count];
        for (int i = 0; i < certificates.Length; i++)
        {
            if (reader.PeekState() != CborReaderState.ByteString)
            {
                throw new CborContentException("A voucher certificate must be a nonempty byte string.");
            }

            certificates[i] = reader.ReadDefiniteLengthByteString();
            if (certificates[i].IsEmpty)
            {
                throw new CborContentException("A voucher certificate must be a nonempty byte string.");
            }
        }

        reader.ReadEndArray();
        return certificates;
    }

    public sealed record Voucher(
        Fdo11VoucherHeader Header,
        ReadOnlyMemory<byte> EncodedHeaderHmac,
        ReadOnlyMemory<byte> EncodedCertificateChain,
        IReadOnlyList<ReadOnlyMemory<byte>> Entries);
}
