// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Security.Cryptography;
using Fdo.Cryptography;
using Fdo.Enrollment;
using Fdo.Serialization;
using Fdo.Transport;

namespace Fdo.Rendezvous;

/// <summary>Frames the FDO 1.1 TO0 registration exchange without authenticating it.</summary>
internal static class Fdo11To0Codec
{
    private const int NonceLength = 16;
    private static readonly FdoCborCodec Cbor = new();
    private static readonly FdoCoseSign1Codec Signatures = new();

    public static ReadOnlyMemory<byte> EncodeHello() => new byte[] { 0x80 };

    public static void ReadHello(ReadOnlyMemory<byte> encoded)
    {
        var reader = new CborReader(Cbor.ValidateAndCopy(encoded), CborConformanceMode.Canonical);
        RequireArray(reader, 0);
        reader.ReadEndArray();
    }

    public static ReadOnlyMemory<byte> EncodeHelloAck(ReadOnlySpan<byte> nonce)
    {
        if (nonce.Length != NonceLength)
        {
            throw new ArgumentException("The TO0 nonce must contain exactly 16 bytes.", nameof(nonce));
        }

        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(1);
        writer.WriteByteString(nonce);
        writer.WriteEndArray();
        return writer.Encode();
    }

    public static ReadOnlyMemory<byte> ReadHelloAck(ReadOnlyMemory<byte> encoded)
    {
        var reader = new CborReader(Cbor.ValidateAndCopy(encoded), CborConformanceMode.Canonical);
        RequireArray(reader, 1);
        ReadOnlyMemory<byte> nonce = ReadBytes(reader);
        if (nonce.Length != NonceLength)
        {
            throw new CborContentException("The TO0 nonce must contain exactly 16 bytes.");
        }

        reader.ReadEndArray();
        return nonce;
    }

    public static ReadOnlyMemory<byte> EncodeAddress(FdoRendezvousAddress address) => EncodeAddresses(address, []);

    public static ReadOnlyMemory<byte> EncodeAddresses(
        FdoRendezvousAddress first, IReadOnlyList<FdoRendezvousAddress> additional)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(1 + additional.Count);
        WriteAddress(writer, first);
        foreach (FdoRendezvousAddress address in additional)
        {
            WriteAddress(writer, address);
        }

        writer.WriteEndArray();
        return Cbor.ValidateAndCopy(writer.Encode());
    }

    private static void WriteAddress(CborWriter writer, FdoRendezvousAddress address)
    {
        writer.WriteStartArray(4);
        if (address.IpAddress is ReadOnlyMemory<byte> ip)
        {
            writer.WriteByteString(ip.Span);
        }
        else
        {
            writer.WriteNull();
        }

        if (address.DnsName is string dns)
        {
            writer.WriteTextString(dns);
        }
        else
        {
            writer.WriteNull();
        }

        writer.WriteUInt32(address.Port);
        writer.WriteUInt32((uint)address.Protocol);
        writer.WriteEndArray();
    }

    /// <summary>Encodes the data that the Owner must bind to its signed redirect.</summary>
    /// <param name="encodedVoucher">A complete 1.1 voucher with at least one entry.</param>
    /// <param name="waitSeconds">The requested registration duration.</param>
    /// <param name="nonce">The nonce received in TO0.HelloAck.</param>
    /// <param name="maxVoucherEntries">The host's voucher-chain limit.</param>
    /// <exception cref="ArgumentException">The nonce is not 16 bytes.</exception>
    public static ReadOnlyMemory<byte> EncodeOwnerSignData(
        ReadOnlyMemory<byte> encodedVoucher, uint waitSeconds, ReadOnlySpan<byte> nonce, int maxVoucherEntries)
    {
        if (nonce.Length != NonceLength)
        {
            throw new ArgumentException("The TO0 nonce must contain exactly 16 bytes.", nameof(nonce));
        }

        ReadOnlyMemory<byte> voucher = Cbor.ValidateAndCopy(encodedVoucher);
        _ = Fdo11VoucherCodec.Decode(voucher, minEntries: 1, maxVoucherEntries);
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(3);
        writer.WriteEncodedValue(voucher.Span);
        writer.WriteUInt32(waitSeconds);
        writer.WriteByteString(nonce);
        writer.WriteEndArray();
        return Cbor.ValidateAndCopy(writer.Encode());
    }

    /// <summary>
    /// Wraps previously encoded TO0 data and its signed redirect. This
    /// operation does not verify that the redirect actually binds the data.
    /// </summary>
    /// <param name="encodedData">The bytes the Owner used to make the redirect's TO0 data hash.</param>
    /// <param name="encodedRedirect">The complete tagged COSE_Sign1 redirect.</param>
    /// <param name="maxVoucherEntries">The host's voucher-chain limit.</param>
    /// <exception cref="CborContentException">The complete message exceeds the encoded byte limit.</exception>
    public static ReadOnlyMemory<byte> EncodeOwnerSign(
        ReadOnlyMemory<byte> encodedData, ReadOnlyMemory<byte> encodedRedirect, int maxVoucherEntries)
    {
        ReadOnlyMemory<byte> data = Cbor.ValidateAndCopy(encodedData);
        _ = ReadOwnerSignData(data, maxVoucherEntries);
        ReadOnlyMemory<byte> redirect = Cbor.ValidateAndCopy(encodedRedirect);
        RequireRedirectEnvelope(redirect);
        long length = 1L + FdoCborCodec.GetHeaderSize((ulong)data.Length) + data.Length + redirect.Length;
        if (length > ushort.MaxValue)
        {
            throw new CborContentException("TO0.OwnerSign exceeds the encoded byte limit.");
        }

        var writer = new CborWriter(CborConformanceMode.Canonical, initialCapacity: (int)length);
        writer.WriteStartArray(2);
        writer.WriteByteString(data.Span);
        writer.WriteEncodedValue(redirect.Span);
        writer.WriteEndArray();
        return Cbor.ValidateAndCopy(writer.Encode());
    }

    /// <summary>
    /// Reads the exact signed redirect and data it binds. The caller must
    /// verify the voucher, nonce, redirect signature, and hash before acting.
    /// </summary>
    /// <param name="encoded">The encoded TO0.OwnerSign body.</param>
    /// <param name="maxVoucherEntries">The host's voucher-chain limit.</param>
    public static OwnerSign ReadOwnerSign(ReadOnlyMemory<byte> encoded, int maxVoucherEntries)
    {
        var reader = new CborReader(Cbor.ValidateAndCopy(encoded), CborConformanceMode.Canonical);
        RequireArray(reader, 2);
        ReadOnlyMemory<byte> data = Cbor.ValidateAndCopy(ReadBytes(reader));
        ReadOnlyMemory<byte> redirect = reader.ReadEncodedValue();
        RequireRedirectEnvelope(redirect);
        reader.ReadEndArray();

        (ReadOnlyMemory<byte> voucher, uint wait, ReadOnlyMemory<byte> nonce) =
            ReadOwnerSignData(data, maxVoucherEntries);
        return new OwnerSign(data, voucher, wait, nonce, redirect);
    }

    /// <summary>Signs an FDO 1.1 redirect over the exact registration data.</summary>
    /// <param name="encodedAddresses">The Device-facing FDO 1.1 address array.</param>
    /// <param name="encodedData">The bytes produced by <see cref="EncodeOwnerSignData"/>.</param>
    /// <param name="ownerKey">The private key for the final Owner in the voucher.</param>
    /// <param name="signatureAlgorithm">The COSE algorithm selected for that key.</param>
    /// <param name="digestAlgorithm">The digest algorithm selected for this voucher.</param>
    /// <exception cref="CborContentException">The redirect payload exceeds the encoded byte limit.</exception>
    public static ReadOnlyMemory<byte> SignRedirect(
        ReadOnlyMemory<byte> encodedAddresses,
        ReadOnlyMemory<byte> encodedData,
        AsymmetricAlgorithm ownerKey,
        FdoCoseSignatureAlgorithm signatureAlgorithm,
        FdoHashAlgorithm digestAlgorithm)
    {
        ReadOnlyMemory<byte> addresses = Cbor.ValidateAndCopy(encodedAddresses);
        ValidateAddresses(addresses);
        ReadOnlyMemory<byte> data = Cbor.ValidateAndCopy(encodedData);
        ReadOnlyMemory<byte> digest = FdoHashValue.ComputeDigest(digestAlgorithm, data.Span).Encode();
        if (1L + addresses.Length + digest.Length > ushort.MaxValue)
        {
            throw new CborContentException("The FDO 1.1 redirect payload exceeds the encoded byte limit.");
        }

        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(2);
        writer.WriteEncodedValue(addresses.Span);
        writer.WriteEncodedValue(digest.Span);
        writer.WriteEndArray();
        return Signatures.Sign(FdoSignatureOperation.TO0OwnerSign, signatureAlgorithm, ownerKey,
            writer.Encode(), FdoProtocolVersion.V11);
    }

    /// <summary>
    /// Verifies the redirect against the voucher's independently verified Owner key and the exact TO0 data.
    /// The caller must still check the registration nonce and host policy before admitting the route.
    /// </summary>
    /// <param name="message">The parsed OwnerSign message.</param>
    /// <param name="ownerPublicKey">The independently verified Owner key.</param>
    /// <param name="signatureAlgorithm">The COSE algorithm selected for that key.</param>
    /// <param name="digestAlgorithm">The required digest algorithm for the authenticated voucher.</param>
    public static ReadOnlyMemory<byte> VerifyRedirect(
        OwnerSign message,
        AsymmetricAlgorithm ownerPublicKey,
        FdoCoseSignatureAlgorithm signatureAlgorithm,
        FdoHashAlgorithm digestAlgorithm)
    {
        ReadOnlyMemory<byte> payload = Signatures.Verify(
            FdoSignatureOperation.TO0OwnerSign, signatureAlgorithm, ownerPublicKey,
            message.EncodedRedirect, FdoProtocolVersion.V11);
        return VerifyRedirectPayload(message, digestAlgorithm, payload);
    }

    internal static ReadOnlyMemory<byte> VerifyRedirectSignature(
        ReadOnlyMemory<byte> redirect, FdoPublicKeyCodec.DecodedKey ownerKey) =>
        ownerKey.VerifySignature(Signatures, FdoSignatureOperation.TO0OwnerSign, redirect, FdoProtocolVersion.V11);

    internal static ReadOnlyMemory<byte> VerifyRedirectPayload(
        OwnerSign message, FdoHashAlgorithm digestAlgorithm, ReadOnlyMemory<byte> payload)
    {
        (ReadOnlyMemory<byte> addresses, FdoHashValue hash) = ReadRedirectPayload(payload);
        if (!hash.MatchesDigest(digestAlgorithm, message.EncodedData.Span))
        {
            throw new CryptographicException("The signed FDO 1.1 redirect does not bind the exact TO0 data.");
        }

        ValidateAddresses(addresses);
        return addresses;
    }

    internal static void VerifyStoredRedirect(
        ReadOnlyMemory<byte> redirect, FdoPublicKeyCodec.DecodedKey ownerKey)
    {
        ReadOnlyMemory<byte> payload = VerifyRedirectSignature(redirect, ownerKey);
        var (addresses, _) = ReadRedirectPayload(payload);
        ValidateAddresses(addresses);
    }

    internal static IReadOnlyList<FdoRendezvousAddress> ReadUntrustedAddresses(ReadOnlyMemory<byte> redirect)
    {
        var reader = new CborReader(Cbor.ValidateAndCopy(redirect), CborConformanceMode.Canonical);
        RequireRedirectEnvelope(redirect);
        reader.ReadTag();
        reader.ReadStartArray();
        reader.SkipValue();
        reader.SkipValue();
        var candidates = new List<FdoRendezvousAddress>();
        var (addresses, _) = ReadRedirectPayload(ReadBytes(reader));
        ValidateAddresses(addresses, candidates);
        return candidates.AsReadOnly();
    }

    private static (ReadOnlyMemory<byte> Addresses, FdoHashValue Hash) ReadRedirectPayload(ReadOnlyMemory<byte> payload)
    {
        var reader = new CborReader(Cbor.ValidateAndCopy(payload), CborConformanceMode.Canonical);
        RequireArray(reader, 2);
        ReadOnlyMemory<byte> addresses = reader.ReadEncodedValue();
        FdoHashValue hash = FdoHashValue.Decode(reader.ReadEncodedValue());
        reader.ReadEndArray();
        if (hash.IsHmac)
        {
            throw new CborContentException("The redirect's TO0 data hash must be an unkeyed digest.");
        }

        return (addresses, hash);
    }

    private static void ValidateAddresses(
        ReadOnlyMemory<byte> encoded, List<FdoRendezvousAddress>? candidates = null)
    {
        var reader = new CborReader(encoded, CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() is not int count || count == 0)
        {
            throw new CborContentException("A signed FDO 1.1 redirect must contain an address.");
        }

        for (int i = 0; i < count; i++)
        {
            RequireArray(reader, 4);
            ReadOnlyMemory<byte>? ip = null;
            if (reader.PeekState() != CborReaderState.Null)
            {
                ReadOnlyMemory<byte> bytes = ReadBytes(reader);
                if (bytes.Length is not (4 or 16))
                {
                    throw new Fdo11To0FieldException(
                        FdoErrorCodes.InvalidIpAddress, "A redirect IP address must contain 4 or 16 bytes.");
                }

                ip = bytes;
            }
            else
            {
                reader.ReadNull();
            }

            string? dns = null;
            if (reader.PeekState() != CborReaderState.Null)
            {
                if (reader.PeekState() != CborReaderState.TextString ||
                    Uri.CheckHostName(dns = reader.ReadTextString()) != UriHostNameType.Dns)
                {
                    throw new CborContentException("A redirect DNS name must be a DNS host name.");
                }
            }
            else
            {
                reader.ReadNull();
            }

            if (ip is null && dns is null)
            {
                throw new CborContentException("A redirect address must carry an IP address or a DNS name.");
            }

            ushort? port = null;
            if (reader.PeekState() == CborReaderState.Null)
            {
                reader.ReadNull();
            }
            else
            {
                ulong rawPort = ReadUnsigned(reader);
                if (rawPort is 0 or > ushort.MaxValue)
                {
                    throw new CborContentException("A redirect port must be null or a nonzero uint16.");
                }

                port = (ushort)rawPort;
            }

            ulong protocol = ReadUnsigned(reader);
            if (protocol is < 1 or > 6)
            {
                throw new CborContentException("The FDO 1.1 redirect transport protocol is not defined.");
            }

            if (protocol is 1 or 2 && port is null)
            {
                throw new CborContentException("A bare TCP or TLS redirect must specify a port.");
            }

            if (candidates is not null)
            {
                var transport = (FdoRendezvousTransportProtocol)protocol;
                ushort selectedPort = port ?? transport switch
                {
                    FdoRendezvousTransportProtocol.Http => 80,
                    FdoRendezvousTransportProtocol.Https => 443,
                    FdoRendezvousTransportProtocol.Coap => 5683,
                    FdoRendezvousTransportProtocol.Coaps => 5684,
                    _ => throw new CborContentException("A bare stream redirect must specify a port."),
                };
                candidates.Add(new FdoRendezvousAddress(
                    ip, dns, selectedPort, transport));
            }

            reader.ReadEndArray();
        }

        reader.ReadEndArray();
    }

    private static (ReadOnlyMemory<byte> Voucher, uint Wait, ReadOnlyMemory<byte> Nonce) ReadOwnerSignData(
        ReadOnlyMemory<byte> data, int maxVoucherEntries)
    {
        var parameters = new CborReader(data, CborConformanceMode.Canonical);
        RequireArray(parameters, 3);
        ReadOnlyMemory<byte> voucher = parameters.ReadEncodedValue();
        _ = Fdo11VoucherCodec.Decode(voucher, minEntries: 1, maxVoucherEntries);
        ulong wait = ReadUnsigned(parameters);
        if (wait > uint.MaxValue)
        {
            throw new CborContentException("The requested wait must fit in 32 bits.");
        }

        ReadOnlyMemory<byte> nonce = ReadBytes(parameters);
        if (nonce.Length != NonceLength)
        {
            throw new CborContentException("The TO0 nonce must contain exactly 16 bytes.");
        }

        parameters.ReadEndArray();
        return (voucher, (uint)wait, nonce);
    }

    public static ReadOnlyMemory<byte> EncodeAcceptOwner(uint waitSeconds)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(1);
        writer.WriteUInt32(waitSeconds);
        writer.WriteEndArray();
        return writer.Encode();
    }

    public static uint ReadAcceptOwner(ReadOnlyMemory<byte> encoded, uint requested)
    {
        var reader = new CborReader(Cbor.ValidateAndCopy(encoded), CborConformanceMode.Canonical);
        RequireArray(reader, 1);
        ulong wait = ReadUnsigned(reader);
        if (wait > requested)
        {
            throw new CborContentException("The accepted wait cannot exceed the requested wait.");
        }

        reader.ReadEndArray();
        return (uint)wait;
    }

    private static void RequireArray(CborReader reader, int count)
    {
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != count)
        {
            throw new CborContentException("The FDO 1.1 TO0 message has the wrong array shape.");
        }
    }

    internal static void RequireRedirectEnvelope(ReadOnlyMemory<byte> redirect)
    {
        var reader = new CborReader(redirect, CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.Tag || reader.ReadTag() != (CborTag)18)
        {
            throw new CborContentException("An FDO 1.1 redirect requires a tagged COSE_Sign1.");
        }

        RequireArray(reader, 4);
        RequireByteString(reader);
        if (reader.PeekState() != CborReaderState.StartMap)
        {
            throw new CborContentException("The COSE unprotected header must be a map.");
        }

        reader.SkipValue();
        RequireByteString(reader);
        RequireByteString(reader);
        reader.ReadEndArray();
    }

    private static void RequireByteString(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.ByteString)
        {
            throw new CborContentException("The COSE protected header, payload, and signature must be byte strings.");
        }

        reader.SkipValue();
    }

    private static ReadOnlyMemory<byte> ReadBytes(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.ByteString)
        {
            throw new CborContentException("The FDO 1.1 TO0 message field must be a byte string.");
        }

        return reader.ReadDefiniteLengthByteString();
    }

    private static ulong ReadUnsigned(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.UnsignedInteger)
        {
            throw new CborContentException("The FDO 1.1 TO0 message field must be an unsigned integer.");
        }

        return reader.ReadUInt64();
    }

    public sealed record OwnerSign(
        ReadOnlyMemory<byte> EncodedData,
        ReadOnlyMemory<byte> EncodedVoucher,
        uint WaitSeconds,
        ReadOnlyMemory<byte> Nonce,
        ReadOnlyMemory<byte> EncodedRedirect);
}
