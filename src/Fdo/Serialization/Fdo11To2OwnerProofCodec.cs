// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Cryptography;
using Fdo.Rendezvous;
using Fdo.Transport;

namespace Fdo.Serialization;

/// <summary>Checks an FDO 1.1 Owner proof before the Device verifies the voucher entries.</summary>
[UnsupportedOSPlatform("browser")]
internal static class Fdo11To2OwnerProofCodec
{
    private static readonly FdoCborCodec Cbor = new();
    private static readonly FdoPublicKeyCodec Keys = new(allowFdo11CoseKey: true);
    private static readonly FdoCoseSignature Signatures = new();

    /// <summary>Signs a 1.1 proof with the final voucher Owner key and the exact received HelloDevice body.</summary>
    /// <param name="voucher">The voucher the caller has verified and authorized for this exchange.</param>
    /// <param name="receivedHello">The exact HelloDevice body received from the Device.</param>
    /// <param name="proveDeviceNonce">The fresh nonce to use for ProveDevice and Done.</param>
    /// <param name="attestationResponse">The attestation response to the Device's offer.</param>
    /// <param name="keyExchange">The Owner's contribution to the selected key exchange.</param>
    /// <param name="maxMessageSize">The receive limit, or zero for the protocol default.</param>
    /// <param name="helloDigestAlgorithm">The digest algorithm selected for this voucher.</param>
    /// <param name="ownerSigningKey">The private key whose public key matches the voucher's final Owner.</param>
    /// <exception cref="ArgumentException">The challenge length is wrong or the contribution is empty.</exception>
    /// <exception cref="CborContentException">The entry count or contribution exceeds its wire bound.</exception>
    /// <exception cref="CryptographicException">The HelloDevice GUID or attestation type does not match.</exception>
    public static ReadOnlyMemory<byte> Encode(
        Fdo11VoucherCodec.Voucher voucher, ReadOnlyMemory<byte> receivedHello,
        ReadOnlySpan<byte> proveDeviceNonce, Fdo11SignatureInfo attestationResponse,
        ReadOnlySpan<byte> keyExchange, ushort maxMessageSize, FdoHashAlgorithm helloDigestAlgorithm,
        AsymmetricAlgorithm ownerSigningKey)
    {
        if (proveDeviceNonce.Length != 16 || keyExchange.IsEmpty)
        {
            throw new ArgumentException("The proof needs a 16-byte challenge and a key-exchange contribution.");
        }

        if (voucher.Entries.Count > byte.MaxValue || keyExchange.Length > ushort.MaxValue)
        {
            throw new CborContentException("The Owner proof fields exceed their wire bounds.");
        }

        ReadOnlyMemory<byte> hello = Cbor.ValidateAndCopy(receivedHello);
        Fdo11To2HelloCodec.Hello request = Fdo11To2HelloCodec.Decode(hello);
        if (!CryptographicOperations.FixedTimeEquals(request.DeviceGuid.Span, voucher.Header.DeviceGuid.Span) ||
            request.SignatureInfo.Type != attestationResponse.Type)
        {
            throw new CryptographicException("The Owner proof does not match the Device GUID or attestation type.");
        }

        using var verifier = new FdoOwnershipVoucherChainVerifier(
            voucher.Header.EncodedTag, voucher.EncodedHeaderHmac, voucher.Entries.Count,
            version: FdoProtocolVersion.V11);
        for (int i = 0; i < voucher.Entries.Count; i++)
        {
            verifier.AppendEntry(i, voucher.Entries[i]);
        }

        ReadOnlyMemory<byte> advertisedKey = VerifySigningKey(
            verifier, voucher, ownerSigningKey, out FdoCoseSignatureAlgorithm algorithm);
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(8);
        writer.WriteEncodedValue(voucher.Header.EncodedTag.Span);
        writer.WriteUInt32((uint)voucher.Entries.Count);
        writer.WriteEncodedValue(voucher.EncodedHeaderHmac.Span);
        writer.WriteByteString(request.Nonce.Span);
        attestationResponse.Write(writer);
        writer.WriteByteString(keyExchange);
        writer.WriteEncodedValue(FdoHashValue.ComputeDigest(helloDigestAlgorithm, hello.Span).Encode().Span);
        writer.WriteUInt32(maxMessageSize);
        writer.WriteEndArray();
        ReadOnlyMemory<byte> payload = Cbor.ValidateAndCopy(writer.Encode());
        byte[] protectedHeader = FdoCoseSign1Codec.EncodeProtectedAlgorithm(algorithm);
        byte[] signature = Signatures.Sign(FdoSignatureOperation.TO2ProveOVHdr, algorithm,
            ownerSigningKey, protectedHeader, payload, FdoProtocolVersion.V11);

        writer.Reset();
        writer.WriteTag((CborTag)18);
        writer.WriteStartArray(4);
        writer.WriteByteString(protectedHeader);
        writer.WriteStartMap(2);
        writer.WriteUInt32(256);
        writer.WriteByteString(proveDeviceNonce);
        writer.WriteUInt32(257);
        writer.WriteEncodedValue(advertisedKey.Span);
        writer.WriteEndMap();
        writer.WriteByteString(payload.Span);
        writer.WriteByteString(signature);
        writer.WriteEndArray();
        return Cbor.ValidateAndCopy(writer.Encode());
    }

    private static ReadOnlyMemory<byte> VerifySigningKey(
        FdoOwnershipVoucherChainVerifier verifier, Fdo11VoucherCodec.Voucher voucher,
        AsymmetricAlgorithm signingKey, out FdoCoseSignatureAlgorithm algorithm)
    {
        using FdoPublicKeyCodec.DecodedKey manufacturer = Keys.Decode(voucher.Header.ManufacturerKey);
        ReadOnlyMemory<byte> encoded = Keys.EncodeOwnerKey(signingKey, manufacturer.KeyType);
        using FdoPublicKeyCodec.DecodedKey key = Keys.Decode(encoded);
        verifier.CompleteInternalConsistency(encoded);
        algorithm = key.Algorithm;
        return encoded;
    }

    /// <summary>
    /// Checks the signature against the advertised key and binds the transcript to the sent Hello.
    /// The caller must still check the Device credential and prove the Owner key via the voucher chain.
    /// The challenge from the unprotected header does not by itself authenticate the peer.
    /// </summary>
    /// <param name="encoded">The complete tagged COSE_Sign1 Owner proof.</param>
    /// <param name="sentHello">The exact HelloDevice body sent by the Device.</param>
    /// <param name="expectedNonce">The nonce sent in HelloDevice.</param>
    /// <exception cref="CborContentException">The proof does not match the defined wire shape.</exception>
    /// <exception cref="CryptographicException">The signed nonce or transcript hash does not match.</exception>
    public static Candidate DecodeCandidate(
        ReadOnlyMemory<byte> encoded, ReadOnlySpan<byte> sentHello, ReadOnlySpan<byte> expectedNonce)
    {
        var envelope = new CborReader(Cbor.ValidateAndCopy(encoded), CborConformanceMode.Canonical);
        if (envelope.PeekState() != CborReaderState.Tag || envelope.ReadTag() != (CborTag)18)
        {
            throw new CborContentException("The FDO 1.1 Owner proof must be a tagged COSE_Sign1.");
        }

        RequireArray(envelope, 4);
        ReadOnlyMemory<byte> protectedHeader = ReadBytes(envelope);
        if (envelope.PeekState() != CborReaderState.StartMap || envelope.ReadStartMap() != 2 ||
            ReadUnsigned(envelope, ushort.MaxValue) != 256)
        {
            throw new CborContentException("The FDO 1.1 Owner proof requires the unprotected nonce and Owner key.");
        }

        ReadOnlyMemory<byte> proveDeviceNonce = ReadNonce(envelope);
        if (ReadUnsigned(envelope, ushort.MaxValue) != 257)
        {
            throw new CborContentException("The FDO 1.1 Owner proof is missing its advertised key.");
        }

        ReadOnlyMemory<byte> advertisedKey = envelope.ReadEncodedValue();
        envelope.ReadEndMap();
        ReadOnlyMemory<byte> payload = Cbor.ValidateAndCopy(ReadBytes(envelope));
        ReadOnlyMemory<byte> signature = ReadBytes(envelope);
        envelope.ReadEndArray();

        using FdoPublicKeyCodec.DecodedKey key = Keys.Decode(advertisedKey);
        ReadOnlyMemory<byte> verified = key.VerifyFdo11OwnerProof(Signatures, protectedHeader, payload, signature);
        var reader = new CborReader(verified, CborConformanceMode.Canonical);
        RequireArray(reader, 8);
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(reader.ReadEncodedValue(), Cbor);
        int entryCount = (int)ReadUnsigned(reader, byte.MaxValue);
        ReadOnlyMemory<byte> encodedHmac = reader.ReadEncodedValue();
        FdoHashValue hmac = FdoHashValue.Decode(encodedHmac);
        if (!hmac.IsHmac)
        {
            throw new CborContentException("The FDO 1.1 Owner proof must contain the voucher header HMAC.");
        }

        ReadOnlyMemory<byte> nonce = ReadNonce(reader);
        Fdo11SignatureInfo response = Fdo11SignatureInfo.Read(reader);
        ReadOnlyMemory<byte> keyExchange = ReadBytes(reader);
        FdoHashValue helloHash = FdoHashValue.Decode(reader.ReadEncodedValue());
        ushort maxMessageSize = (ushort)ReadUnsigned(reader, ushort.MaxValue);
        reader.ReadEndArray();
        if (!CryptographicOperations.FixedTimeEquals(nonce.Span, expectedNonce) ||
            helloHash.IsHmac || !helloHash.MatchesDigest(helloHash.Algorithm, sentHello))
        {
            throw new CryptographicException("The FDO 1.1 Owner proof does not match the sent HelloDevice.");
        }

        return new Candidate(header, encodedHmac, entryCount, key.Encoded, proveDeviceNonce,
            response, keyExchange, maxMessageSize);
    }

    /// <summary>
    /// Binds the candidate Owner to the Device credential and all voucher entries.
    /// If discovery supplied a redirect, the same voucher Owner must have signed it.
    /// </summary>
    /// <param name="candidate">The proof whose signature and Hello transcript were checked.</param>
    /// <param name="entries">The ordered exact entry encodings returned by the Owner.</param>
    /// <param name="deviceGuid">The GUID in the Device's installed credential.</param>
    /// <param name="manufacturerKeyHash">The manufacturer key digest in the Device credential.</param>
    /// <param name="hmacAlgorithm">The voucher HMAC algorithm in the Device credential.</param>
    /// <param name="computeHmac">A Device-owned operation that computes the HMAC over the header contents.</param>
    /// <param name="signedRedirect">The original TO1 blob, or null for a host-authorized bypass.</param>
    /// <param name="cancellationToken">A token that cancels authentication.</param>
    /// <exception cref="CborContentException">The number of entries does not match the proof.</exception>
    public static async ValueTask<ReadOnlyMemory<byte>> AuthenticateCandidateAsync(
        Candidate candidate, IReadOnlyList<ReadOnlyMemory<byte>> entries, ReadOnlyMemory<byte> deviceGuid,
        FdoHashValue manufacturerKeyHash, FdoHashAlgorithm hmacAlgorithm,
        Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<ReadOnlyMemory<byte>>> computeHmac,
        ReadOnlyMemory<byte>? signedRedirect, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (entries.Count != candidate.EntryCount)
        {
            throw new CborContentException("The Ownership Voucher entry count does not match the FDO 1.1 proof.");
        }

        using var verifier = new FdoOwnershipVoucherChainVerifier(
            candidate.Header.EncodedTag, candidate.EncodedHeaderHmac, candidate.EntryCount,
            version: FdoProtocolVersion.V11);
        await verifier.CheckDeviceCredentialsAsync(
            deviceGuid, manufacturerKeyHash, hmacAlgorithm, computeHmac, cancellationToken).ConfigureAwait(false);
        for (int i = 0; i < entries.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            verifier.AppendEntry(i, entries[i]);
        }

        ReadOnlyMemory<byte> ownerKey = verifier.CompleteDeviceChecks(candidate.AdvertisedOwnerKey);
        if (signedRedirect is ReadOnlyMemory<byte> redirect)
        {
            using FdoPublicKeyCodec.DecodedKey key = Keys.Decode(ownerKey);
            Fdo11To0Codec.VerifyStoredRedirect(redirect, key);
        }

        return ownerKey;
    }

    private static void RequireArray(CborReader reader, int length)
    {
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != length)
        {
            throw new CborContentException("The FDO 1.1 Owner proof has the wrong array shape.");
        }
    }

    private static ReadOnlyMemory<byte> ReadNonce(CborReader reader)
    {
        ReadOnlyMemory<byte> nonce = ReadBytes(reader);
        return nonce.Length == 16
            ? nonce : throw new CborContentException("An FDO 1.1 Owner proof nonce must contain 16 bytes.");
    }

    private static ReadOnlyMemory<byte> ReadBytes(CborReader reader) =>
        reader.PeekState() == CborReaderState.ByteString
            ? reader.ReadDefiniteLengthByteString()
            : throw new CborContentException("The FDO 1.1 Owner proof field must be a byte string.");

    private static ulong ReadUnsigned(CborReader reader, ulong max)
    {
        if (reader.PeekState() != CborReaderState.UnsignedInteger)
        {
            throw new CborContentException("The FDO 1.1 Owner proof field must be unsigned.");
        }

        ulong value = reader.ReadUInt64();
        return value <= max
            ? value : throw new CborContentException("The FDO 1.1 Owner proof field exceeds its wire limit.");
    }

    internal sealed record Candidate(
        Fdo11VoucherHeader Header,
        ReadOnlyMemory<byte> EncodedHeaderHmac,
        int EntryCount,
        ReadOnlyMemory<byte> AdvertisedOwnerKey,
        ReadOnlyMemory<byte> ProveDeviceNonce,
        Fdo11SignatureInfo AttestationResponse,
        ReadOnlyMemory<byte> KeyExchange,
        ushort MaxOwnerMessageSize);
}
