// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Security.Cryptography;
using Fdo.Cryptography;
using Fdo.Serialization;
using Fdo.Transport;

namespace Fdo.Rendezvous;

/// <summary>Frames FDO 1.1 TO1 and verifies ECDSA proof against a caller-trusted key.</summary>
internal static class Fdo11To1Codec
{
    private const int NonceClaim = 10;
    private const int UeidClaim = 256;
    private static readonly FdoCborCodec Cbor = new();
    private static readonly FdoCoseSign1Codec Signatures = new();

    /// <summary>Writes the Device GUID and signature information for HelloRV.</summary>
    /// <param name="deviceGuid">The 16-byte Device GUID.</param>
    /// <param name="offer">The Device signature information.</param>
    public static ReadOnlyMemory<byte> EncodeHello(ReadOnlySpan<byte> deviceGuid, Fdo11SignatureInfo offer) =>
        Encode(deviceGuid, offer);

    public static ReadOnlyMemory<byte> EncodeHelloAck(ReadOnlySpan<byte> nonce, Fdo11SignatureInfo response) =>
        Encode(nonce, response);

    public static Hello ReadHello(ReadOnlyMemory<byte> encoded)
    {
        (ReadOnlyMemory<byte> guid, Fdo11SignatureInfo offer) = Read(encoded);
        return new Hello(guid, offer);
    }

    public static HelloAck ReadHelloAck(ReadOnlyMemory<byte> encoded)
    {
        (ReadOnlyMemory<byte> nonce, Fdo11SignatureInfo response) = Read(encoded);
        return new HelloAck(nonce, response);
    }

    /// <summary>
    /// Returns the unverified signed redirect, unchanged from TO0.
    /// The caller must not treat it as authenticated Owner evidence.
    /// </summary>
    /// <param name="encoded">The tagged redirect received from the Rendezvous Server.</param>
    public static ReadOnlyMemory<byte> ReadUnverifiedRedirect(ReadOnlyMemory<byte> encoded)
    {
        ReadOnlyMemory<byte> owned = Cbor.ValidateAndCopy(encoded);
        Fdo11To0Codec.RequireRedirectEnvelope(owned);
        return owned;
    }

    /// <summary>Signs a TO1 EAT using the selected ECDSA suite and empty external AAD.</summary>
    /// <param name="guid">The Device GUID for this session.</param>
    /// <param name="nonce">The fresh challenge received in HelloRVAck.</param>
    /// <param name="key">The Device attestation private key.</param>
    /// <param name="algorithm">The ECDSA algorithm selected for this proof.</param>
    public static ReadOnlyMemory<byte> EncodeEcdsaProof(
        ReadOnlySpan<byte> guid, ReadOnlySpan<byte> nonce, ECDsa key, FdoCoseSignatureAlgorithm algorithm)
    {
        RequireProofInputs(guid, nonce, algorithm);
        Span<byte> ueid = stackalloc byte[17];
        ueid[0] = 1;
        guid.CopyTo(ueid[1..]);
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartMap(2);
        writer.WriteInt32(NonceClaim);
        writer.WriteByteString(nonce);
        writer.WriteInt32(UeidClaim);
        writer.WriteByteString(ueid);
        writer.WriteEndMap();
        return Signatures.Sign(
            FdoSignatureOperation.TO1ProveToRV, algorithm, key, writer.Encode(), FdoProtocolVersion.V11);
    }

    /// <summary>
    /// Verifies the nonce and UEID against the authenticated session. This
    /// path requires an empty unprotected header and does not process other claims.
    /// </summary>
    /// <param name="encoded">The signed EAT received from the Device.</param>
    /// <param name="guid">The Device GUID bound to the registration.</param>
    /// <param name="nonce">The challenge issued for this session.</param>
    /// <param name="key">The attestation public key bound to the registration.</param>
    /// <param name="algorithm">The ECDSA algorithm selected for this proof.</param>
    /// <exception cref="CborContentException">The proof does not contain the required claims.</exception>
    /// <exception cref="CryptographicException">The proof nonce or UEID does not match the session.</exception>
    public static void VerifyEcdsaProof(
        ReadOnlyMemory<byte> encoded, ReadOnlySpan<byte> guid, ReadOnlySpan<byte> nonce,
        ECDsa key, FdoCoseSignatureAlgorithm algorithm)
    {
        RequireProofInputs(guid, nonce, algorithm);
        ReadOnlyMemory<byte> proof = Signatures.Verify(
            FdoSignatureOperation.TO1ProveToRV, algorithm, key, encoded, FdoProtocolVersion.V11);
        var reader = new CborReader(proof, CborConformanceMode.Strict);
        if (reader.PeekState() != CborReaderState.StartMap || reader.ReadStartMap() is not int count || count < 2)
        {
            throw new CborContentException("A TO1 EAT must contain the nonce and UEID claims.");
        }

        ReadOnlyMemory<byte> actualNonce = default;
        ReadOnlyMemory<byte> actualUeid = default;
        for (int i = 0; i < count; i++)
        {
            if (reader.PeekState() != CborReaderState.UnsignedInteger)
            {
                reader.SkipValue();
                reader.SkipValue();
                continue;
            }

            switch (reader.ReadUInt64())
            {
                case NonceClaim:
                    actualNonce = ReadBytes(reader);
                    break;
                case UeidClaim:
                    actualUeid = ReadBytes(reader);
                    break;
                default:
                    reader.SkipValue();
                    break;
            }
        }

        reader.ReadEndMap();
        Span<byte> expectedUeid = stackalloc byte[17];
        expectedUeid[0] = 1;
        guid.CopyTo(expectedUeid[1..]);
        if (!CryptographicOperations.FixedTimeEquals(actualNonce.Span, nonce) ||
            !CryptographicOperations.FixedTimeEquals(actualUeid.Span, expectedUeid))
        {
            throw new CryptographicException("The TO1 attestation nonce or UEID does not match the session.");
        }
    }

    private static void RequireProofInputs(
        ReadOnlySpan<byte> guid, ReadOnlySpan<byte> nonce, FdoCoseSignatureAlgorithm algorithm)
    {
        if (guid.Length != 16 || nonce.Length != 16)
        {
            throw new ArgumentException("The TO1 GUID and nonce must contain exactly 16 bytes.");
        }

        if (algorithm is not (FdoCoseSignatureAlgorithm.ES256 or FdoCoseSignatureAlgorithm.ES384))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), "The TO1 proof requires an ECDSA algorithm.");
        }
    }

    private static ReadOnlyMemory<byte> Encode(ReadOnlySpan<byte> identifier, Fdo11SignatureInfo info)
    {
        if (identifier.Length != 16)
        {
            throw new ArgumentException("The TO1 GUID or nonce must contain exactly 16 bytes.", nameof(identifier));
        }

        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(2);
        writer.WriteByteString(identifier);
        info.Write(writer);
        writer.WriteEndArray();
        return Cbor.ValidateAndCopy(writer.Encode());
    }

    private static (ReadOnlyMemory<byte>, Fdo11SignatureInfo) Read(ReadOnlyMemory<byte> encoded)
    {
        var reader = new CborReader(Cbor.ValidateAndCopy(encoded), CborConformanceMode.Canonical);
        RequirePair(reader);
        ReadOnlyMemory<byte> identifier = ReadBytes(reader);
        if (identifier.Length != 16)
        {
            throw new CborContentException("The TO1 GUID or nonce must contain exactly 16 bytes.");
        }

        Fdo11SignatureInfo info = Fdo11SignatureInfo.Read(reader);
        reader.ReadEndArray();
        return (identifier, info);
    }

    private static void RequirePair(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != 2)
        {
            throw new CborContentException("The FDO 1.1 TO1 message field must be a two-element array.");
        }
    }

    private static ReadOnlyMemory<byte> ReadBytes(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.ByteString)
        {
            throw new CborContentException("The FDO 1.1 TO1 message field must be a byte string.");
        }

        return reader.ReadDefiniteLengthByteString();
    }

    public sealed record Hello(ReadOnlyMemory<byte> DeviceGuid, Fdo11SignatureInfo Offer);

    public sealed record HelloAck(ReadOnlyMemory<byte> Nonce, Fdo11SignatureInfo Response);
}
