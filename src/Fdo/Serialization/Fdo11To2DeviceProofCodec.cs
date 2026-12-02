// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Fdo.Cryptography;
using Fdo.Transport;

namespace Fdo.Serialization;

/// <summary>Signs or verifies the certificate-backed FDO 1.1 TO2 Device proof.</summary>
[UnsupportedOSPlatform("browser")]
internal static class Fdo11To2DeviceProofCodec
{
    private const int NonceLabel = 10;
    private const int UeidLabel = 256;
    private const int ExchangeLabel = -257;
    private const int SetupNonceLabel = -259;
    private const int NonceLength = 16;
    private static readonly FdoCborCodec Cbor = new();
    private static readonly FdoCoseSignature Signatures = new();

    public static ReadOnlyMemory<byte> Sign(
        ReadOnlySpan<byte> guid,
        ReadOnlySpan<byte> ownerNonce,
        ReadOnlySpan<byte> setupNonce,
        ReadOnlySpan<byte> exchange,
        ECDsa deviceKey,
        FdoCoseSignatureAlgorithm algorithm)
    {
        RequireAnchors(guid, ownerNonce, algorithm);
        if (setupNonce.Length != NonceLength || exchange.IsEmpty || exchange.Length > ushort.MaxValue)
        {
            throw new ArgumentException("The setup nonce or key-exchange contribution has an invalid length.");
        }

        Span<byte> ueid = stackalloc byte[NonceLength + 1];
        WriteUeid(guid, ueid);
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartMap(3);
        writer.WriteInt32(NonceLabel);
        writer.WriteByteString(ownerNonce);
        writer.WriteInt32(UeidLabel);
        writer.WriteByteString(ueid);
        writer.WriteInt32(ExchangeLabel);
        writer.WriteStartArray(1);
        writer.WriteByteString(exchange);
        writer.WriteEndArray();
        writer.WriteEndMap();
        byte[] payload = writer.Encode();
        byte[] protectedHeader = FdoCoseSign1Codec.EncodeProtectedAlgorithm(algorithm);
        byte[] signature = Signatures.Sign(FdoSignatureOperation.TO2ProveDevice,
            algorithm, deviceKey, protectedHeader, payload, FdoProtocolVersion.V11);

        writer.Reset();
        writer.WriteTag((CborTag)18);
        writer.WriteStartArray(4);
        writer.WriteByteString(protectedHeader);
        writer.WriteStartMap(1);
        writer.WriteInt32(SetupNonceLabel);
        writer.WriteByteString(setupNonce);
        writer.WriteEndMap();
        writer.WriteByteString(payload);
        writer.WriteByteString(signature);
        writer.WriteEndArray();
        return Cbor.ValidateAndCopy(writer.Encode());
    }

    /// <summary>
    /// Checks the signature, GUID, and Owner challenge using the voucher-bound Device key.
    /// Returns null only when the well-formed proof's signature fails verification.
    /// Checks the contribution's framing without importing its key or deriving a secret.
    /// </summary>
    /// <param name="encoded">The complete tagged Device proof.</param>
    /// <param name="guid">The Device GUID in the verified voucher.</param>
    /// <param name="ownerNonce">The challenge issued in ProveOVHdr.</param>
    /// <param name="deviceKey">The independently verified Device attestation key.</param>
    /// <param name="algorithm">The ECDSA algorithm selected for this proof.</param>
    /// <param name="suite">The key-exchange suite admitted for this session.</param>
    /// <exception cref="CborContentException">The Device proof has an invalid envelope.</exception>
    /// <exception cref="CryptographicException">The proof claims do not match the session.</exception>
    public static VerifiedProof? Verify(
        ReadOnlyMemory<byte> encoded, ReadOnlySpan<byte> guid, ReadOnlySpan<byte> ownerNonce,
        ECDsa deviceKey, FdoCoseSignatureAlgorithm algorithm, FdoKeyExchangeSuite suite)
    {
        RequireAnchors(guid, ownerNonce, algorithm);
        var reader = new CborReader(Cbor.ValidateAndCopy(encoded), CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.Tag || reader.ReadTag() != (CborTag)18 ||
            reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != 4)
        {
            throw new CborContentException("The Device proof must be a tagged COSE_Sign1.");
        }

        ReadOnlyMemory<byte> protectedHeader = ReadBytes(reader);
        if (reader.PeekState() != CborReaderState.StartMap || reader.ReadStartMap() != 1 ||
            reader.PeekState() != CborReaderState.NegativeInteger ||
            reader.ReadCborNegativeIntegerRepresentation() != (ulong)(-1 - SetupNonceLabel))
        {
            throw new CborContentException("The Device proof requires only the setup nonce in its unprotected header.");
        }

        ReadOnlyMemory<byte> setupNonce = ReadBytes(reader);
        if (setupNonce.Length != NonceLength)
        {
            throw new CborContentException("The Device proof setup nonce must contain exactly 16 bytes.");
        }

        reader.ReadEndMap();
        ReadOnlyMemory<byte> payload = Cbor.ValidateEmbeddedValueAndCopy(ReadBytes(reader));
        ReadOnlyMemory<byte> signature = ReadBytes(reader);
        reader.ReadEndArray();
        if (signature.Length != (algorithm == FdoCoseSignatureAlgorithm.ES256 ? 64 : 96))
        {
            throw new CborContentException("The FDO 1.1 Device proof signature has the wrong length.");
        }

        bool valid = Signatures.TryVerify(FdoSignatureOperation.TO2ProveDevice, algorithm, deviceKey,
            protectedHeader, payload, signature, out ReadOnlyMemory<byte> verified, FdoProtocolVersion.V11);
        ReadOnlyMemory<byte> exchange = ReadClaims(valid ? verified : payload, guid, ownerNonce);
        FdoKeyExchangeSuites.RequireParameterShape(suite, isOwner: false, exchange.Span, allowShortDh: true);
        return valid ? new VerifiedProof(exchange, setupNonce) : null;
    }

    private static ReadOnlyMemory<byte> ReadClaims(
        ReadOnlyMemory<byte> payload, ReadOnlySpan<byte> guid, ReadOnlySpan<byte> expectedNonce)
    {
        var reader = new CborReader(payload, CborConformanceMode.Strict);
        if (reader.PeekState() != CborReaderState.StartMap || reader.ReadStartMap() is not int count)
        {
            throw new CborContentException("The Device proof claims must be a definite-length map.");
        }

        ReadOnlyMemory<byte> nonce = default;
        ReadOnlyMemory<byte> ueid = default;
        ReadOnlyMemory<byte> exchange = default;
        for (int i = 0; i < count; i++)
        {
            CborReaderState state = reader.PeekState();
            if (state == CborReaderState.UnsignedInteger)
            {
                switch (reader.ReadUInt64())
                {
                    case NonceLabel:
                        nonce = ReadBytes(reader);
                        break;
                    case UeidLabel:
                        ueid = ReadBytes(reader);
                        break;
                    default:
                        reader.SkipValue();
                        break;
                }
            }
            else if (state == CborReaderState.NegativeInteger)
            {
                ulong label = reader.ReadCborNegativeIntegerRepresentation();
                if (label == (ulong)(-1 - ExchangeLabel))
                {
                    if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != 1)
                    {
                        throw new CborContentException("The Device proof exchange claim must contain one field.");
                    }

                    exchange = ReadBytes(reader);
                    reader.ReadEndArray();
                }
                else
                {
                    reader.SkipValue();
                }
            }
            else
            {
                reader.SkipValue();
                reader.SkipValue();
            }
        }

        reader.ReadEndMap();
        Span<byte> expectedUeid = stackalloc byte[NonceLength + 1];
        WriteUeid(guid, expectedUeid);
        if (!CryptographicOperations.FixedTimeEquals(nonce.Span, expectedNonce) ||
            !CryptographicOperations.FixedTimeEquals(ueid.Span, expectedUeid))
        {
            throw new CryptographicException("The FDO 1.1 Device proof nonce or UEID does not match.");
        }

        return exchange.IsEmpty
            ? throw new CborContentException("The FDO 1.1 Device proof is missing its key-exchange contribution.")
            : exchange;
    }

    private static void RequireAnchors(
        ReadOnlySpan<byte> guid, ReadOnlySpan<byte> ownerNonce, FdoCoseSignatureAlgorithm algorithm)
    {
        if (guid.Length != NonceLength || ownerNonce.Length != NonceLength)
        {
            throw new ArgumentException("The Device GUID and Owner challenge must contain exactly 16 bytes.");
        }

        if (algorithm is not (FdoCoseSignatureAlgorithm.ES256 or FdoCoseSignatureAlgorithm.ES384))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), "This Device proof path requires ECDSA.");
        }
    }

    private static void WriteUeid(ReadOnlySpan<byte> guid, Span<byte> destination)
    {
        destination[0] = 1;
        guid.CopyTo(destination[1..]);
    }

    private static ReadOnlyMemory<byte> ReadBytes(CborReader reader) =>
        reader.PeekState() == CborReaderState.ByteString
            ? reader.ReadDefiniteLengthByteString()
            : throw new CborContentException("The FDO 1.1 Device proof field must be a byte string.");

    internal sealed record VerifiedProof(ReadOnlyMemory<byte> KeyExchange, ReadOnlyMemory<byte> SetupNonce);
}
