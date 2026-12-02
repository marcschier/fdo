// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Fdo.Cryptography;
using Fdo.Transport;

namespace Fdo.Serialization;

/// <summary>Frames 1.1 SetupDevice plaintext. The TO2 channel must authenticate and encrypt it.</summary>
[UnsupportedOSPlatform("browser")]
internal static class Fdo11To2SetupCodec
{
    private static readonly FdoCborCodec Cbor = new();
    private static readonly FdoPublicKeyCodec Keys = new(allowFdo11CoseKey: true);
    private static readonly FdoCoseSign1Codec Signatures = new();

    public static ReadOnlyMemory<byte> Sign(
        ReadOnlyMemory<byte> rendezvousInfo, ReadOnlySpan<byte> guid,
        ReadOnlySpan<byte> setupNonce, AsymmetricAlgorithm owner2Key, int? ownerKeyType = null)
    {
        RequireIdentifiers(guid, setupNonce);
        ReadOnlyMemory<byte> routes = Cbor.ValidateAndCopy(rendezvousInfo);
        Fdo11VoucherHeader.ValidateRendezvousInfo(routes);
        ReadOnlyMemory<byte> encodedKey = Keys.EncodeOwnerKey(owner2Key, ownerKeyType);
        using FdoPublicKeyCodec.DecodedKey key = Keys.Decode(encodedKey);
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(4);
        writer.WriteEncodedValue(routes.Span);
        writer.WriteByteString(guid);
        writer.WriteByteString(setupNonce);
        writer.WriteEncodedValue(encodedKey.Span);
        writer.WriteEndArray();
        return Signatures.Sign(FdoSignatureOperation.TO2SetupDevice,
            key.Algorithm, owner2Key, writer.Encode(), FdoProtocolVersion.V11);
    }

    /// <summary>
    /// Verifies the Owner2 signature and challenge after channel authentication.
    /// Does not authorize or activate a replacement credential.
    /// </summary>
    /// <param name="encoded">The authenticated and decrypted SetupDevice message.</param>
    /// <param name="installedHeader">The original voucher header checked against the Device credential.</param>
    /// <param name="authenticatedOwnerKey">The independently authenticated current Owner key.</param>
    /// <param name="expectedNonce">The Device's challenge from the ProveDevice message.</param>
    /// <param name="allowReuse">Whether the Device host explicitly authorizes credential reuse.</param>
    /// <exception cref="CborContentException">The COSE envelope or its payload is malformed.</exception>
    /// <exception cref="CryptographicException">Invalid signature or nonce, or unauthorized reuse.</exception>
    public static Setup Verify(
        ReadOnlyMemory<byte> encoded, Fdo11VoucherHeader installedHeader,
        ReadOnlyMemory<byte> authenticatedOwnerKey, ReadOnlySpan<byte> expectedNonce, bool allowReuse)
    {
        RequireIdentifiers(installedHeader.DeviceGuid.Span, expectedNonce);
        ReadOnlyMemory<byte> owned = Cbor.ValidateAndCopy(encoded);
        var envelope = new CborReader(owned, CborConformanceMode.Canonical);
        if (envelope.PeekState() != CborReaderState.Tag || envelope.ReadTag() != (CborTag)18)
        {
            throw new CborContentException("SetupDevice requires a tagged COSE_Sign1.");
        }

        RequireArray(envelope, 4);
        envelope.SkipValue();
        envelope.SkipValue();
        ReadOnlyMemory<byte> payload = Cbor.ValidateAndCopy(ReadBytes(envelope));
        var reader = new CborReader(payload, CborConformanceMode.Canonical);
        RequireArray(reader, 4);
        ReadOnlyMemory<byte> routes = reader.ReadEncodedValue();
        ReadOnlyMemory<byte> guid = ReadBytes(reader);
        ReadOnlyMemory<byte> nonce = ReadBytes(reader);
        ReadOnlyMemory<byte> owner2 = reader.ReadEncodedValue();
        reader.ReadEndArray();

        using FdoPublicKeyCodec.DecodedKey next = Keys.Decode(owner2);
        _ = next.VerifySignature(Signatures, FdoSignatureOperation.TO2SetupDevice, owned, FdoProtocolVersion.V11);
        Fdo11VoucherHeader.ValidateRendezvousInfo(routes);
        if (guid.Length != 16)
        {
            throw new CborContentException("The SetupDevice GUID must contain 16 bytes.");
        }

        if (!CryptographicOperations.FixedTimeEquals(nonce.Span, expectedNonce))
        {
            throw new CryptographicException("SetupDevice does not bind the Device challenge.");
        }

        using FdoPublicKeyCodec.DecodedKey current = Keys.Decode(authenticatedOwnerKey);
        bool reuse = guid.Span.SequenceEqual(installedHeader.DeviceGuid.Span) &&
            routes.Span.SequenceEqual(installedHeader.RendezvousInfo.Span) && current.HasSamePublicKey(next);
        if (reuse && !allowReuse)
        {
            throw new CryptographicException("The Device does not allow FDO 1.1 credential reuse.");
        }

        return new Setup(routes, guid, next.Encoded, reuse);
    }

    private static void RequireIdentifiers(ReadOnlySpan<byte> guid, ReadOnlySpan<byte> nonce)
    {
        if (guid.Length != 16 || nonce.Length != 16)
        {
            throw new ArgumentException("The SetupDevice GUID and challenge must contain 16 bytes.");
        }
    }

    private static void RequireArray(CborReader reader, int length)
    {
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != length)
        {
            throw new CborContentException("The SetupDevice message has the wrong array shape.");
        }
    }

    private static ReadOnlyMemory<byte> ReadBytes(CborReader reader) =>
        reader.PeekState() == CborReaderState.ByteString
            ? reader.ReadDefiniteLengthByteString()
            : throw new CborContentException("The SetupDevice field must be a byte string.");

    internal sealed record Setup(
        ReadOnlyMemory<byte> RendezvousInfo, ReadOnlyMemory<byte> DeviceGuid,
        ReadOnlyMemory<byte> Owner2Key, bool Reuse);
}
