// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using Fdo.Cryptography;
using Fdo.Enrollment;
using Fdo.Transport;

namespace Fdo.Serialization;

/// <summary>Reads an FDO 1.1 voucher header without authenticating its contents.</summary>
/// <param name="EncodedTag">The original header and its byte-string wrapper.</param>
/// <param name="Contents">The original header without its wrapper.</param>
/// <param name="DeviceGuid">The Device GUID in wire order.</param>
/// <param name="RendezvousInfo">The encoded RendezvousInfo.</param>
/// <param name="DeviceInfo">The manufacturer's device information.</param>
/// <param name="ManufacturerKey">The encoded initial Owner key.</param>
/// <param name="CertificateChainHash">The certificate-chain digest, or null for a voucher without a chain.</param>
internal sealed record Fdo11VoucherHeader(
    ReadOnlyMemory<byte> EncodedTag,
    ReadOnlyMemory<byte> Contents,
    ReadOnlyMemory<byte> DeviceGuid,
    ReadOnlyMemory<byte> RendezvousInfo,
    string DeviceInfo,
    ReadOnlyMemory<byte> ManufacturerKey,
    FdoHashValue? CertificateChainHash)
{
    internal static Fdo11VoucherHeader CreateReplacement(Fdo11VoucherHeader previous, Fdo11To2SetupCodec.Setup setup)
    {
        var cbor = new FdoCborCodec();
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(6);
        writer.WriteUInt32(FdoProtocolVersion.V11.Value);
        writer.WriteByteString(setup.DeviceGuid.Span);
        writer.WriteEncodedValue(setup.RendezvousInfo.Span);
        writer.WriteTextString(previous.DeviceInfo);
        writer.WriteEncodedValue(setup.Owner2Key.Span);
        if (previous.CertificateChainHash is { } digest)
        {
            writer.WriteEncodedValue(digest.Encode().Span);
        }
        else
        {
            writer.WriteNull();
        }

        writer.WriteEndArray();
        byte[] contents = writer.Encode();
        writer.Reset();
        writer.WriteByteString(contents);
        return Decode(writer.Encode(), cbor);
    }

    public static Fdo11VoucherHeader Decode(ReadOnlyMemory<byte> encodedTag, FdoCborCodec cbor)
    {
        ReadOnlyMemory<byte> tag = cbor.ValidateAndCopy(encodedTag);
        ReadOnlyMemory<byte> contents = cbor.ValidateAndCopy(cbor.ReadByteStringPayload(tag));
        var reader = new CborReader(contents, CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != 6 ||
            reader.PeekState() != CborReaderState.UnsignedInteger ||
            reader.ReadUInt64() != FdoProtocolVersion.V11.Value)
        {
            throw new CborContentException("The Ownership Voucher header must contain six FDO 1.1 fields.");
        }

        if (reader.PeekState() != CborReaderState.ByteString)
        {
            throw new CborContentException("The Ownership Voucher GUID must be a byte string.");
        }

        ReadOnlyMemory<byte> guid = reader.ReadDefiniteLengthByteString();
        if (guid.Length != 16)
        {
            throw new Fdo11To0FieldException(
                FdoErrorCodes.InvalidGuid, "The Ownership Voucher GUID must contain 16 bytes.");
        }

        ReadOnlyMemory<byte> rendezvousInfo = reader.ReadEncodedValue();
        ValidateRendezvousInfo(rendezvousInfo);
        if (reader.PeekState() != CborReaderState.TextString)
        {
            throw new CborContentException("The Ownership Voucher DeviceInfo must be a text string.");
        }

        string deviceInfo = reader.ReadTextString();
        ReadOnlyMemory<byte> key = reader.ReadEncodedValue();
        ValidateKeyEnvelope(key);
        FdoHashValue? chainHash = null;
        if (reader.PeekState() == CborReaderState.Null)
        {
            reader.ReadNull();
        }
        else
        {
            chainHash = FdoHashValue.Decode(reader.ReadEncodedValue());
            if (chainHash.IsHmac)
            {
                throw new CborContentException("The Device certificate-chain hash must be an unkeyed digest.");
            }
        }

        reader.ReadEndArray();
        return new Fdo11VoucherHeader(tag, contents, guid, rendezvousInfo, deviceInfo, key, chainHash);
    }

    internal static void ValidateRendezvousInfo(ReadOnlyMemory<byte> encoded)
    {
        var cbor = new FdoCborCodec();
        var reader = new CborReader(encoded, CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() is not int count || count == 0)
        {
            throw new CborContentException("The Ownership Voucher RendezvousInfo must contain a directive.");
        }

        for (int i = 0; i < count; i++)
        {
            if (reader.PeekState() != CborReaderState.StartArray ||
                reader.ReadStartArray() is not int length || length == 0)
            {
                throw new CborContentException("An FDO 1.1 rendezvous directive must contain an instruction.");
            }

            for (int j = 0; j < length; j++)
            {
                if (reader.PeekState() != CborReaderState.StartArray ||
                    reader.ReadStartArray() is not (1 or 2) ||
                    reader.PeekState() != CborReaderState.UnsignedInteger)
                {
                    throw new CborContentException("An FDO 1.1 rendezvous instruction is invalid.");
                }

                ulong variable = reader.ReadUInt64();
                if (variable > byte.MaxValue)
                {
                    throw new CborContentException("An FDO 1.1 rendezvous variable must fit in uint8.");
                }

                if (reader.PeekState() == CborReaderState.EndArray)
                {
                    if (variable is not (0 or 1 or 14))
                    {
                        throw new CborContentException("The FDO 1.1 rendezvous instruction requires a value.");
                    }
                }
                else
                {
                    if (reader.PeekState() != CborReaderState.ByteString)
                    {
                        throw new CborContentException("An FDO 1.1 rendezvous value must be a byte string.");
                    }

                    _ = cbor.ValidateEmbeddedValueAndCopy(reader.ReadDefiniteLengthByteString());
                }

                reader.ReadEndArray();
            }

            reader.ReadEndArray();
        }

        reader.ReadEndArray();
    }

    private static void ValidateKeyEnvelope(ReadOnlyMemory<byte> encoded)
    {
        var reader = new CborReader(encoded, CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != 3 ||
            !ReadByteNumber(reader) || !ReadByteNumber(reader))
        {
            throw new CborContentException("An FDO 1.1 manufacturer key must contain a type, encoding, and body.");
        }

        reader.SkipValue();
        reader.ReadEndArray();
    }

    private static bool ReadByteNumber(CborReader reader) =>
        reader.PeekState() == CborReaderState.UnsignedInteger && reader.ReadUInt64() <= byte.MaxValue;
}
