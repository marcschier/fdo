// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;

namespace Fdo.Serialization;

/// <summary>Frames the voucher-entry request and response shared by FDO 1.1 and 2.0.</summary>
internal static class FdoTo2VoucherEntryCodec
{
    public static ReadOnlyMemory<byte> EncodeRequest(int index)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(1);
        writer.WriteInt32(index);
        writer.WriteEndArray();
        return writer.Encode();
    }

    public static int DecodeRequest(FdoCborCodec cbor, ReadOnlyMemory<byte> encoded)
    {
        var reader = new CborReader(cbor.ValidateAndCopy(encoded), CborConformanceMode.Canonical);
        RequireArray(reader, 1);
        int index = ReadIndex(reader);
        reader.ReadEndArray();
        return index;
    }

    public static ReadOnlyMemory<byte> EncodeResponse(int index, ReadOnlyMemory<byte> entry)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(2);
        writer.WriteInt32(index);
        writer.WriteEncodedValue(entry.Span);
        writer.WriteEndArray();
        return writer.Encode();
    }

    public static ReadOnlyMemory<byte> DecodeResponse(
        FdoCborCodec cbor, ReadOnlyMemory<byte> encoded, int expectedIndex)
    {
        var reader = new CborReader(cbor.ValidateAndCopy(encoded), CborConformanceMode.Canonical);
        RequireArray(reader, 2);
        if (ReadIndex(reader) != expectedIndex)
        {
            throw new CborContentException("The voucher entry response has the wrong index.");
        }

        ReadOnlyMemory<byte> entry = reader.ReadEncodedValue();
        reader.ReadEndArray();
        return entry;
    }

    private static int ReadIndex(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.UnsignedInteger)
        {
            throw new CborContentException("The voucher entry index must be uint8.");
        }

        ulong index = reader.ReadUInt64();
        return index <= byte.MaxValue
            ? (int)index
            : throw new CborContentException("The voucher entry index must be uint8.");
    }

    private static void RequireArray(CborReader reader, int count)
    {
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != count)
        {
            throw new CborContentException("The voucher entry message has the wrong shape.");
        }
    }
}
