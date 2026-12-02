// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;

namespace Fdo.Serialization;

/// <summary>Frames the SigInfo shared by FDO 1.1 TO1 and TO2.</summary>
/// <param name="Type">The signature type identifier.</param>
/// <param name="Data">The signature parameters as encoded by the selected scheme.</param>
internal readonly record struct Fdo11SignatureInfo(int Type, ReadOnlyMemory<byte> Data)
{
    public static Fdo11SignatureInfo Read(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != 2)
        {
            throw new CborContentException("FDO 1.1 signature information must contain a type and byte string.");
        }

        int type = reader.PeekState() switch
        {
            CborReaderState.NegativeInteger => reader.ReadCborNegativeIntegerRepresentation() switch
            {
                6 => -7,
                34 => -35,
                256 => -257,
                257 => -258,
                _ => throw new CborContentException("The FDO 1.1 signature type is not defined."),
            },
            CborReaderState.UnsignedInteger => reader.ReadUInt64() switch
            {
                90 => 90,
                91 => 91,
                _ => throw new CborContentException("The FDO 1.1 signature type is not defined."),
            },
            _ => throw new CborContentException("The FDO 1.1 signature type must be an integer."),
        };
        if (reader.PeekState() != CborReaderState.ByteString)
        {
            throw new CborContentException("FDO 1.1 signature data must be a byte string.");
        }

        var result = new Fdo11SignatureInfo(type, reader.ReadDefiniteLengthByteString());
        result.Validate();
        reader.ReadEndArray();
        return result;
    }

    public void Write(CborWriter writer)
    {
        Validate();
        writer.WriteStartArray(2);
        writer.WriteInt32(Type);
        writer.WriteByteString(Data.Span);
        writer.WriteEndArray();
    }

    private void Validate()
    {
        if (Type is not (-7 or -35 or -257 or -258 or 90 or 91))
        {
            throw new CborContentException("The FDO 1.1 signature type is not defined.");
        }

        if (Data.Length > ushort.MaxValue || ((Type is -7 or -35) && !Data.IsEmpty))
        {
            throw new CborContentException("The FDO 1.1 signature information length is invalid.");
        }
    }
}
