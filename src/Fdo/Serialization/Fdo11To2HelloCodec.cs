// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using Fdo.Cryptography;

namespace Fdo.Serialization;

/// <summary>Frames the unsigned FDO 1.1 TO2.HelloDevice message.</summary>
internal static class Fdo11To2HelloCodec
{
    private static readonly FdoCborCodec Cbor = new();

    public static ReadOnlyMemory<byte> Encode(Hello message)
    {
        if (message.DeviceGuid.Length != 16 || message.Nonce.Length != 16)
        {
            throw new ArgumentException("The TO2 GUID and nonce must contain exactly 16 bytes.", nameof(message));
        }

        RequireCipher(message.CipherSuite);
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(6);
        writer.WriteUInt32(message.MaxDeviceMessageSize);
        writer.WriteByteString(message.DeviceGuid.Span);
        writer.WriteByteString(message.Nonce.Span);
        writer.WriteTextString(FdoKeyExchangeSuites.GetName(message.KeyExchangeSuite));
        writer.WriteInt32(message.CipherSuite);
        message.SignatureInfo.Write(writer);
        writer.WriteEndArray();
        return Cbor.ValidateAndCopy(writer.Encode());
    }

    public static Hello Decode(ReadOnlyMemory<byte> encoded)
    {
        var reader = new CborReader(Cbor.ValidateAndCopy(encoded), CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != 6 ||
            reader.PeekState() != CborReaderState.UnsignedInteger)
        {
            throw new CborContentException("TO2.HelloDevice must have six fields and a uint16 message size.");
        }

        ulong size = reader.ReadUInt64();
        if (size > ushort.MaxValue)
        {
            throw new CborContentException("The TO2 message size must fit in uint16.");
        }

        ReadOnlyMemory<byte> guid = ReadIdentifier(reader);
        ReadOnlyMemory<byte> nonce = ReadIdentifier(reader);
        if (reader.PeekState() != CborReaderState.TextString)
        {
            throw new CborContentException("The TO2 key-exchange suite must be a name.");
        }

        FdoKeyExchangeSuite kex = FdoKeyExchangeSuites.ParseName(reader.ReadTextString());
        int cipher = ReadCipher(reader);
        RequireCipher(cipher);
        Fdo11SignatureInfo signature = Fdo11SignatureInfo.Read(reader);
        reader.ReadEndArray();
        return new Hello((ushort)size, guid, nonce, kex, cipher, signature);
    }

    private static int ReadCipher(CborReader reader)
    {
        CborReaderState state = reader.PeekState();
        ulong argument = state switch
        {
            CborReaderState.UnsignedInteger => reader.ReadUInt64(),
            CborReaderState.NegativeInteger => reader.ReadCborNegativeIntegerRepresentation(),
            _ => throw new CborContentException("The TO2 cipher suite must be an integer."),
        };
        if (argument > int.MaxValue)
        {
            throw new CborContentException("The TO2 cipher suite must fit in a signed 32-bit integer.");
        }

        return state == CborReaderState.NegativeInteger ? -1 - (int)argument : (int)argument;
    }

    private static ReadOnlyMemory<byte> ReadIdentifier(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.ByteString)
        {
            throw new CborContentException("The TO2 GUID and nonce must be byte strings.");
        }

        ReadOnlyMemory<byte> bytes = reader.ReadDefiniteLengthByteString();
        if (bytes.Length != 16)
        {
            throw new CborContentException("The TO2 GUID and nonce must contain exactly 16 bytes.");
        }

        return bytes;
    }

    private static void RequireCipher(int cipher)
    {
        if (cipher is not (1 or 2 or 3 or 30 or 31 or 32 or 33 or -17760703 or -17760704 or -17760705 or -17760706))
        {
            throw new NotSupportedException("The FDO 1.1 TO2 cipher suite is not supported.");
        }
    }

    public sealed record Hello(
        ushort MaxDeviceMessageSize,
        ReadOnlyMemory<byte> DeviceGuid,
        ReadOnlyMemory<byte> Nonce,
        FdoKeyExchangeSuite KeyExchangeSuite,
        int CipherSuite,
        Fdo11SignatureInfo SignatureInfo);
}
