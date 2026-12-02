// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Globalization;
using Fdo.Transport;

namespace Fdo.Serialization;

/// <summary>
/// Frames FDO Error bodies. This codec does not send an Error or apply
/// the protection required by protocol state.
/// </summary>
internal sealed class FdoErrorMessageCodec
{
    private readonly FdoCborCodec _cbor;

    public FdoErrorMessageCodec(
        int maxEncodedBytes = ushort.MaxValue,
        int maxDepth = 32,
        int maxItems = ushort.MaxValue)
    {
        _cbor = new FdoCborCodec(maxEncodedBytes, maxDepth, maxItems);
    }

    /// <summary>
    /// Uses an existing request correlation ID and a non-sensitive description
    /// containing only the previous message ID. An Error must never answer an Error.
    /// </summary>
    /// <param name="errorCode">The numeric FDO Error code.</param>
    /// <param name="previousMessageId">The identifier of the preceding protocol message.</param>
    /// <param name="correlationId">The identifier that correlates the Error with the failing exchange.</param>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <paramref name="previousMessageId"/> identifies an Error message.
    /// </exception>
    public ReadOnlyMemory<byte> Encode(ushort errorCode, byte previousMessageId, ulong correlationId)
    {
        if (previousMessageId == FdoMessageTypes.Error)
        {
            throw new ArgumentOutOfRangeException(nameof(previousMessageId), "An Error cannot answer another Error.");
        }

        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(5);
        writer.WriteUInt64(errorCode);
        writer.WriteUInt64(previousMessageId);
        writer.WriteTextString(string.Concat(
            "FDO message ", previousMessageId.ToString(CultureInfo.InvariantCulture), " failed."));
        writer.WriteNull();
        writer.WriteUInt64(correlationId);
        writer.WriteEndArray();
        return _cbor.ValidateAndCopy(writer.Encode());
    }

    /// <summary>
    /// Reads the selected subset only. The received description is untrusted;
    /// callers must not automatically log it or echo it to another peer.
    /// Non-null timestamps and null correlation IDs are not implemented.
    /// </summary>
    /// <param name="encoded">The encoded CBOR value to read or verify.</param>
    /// <exception cref="CborContentException">
    /// An FDO Error body must contain five fields. An FDO Error cannot answer another Error. An FDO Error description
    /// must be a text string.
    /// </exception>
    /// <exception cref="NotSupportedException">
    /// A null FDO Error correlation ID is not supported. Non-null FDO Error timestamps are not supported.
    /// </exception>
    public ErrorMessage Decode(ReadOnlyMemory<byte> encoded) => DecodeCore(encoded, fdo11: false);

    /// <summary>
    /// Reads an FDO 1.1 Error with optional diagnostic timestamp and correlation ID.
    /// The timestamp and description are untrusted and must not drive protocol state.
    /// </summary>
    /// <param name="encoded">The encoded FDO 1.1 Error body.</param>
    public ErrorMessage DecodeFdo11(ReadOnlyMemory<byte> encoded) => DecodeCore(encoded, fdo11: true);

    private ErrorMessage DecodeCore(ReadOnlyMemory<byte> encoded, bool fdo11)
    {
        var reader = new CborReader(_cbor.ValidateAndCopy(encoded), CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != 5)
        {
            throw new CborContentException("An FDO Error body must contain five fields.");
        }

        ushort errorCode = (ushort)ReadUnsigned(reader, ushort.MaxValue, "error code");
        byte previousMessageId = (byte)ReadUnsigned(reader, byte.MaxValue, "previous message ID");
        if (previousMessageId == FdoMessageTypes.Error)
        {
            throw new CborContentException("An FDO Error cannot answer another Error.");
        }

        if (reader.PeekState() != CborReaderState.TextString)
        {
            throw new CborContentException("An FDO Error description must be a text string.");
        }

        string untrustedDescription = reader.ReadTextString();
        ReadOnlyMemory<byte>? timestamp = null;
        if (reader.PeekState() == CborReaderState.Null)
        {
            reader.ReadNull();
        }
        else if (fdo11)
        {
            timestamp = reader.ReadEncodedValue();
            ValidateFdo11Timestamp(timestamp.Value);
        }
        else
        {
            throw new NotSupportedException("Non-null FDO Error timestamps are not supported.");
        }

        ulong? correlationId = null;
        if (reader.PeekState() != CborReaderState.Null)
        {
            correlationId = ReadUnsigned(reader, ulong.MaxValue, "correlation ID");
        }
        else if (fdo11)
        {
            reader.ReadNull();
        }
        else
        {
            throw new NotSupportedException("A null FDO Error correlation ID is not supported.");
        }

        reader.ReadEndArray();
        return new ErrorMessage(errorCode, previousMessageId, untrustedDescription, correlationId)
        {
            EncodedTimestamp = timestamp,
        };
    }

    private static void ValidateFdo11Timestamp(ReadOnlyMemory<byte> encoded)
    {
        var reader = new CborReader(encoded, CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.Tag)
        {
            throw new CborContentException("A non-null FDO 1.1 Error timestamp must be tagged.");
        }

        switch (reader.ReadTag())
        {
            case CborTag.DateTimeString:
                if (reader.PeekState() != CborReaderState.TextString)
                {
                    throw new CborContentException("A tagged FDO 1.1 UTC timestamp must contain a text string.");
                }

                reader.Reset(encoded);
                _ = reader.ReadDateTimeOffset();
                break;
            case CborTag.UnixTimeSeconds:
                _ = ReadUnsigned(reader, ulong.MaxValue, "timestamp");
                break;
            default:
                throw new CborContentException("The FDO 1.1 Error timestamp tag is not defined.");
        }
    }

    private static ulong ReadUnsigned(CborReader reader, ulong maximum, string name)
    {
        if (reader.PeekState() != CborReaderState.UnsignedInteger)
        {
            throw new CborContentException($"The FDO Error {name} must be an unsigned integer.");
        }

        ulong value = reader.ReadUInt64();
        if (value > maximum)
        {
            throw new CborContentException($"The FDO Error {name} exceeds its allowed range.");
        }

        return value;
    }

    public sealed record ErrorMessage(
        ushort ErrorCode,
        byte PreviousMessageId,
        string UntrustedDescription,
        ulong? CorrelationId)
    {
        public ReadOnlyMemory<byte>? EncodedTimestamp { get; init; }
    }
}
