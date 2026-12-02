// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Buffers.Binary;
using System.Formats.Cbor;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Serialization;

namespace Fdo.Transport;

/// <summary>Reads and writes an FDO 1.1 envelope on a host-owned TCP or TLS stream.</summary>
internal static class Fdo11StreamFraming
{
    /// <summary>Body capacity after the array (1), length (3), type (2), version (2), and header map (1).</summary>
    internal const ushort MaxTokenlessTo2BodySize = ushort.MaxValue - 9;

    private const int PrefixLength = 4;
    private const int MinimumFrameLength = 7;
    private static readonly FdoCborCodec Codec = new();

    /// <summary>
    /// Reads one frame. Returns null only when EOF occurs before any byte of
    /// the next frame. The caller must stop using the stream after a failure.
    /// </summary>
    /// <param name="stream">The stream owned by the caller.</param>
    /// <param name="cancellationToken">A token that cancels the read.</param>
    /// <exception cref="EndOfStreamException">EOF interrupted a frame.</exception>
    /// <exception cref="CborContentException">The prefix or the complete frame is invalid.</exception>
    public static async ValueTask<FdoCborCodec.StreamMessage?> ReadAsync(
        Stream stream, CancellationToken cancellationToken)
    {
        var prefix = new byte[PrefixLength];
        int read = await stream.ReadAsync(prefix.AsMemory(), cancellationToken).ConfigureAwait(false);
        if (read == 0)
        {
            return null;
        }

        await FillAsync(stream, prefix.AsMemory(read), cancellationToken).ConfigureAwait(false);
        int length = ReadLength(prefix);
        var frame = new byte[length];
        prefix.CopyTo(frame, 0);
        await FillAsync(stream, frame.AsMemory(PrefixLength), cancellationToken).ConfigureAwait(false);
        return Codec.DecodeFdo11StreamMessage(frame);
    }

    /// <summary>
    /// Writes one frame without closing or flushing the stream. The caller
    /// must stop using the stream after a failed or canceled write.
    /// </summary>
    /// <param name="stream">The stream owned by the caller.</param>
    /// <param name="messageType">The numeric message type.</param>
    /// <param name="encodedToken">An optional encoded token for the envelope.</param>
    /// <param name="encodedBody">The encoded CBOR message body.</param>
    /// <param name="cancellationToken">A token that cancels the write.</param>
    public static ValueTask WriteAsync(
        Stream stream,
        ushort messageType,
        ReadOnlyMemory<byte>? encodedToken,
        ReadOnlyMemory<byte> encodedBody,
        CancellationToken cancellationToken)
    {
        ReadOnlyMemory<byte> frame = Codec.EncodeStreamMessageWithEncodedToken(
            messageType, FdoProtocolVersion.V11, encodedToken, encodedBody);
        return stream.WriteAsync(frame, cancellationToken);
    }

    private static int ReadLength(ReadOnlySpan<byte> prefix)
    {
        if (prefix[0] != 0x85)
        {
            throw new CborContentException("An FDO 1.1 stream frame must begin with a five-element array.");
        }

        int length = prefix[1] switch
        {
            <= 23 => prefix[1],
            0x18 when prefix[2] >= 24 => prefix[2],
            0x19 when prefix[2] != 0 => BinaryPrimitives.ReadUInt16BigEndian(prefix[2..]),
            _ => throw new CborContentException("The FDO 1.1 frame length must be a canonical uint16."),
        };
        if (length < MinimumFrameLength)
        {
            throw new CborContentException("The FDO 1.1 frame is shorter than its minimum envelope.");
        }

        return length;
    }

    private static async ValueTask FillAsync(Stream stream, Memory<byte> remaining, CancellationToken cancellationToken)
    {
        while (!remaining.IsEmpty)
        {
            int read = await stream.ReadAsync(remaining, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException("The stream ended before the FDO 1.1 frame was complete.");
            }

            remaining = remaining[read..];
        }
    }
}
