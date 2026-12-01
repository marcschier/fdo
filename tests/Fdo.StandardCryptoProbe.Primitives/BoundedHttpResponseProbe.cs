// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Fdo.StandardCryptoProbe;

internal static class BoundedHttpResponseProbe
{
    private const int MetadataLimit = 16 * 1024;
    private const string ContentLength = "Content-Length";
    private const string TransferEncoding = "Transfer-Encoding";

    public static async Task<Response> ReadAsync(
        Func<byte[], CancellationToken, Task<int>> read, int bodyLimit, CancellationToken token)
    {
        if (bodyLimit is < 1 or > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(bodyLimit));
        }

        var source = new Reader(read);
        string line = await source.ReadLineAsync(token).ConfigureAwait(false);
        int status = ReadStatus(line);
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        while ((line = await source.ReadLineAsync(token).ConfigureAwait(false)).Length != 0)
        {
            (string name, string value) = ReadField(line);
            if (!headers.TryAdd(name, value))
            {
                throw new InvalidDataException("A response header occurred more than once.");
            }
        }

        bool hasLength = headers.TryGetValue(ContentLength, out string? length);
        bool hasTransfer = headers.TryGetValue(TransferEncoding, out string? transfer);
        if (hasLength == hasTransfer)
        {
            throw new InvalidDataException("The response must use exactly one framing mechanism.");
        }

        if (headers.ContainsKey("Content-Encoding"))
        {
            throw new InvalidDataException("The probe does not decode content encodings.");
        }

        byte[] body;
        if (hasLength)
        {
            int count = ReadLength(length!, NumberStyles.None, bodyLimit);
            body = new byte[count];
            await source.ReadExactlyAsync(body.AsMemory(), token).ConfigureAwait(false);
        }
        else
        {
            if (!string.Equals(transfer, "chunked", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Only a single chunked transfer coding is supported.");
            }

            body = await ReadChunksAsync(source, bodyLimit, token).ConfigureAwait(false);
        }

        return new Response(status, headers, body);
    }

    private static int ReadStatus(string line)
    {
        if (line.Length < 13 || !line.StartsWith("HTTP/1.1 ", StringComparison.Ordinal) || line[12] != ' ' ||
            !int.TryParse(line.AsSpan(9, 3), NumberStyles.None, CultureInfo.InvariantCulture, out int status) ||
            status is < 200 or > 599 or 204 or 304)
        {
            throw new InvalidDataException("The probe requires a final HTTP/1.1 response with body framing.");
        }

        return status;
    }

    private static (string Name, string Value) ReadField(string line)
    {
        int separator = line.IndexOf(':');
        if (separator <= 0)
        {
            throw new InvalidDataException("The response contains a malformed header.");
        }

        string name = line.Substring(0, separator);
        foreach (char character in name)
        {
            if (character is not (>= '0' and <= '9' or >= 'a' and <= 'z' or >= 'A' and <= 'Z') &&
                "!#$%&'*+-.^_`|~".IndexOf(character) < 0)
            {
                throw new InvalidDataException("The response contains an invalid header name.");
            }
        }

        return (name, line.Substring(separator + 1).Trim(' ', '\t'));
    }

    private static int ReadLength(string text, NumberStyles style, int remaining)
    {
        if (!int.TryParse(text, style, CultureInfo.InvariantCulture, out int count) || count < 0 || count > remaining)
        {
            throw new InvalidDataException("The response length is invalid or exceeds its limit.");
        }

        return count;
    }

    private static async Task<byte[]> ReadChunksAsync(Reader source, int bodyLimit, CancellationToken token)
    {
        byte[] buffer = new byte[bodyLimit];
        int used = 0;
        while (true)
        {
            string line = await source.ReadLineAsync(token).ConfigureAwait(false);
            int count = ReadLength(line, NumberStyles.AllowHexSpecifier, bodyLimit - used);
            if (count == 0)
            {
                break;
            }

            await source.ReadExactlyAsync(buffer.AsMemory(used, count), token).ConfigureAwait(false);
            used += count;
            if ((await source.ReadLineAsync(token).ConfigureAwait(false)).Length != 0)
            {
                throw new InvalidDataException("A chunk did not end at its declared length.");
            }
        }

        if ((await source.ReadLineAsync(token).ConfigureAwait(false)).Length != 0)
        {
            throw new InvalidDataException("The probe does not accept response trailers.");
        }

        return buffer.AsSpan(0, used).ToArray();
    }

    internal sealed class Response(int statusCode, IReadOnlyDictionary<string, string> headers, byte[] body)
    {
        public int StatusCode { get; } = statusCode;
        public IReadOnlyDictionary<string, string> Headers { get; } = headers;
        public byte[] Body { get; } = body;
    }

    private sealed class Reader(Func<byte[], CancellationToken, Task<int>> read)
    {
        private readonly byte[] _input = new byte[4096];
        private readonly byte[] _line = new byte[MetadataLimit];
        private int _metadataRemaining = MetadataLimit;
        private int _offset;
        private int _length;

        public async Task<string> ReadLineAsync(CancellationToken token)
        {
            int count = 0;
            while (true)
            {
                byte value = await ReadMetadataByteAsync(token).ConfigureAwait(false);
                if (value == '\r')
                {
                    if (await ReadMetadataByteAsync(token).ConfigureAwait(false) != '\n')
                    {
                        throw new InvalidDataException("The response line did not end with CRLF.");
                    }

                    return Encoding.ASCII.GetString(_line, 0, count);
                }

                if (value != '\t' && value is not (>= 0x20 and <= 0x7e))
                {
                    throw new InvalidDataException("The response contains invalid metadata bytes.");
                }

                _line[count++] = value;
            }
        }

        public async Task ReadExactlyAsync(Memory<byte> output, CancellationToken token)
        {
            while (!output.IsEmpty)
            {
                await FillAsync(token).ConfigureAwait(false);
                int count = Math.Min(output.Length, _length - _offset);
                _input.AsMemory(_offset, count).CopyTo(output);
                output = output.Slice(count);
                _offset += count;
            }
        }

        private async ValueTask<byte> ReadMetadataByteAsync(CancellationToken token)
        {
            if (_metadataRemaining-- <= 0)
            {
                throw new InvalidDataException("Response metadata exceeded its limit.");
            }

            await FillAsync(token).ConfigureAwait(false);
            return _input[_offset++];
        }

        private async ValueTask FillAsync(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (_offset == _length)
            {
                _length = await read(_input, token).ConfigureAwait(false);
                _offset = 0;
                if (_length == 0)
                {
                    throw new EndOfStreamException("The response ended before its declared boundary.");
                }

                if (_length < 0 || _length > _input.Length)
                {
                    throw new IOException("The transport returned an invalid read length.");
                }
            }
        }
    }
}
