// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Fdo.Transport.Http;

internal static class FdoBoundedHttpResponse
{
    private const int MetadataLimit = 16 * 1024;
    private const int InterimLimit = 16;
    private const string ContentLength = "Content-Length";
    private const string TransferEncoding = "Transfer-Encoding";

    public static async Task<Response> ReadAsync(
        Func<byte[], CancellationToken, Task<int>> read, int bodyLimit, CancellationToken token,
        Func<int, bool>? readBody = null)
    {
        if (bodyLimit is < 1 or > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(bodyLimit));
        }

        var source = new Reader(read);
        int status;
        bool http11;
        Dictionary<string, string> headers;
        for (int interim = 0; ; interim++)
        {
            (status, http11) = ReadStatus(await source.ReadLineAsync(token).ConfigureAwait(false));
            headers = await ReadHeadersAsync(source, token).ConfigureAwait(false);
            if (status >= 200)
            {
                break;
            }

            if (interim == InterimLimit || !http11 || status == 101 ||
                headers.ContainsKey(ContentLength) || headers.ContainsKey(TransferEncoding))
            {
                throw new InvalidDataException("The response uses an unsupported or invalid informational response.");
            }
        }

        bool hasLength = headers.TryGetValue(ContentLength, out string? length);
        bool hasTransfer = headers.TryGetValue(TransferEncoding, out string? transfer);
        if ((hasLength && hasTransfer) || (hasTransfer && !http11) || (status == 204 && (hasLength || hasTransfer)))
        {
            throw new InvalidDataException("The response has conflicting or invalid body framing.");
        }

        Version version = http11 ? HttpVersion.Version11 : HttpVersion.Version10;
        if (status is 204 or 304 || (readBody is not null && !readBody(status)))
        {
            return new Response(status, version, headers, []);
        }

        if (headers.ContainsKey("Content-Encoding"))
        {
            throw new InvalidDataException("The response uses an unsupported content encoding.");
        }

        byte[] body;
        if (hasLength)
        {
            int count = ReadLength(length!, NumberStyles.None, bodyLimit, status);
            body = new byte[count];
            await source.ReadExactlyAsync(body.AsMemory(), token).ConfigureAwait(false);
        }
        else if (hasTransfer)
        {
            if (!string.Equals(transfer, "chunked", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Only a single chunked transfer coding is supported.");
            }

            body = await ReadChunksAsync(source, bodyLimit, status, token).ConfigureAwait(false);
        }
        else
        {
            body = await ReadUntilCloseAsync(source, bodyLimit, status, token).ConfigureAwait(false);
        }

        return new Response(status, version, headers, body);
    }

    private static async Task<Dictionary<string, string>> ReadHeadersAsync(Reader source, CancellationToken token)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string line;
        while ((line = await source.ReadLineAsync(token).ConfigureAwait(false)).Length != 0)
        {
            (string name, string value) = ReadField(line);
            if (!headers.TryAdd(name, value))
            {
                throw new InvalidDataException("A response header occurred more than once.");
            }
        }

        return headers;
    }

    private static (int Status, bool Http11) ReadStatus(string line)
    {
        bool http11 = line.StartsWith("HTTP/1.1 ", StringComparison.Ordinal);
        if (line.Length < 13 || (!http11 && !line.StartsWith("HTTP/1.0 ", StringComparison.Ordinal)) ||
            line[12] != ' ' ||
            !int.TryParse(line.AsSpan(9, 3), NumberStyles.None, CultureInfo.InvariantCulture, out int status) ||
            status is < 100 or > 599)
        {
            throw new InvalidDataException("The response has an invalid HTTP status line.");
        }

        return (status, http11);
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

    private static int ReadLength(string text, NumberStyles style, int remaining, int status)
    {
        if (text.Length == 0)
        {
            throw new InvalidDataException("The response length is missing.");
        }

        int radix = style == NumberStyles.None ? 10 : 16;
        int count = 0;
        bool oversized = false;
        foreach (char character in text)
        {
            int digit = character switch
            {
                >= '0' and <= '9' => character - '0',
                >= 'a' and <= 'f' when radix == 16 => character - 'a' + 10,
                >= 'A' and <= 'F' when radix == 16 => character - 'A' + 10,
                _ => throw new InvalidDataException("The response length is invalid."),
            };
            if (!oversized)
            {
                count = count * radix + digit;
                oversized = count > remaining;
            }
        }

        if (oversized)
        {
            throw new BodyLimitException(status);
        }

        return count;
    }

    private static async Task<byte[]> ReadChunksAsync(Reader source, int bodyLimit, int status, CancellationToken token)
    {
        byte[] buffer = new byte[bodyLimit];
        int used = 0;
        while (true)
        {
            string line = await source.ReadLineAsync(token).ConfigureAwait(false);
            int count = ReadLength(line, NumberStyles.AllowHexSpecifier, bodyLimit - used, status);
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
            throw new InvalidDataException("The response uses unsupported trailers.");
        }

        return buffer.AsSpan(0, used).ToArray();
    }

    private static async Task<byte[]> ReadUntilCloseAsync(
        Reader source, int bodyLimit, int status, CancellationToken token)
    {
        byte[] buffer = new byte[bodyLimit];
        int used = 0;
        while (used < bodyLimit)
        {
            int count = await source.ReadAsync(buffer.AsMemory(used), token).ConfigureAwait(false);
            if (count == 0)
            {
                return buffer.AsSpan(0, used).ToArray();
            }

            used += count;
        }

        if (await source.ReadAsync(new byte[1], token).ConfigureAwait(false) != 0)
        {
            throw new BodyLimitException(status);
        }

        return buffer;
    }

    internal sealed class Response(int statusCode, Version version, IReadOnlyDictionary<string, string> headers,
        byte[] body)
    {
        public int StatusCode { get; } = statusCode;
        public Version Version { get; } = version;
        public IReadOnlyDictionary<string, string> Headers { get; } = headers;
        public byte[] Body { get; } = body;
    }

    internal sealed class BodyLimitException(int statusCode) : IOException("The response body exceeds its limit.")
    {
        public HttpStatusCode StatusCode { get; } = (HttpStatusCode)statusCode;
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
                int count = await ReadAsync(output, token).ConfigureAwait(false);
                if (count == 0)
                {
                    throw new EndOfStreamException("The response ended before its declared boundary.");
                }

                output = output.Slice(count);
            }
        }

        public async ValueTask<int> ReadAsync(Memory<byte> output, CancellationToken token)
        {
            if (!await FillAsync(token).ConfigureAwait(false))
            {
                return 0;
            }

            int count = Math.Min(output.Length, _length - _offset);
            _input.AsMemory(_offset, count).CopyTo(output);
            _offset += count;
            return count;
        }

        private async ValueTask<byte> ReadMetadataByteAsync(CancellationToken token)
        {
            if (_metadataRemaining-- <= 0)
            {
                throw new InvalidDataException("Response metadata exceeded its limit.");
            }

            if (!await FillAsync(token).ConfigureAwait(false))
            {
                throw new EndOfStreamException("The response ended before its declared boundary.");
            }

            return _input[_offset++];
        }

        private async ValueTask<bool> FillAsync(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (_offset == _length)
            {
                _length = await read(_input, token).ConfigureAwait(false);
                _offset = 0;
                if (_length < 0 || _length > _input.Length)
                {
                    throw new IOException("The transport returned an invalid read length.");
                }
            }

            return _length != 0;
        }
    }
}
#endif
