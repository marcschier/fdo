// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Serialization;
using Fdo.Transport;

namespace Fdo.Tests.Transport;

public sealed class Fdo11StreamFramingTests
{
    [Test]
    public async Task FragmentedReadsReturnConsecutiveFramesAndThenCleanEof()
    {
        await using var stream = new FragmentedMemoryStream();
        byte[] firstToken = Convert.FromHexString("4200FF");
        byte[] firstBody = Convert.FromHexString("80");
        var bodyWriter = new CborWriter();
        bodyWriter.WriteByteString(new byte[256]);
        byte[] secondBody = bodyWriter.Encode();
        await Fdo11StreamFraming.WriteAsync(stream, 33, firstToken, firstBody, CancellationToken.None);
        await Fdo11StreamFraming.WriteAsync(stream, 60, null, secondBody, CancellationToken.None);
        stream.Position = 0;

        var first = await Fdo11StreamFraming.ReadAsync(stream, CancellationToken.None);
        var second = await Fdo11StreamFraming.ReadAsync(stream, CancellationToken.None);
        var eof = await Fdo11StreamFraming.ReadAsync(stream, CancellationToken.None);

        await Assert.That(first!.MessageType).IsEqualTo((ushort)33);
        await Assert.That(Convert.ToHexString(first.EncodedToken!.Value.Span)).IsEqualTo("4200FF");
        await Assert.That(Convert.ToHexString(first.Body.Span)).IsEqualTo("80");
        await Assert.That(second!.MessageType).IsEqualTo((ushort)60);
        await Assert.That(second.EncodedToken).IsNull();
        await Assert.That(second.Body.Span.SequenceEqual(secondBody)).IsTrue();
        await Assert.That(eof).IsNull();
    }

    [Test]
    [Arguments("8508")]
    [Arguments("8508181E1865A0")]
    public async Task MidFrameEofIsNotCleanEof(string hex)
    {
        await using var stream = new MemoryStream(Convert.FromHexString(hex));
        await Assert.That(await ReadThrowsAsync<EndOfStreamException>(stream)).IsTrue();
    }

    [Test]
    [Arguments("84000000")]
    [Arguments("85180918")]
    [Arguments("851900FF")]
    [Arguments("851A0001")]
    [Arguments("85060000")]
    public async Task MalformedLengthPrefixIsRejectedWithoutReadingTheBody(string hex)
    {
        await using var stream = new MemoryStream(Convert.FromHexString(hex + "181E1865A080"));
        await Assert.That(await ReadThrowsAsync<CborContentException>(stream)).IsTrue();
        await Assert.That(stream.Position).IsEqualTo(4L);
    }

    [Test]
    public async Task ModernFrameCannotEnterTheFdo11Stream()
    {
        ReadOnlyMemory<byte> bytes = new FdoCborCodec().EncodeStreamMessage(
            30, FdoProtocolVersion.V20, null, Convert.FromHexString("80"));
        await using var stream = new MemoryStream(bytes.ToArray());
        await Assert.That(await ReadThrowsAsync<CborContentException>(stream)).IsTrue();
    }

    private static async Task<bool> ReadThrowsAsync<TException>(Stream stream) where TException : Exception
    {
        try
        {
            await Fdo11StreamFraming.ReadAsync(stream, CancellationToken.None);
            return false;
        }
        catch (TException)
        {
            return true;
        }
    }

    private sealed class FragmentedMemoryStream : MemoryStream
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            base.ReadAsync(buffer[..Math.Min(1, buffer.Length)], cancellationToken);
    }
}
