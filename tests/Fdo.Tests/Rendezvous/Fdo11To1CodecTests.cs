// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Fdo.Cryptography;
using Fdo.Rendezvous;
using Fdo.Serialization;

namespace Fdo.Tests.Rendezvous;

[UnsupportedOSPlatform("browser")]
public sealed class Fdo11To1CodecTests
{
    private const string Identifier = "000102030405060708090A0B0C0D0E0F";

    [Test]
    [Arguments(-7, "", "822640")]
    [Arguments(-35, "", "82382240")]
    [Arguments(-257, "", "8239010040")]
    [Arguments(90, "01020304", "82185A4401020304")]
    public async Task HelloAndAcknowledgementPreserveTheDefinedSignatureInfo(int type, string data, string sigInfo)
    {
        var info = new Fdo11SignatureInfo(type, Convert.FromHexString(data));
        byte[] identifier = Convert.FromHexString(Identifier);
        string expected = "8250" + Identifier + sigInfo;
        ReadOnlyMemory<byte> hello = Fdo11To1Codec.EncodeHello(identifier, info);
        ReadOnlyMemory<byte> ack = Fdo11To1Codec.EncodeHelloAck(identifier, info);
        await Assert.That(Convert.ToHexString(hello.Span)).IsEqualTo(expected);
        await Assert.That(Convert.ToHexString(ack.Span)).IsEqualTo(expected);

        var decoded = Fdo11To1Codec.ReadHello(hello);
        var acknowledged = Fdo11To1Codec.ReadHelloAck(ack);
        await Assert.That(Convert.ToHexString(decoded.DeviceGuid.Span)).IsEqualTo(Identifier);
        await Assert.That(decoded.Offer.Type).IsEqualTo(type);
        await Assert.That(Convert.ToHexString(acknowledged.Nonce.Span)).IsEqualTo(Identifier);
        await Assert.That(acknowledged.Response.Type).IsEqualTo(type);
        await Assert.That(Convert.ToHexString(acknowledged.Response.Data.Span)).IsEqualTo(data);
    }

    [Test]
    [Arguments("8250" + Identifier + "82264100")]
    [Arguments("8250" + Identifier + "82185C40")]
    [Arguments("8250" + Identifier + "823BFFFFFFFFFFFFFFFF40")]
    [Arguments("8240822640")]
    [Arguments("8341048050" + Identifier)]
    public async Task BothMessageTypesRejectMalformedSignatureInfoAndModernFields(string hex)
    {
        byte[] bytes = Convert.FromHexString(hex);
        await Assert.That(Rejects(() => Fdo11To1Codec.ReadHello(bytes))).IsTrue();
        await Assert.That(Rejects(() => Fdo11To1Codec.ReadHelloAck(bytes))).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task EcdsaProofIsBoundToTheDeviceAndRunAndRejectsModernProofs(bool p384)
    {
        var algorithm = p384 ? FdoCoseSignatureAlgorithm.ES384 : FdoCoseSignatureAlgorithm.ES256;
        using ECDsa key = ECDsa.Create(p384 ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP256);
        byte[] guid = Convert.FromHexString(Identifier);
        byte[] nonce = new byte[16];
        ReadOnlyMemory<byte> proof = Fdo11To1Codec.EncodeEcdsaProof(guid, nonce, key, algorithm);
        Fdo11To1Codec.VerifyEcdsaProof(proof, guid, nonce, key, algorithm);
        ReadOnlyMemory<byte> modern = new FdoRendezvousCodec().SignDeviceProof(guid, nonce, key);
        await Assert.That(Rejects<CryptographicException>(
            () => Fdo11To1Codec.VerifyEcdsaProof(modern, guid, nonce, key, algorithm))).IsTrue();
        guid[0] ^= 1;
        await Assert.That(Rejects<CryptographicException>(
            () => Fdo11To1Codec.VerifyEcdsaProof(proof, guid, nonce, key, algorithm))).IsTrue();
        guid[0] ^= 1;
        nonce[0] ^= 1;
        await Assert.That(Rejects<CryptographicException>(
            () => Fdo11To1Codec.VerifyEcdsaProof(proof, guid, nonce, key, algorithm))).IsTrue();
    }

    [Test]
    public async Task RedirectIsAnOwnedCopyOfTheOriginalSign1AndNotTheModernBatch()
    {
        const string signed = "D28440A041804101";
        byte[] bytes = Convert.FromHexString(signed);
        ReadOnlyMemory<byte> redirect = Fdo11To1Codec.ReadUnverifiedRedirect(bytes);
        Array.Fill(bytes, (byte)0);
        await Assert.That(Convert.ToHexString(redirect.Span)).IsEqualTo(signed);
        await Assert.That(Rejects(() => Fdo11To1Codec.ReadUnverifiedRedirect(
            Convert.FromHexString("83010081" + signed)))).IsTrue();
    }

    private static bool Rejects(Action action) => Rejects<CborContentException>(action);

    private static bool Rejects<TException>(Action action) where TException : Exception
    {
        try
        {
            action();
            return false;
        }
        catch (TException)
        {
            return true;
        }
    }
}
