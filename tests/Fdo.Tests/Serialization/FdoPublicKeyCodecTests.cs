// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Asn1;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using Fdo.Cryptography;
using Fdo.Enrollment;
using Fdo.Serialization;
using Fdo.Transport;

namespace Fdo.Tests.Serialization;

public sealed class FdoPublicKeyCodecTests
{
    [Test]
    public async Task PortableCertificateLoaderAcceptsOnlyAnExactDerCertificate()
    {
        using ECDsa key = CreateKey(256);
        using X509Certificate2 certificate = CreateKeyCertificate(key);
        byte[] der = certificate.RawData;
        using X509Certificate2 loaded = FdoDerEncoding.LoadPortableCertificate(der);
        await Assert.That(loaded.RawData.AsSpan().SequenceEqual(der)).IsTrue();
        await Assert.That(loaded.HasPrivateKey).IsFalse();

        byte[] container = certificate.Export(X509ContentType.Pkcs12, "fixture");
        try
        {
            await Assert.That(Throws<CryptographicException>(() =>
            {
                using X509Certificate2 rejected = FdoDerEncoding.LoadPortableCertificate(container);
            })).IsTrue();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(container);
        }

        byte[] trailing = [.. der, 0x00];
        await Assert.That(Throws<CryptographicException>(() =>
        {
            using X509Certificate2 rejected = FdoDerEncoding.LoadPortableCertificate(trailing);
        })).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task PortableSpkiPreservesAlgorithmParametersAndPublicKeyBytes(bool rsa)
    {
        using AsymmetricAlgorithm privateKey = rsa ? RSA.Create(2048) : CreateKey(384);
        byte[] expected = privateKey.ExportSubjectPublicKeyInfo();
        PublicKey parsed = PublicKey.CreateFromSubjectPublicKeyInfo(expected, out int consumed);

        await Assert.That(consumed).IsEqualTo(expected.Length);
        await Assert.That(FdoDerEncoding.EncodeSubjectPublicKeyInfo(parsed).AsSpan().SequenceEqual(expected)).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task Fdo11RsaPssCoseKeyRejectsIncompatibleAlgorithmsAndOperations(bool declareEncryption)
    {
        using RSA rsa = RSA.Create(2048);
        var codec = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        byte[] incompatible = AddCoseMetadata(codec.EncodeFdo11CoseKey(rsa), 1, writer =>
        {
            if (declareEncryption)
            {
                writer.WriteInt32(4);
                writer.WriteStartArray(2);
                writer.WriteInt32(2);
                writer.WriteInt32(3);
                writer.WriteEndArray();
            }
            else
            {
                writer.WriteInt32(3);
                writer.WriteInt32((int)FdoCoseSignatureAlgorithm.RS256);
            }
        });
        incompatible[1] = FdoPublicKeyCodec.RsaPss;

        await Assert.That(Throws<CborContentException>(() =>
        {
            using FdoPublicKeyCodec.DecodedKey rejected = codec.Decode(incompatible);
        })).IsTrue();
        using FdoPublicKeyCodec.DecodedKey key = codec.Decode(codec.EncodeFdo11RsaPssCoseKey(rsa));
        await Assert.That(key.Algorithm).IsEqualTo(FdoCoseSignatureAlgorithm.PS256);
        await Assert.That(Throws<CryptographicException>(() => _ = key.RsaKeyTransportPublicKey)).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task Fdo11RsaCertificateRetainsTheLeafAndHonorsEnciphermentUsage(bool encipherment)
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=RSA Owner", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        X509KeyUsageFlags usage = X509KeyUsageFlags.DigitalSignature;
        if (encipherment)
        {
            usage |= X509KeyUsageFlags.KeyEncipherment;
        }

        request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, critical: true));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        byte[] der = certificate.RawData;
        var codec = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        ReadOnlyMemory<byte> encoded = codec.EncodeFdo11RsaCertificateChain([der], restricted: true);

        using FdoPublicKeyCodec.DecodedKey key = codec.Decode(encoded);
        using FdoPublicKeyCodec.DecodedKey spki = codec.Decode(codec.EncodeRsa(rsa, restricted: true));
        await Assert.That(key.CertificateChain?[0].Span.SequenceEqual(der) == true).IsTrue();
        await Assert.That(key.HasSamePublicKey(spki)).IsTrue();
        await Assert.That(Throws<CryptographicException>(() => _ = key.RsaKeyTransportPublicKey))
            .IsEqualTo(!encipherment);
        await Assert.That(Throws<NotSupportedException>(() =>
        {
            using FdoPublicKeyCodec.DecodedKey rejected = new FdoPublicKeyCodec().Decode(encoded);
        })).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task Fdo11RsaPssCertificateIsSigningOnlyAndRejectsConflictingUsage(bool encipherment)
    {
        using RSA rsa = RSA.Create(2048);
        const string sha256Oid = "2.16.840.1.101.3.4.2.1";
        var spki = new AsnReader(WritePssSpki(rsa, sha256Oid, sha256Oid, 32), AsnEncodingRules.DER)
            .ReadSequence();
        AsnReader algorithm = spki.ReadSequence();
        var publicKey = new PublicKey(new Oid(algorithm.ReadObjectIdentifier()),
            new AsnEncodedData(algorithm.ReadEncodedValue().ToArray()),
            new AsnEncodedData(spki.ReadBitString(out _)));
        var name = new X500DistinguishedName("CN=RSA-PSS Owner");
        var request = new CertificateRequest(name, publicKey, HashAlgorithmName.SHA256);
        X509KeyUsageFlags usage = X509KeyUsageFlags.DigitalSignature;
        if (encipherment)
        {
            usage |= X509KeyUsageFlags.KeyEncipherment;
        }

        request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, critical: true));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 certificate = request.Create(name, X509SignatureGenerator.CreateForRSA(
            rsa, RSASignaturePadding.Pss), now.AddDays(-1), now.AddDays(1), [1]);
        var codec = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        if (encipherment)
        {
            await Assert.That(Throws<CryptographicException>(() =>
                _ = codec.EncodeFdo11RsaCertificateChain([certificate.RawData]))).IsTrue();
            return;
        }

        using FdoPublicKeyCodec.DecodedKey key = codec.Decode(codec.EncodeFdo11RsaCertificateChain(
            [certificate.RawData]));
        using FdoPublicKeyCodec.DecodedKey expected = codec.Decode(codec.EncodeFdo11RsaPss(rsa));
        await Assert.That(key.HasSamePublicKey(expected)).IsTrue();
        await Assert.That(Throws<CryptographicException>(() => _ = key.RsaKeyTransportPublicKey)).IsTrue();
    }

    [Test]
    [Arguments(2048, "2.16.840.1.101.3.4.2.1", 32, -37)]
    [Arguments(3072, "2.16.840.1.101.3.4.2.2", 48, -38)]
    public async Task Fdo11RsaPssEnforcesDerRestrictionsAndUsesOnlyPss(
        int keySize, string hashOid, int saltLength, int algorithm)
    {
        using RSA rsa = RSA.Create(keySize);
        var codec = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        ReadOnlyMemory<byte> exact = codec.EncodeFdo11RsaPss(rsa);
        byte[] expected = EncodeKey(6, 1, WritePssSpki(rsa, hashOid, hashOid, saltLength));
        using FdoPublicKeyCodec.DecodedKey key = codec.Decode(expected);

        await Assert.That(exact.Span.SequenceEqual(expected)).IsTrue();
        await Assert.That((int)key.Algorithm).IsEqualTo(algorithm);
        await Assert.That(Throws<NotSupportedException>(() =>
        {
            using FdoPublicKeyCodec.DecodedKey rejected = new FdoPublicKeyCodec().Decode(exact);
        })).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
        {
            byte[] pkcs1Spki = rsa.ExportSubjectPublicKeyInfo();
            using FdoPublicKeyCodec.DecodedKey rejected = codec.Decode(EncodeKey(6, 1, pkcs1Spki));
        })).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
        {
            using FdoPublicKeyCodec.DecodedKey rejected = codec.Decode(
                EncodeKey(6, 1, WritePssSpki(rsa, hashOid, "1.3.14.3.2.26", saltLength)));
        })).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
        {
            using FdoPublicKeyCodec.DecodedKey rejected = codec.Decode(
                EncodeKey(6, 1, WritePssSpki(rsa, hashOid, hashOid, saltLength + 1)));
        })).IsTrue();

        var cose = new FdoCoseSign1Codec();
        byte[] payload = [0x80];
        const FdoSignatureOperation operation = FdoSignatureOperation.OVEntry;
        ReadOnlyMemory<byte> signature = cose.Sign(operation, key.Algorithm, rsa, payload, FdoProtocolVersion.V11);
        await Assert.That(key.VerifySignature(cose, operation, signature, FdoProtocolVersion.V11).Span
            .SequenceEqual(payload)).IsTrue();
        await Assert.That(Throws<NotSupportedException>(() =>
            _ = cose.Sign(operation, key.Algorithm, rsa, payload, FdoProtocolVersion.V20))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() => _ = key.RsaKeyTransportPublicKey)).IsTrue();
        byte[] protectedHeader = FdoCoseSign1Codec.EncodeProtectedAlgorithm(key.Algorithm);
        byte[] input = FdoCoseSigningInput.CreateToBeSigned(
            operation, protectedHeader, payload, FdoProtocolVersion.V11);
        HashAlgorithmName hash = saltLength == 32 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384;
        byte[] pkcsSignature = rsa.SignData(input, hash, RSASignaturePadding.Pkcs1);
        bool acceptedPkcs = new FdoCoseSignature().TryVerify(
            operation, key.Algorithm, rsa, protectedHeader, payload, pkcsSignature, out _, FdoProtocolVersion.V11);
        await Assert.That(acceptedPkcs).IsFalse();
    }

    private static byte[] WritePssSpki(RSA rsa, string hash, string mgfHash, int salt)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.PushSequence();
        writer.WriteObjectIdentifier("1.2.840.113549.1.1.10");
        writer.PushSequence();
        var hashTag = new Asn1Tag(TagClass.ContextSpecific, 0, true);
        writer.PushSequence(hashTag);
        WriteHash(hash);
        writer.PopSequence(hashTag);
        var mgfTag = new Asn1Tag(TagClass.ContextSpecific, 1, true);
        writer.PushSequence(mgfTag);
        writer.PushSequence();
        writer.WriteObjectIdentifier("1.2.840.113549.1.1.8");
        WriteHash(mgfHash);
        writer.PopSequence();
        writer.PopSequence(mgfTag);
        var saltTag = new Asn1Tag(TagClass.ContextSpecific, 2, true);
        writer.PushSequence(saltTag);
        writer.WriteInteger(salt);
        writer.PopSequence(saltTag);
        writer.PopSequence();
        writer.PopSequence();
        writer.WriteBitString(rsa.ExportRSAPublicKey());
        writer.PopSequence();
        return writer.Encode();

        void WriteHash(string oid)
        {
            writer.PushSequence();
            writer.WriteObjectIdentifier(oid);
            writer.WriteNull();
            writer.PopSequence();
        }
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(false, true)]
    [Arguments(true, false)]
    [Arguments(true, true)]
    public async Task Fdo11CoseKeyRetainsByteStringKeyIdWithoutChangingPublicKey(bool useRsa, bool malformed)
    {
        var codec = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        using AsymmetricAlgorithm privateKey = useRsa ? RSA.Create(2048) : CreateKey(256);
        ReadOnlyMemory<byte> plain = privateKey is RSA rsa
            ? codec.EncodeFdo11CoseKey(rsa, restricted: true)
            : codec.EncodeFdo11CoseKey((ECDsa)privateKey);
        byte[] encoded = AddCoseMetadata(plain, 2, writer =>
        {
            writer.WriteInt32(2);
            if (malformed)
            {
                writer.WriteTextString("untrusted-label");
            }
            else
            {
                writer.WriteByteString([0, 0xFF, 1]);
            }

            writer.WriteInt32(3);
            writer.WriteInt32((int)(useRsa ? FdoCoseSignatureAlgorithm.RS256 : FdoCoseSignatureAlgorithm.ES256));
        });
        if (malformed)
        {
            await Assert.That(Throws<CborContentException>(() =>
            {
                using FdoPublicKeyCodec.DecodedKey rejected = codec.Decode(encoded);
            })).IsTrue();
            return;
        }

        using FdoPublicKeyCodec.DecodedKey original = codec.Decode(plain);
        using FdoPublicKeyCodec.DecodedKey decorated = codec.Decode(encoded);
        await Assert.That(decorated.HasSamePublicKey(original)).IsTrue();
        await Assert.That(decorated.Encoded.Span.SequenceEqual(encoded)).IsTrue();
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(true, false)]
    [Arguments(false, true)]
    public async Task Fdo11RsaCoseMetadataRestrictsAsymkex(bool permitEncryption, bool signatureAlgorithm)
    {
        using RSA rsa = RSA.Create(2048);
        var codec = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        byte[] restrictedKey = AddCoseMetadata(codec.EncodeFdo11CoseKey(rsa, restricted: true),
            signatureAlgorithm ? 2 : 1, writer =>
            {
                if (signatureAlgorithm)
                {
                    writer.WriteInt32(3);
                    writer.WriteInt32((int)FdoCoseSignatureAlgorithm.RS256);
                }

                writer.WriteInt32(4);
                writer.WriteStartArray(permitEncryption ? 2 : 1);
                writer.WriteInt32(2);
                if (permitEncryption)
                {
                    writer.WriteInt32(3);
                }

                writer.WriteEndArray();
            });
        using FdoPublicKeyCodec.DecodedKey decoded = codec.Decode(restrictedKey);
        bool rejected = Throws<CryptographicException>(() =>
        {
            using IFdoPairedKeyExchange exchange = FdoPairedProtocol.CreateDeviceExchange(
                FdoKeyExchangeSuite.Asymkex2048, restrictedKey, fdo11: true);
            _ = exchange.ExportParameter();
        });

        await Assert.That(rejected).IsEqualTo(!permitEncryption);
        await Assert.That(decoded.Encoded.Span.SequenceEqual(restrictedKey)).IsTrue();
    }

    [Test]
    [Arguments(1)]
    [Arguments(3)]
    public async Task Fdo11Ec2RejectsKeyOperationsThatOmitVerification(int operation)
    {
        using ECDsa key = CreateKey(256);
        var codec = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        byte[] encoded = AddCoseMetadata(codec.EncodeFdo11CoseKey(key), 1, writer =>
        {
            writer.WriteInt32(4);
            writer.WriteStartArray(1);
            writer.WriteInt32(operation);
            writer.WriteEndArray();
        });

        await Assert.That(Throws<CborContentException>(() =>
        {
            using FdoPublicKeyCodec.DecodedKey rejected = codec.Decode(encoded);
        })).IsTrue();
    }

    private static byte[] AddCoseMetadata(
        ReadOnlyMemory<byte> plain, int fieldCount, Action<CborWriter> writeMetadata)
    {
        var reader = new CborReader(plain, CborConformanceMode.Canonical);
        _ = reader.ReadStartArray();
        int keyType = reader.ReadInt32();
        int encoding = reader.ReadInt32();
        int fields = reader.ReadStartMap() ?? throw new InvalidOperationException("Expected a definite COSE key.");
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(3);
        writer.WriteInt32(keyType);
        writer.WriteInt32(encoding);
        writer.WriteStartMap(fields + fieldCount);
        writer.WriteEncodedValue(reader.ReadEncodedValue().Span);
        writer.WriteEncodedValue(reader.ReadEncodedValue().Span);
        writeMetadata(writer);
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            writer.WriteEncodedValue(reader.ReadEncodedValue().Span);
            writer.WriteEncodedValue(reader.ReadEncodedValue().Span);
        }

        writer.WriteEndMap();
        writer.WriteEndArray();
        return writer.Encode();
    }

    [Test]
    public async Task Fdo11RsaCoseKeyRejectsPrivateFieldsAndPaddedExponent()
    {
        using RSA rsa = RSA.Create(2048);
        byte[] modulus = rsa.ExportParameters(false).Modulus!;
        var codec = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        using FdoPublicKeyCodec.DecodedKey key = codec.Decode(codec.EncodeFdo11CoseKey(rsa, restricted: true));
        using FdoPublicKeyCodec.DecodedKey spki = codec.Decode(codec.EncodeRsa(rsa, restricted: true));
        await Assert.That(key.HasSamePublicKey(spki)).IsTrue();
        await Assert.That(Throws<CborContentException>(() =>
        {
            using FdoPublicKeyCodec.DecodedKey rejected = codec.Decode(WriteKey(privateField: true));
        })).IsTrue();
        await Assert.That(Throws<CborContentException>(() =>
        {
            using FdoPublicKeyCodec.DecodedKey rejected = codec.Decode(WriteKey(privateField: false));
        })).IsTrue();

        byte[] WriteKey(bool privateField)
        {
            var writer = new CborWriter(CborConformanceMode.Canonical);
            writer.WriteStartArray(3);
            writer.WriteUInt32(1);
            writer.WriteUInt32(3);
            writer.WriteStartMap(privateField ? 4 : 3);
            writer.WriteUInt32(1);
            writer.WriteUInt32(3);
            writer.WriteInt32(-1);
            writer.WriteByteString(modulus);
            writer.WriteInt32(-2);
            writer.WriteByteString(privateField ? new byte[] { 1, 0, 1 } : new byte[] { 0, 1, 0, 1 });
            if (privateField)
            {
                writer.WriteInt32(-3);
                writer.WriteByteString(new byte[] { 1 });
            }

            writer.WriteEndMap();
            writer.WriteEndArray();
            return writer.Encode();
        }
    }

    [Test]
    [Arguments(256, "830A03A401022001215820")]
    [Arguments(384, "830B03A401022002215830")]
    public async Task Fdo11Ec2RetainsTheWireMapAndTheSamePublicKey(int size, string prefix)
    {
        using ECDsa key = ECDsa.Create(size == 256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384);
        var standard = new FdoPublicKeyCodec();
        var fdo11 = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        ReadOnlyMemory<byte> encoded = fdo11.EncodeFdo11CoseKey(key);
        using FdoPublicKeyCodec.DecodedKey ec2 = fdo11.Decode(encoded);
        using FdoPublicKeyCodec.DecodedKey spki = standard.Decode(standard.Encode(key));
        byte[] expectedPrefix = Convert.FromHexString(prefix);

        await Assert.That(encoded.Span.StartsWith(expectedPrefix)).IsTrue();
        await Assert.That(encoded.Length).IsEqualTo(expectedPrefix.Length + 3 + (size / 4));
        await Assert.That(ec2.Encoded.Span.SequenceEqual(encoded.Span)).IsTrue();
        await Assert.That(ec2.HasSamePublicKey(spki)).IsTrue();
        await Assert.That(Throws<NotSupportedException>(() =>
        {
            using FdoPublicKeyCodec.DecodedKey rejected = standard.Decode(encoded);
        })).IsTrue();
    }

    [Test]
    [Arguments(256, false)]
    [Arguments(256, true)]
    [Arguments(384, false)]
    [Arguments(384, true)]
    public async Task Fdo11CompressedEc2ExpandsBothParitiesAndRetainsExactWireBytes(int size, bool odd)
    {
        // RFC 5903 sections 3.1 and 3.2: the generator or its inverse.
        string xHex = size == 256
            ? "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"
            : "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7";
        string yHex = (size, odd) switch
        {
            (256, false) => "B01CBD1C01E58065711814B583F061E9D431CCA994CEA1313449BF97C840AE0A",
            (256, true) => "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
            (384, false) => "C9E821B569D9D390A26167406D6D23D6070BE242D765EB831625CEEC4A0F473EF" +
                "59F4E30E2817E6285BCE2846F15F1A0",
            _ => "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C0" +
                "0A60B1CE1D7E819D7A431D7C90EA0E5F",
        };
        byte[] x = Convert.FromHexString(xHex);
        using ECDsa expected = ECDsa.Create(new ECParameters
        {
            Curve = size == 256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384,
            Q = new ECPoint { X = x, Y = Convert.FromHexString(yHex) },
        });
        var standard = new FdoPublicKeyCodec();
        var fdo11 = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        byte[] wire = EncodeCompressedEc2(size, x, odd);
        using FdoPublicKeyCodec.DecodedKey decoded = fdo11.Decode(wire);
        using FdoPublicKeyCodec.DecodedKey uncompressed = standard.Decode(standard.Encode(expected));

        await Assert.That(decoded.HasSamePublicKey(uncompressed)).IsTrue();
        await Assert.That(decoded.Encoded.Span.SequenceEqual(wire)).IsTrue();
        await Assert.That(Throws<NotSupportedException>(() =>
        {
            using FdoPublicKeyCodec.DecodedKey rejected = standard.Decode(wire);
        })).IsTrue();
    }

    [Test]
    [Arguments(256)]
    [Arguments(384)]
    public async Task Fdo11CompressedEc2RejectsOffCurveAndOutOfFieldX(int size)
    {
        var codec = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        byte[] offCurve = new byte[size / 8];
        offCurve[^1] = 1;
        byte[] outsideField = new byte[size / 8];
        Array.Fill(outsideField, byte.MaxValue);
        foreach (byte[] invalid in new[] { offCurve, outsideField })
        {
            await Assert.That(Throws<CryptographicException>(() =>
            {
                using FdoPublicKeyCodec.DecodedKey rejected = codec.Decode(EncodeCompressedEc2(size, invalid, false));
            })).IsTrue();
        }
    }

    [Test]
    [Arguments(256)]
    [Arguments(384)]
    public async Task Fdo11CompressedEc2VerifiesVoucherSignaturesOnlyWithMatchingParity(int size)
    {
        using ECDsa signer = CreateKey(size);
        ECPoint point = signer.ExportParameters(false).Q;
        bool odd = (point.Y![^1] & 1) != 0;
        var codec = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        using FdoPublicKeyCodec.DecodedKey correct = codec.Decode(EncodeCompressedEc2(size, point.X, odd));
        using FdoPublicKeyCodec.DecodedKey inverse = codec.Decode(EncodeCompressedEc2(size, point.X, !odd));
        var cose = new FdoCoseSign1Codec();
        const FdoSignatureOperation operation = FdoSignatureOperation.OVEntry;
        byte[] payload = [0x80];
        ReadOnlyMemory<byte> signed = cose.Sign(operation, correct.Algorithm, signer, payload, FdoProtocolVersion.V11);

        await Assert.That(correct.VerifySignature(cose, operation, signed, FdoProtocolVersion.V11)
            .Span.SequenceEqual(payload)).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
            _ = inverse.VerifySignature(cose, operation, signed, FdoProtocolVersion.V11))).IsTrue();
    }

    internal static byte[] EncodeCompressedEc2(int size, ReadOnlySpan<byte> x, bool odd)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(3);
        writer.WriteInt32(size == 256 ? 10 : 11);
        writer.WriteInt32(3);
        writer.WriteStartMap(4);
        writer.WriteInt32(1);
        writer.WriteInt32(2);
        writer.WriteInt32(-1);
        writer.WriteInt32(size == 256 ? 1 : 2);
        writer.WriteInt32(-2);
        writer.WriteByteString(x);
        writer.WriteInt32(-3);
        writer.WriteBoolean(odd);
        writer.WriteEndMap();
        writer.WriteEndArray();
        return writer.Encode();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task Fdo11Ec2RejectsWrongCurveOrCoordinateWidth(bool wrongCurve)
    {
        var fdo11 = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(3);
        writer.WriteUInt32(10);
        writer.WriteUInt32(3);
        writer.WriteStartMap(4);
        writer.WriteUInt32(1);
        writer.WriteUInt32(2);
        writer.WriteInt32(-1);
        writer.WriteUInt32(wrongCurve ? 2u : 1u);
        writer.WriteInt32(-2);
        writer.WriteByteString(new byte[wrongCurve ? 32 : 31]);
        writer.WriteInt32(-3);
        writer.WriteByteString(new byte[32]);
        writer.WriteEndMap();
        writer.WriteEndArray();
        byte[] encoded = writer.Encode();

        await Assert.That(Throws<CborContentException>(() =>
        {
            using FdoPublicKeyCodec.DecodedKey rejected = fdo11.Decode(encoded);
        })).IsTrue();
    }

    [Test]
    [Arguments(256, 10)]
    [Arguments(384, 11)]
    public async Task EncodesHostPublicKeysAsFdoSubjectPublicKeyInfo(int curveSize, int expectedType)
    {
        using ECDsa privateKey = CreateKey(curveSize);
        using ECDsa publicKey = ECDsa.Create(privateKey.ExportParameters(false));
        byte[] expected = EncodeKey(expectedType, 1, publicKey.ExportSubjectPublicKeyInfo());

        ReadOnlyMemory<byte> encoded = new FdoPublicKeyCodec().Encode(publicKey);

        await Assert.That(encoded.Span.SequenceEqual(expected)).IsTrue();
    }

    [Test]
    public async Task EncodingRejectsNullAndUnsupportedCurves()
    {
        using ECDsa unsupported = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        var codec = new FdoPublicKeyCodec();

        await Assert.That(Throws<ArgumentNullException>(() => codec.Encode(null!))).IsTrue();
        await Assert.That(Throws<NotSupportedException>(() => codec.Encode(unsupported))).IsTrue();
    }

    [Test]
    [Arguments(256, 10, -7)]
    [Arguments(384, 11, -35)]
    public async Task RoundTripsSupportedKeysAndOwnsTheExactEncoding(
        int curveSize, int expectedType, int expectedAlgorithm)
    {
        using ECDsa key = CreateKey(curveSize);
        var codec = new FdoPublicKeyCodec();
        byte[] encoded = codec.Encode(key).ToArray();
        string original = Convert.ToHexString(encoded);
        using FdoPublicKeyCodec.DecodedKey decoded = codec.Decode(encoded);
        using FdoPublicKeyCodec.DecodedKey sameKey = codec.Decode(codec.Encode(key));
        encoded[^1] ^= 0x01;

        await Assert.That(decoded.KeyType).IsEqualTo(expectedType);
        await Assert.That((int)decoded.Algorithm).IsEqualTo(expectedAlgorithm);
        await Assert.That(Convert.ToHexString(decoded.Encoded.Span)).IsEqualTo(original);
        await Assert.That(decoded.HasSamePublicKey(sameKey)).IsTrue();
    }

    [Test]
    public async Task RejectsMalformedTrailingAndMismatchedSubjectPublicKeyInfo()
    {
        using ECDsa p256 = CreateKey(256);
        using ECDsa p384 = CreateKey(384);
        var codec = new FdoPublicKeyCodec();
        byte[] p256Spki = p256.ExportSubjectPublicKeyInfo();
        byte[] nonDerSpki = [0x30, 0x81, p256Spki[1], .. p256Spki[2..]];

        await Assert.That(Throws<CryptographicException>(() =>
            codec.Decode(EncodeKey(10, 1, [0x30, 0x01, 0x00])))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
            codec.Decode(EncodeKey(10, 1, [.. p256Spki, 0x00])))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
            codec.Decode(EncodeKey(10, 1, nonDerSpki)))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
            codec.Decode(EncodeKey(10, 1, p384.ExportSubjectPublicKeyInfo())))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
            codec.Decode(EncodeKey(11, 1, p256Spki)))).IsTrue();
    }

    [Test]
    public async Task RejectsUnsupportedTypesEncodingsAndMalformedFields()
    {
        using ECDsa key = CreateKey(256);
        var codec = new FdoPublicKeyCodec();
        byte[] spki = key.ExportSubjectPublicKeyInfo();

        await Assert.That(Throws<NotSupportedException>(() => codec.Decode(EncodeKey(9, 1, spki)))).IsTrue();
        await Assert.That(Throws<NotSupportedException>(() => codec.Decode(EncodeKey(10, 3, spki)))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() => codec.Decode(EncodeKey(10, 2, spki)))).IsTrue();
        await Assert.That(Throws<CborContentException>(() => codec.Decode(Convert.FromHexString("820A01")))).IsTrue();
        await Assert.That(Throws<CborContentException>(() => codec.Decode(Convert.FromHexString("83200140")))).IsTrue();
        await Assert.That(Throws<CborContentException>(() => codec.Decode(Convert.FromHexString("830A0180")))).IsTrue();
    }

    [Test]
    [Arguments(256, false)]
    [Arguments(384, true)]
    public async Task X5ChainPreservesTheExactEncodingButComparesOnlyTheLeafKey(int curve, bool multiple)
    {
        using ECDsa leafKey = CreateKey(curve);
        using ECDsa unrelatedKey = CreateKey(curve);
        using X509Certificate2 leaf = CreateKeyCertificate(leafKey);
        using X509Certificate2 unrelated = CreateKeyCertificate(unrelatedKey, ca: true);
        var codec = new FdoPublicKeyCodec();
        ReadOnlyMemory<byte>[] chain = multiple ? [leaf.RawData, unrelated.RawData] : [leaf.RawData];
        byte[] expected = EncodeChainKey(curve == 256 ? 10 : 11, chain);
        byte[] encoded = codec.EncodeCertificateChain(chain).ToArray();
        await Assert.That(encoded.AsSpan().SequenceEqual(expected)).IsTrue();
        using FdoPublicKeyCodec.DecodedKey decoded = codec.Decode(encoded);
        using FdoPublicKeyCodec.DecodedKey same = codec.Decode(codec.Encode(leafKey));
        using FdoPublicKeyCodec.DecodedKey other = codec.Decode(codec.Encode(unrelatedKey));
        Array.Clear(encoded);
        await Assert.That(decoded.Encoded.Span.SequenceEqual(expected)).IsTrue();
        await Assert.That(decoded.HasSamePublicKey(same)).IsTrue();
        await Assert.That(decoded.HasSamePublicKey(other)).IsFalse();
    }

    [Test]
    public async Task X5ChainDoesNotUseLaterCertificatesOrTreatACaAsAnOwner()
    {
        using ECDsa p256 = CreateKey(256);
        using ECDsa p384 = CreateKey(384);
        using X509Certificate2 leaf256 = CreateKeyCertificate(p256);
        using X509Certificate2 leaf384 = CreateKeyCertificate(p384);
        using X509Certificate2 ca256 = CreateKeyCertificate(p256, ca: true);
        var codec = new FdoPublicKeyCodec();
        await Assert.That(Throws<CryptographicException>(() =>
            codec.Decode(EncodeChainKey(10, [leaf384.RawData, leaf256.RawData])))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
            codec.Decode(EncodeChainKey(10, [new byte[] { 0x30, 0x00 }, leaf256.RawData])))).IsTrue();
        await Assert.That(Throws<NotSupportedException>(() =>
            codec.Decode(EncodeChainKey(10, [ca256.RawData, leaf256.RawData])))).IsTrue();
        await Assert.That(Throws<NotSupportedException>(() =>
            codec.Decode(EncodeChainKey(5, [leaf256.RawData])))).IsTrue();
    }

    private static X509Certificate2 CreateKeyCertificate(ECDsa key, bool ca = false)
    {
        var request = new CertificateRequest("CN=FDO test key", key,
            key.KeySize == 384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, false, 0, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    private static byte[] EncodeChainKey(int keyType, ReadOnlyMemory<byte>[] certificates)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(3);
        writer.WriteInt32(keyType);
        writer.WriteInt32(2);
        writer.WriteEncodedValue(new FdoX5ChainCodec().Encode(certificates).Span);
        writer.WriteEndArray();
        return writer.Encode();
    }

    [Test]
    public async Task ComparesPublicPointsAndRejectsDifferentKeysAndCurves()
    {
        using ECDsa first = CreateKey(256);
        using ECDsa second = CreateKey(256);
        using ECDsa differentCurve = CreateKey(384);
        var codec = new FdoPublicKeyCodec();
        using FdoPublicKeyCodec.DecodedKey firstPublic = codec.Decode(codec.Encode(first));
        using FdoPublicKeyCodec.DecodedKey samePublic = codec.Decode(codec.Encode(first));
        using FdoPublicKeyCodec.DecodedKey secondPublic = codec.Decode(codec.Encode(second));
        using FdoPublicKeyCodec.DecodedKey otherCurvePublic = codec.Decode(codec.Encode(differentCurve));

        await Assert.That(firstPublic.HasSamePublicKey(samePublic)).IsTrue();
        await Assert.That(firstPublic.HasSamePublicKey(secondPublic)).IsFalse();
        await Assert.That(firstPublic.HasSamePublicKey(otherCurvePublic)).IsFalse();
    }

    [Test]
    [Arguments(256, -7)]
    [Arguments(384, -35)]
    public async Task VerifiesTheSignedPayloadOnlyForItsKeyAndOperation(int curveSize, int algorithm)
    {
        using ECDsa signer = CreateKey(curveSize);
        using ECDsa otherSigner = CreateKey(curveSize);
        var keys = new FdoPublicKeyCodec();
        using FdoPublicKeyCodec.DecodedKey publicKey = keys.Decode(keys.Encode(signer));
        var signatures = new FdoCoseSign1Codec();
        byte[] payload = [0x82, 0x01, 0x02];
        byte[] signed = signatures.Sign(
            FdoSignatureOperation.OVEntry, (FdoCoseSignatureAlgorithm)algorithm, signer, payload).ToArray();
        byte[] wrongSigner = signatures.Sign(
            FdoSignatureOperation.OVEntry, (FdoCoseSignatureAlgorithm)algorithm, otherSigner, payload).ToArray();

        ReadOnlyMemory<byte> verified = publicKey.VerifySignature(
            signatures, FdoSignatureOperation.OVEntry, signed);

        await Assert.That(Convert.ToHexString(verified.Span)).IsEqualTo("820102");
        await Assert.That(Throws<CryptographicException>(() => publicKey.VerifySignature(
            signatures, FdoSignatureOperation.TO0OwnerSign, signed))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() => publicKey.VerifySignature(
            signatures, FdoSignatureOperation.OVEntry, wrongSigner))).IsTrue();
    }

    [Test]
    [Arguments(2048, false, 5, -257)]
    [Arguments(2048, true, 1, -257)]
    [Arguments(3072, false, 5, -258)]
    public async Task RoundTripsAndVerifiesSupportedRsaKeys(
        int keySize, bool restricted, int expectedType, int expectedAlgorithm)
    {
        using RSA key = RSA.Create(keySize);
        using RSA other = RSA.Create(keySize);
        var codec = new FdoPublicKeyCodec();
        byte[] encoded = codec.EncodeRsa(key, restricted).ToArray();
        byte[] expectedEncoding = (byte[])encoded.Clone();
        using FdoPublicKeyCodec.DecodedKey decoded = codec.Decode(encoded);
        using FdoPublicKeyCodec.DecodedKey same = codec.Decode(codec.EncodeRsa(key, restricted));
        using FdoPublicKeyCodec.DecodedKey different = codec.Decode(codec.EncodeRsa(other, restricted));
        Array.Fill(encoded, (byte)0);
        var signatures = new FdoCoseSign1Codec();
        byte[] signed = signatures.Sign(
            FdoSignatureOperation.OVEntry, (FdoCoseSignatureAlgorithm)expectedAlgorithm,
            key, new byte[] { 0x82, 0x01, 0x02 }).ToArray();

        ReadOnlyMemory<byte> verified = decoded.VerifySignature(
            signatures, FdoSignatureOperation.OVEntry, signed);

        await Assert.That(decoded.KeyType).IsEqualTo(expectedType);
        await Assert.That((int)decoded.Algorithm).IsEqualTo(expectedAlgorithm);
        await Assert.That(decoded.Encoded.Span.SequenceEqual(expectedEncoding)).IsTrue();
        await Assert.That(decoded.HasSamePublicKey(same)).IsTrue();
        await Assert.That(decoded.HasSamePublicKey(different)).IsFalse();
        await Assert.That(Convert.ToHexString(verified.Span)).IsEqualTo("820102");
        await Assert.That(Throws<CryptographicException>(() => different.VerifySignature(
            signatures, FdoSignatureOperation.OVEntry, signed))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() => decoded.VerifySignature(
            signatures, FdoSignatureOperation.TO0OwnerSign, signed))).IsTrue();
    }

    [Test]
    public async Task RejectsRsaKeySizesAndRestrictedExponentViolations()
    {
        using RSA tooSmall = RSA.Create(1024);
        using RSA rsa2048 = RSA.Create(2048);
        using RSA rsa3072 = RSA.Create(3072);
        RSAParameters withExponentThree = rsa2048.ExportParameters(false);
        withExponentThree.Exponent = [3];
        using RSA exponentThree = RSA.Create();
        exponentThree.ImportParameters(withExponentThree);
        var codec = new FdoPublicKeyCodec();
        using FdoPublicKeyCodec.DecodedKey unrestricted = codec.Decode(codec.EncodeRsa(exponentThree));

        await Assert.That(unrestricted.KeyType).IsEqualTo(5);
        await Assert.That(Throws<ArgumentNullException>(() => codec.EncodeRsa(null!))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() => codec.EncodeRsa(tooSmall))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() => codec.EncodeRsa(rsa3072, restricted: true))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() => codec.EncodeRsa(exponentThree, restricted: true))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
            codec.Decode(EncodeKey(1, 1, exponentThree.ExportSubjectPublicKeyInfo())))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
            codec.Decode(EncodeKey(1, 1, rsa3072.ExportSubjectPublicKeyInfo())))).IsTrue();
    }

    [Test]
    public async Task RejectsNonDerOrMismatchedRsaSubjectPublicKeyInfo()
    {
        using RSA rsa = RSA.Create(2048);
        using ECDsa ec = CreateKey(256);
        var codec = new FdoPublicKeyCodec();
        byte[] spki = rsa.ExportSubjectPublicKeyInfo();
        byte[] rsaPublicKey = rsa.ExportRSAPublicKey();

        await Assert.That(Throws<CryptographicException>(() =>
            codec.Decode(EncodeKey(5, 1, [.. spki, 0])))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
            codec.Decode(EncodeKey(5, 1, ec.ExportSubjectPublicKeyInfo())))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
            codec.Decode(EncodeKey(5, 1, EncodeRsaSpki("1.2.840.113549.1.1.10", true, rsaPublicKey))))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
            codec.Decode(EncodeKey(5, 1, EncodeRsaSpki("1.2.840.113549.1.1.1", false, rsaPublicKey))))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
            codec.Decode(EncodeKey(5, 1, EncodeRsaSpki("1.2.840.113549.1.1.1", true, [.. rsaPublicKey, 0]))))).IsTrue();
    }

    private static byte[] EncodeRsaSpki(string oid, bool includeNull, byte[] rsaPublicKey)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.PushSequence();
        writer.WriteObjectIdentifier(oid);
        if (includeNull)
        {
            writer.WriteNull();
        }

        writer.PopSequence();
        writer.WriteBitString(rsaPublicKey);
        writer.PopSequence();
        return writer.Encode();
    }

    private static ECDsa CreateKey(int curveSize) => ECDsa.Create(
        curveSize == 256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384);

    private static byte[] EncodeKey(int keyType, int encoding, ReadOnlySpan<byte> key)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(3);
        writer.WriteInt32(keyType);
        writer.WriteInt32(encoding);
        writer.WriteByteString(key);
        writer.WriteEndArray();
        return writer.Encode();
    }

    private static bool Throws<TException>(Action action)
        where TException : Exception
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
