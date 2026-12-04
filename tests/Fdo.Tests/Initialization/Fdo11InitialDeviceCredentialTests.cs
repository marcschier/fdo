// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using Fdo.Cryptography;
using Fdo.Enrollment;
using Fdo.Initialization;
using Fdo.Serialization;
using static Fdo.Tests.Initialization.InitialCredentialImportSmoke;

namespace Fdo.Tests.Initialization;

[UnsupportedOSPlatform("browser")]
public sealed class Fdo11InitialDeviceCredentialTests
{
    [Test]
    [Arguments(256, 256, false, true)]
    [Arguments(384, 384, true, true)]
    [Arguments(256, 384, false, true)]
    [Arguments(384, 256, true, true)]
    [Arguments(256, 256, true, false)]
    public async Task ImportAuthorized_RealDiPreservesExactNonDefaultKeyHeaderRvAndWireGuid(
        int deviceBits, int manufacturerBits, bool certificateManufacturer, bool includeRootCertificate)
    {
        using var fixture = new Fixture(deviceBits, manufacturerBits, certificateManufacturer, includeRootCertificate);
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        using var publicOnlyKey = new PublicOnlyKey(fixture.DeviceKey);
        byte[] header = (byte[])fixture.Header.Clone();
        byte[] guid = (byte[])fixture.GuidBytes.Clone();
        byte[] digest = (byte[])fixture.ManufacturerHash.Clone();
        byte[] chain = fixture.Chain;
        int effects = fixture.Effects;

        FdoDeviceInitializeCredential imported = Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, header, guid, digest, chain, publicOnlyKey));

        FdoHashAlgorithm expectedDigest = deviceBits == 384 || manufacturerBits == 384
            ? FdoHashAlgorithm.Sha384 : FdoHashAlgorithm.Sha256;
        byte[] encodedKey = Fixture.ReadHeaderFields(header)[4];
        byte[] expectedHash = FdoHashValue.ComputeDigest(expectedDigest, encodedKey).Encode().ToArray();
        byte[] normalizedHash = FdoHashValue.ComputeDigest(expectedDigest,
            new FdoPublicKeyCodec().Encode(fixture.ManufacturerKey).Span).Encode().ToArray();
        await Assert.That(imported.EncodedManufacturerKeyHash.Span.SequenceEqual(expectedHash)).IsTrue();
        await Assert.That(imported.EncodedManufacturerKeyHash.Span.SequenceEqual(normalizedHash)).IsFalse();
        await Assert.That(imported.RunId).IsEqualTo(fixture.RecordId);
        await Assert.That(imported.RunId == fixture.Installed.RunId).IsFalse();
        await Assert.That(imported.Active).IsTrue();
        await Assert.That(imported.ProtocolVersion).IsEqualTo((ushort)101);
        await Assert.That(imported.DeviceInfo).IsEqualTo("persisted-initial-device");
        await Assert.That(imported.VoucherHmacAlgorithm).IsEqualTo(fixture.Algorithm);
        await Assert.That(ReferenceEquals(imported.VoucherHmacSecret, handle)).IsTrue();
        await Assert.That(ReferenceEquals(imported.VoucherHmacSecret, fixture.Installed.VoucherHmacSecret)).IsFalse();
        await Assert.That(imported.EncodedVoucherHeaderTag.Span.SequenceEqual(header)).IsTrue();
        await Assert.That(imported.EncodedRendezvousInfo.Span.SequenceEqual(Fixture.Routes)).IsTrue();
        await Assert.That(imported.DeviceGuid.Span.SequenceEqual(guid)).IsTrue();
        await Assert.That(new CborReader(imported.EncodedVoucherHeaderTag).ReadByteString()
            .AsSpan().SequenceEqual(Fdo11VoucherHeader.Decode(header, new FdoCborCodec()).Contents.Span)).IsTrue();
        await Assert.That(handle.Calls).IsEqualTo(0);
        await Assert.That(publicOnlyKey.SignCalls).IsEqualTo(0);
        await Assert.That(publicOnlyKey.PrivateExportCalls).IsEqualTo(0);
        await Assert.That(publicOnlyKey.Disposed || handle.Disposed).IsFalse();
        await Assert.That(fixture.Effects).IsEqualTo(effects);

        // Every caller-owned import buffer may be reused immediately.
        Array.Fill(header, (byte)0);
        Array.Fill(guid, (byte)0);
        Array.Fill(digest, (byte)0);
        Array.Fill(chain, (byte)0);
        await Assert.That(imported.EncodedVoucherHeaderTag.Span.SequenceEqual(fixture.Header)).IsTrue();
        await Assert.That(imported.DeviceGuid.Span.SequenceEqual(fixture.GuidBytes)).IsTrue();
        await Assert.That(imported.EncodedManufacturerKeyHash.Span.SequenceEqual(expectedHash)).IsTrue();
        await Assert.That(imported.EncodedRendezvousInfo.Span.SequenceEqual(Fixture.Routes)).IsTrue();
        // Public identity inspection must not dispose or require private material.
        await Assert.That(publicOnlyKey.ExportParameters(false).Q.X!.Length).IsEqualTo(deviceBits / 8);
        await Assert.That(handle.Calls).IsEqualTo(0);
        await Assert.That(fixture.Effects).IsEqualTo(effects);
    }

    [Test]
    [Arguments("")]
    [Arguments("00")]
    [Arguments("80")]
    [Arguments("4100")]
    [Arguments("5801")]
    public async Task ImportAuthorized_RejectsMalformedOrUnwrappedHeader(string hex)
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        Reject<CborContentException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, header: Convert.FromHexString(hex))));
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    [Arguments(100)]
    [Arguments(102)]
    [Arguments(200)]
    public async Task ImportAuthorized_RejectsOtherHeaderVersionsWithoutSwitching(int version)
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        var writer = new CborWriter();
        writer.WriteInt32(version);
        byte[] header = Fixture.ReplaceHeaderField(fixture.Header, 0, writer.Encode());
        Reject<CborContentException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, header: header)));
        await AssertNoImportEffects(fixture, handle);
        await Assert.That(fixture.Installed.ProtocolVersion).IsEqualTo((ushort)101);
    }

    [Test]
    [Arguments("80")]                 // no directives
    [Arguments("8180")]               // empty directive
    [Arguments("81818105")]           // DNS missing its value
    [Arguments("818181190100")]       // variable does not fit uint8
    [Arguments("81818305410000")]     // three-field instruction
    [Arguments("8181820507")]         // direct value rather than bstr-wrapped CBOR
    [Arguments("8181820540")]         // empty wrapped CBOR
    [Arguments("8181820541FF")]       // malformed wrapped CBOR
    [Arguments("81818205420000")]     // two wrapped CBOR values
    [Arguments("81818205429FFF")]     // indefinite wrapped CBOR
    public async Task ImportAuthorized_RejectsMalformedRendezvousIncludingWrappedValues(string hex)
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        byte[] header = Fixture.ReplaceHeaderField(fixture.Header, 2, Convert.FromHexString(hex));
        Reject<CborContentException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, header: header)));
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    [Arguments("81818218FF4107")]
    [Arguments("81818218FF421807")] // valid, non-minimal embedded CBOR must not be normalized
    [Arguments("8181810E")]         // installed bypass flag is not an approval to use it
    public async Task ImportAuthorized_PreservesDirectiveBytesWithoutAdmittingPolicy(string hex)
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        // Structural import does not perform destination admission or normalize embedded CBOR.
        byte[] rv = Convert.FromHexString(hex);
        byte[] header = Fixture.ReplaceHeaderField(fixture.Header, 2, rv);
        FdoDeviceInitializeCredential imported = Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, header: header));
        await Assert.That(imported.EncodedRendezvousInfo.Span.SequenceEqual(rv)).IsTrue();
        await Assert.That(imported.EncodedVoucherHeaderTag.Span.SequenceEqual(header)).IsTrue();
        await Assert.That(imported.DeviceGuid.Span.SequenceEqual(fixture.GuidBytes)).IsTrue();
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    [Arguments(0)]
    [Arguments(15)]
    [Arguments(17)]
    public async Task ImportAuthorized_RequiresExactlySixteenIndependentGuidBytes(int size)
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        Reject<ArgumentException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, guid: new byte[size])));
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    public async Task ImportAuthorized_RejectsDifferentGuidAndDotNetGuidByteOrder()
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        byte[] different = (byte[])fixture.GuidBytes.Clone();
        different[^1] ^= 1;
        Reject<CryptographicException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, guid: different)));
        // Set a non-palindromic fixed wire GUID so byte-order rejection is deterministic.
        byte[] wireGuid = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        byte[] header = Fixture.ReplaceHeaderField(fixture.Header, 1, EncodeBytes(wireGuid));
        byte[] dotNetOrder = new Guid("00010203-0405-0607-0809-0a0b0c0d0e0f").ToByteArray();
        Reject<CryptographicException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, header: header, guid: dotNetOrder)));
        FdoDeviceInitializeCredential exact = Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, header: header, guid: wireGuid));
        await Assert.That(exact.DeviceGuid.Span.SequenceEqual(wireGuid)).IsTrue();
        await Assert.That(exact.EncodedVoucherHeaderTag.Span.SequenceEqual(header)).IsTrue();
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    [Arguments("digest")]
    [Arguments("algorithm")]
    [Arguments("hmac")]
    [Arguments("normalized-key")]
    public async Task ImportAuthorized_BindsExactManufacturerKeyAndTypedDigest(string failure)
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        byte[] key = Fixture.ReadHeaderFields(fixture.Header)[4];
        byte[] digest = failure switch
        {
            "algorithm" => FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha384, key).Encode().ToArray(),
            "hmac" => new FdoHashValue(FdoHashAlgorithm.HmacSha256, SHA256.HashData(key)).Encode().ToArray(),
            "normalized-key" => FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256,
                new FdoPublicKeyCodec().Encode(fixture.ManufacturerKey).Span).Encode().ToArray(),
            _ => (byte[])fixture.ManufacturerHash.Clone(),
        };
        if (failure == "digest")
        {
            digest[^1] ^= 1;
        }

        Reject<CryptographicException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, digest: digest)));
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    [Arguments("")]
    [Arguments("80")]
    [Arguments("F6")]
    [Arguments("58200000000000000000000000000000000000000000000000000000000000000000")]
    public async Task ImportAuthorized_RejectsMalformedTypedManufacturerHash(string hex)
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        Reject<CborContentException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, digest: Convert.FromHexString(hex))));
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    [Arguments("8318FF0140")] // unsupported key type
    [Arguments("830A18FF40")] // unsupported encoding for a supported key type
    public async Task ImportAuthorized_RejectsUnrecognizedManufacturerKeyFormats(string hex)
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        byte[] header = Fixture.ReplaceHeaderField(fixture.Header, 4, Convert.FromHexString(hex));
        Reject<NotSupportedException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, header: header)));
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    [Arguments("")]
    [Arguments("F6")]
    [Arguments("80")]
    [Arguments("40")]
    [Arguments("8140")]
    [Arguments("8180")]
    public async Task ImportAuthorized_RequiresNonemptyVersion101CertificateArray(string hex)
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        Reject<CborContentException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, chain: Convert.FromHexString(hex))));
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    public async Task ImportAuthorized_RejectsModernBareCertificateAndMalformedDerWithMatchingDigest()
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        Reject<CborContentException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, chain: EncodeBytes(fixture.Leaf))));
        byte[] malformedCertificate = [0];
        byte[] digest = FdoCertificateChainHash.ComputeCertificates(FdoHashAlgorithm.Sha256,
            [malformedCertificate]).Encode().ToArray();
        byte[] header = Fixture.ReplaceHeaderField(fixture.Header, 5, digest);
        Reject<CryptographicException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, header: header, chain: EncodeChain(malformedCertificate))));
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ImportAuthorized_RejectsChainHashMismatchAndReordering(bool reorder)
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        byte[] chain = reorder ? EncodeChain(fixture.Anchor, fixture.Leaf) : fixture.Chain;
        if (!reorder)
        {
            chain[^1] ^= 1;
        }

        Reject<CryptographicException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, chain: chain)));
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    public async Task ImportAuthorized_RejectsMissingChainDigest()
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        byte[] header = Fixture.ReplaceHeaderField(fixture.Header, 5, new byte[] { 0xF6 });
        Reject<CborContentException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, header: header)));
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ImportAuthorized_RejectsWrongLocalAttestationIdentity(bool differentCurve)
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        using ECDsa wrong = ECDsa.Create(differentCurve ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP256);
        using var publicOnlyKey = new PublicOnlyKey(wrong);
        Reject<CryptographicException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, key: publicOnlyKey)));
        await AssertNoImportEffects(fixture, handle);
        await Assert.That(publicOnlyKey.SignCalls).IsEqualTo(0);
        await Assert.That(publicOnlyKey.PrivateExportCalls).IsEqualTo(0);
        await Assert.That(publicOnlyKey.Disposed).IsFalse();
        await Assert.That(wrong.ExportParameters(false).Q.X!.Length).IsEqualTo(differentCurve ? 48 : 32);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ImportAuthorized_RequiresSigningEcdsaLeafEvenWithMatchingChainDigest(bool rsa)
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        using RSA rsaKey = RSA.Create(2048);
        CertificateRequest request = rsa
            ? new CertificateRequest("CN=Wrong leaf", rsaKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=Non-signing leaf", fixture.DeviceKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            rsa ? X509KeyUsageFlags.DigitalSignature : X509KeyUsageFlags.KeyEncipherment, true));
        using X509Certificate2 certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        byte[] chain = EncodeChain(certificate.RawData);
        byte[] chainDigest = FdoCertificateChainHash.ComputeCertificates(FdoHashAlgorithm.Sha256,
            [certificate.RawData]).Encode().ToArray();
        byte[] header = Fixture.ReplaceHeaderField(fixture.Header, 5, chainDigest);
        Reject<CryptographicException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, header: header, chain: chain)));
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    [Arguments(256, -1)]
    [Arguments(256, 0)]
    [Arguments(256, 31)]
    [Arguments(256, 33)]
    [Arguments(384, 48)]
    [Arguments(384, 63)]
    [Arguments(384, 65)]
    public async Task ImportAuthorized_RejectsInvalidSecretSizeMetadata(int bits, int size)
    {
        using var fixture = new Fixture(bits, bits);
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        handle.DeclaredSize = size;
        Reject<ArgumentException>(() => fixture.Import(handle));
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    [Arguments(256, 384)]
    [Arguments(384, 256)]
    [Arguments(256, 0)]
    public async Task ImportAuthorized_RejectsWrongOrUnsupportedSecretAlgorithmMetadata(int bits, int declaredBits)
    {
        using var fixture = new Fixture(bits, bits);
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        handle.DeclaredAlgorithm = declaredBits switch
        {
            256 => FdoDeviceHmacAlgorithm.HmacSha256,
            384 => FdoDeviceHmacAlgorithm.HmacSha384,
            _ => (FdoDeviceHmacAlgorithm)int.MaxValue,
        };
        Reject<CryptographicException>(() => fixture.Import(handle));
        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    public async Task ImportAuthorized_RequiresNonemptyCorrelationAndNonNullOptionsAndHandles()
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        Reject<ArgumentNullException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(null!));
        Reject<ArgumentException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(
            fixture.Options(handle, recordId: Guid.Empty)));
        foreach (bool nullKey in new[] { false, true })
        {
            Reject<ArgumentNullException>(() => Fdo11InitialDeviceCredential.ImportAuthorized(new()
            {
                ProvisioningRecordId = fixture.RecordId,
                EncodedVoucherHeaderTag = fixture.Header,
                ExpectedDeviceGuid = fixture.GuidBytes,
                EncodedExpectedManufacturerKeyHash = fixture.ManufacturerHash,
                EncodedDeviceCertificateChain = fixture.Chain,
                AttestationKey = nullKey ? null! : fixture.DeviceKey,
                HmacSecret = nullKey ? handle : null!,
            }));
        }

        await AssertNoImportEffects(fixture, handle);
    }

    [Test]
    [Arguments(256)]
    [Arguments(384)]
    public async Task ImportedPersistedCredential_CompletesCertificateBackedTo1AndTo2Reuse(int bits)
    {
        using var fixture = new Fixture(bits, bits, certificateManufacturer: bits == 384);
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        FdoDeviceInitializeCredential imported = fixture.Import(handle);
        await fixture.RunReuseAsync(imported, handle);
        await Assert.That(fixture.LastCompleted && fixture.LastDone2).IsTrue();
        await Assert.That(fixture.LastProofs).IsEqualTo(1);
        await Assert.That(handle.Calls).IsEqualTo(1);
        await Assert.That(imported.EncodedVoucherHeaderTag.Span.SequenceEqual(fixture.Header)).IsTrue();
    }

    [Test]
    [Arguments(256)]
    [Arguments(384)]
    public async Task SameMetadataWrongSecret_ImportsButFailsVoucherHmacBeforeDeviceProof(int bits)
    {
        using var fixture = new Fixture(bits, bits);
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen(wrongSecret: true);
        FdoDeviceInitializeCredential imported = fixture.Import(handle);
        await Assert.That(imported.VoucherHmacAlgorithm).IsEqualTo(fixture.Algorithm);
        await Assert.That(handle.Calls).IsEqualTo(0);
        await fixture.RunReuseAsync(imported, handle, wrongSecret: true);
        await Assert.That(fixture.LastProofs).IsEqualTo(0);
        await Assert.That(fixture.LastCompleted || fixture.LastDone2).IsFalse();
        await Assert.That(handle.Calls).IsEqualTo(1);
    }

    [Test]
    public async Task ImportedCredential_RejectsUnauthenticatedDone2WithoutChangingInstalledState()
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        await fixture.RunReuseAsync(fixture.Import(handle), handle, corruptDone2: true);
        await Assert.That(fixture.LastProofs).IsEqualTo(1);
        await Assert.That(fixture.LastDone2).IsTrue();
        await Assert.That(fixture.LastCompleted).IsFalse();
        await Assert.That(fixture.Installed.EncodedVoucherHeaderTag.Span.SequenceEqual(fixture.Header)).IsTrue();
    }

    [Test]
    public async Task ImportedCredential_WrongVersionTo2ReplyDoesNotRetryOrSendDeviceProof()
    {
        using var fixture = new Fixture();
        await fixture.InitializeAsync();
        using OpaqueHandle handle = fixture.Reopen();
        await fixture.RunReuseAsync(fixture.Import(handle), handle, wrongVersion: true);
        await Assert.That(fixture.LastCompleted || fixture.LastDone2).IsFalse();
        await Assert.That(fixture.LastProofs).IsEqualTo(0);
        await Assert.That(fixture.LastHelloCount).IsEqualTo(1);
        await Assert.That(handle.Calls).IsEqualTo(0);
        await Assert.That(fixture.Installed.ProtocolVersion).IsEqualTo((ushort)101);
    }

    private static async Task AssertNoImportEffects(Fixture fixture, OpaqueHandle handle)
    {
        await Assert.That(handle.Calls).IsEqualTo(0);
        await Assert.That(handle.Disposed).IsFalse();
        await Assert.That(fixture.Effects).IsEqualTo(7);
        await Assert.That(fixture.Installed.Active).IsTrue();
        await Assert.That(fixture.Installed.EncodedVoucherHeaderTag.Span.SequenceEqual(fixture.Header)).IsTrue();
    }

    private static byte[] EncodeBytes(ReadOnlySpan<byte> bytes)
    {
        var writer = new CborWriter();
        writer.WriteByteString(bytes);
        return writer.Encode();
    }

    private static byte[] EncodeChain(params byte[][] certificates)
    {
        var writer = new CborWriter();
        writer.WriteStartArray(certificates.Length);
        foreach (byte[] certificate in certificates)
        {
            writer.WriteByteString(certificate);
        }

        writer.WriteEndArray();
        return writer.Encode();
    }

    private static void Reject<T>(Action action) where T : Exception
    {
        try
        {
            action();
        }
        catch (T)
        {
            return;
        }

        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }

    private sealed class PublicOnlyKey(ECDsa inner) : ECDsa
    {
        internal int SignCalls { get; private set; }
        internal int PrivateExportCalls { get; private set; }
        internal bool Disposed { get; private set; }
        public override int KeySize
        {
            get => inner.KeySize;
            set => throw new InvalidOperationException("Import cannot modify the host key.");
        }

        public override byte[] ExportSubjectPublicKeyInfo()
        {
            ObjectDisposedException.ThrowIf(Disposed, this);
            return inner.ExportSubjectPublicKeyInfo();
        }

        public override ECParameters ExportParameters(bool includePrivateParameters)
        {
            ObjectDisposedException.ThrowIf(Disposed, this);
            if (includePrivateParameters)
            {
                PrivateExportCalls++;
                throw new InvalidOperationException("Import cannot export private key material.");
            }

            return inner.ExportParameters(false);
        }

        public override void ImportParameters(ECParameters parameters) =>
            throw new InvalidOperationException("Import cannot modify the host key.");
        public override byte[] SignHash(byte[] hash)
        {
            SignCalls++;
            throw new InvalidOperationException("Import cannot sign.");
        }

        public override bool VerifyHash(byte[] hash, byte[] signature) =>
            throw new InvalidOperationException("Import must inspect public identity, not verify possession.");
        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }
}
