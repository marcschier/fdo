// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Cryptography;
using Fdo.Enrollment;
using Fdo.Initialization;
using Fdo.Serialization;

namespace Fdo.Tests.Enrollment;

[UnsupportedOSPlatform("browser")]
public sealed class Fdo11ReplacementRecoveryTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RehydratesMatchingReceiptsWithReopenedSecret(bool sha384)
    {
        var records = new Records(sha384);
        var reopened = new FixtureSecret(sha384);

        FdoDeviceInitializeCredential? recovered = await Fdo11ReplacementRecovery.RehydrateAuthorizedAsync(
            records.RunId, records.HeaderTag.ToArray(), records.HeaderTag.ToArray(), records.HeaderTag.ToArray(),
            records.OwnerVoucher.ToArray(), reopened);

        await Assert.That(recovered is not null).IsTrue();
        FdoDeviceInitializeCredential result = recovered!;
        await Assert.That(result.RunId).IsEqualTo(records.RunId);
        await Assert.That(result.ProtocolVersion).IsEqualTo((ushort)101);
        await Assert.That(result.DeviceInfo).IsEqualTo("replacement-device");
        await Assert.That(result.EncodedVoucherHeaderTag.Span.SequenceEqual(records.HeaderTag.Span)).IsTrue();
        await Assert.That(result.DeviceGuid.Span.SequenceEqual(records.DeviceGuid)).IsTrue();
        await Assert.That(result.EncodedRendezvousInfo.Span.SequenceEqual(records.Rendezvous)).IsTrue();
        FdoHashAlgorithm digest = sha384 ? FdoHashAlgorithm.Sha384 : FdoHashAlgorithm.Sha256;
        ReadOnlyMemory<byte> keyHash = FdoHashValue.ComputeDigest(digest, records.OwnerKey).Encode();
        await Assert.That(result.EncodedManufacturerKeyHash.Span.SequenceEqual(keyHash.Span)).IsTrue();
        await Assert.That(result.VoucherHmacAlgorithm).IsEqualTo(reopened.Algorithm);
        await Assert.That(ReferenceEquals(result.VoucherHmacSecret, reopened)).IsTrue();
    }

    [Test]
    [Arguments("stage", false)]
    [Arguments("stage", true)]
    [Arguments("activation", false)]
    [Arguments("activation", true)]
    [Arguments("done2", false)]
    [Arguments("done2", true)]
    [Arguments("commit", false)]
    [Arguments("commit", true)]
    public async Task RejectsMissingOrMismatchedRecordBeforeUsingSecret(string record, bool mismatch)
    {
        var records = new Records();
        var other = new Records(deviceId: 2);
        var secret = new FixtureSecret(sha384: false);
        ReadOnlyMemory<byte> header = mismatch ? other.HeaderTag : default;
        ReadOnlyMemory<byte> ownerVoucher = mismatch ? other.OwnerVoucher : default;

        FdoDeviceInitializeCredential? result = await Fdo11ReplacementRecovery.RehydrateAuthorizedAsync(
            records.RunId, record == "stage" ? header : records.HeaderTag,
            record == "activation" ? header : records.HeaderTag, record == "done2" ? header : records.HeaderTag,
            record == "commit" ? ownerVoucher : records.OwnerVoucher, secret);

        await Assert.That(result is null).IsTrue();
        await Assert.That(secret.ComputeCount).IsEqualTo(0);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RejectsHandleThatDoesNotMatchOwnerHmac(bool differentAlgorithm)
    {
        var records = new Records();
        var wrongSecret = new FixtureSecret(differentAlgorithm, seed: 2);

        FdoDeviceInitializeCredential? result = await records.RehydrateAsync(wrongSecret);

        await Assert.That(result is null).IsTrue();
        await Assert.That(wrongSecret.ComputeCount).IsEqualTo(differentAlgorithm ? 0 : 1);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RejectsVersion200OrExtendedVoucher(bool extended)
    {
        var records = new Records();
        var secret = new FixtureSecret(sha384: false);
        byte[] otherVersion = records.OwnerVoucher.ToArray();
        otherVersion[2] = 200;
        ReadOnlyMemory<byte> rejected = extended
            ? Fdo11VoucherCodec.Encode(records.HeaderTag, records.Hmac, records.Chain,
                [Convert.FromHexString("D28440A041804101")])
            : otherVersion;

        await Assert.That(await ThrowsAsync<CborContentException>(() =>
            Fdo11ReplacementRecovery.RehydrateAuthorizedAsync(
                records.RunId, records.HeaderTag, records.HeaderTag, records.HeaderTag, rejected, secret))).IsTrue();
        await Assert.That(secret.ComputeCount).IsEqualTo(0);
    }

    [Test]
    public async Task RejectsOwnerCertificateChainChangedAfterCommit()
    {
        var records = new Records();
        var secret = new FixtureSecret(sha384: false);
        ReadOnlyMemory<byte> changedVoucher = Fdo11VoucherCodec.EncodeNew(
            records.HeaderTag, records.Hmac, Convert.FromHexString("814102"));

        await Assert.That(await ThrowsAsync<CryptographicException>(() =>
            Fdo11ReplacementRecovery.RehydrateAuthorizedAsync(
                records.RunId, records.HeaderTag, records.HeaderTag, records.HeaderTag, changedVoucher, secret)))
            .IsTrue();
        await Assert.That(secret.ComputeCount).IsEqualTo(0);
    }

    [Test]
    public async Task CancellationDuringHandleUseDoesNotReleaseCredential()
    {
        var records = new Records();
        using var cancellation = new CancellationTokenSource();
        var secret = new FixtureSecret(sha384: false, duringCompute: cancellation.Cancel);

        await Assert.That(await ThrowsAsync<OperationCanceledException>(() =>
            records.RehydrateAsync(secret, cancellation.Token))).IsTrue();
        await Assert.That(secret.ComputeCount).IsEqualTo(1);
    }

    private static async Task<bool> ThrowsAsync<TException>(Func<ValueTask<FdoDeviceInitializeCredential?>> action)
        where TException : Exception
    {
        try
        {
            _ = await action();
            return false;
        }
        catch (TException)
        {
            return true;
        }
    }

    private sealed class Records
    {
        internal Records(bool sha384 = false, byte deviceId = 1)
        {
            DeviceGuid[0] = deviceId;
            using ECDsa key = ECDsa.Create(sha384 ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP256);
            OwnerKey = new FdoPublicKeyCodec().Encode(key).ToArray();
            var request = new CertificateRequest("CN=FDO Recovery Test", key,
                sha384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            using X509Certificate2 certificate = request.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(1));
            byte[] der = certificate.RawData;
            var writer = new CborWriter(CborConformanceMode.Canonical);
            writer.WriteStartArray(1);
            writer.WriteByteString(der);
            writer.WriteEndArray();
            Chain = writer.Encode();
            writer.Reset();
            FdoHashValue chainHash = FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, der);
            writer.WriteStartArray(6);
            writer.WriteUInt32(101);
            writer.WriteByteString(DeviceGuid);
            writer.WriteEncodedValue(Rendezvous);
            writer.WriteTextString("replacement-device");
            writer.WriteEncodedValue(OwnerKey);
            writer.WriteEncodedValue(chainHash.Encode().Span);
            writer.WriteEndArray();
            byte[] contents = writer.Encode();
            writer.Reset();
            writer.WriteByteString(contents);
            HeaderTag = writer.Encode();
            Hmac = new FixtureSecret(sha384).ComputeMac(contents);
            OwnerVoucher = Fdo11VoucherCodec.EncodeNew(HeaderTag, Hmac, Chain);
        }

        internal Guid RunId { get; } = Guid.NewGuid();
        internal byte[] DeviceGuid { get; } = new byte[16];
        internal byte[] Rendezvous { get; } = Convert.FromHexString("818182054F6E72767365727665722E6C6F63616C");
        internal byte[] OwnerKey { get; }
        internal ReadOnlyMemory<byte> Chain { get; }
        internal ReadOnlyMemory<byte> HeaderTag { get; }
        internal FdoHashValue Hmac { get; }
        internal ReadOnlyMemory<byte> OwnerVoucher { get; }

        internal ValueTask<FdoDeviceInitializeCredential?> RehydrateAsync(
            FixtureSecret secret, CancellationToken cancellationToken = default) =>
            Fdo11ReplacementRecovery.RehydrateAuthorizedAsync(
                RunId, HeaderTag, HeaderTag, HeaderTag, OwnerVoucher, secret, cancellationToken);
    }

    private sealed class FixtureSecret(bool sha384, byte seed = 1, Action? duringCompute = null)
        : IFdoDeviceInitializeHmacSecret
    {
        public FdoDeviceHmacAlgorithm Algorithm =>
            sha384 ? FdoDeviceHmacAlgorithm.HmacSha384 : FdoDeviceHmacAlgorithm.HmacSha256;

        public int KeySizeInBytes => sha384 ? 64 : 32;
        internal int ComputeCount { get; private set; }

        internal FdoHashValue ComputeMac(ReadOnlySpan<byte> contents)
        {
            Span<byte> key = stackalloc byte[KeySizeInBytes];
            key.Fill(seed);
            return FdoHashValue.ComputeHmac(
                sha384 ? FdoHashAlgorithm.HmacSha384 : FdoHashAlgorithm.HmacSha256, key, contents);
        }

        public ValueTask<ReadOnlyMemory<byte>> ComputeAsync(
            ReadOnlyMemory<byte> encodedHeaderContents, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ComputeCount++;
            duringCompute?.Invoke();
            return ValueTask.FromResult<ReadOnlyMemory<byte>>(ComputeMac(encodedHeaderContents.Span).Value);
        }
    }
}
