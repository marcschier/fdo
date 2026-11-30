// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Cryptography;
using Fdo.Initialization;
using Fdo.Serialization;
using Fdo.Transport;

namespace Fdo.Enrollment;

/// <summary>Reconstructs a completed FDO 1.1 replacement from trusted host records.</summary>
[UnsupportedOSPlatform("browser")]
public static class Fdo11ReplacementRecovery
{
    /// <summary>Rehydrates the completed credential for a host-authorized later transfer.</summary>
    /// <remarks>
    /// Call only after authorizing resale and reconciling and fencing the affected stores. The host must
    /// verify the integrity and provenance of each record, correlate the Device records to the same local
    /// run and secret reference, and confirm the replacement is still installed. Owner run IDs are independent.
    /// Persist the Done2 record only when <see cref="Fdo11DeviceReplacementSession.TryGetCompletedCredential"/>
    /// returns true on the live Device session. An Owner commit or handoff cannot supply that record. If the
    /// Device stopped before persisting it, this method cannot recover completion. It neither activates a
    /// credential nor changes the host's onboarding state. Keep the records trusted and fenced through use.
    /// </remarks>
    /// <param name="deviceRunId">The local Device run ID from the independently persisted Done2 record.</param>
    /// <param name="stagedHeaderTag">The exact voucher header tag from the authorized Device staging record.</param>
    /// <param name="activeHeaderTag">The exact voucher header tag confirmed in the current active Device store.</param>
    /// <param name="done2HeaderTag">The exact header tag from the Device's authenticated Done2 record.</param>
    /// <param name="ownerCommittedVoucher">The exact zero-entry voucher from the matched durable Owner commit.</param>
    /// <param name="activeSecret">The reopened opaque HMAC handle for the confirmed active replacement.</param>
    /// <param name="cancellationToken">A token that cancels the reconstruction.</param>
    /// <returns>The reconstructed credential, or null when evidence is missing or does not match.</returns>
    /// <exception cref="CborContentException">The voucher or its Owner key encoding is invalid.</exception>
    /// <exception cref="CryptographicException">The certificate chain does not match the voucher header.</exception>
    /// <exception cref="ArgumentException">The reopened handle does not report a valid key size.</exception>
    public static async ValueTask<FdoDeviceInitializeCredential?> RehydrateAuthorizedAsync(
        Guid deviceRunId,
        ReadOnlyMemory<byte> stagedHeaderTag,
        ReadOnlyMemory<byte> activeHeaderTag,
        ReadOnlyMemory<byte> done2HeaderTag,
        ReadOnlyMemory<byte> ownerCommittedVoucher,
        IFdoDeviceInitializeHmacSecret? activeSecret,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (deviceRunId == Guid.Empty || stagedHeaderTag.IsEmpty || activeHeaderTag.IsEmpty ||
            done2HeaderTag.IsEmpty || ownerCommittedVoucher.IsEmpty || activeSecret is null)
        {
            return null;
        }

        Fdo11VoucherCodec.Voucher voucher = Fdo11VoucherCodec.Decode(ownerCommittedVoucher, 0, 0);
        Fdo11VoucherHeader header = voucher.Header;
        if (!header.EncodedTag.Span.SequenceEqual(stagedHeaderTag.Span) ||
            !header.EncodedTag.Span.SequenceEqual(activeHeaderTag.Span) ||
            !header.EncodedTag.Span.SequenceEqual(done2HeaderTag.Span) ||
            header.CertificateChainHash is null)
        {
            return null;
        }

        FdoHashValue expectedHmac = FdoHashValue.Decode(voucher.EncodedHeaderHmac);
        FdoDeviceHmacAlgorithm algorithm = expectedHmac.Algorithm == FdoHashAlgorithm.HmacSha256
            ? FdoDeviceHmacAlgorithm.HmacSha256 : FdoDeviceHmacAlgorithm.HmacSha384;
        if (activeSecret.Algorithm != algorithm)
        {
            return null;
        }

        FdoInitializationFields.ValidateHmacSecretHandle(activeSecret, algorithm);
        Fdo11VoucherCodec.VerifyCertificateChainHash(voucher);
        using FdoPublicKeyCodec.DecodedKey owner = new FdoPublicKeyCodec(allowFdo11CoseKey: true)
            .Decode(header.ManufacturerKey);
        ReadOnlyMemory<byte> actualHmac = await activeSecret.ComputeAsync(header.Contents, cancellationToken)
            .ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (!CryptographicOperations.FixedTimeEquals(actualHmac.Span, expectedHmac.Value))
        {
            return null;
        }

        FdoHashValue ownerKeyHash = FdoHashValue.ComputeDigest(
            FdoInitializationFields.DigestAlgorithm(algorithm), owner.Encoded.Span);
        return new FdoDeviceInitializeCredential(
            deviceRunId, FdoProtocolVersion.V11.Value, header.DeviceInfo, header.DeviceGuid, header.RendezvousInfo,
            header.EncodedTag, ownerKeyHash, algorithm, activeSecret);
    }
}
