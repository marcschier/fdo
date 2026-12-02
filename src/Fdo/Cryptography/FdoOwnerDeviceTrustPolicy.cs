// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Fdo.Serialization;

namespace Fdo.Cryptography;

/// <summary>
/// Establishes manufacturer and Device certificate trust for the supplied
/// voucher and Device proof. A host must also authorize the Device for the
/// requested enrollment.
/// </summary>
internal interface IFdoOwnerDeviceTrustPolicy
{
    void Validate(FdoOwnerDeviceTrustEvidence evidence);
}

internal sealed record FdoOwnerDeviceTrustEvidence(
    ReadOnlyMemory<byte> Guid,
    ReadOnlyMemory<byte> ManufacturerKey,
    IReadOnlyList<ReadOnlyMemory<byte>> DeviceCertificates);

/// <summary>
/// Pins a manufacturer public key and one certificate trust anchor. The host
/// selects revocation behavior explicitly; NoCheck does not check revocation.
/// This policy does not authorize a Device for enrollment.
/// </summary>
[UnsupportedOSPlatform("browser")]
internal sealed class FdoPinnedDeviceTrustPolicy : IFdoOwnerDeviceTrustPolicy
{
    private readonly FdoPublicKeyCodec _keys;
    private readonly ReadOnlyMemory<byte> _manufacturerKey;
    private readonly FdoPinnedCertificatePath _path;

    public FdoPinnedDeviceTrustPolicy(
        ReadOnlyMemory<byte> manufacturerKey,
        ReadOnlyMemory<byte> trustAnchor,
        X509RevocationMode revocationMode,
        bool allowFdo11CoseKey = false)
    {
        if (revocationMode is not (X509RevocationMode.NoCheck or X509RevocationMode.Offline or X509RevocationMode.Online))
        {
            throw new ArgumentOutOfRangeException(nameof(revocationMode));
        }

        _keys = new FdoPublicKeyCodec(allowFdo11CoseKey);
        using FdoPublicKeyCodec.DecodedKey decoded = _keys.Decode(manufacturerKey);
        _manufacturerKey = decoded.Encoded.ToArray();
        _path = new FdoPinnedCertificatePath(trustAnchor, revocationMode);
    }

    public void Validate(FdoOwnerDeviceTrustEvidence evidence)
    {
        FdoGuard.ThrowIfNull(evidence);
        FdoGuard.ThrowIfNull(evidence.DeviceCertificates);
        if (evidence.DeviceCertificates.Count == 0)
        {
            throw new CryptographicException("A Device certificate chain is required.");
        }

        using FdoPublicKeyCodec.DecodedKey trusted = _keys.Decode(_manufacturerKey);
        using FdoPublicKeyCodec.DecodedKey received = _keys.Decode(evidence.ManufacturerKey);
        if (!trusted.HasSamePublicKey(received))
        {
            throw new CryptographicException("The voucher manufacturer key is not trusted.");
        }

        _path.Validate(evidence.DeviceCertificates, "Device");
    }
}
