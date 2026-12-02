// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using Fdo.Cryptography;
using Fdo.Serialization;

namespace Fdo.Ownership;

/// <summary>Validates an FDO 1.1 voucher's current Owner certificate path against a private trust anchor.</summary>
/// <remarks>
/// This policy supplements voucher signature and Owner key checks. It applies only when the current
/// Owner key is encoded as X5CHAIN. It does not require certificate encoding or validate past Owners,
/// Device attestation certificates, or the TLS peer. It does not download issuer certificates.
/// </remarks>
[UnsupportedOSPlatform("browser")]
public sealed class Fdo11OwnerCertificateTrust
{
    private readonly FdoPinnedCertificatePath _path;

    /// <summary>Creates a policy with an independently configured trust anchor and revocation policy.</summary>
    /// <param name="trustAnchor">The DER certificate of the trusted root.</param>
    /// <param name="revocationMode">Offline checks, or explicit NoCheck.</param>
    /// <exception cref="ArgumentOutOfRangeException">Online revocation is not supported by this policy.</exception>
    public Fdo11OwnerCertificateTrust(ReadOnlyMemory<byte> trustAnchor, X509RevocationMode revocationMode)
    {
        if (revocationMode is not (X509RevocationMode.Offline or X509RevocationMode.NoCheck))
        {
            throw new ArgumentOutOfRangeException(nameof(revocationMode));
        }

        _path = new FdoPinnedCertificatePath(trustAnchor, revocationMode);
    }

    internal void Validate(FdoPublicKeyCodec.DecodedKey owner)
    {
        if (owner.CertificateChain is { } chain)
        {
            _path.Validate(chain, "Owner", requireSigning: true);
        }
    }
}
