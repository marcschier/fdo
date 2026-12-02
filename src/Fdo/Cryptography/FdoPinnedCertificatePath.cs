// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
#if NETSTANDARD2_1
using System.Formats.Asn1;
using System.IO;
using System.Net.Http;
#endif
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
#if NETSTANDARD2_1
using System.Threading;
#endif

namespace Fdo.Cryptography;

[UnsupportedOSPlatform("browser")]
internal sealed class FdoPinnedCertificatePath
{
    private readonly byte[] _trustAnchor;
    private readonly X509RevocationMode _revocationMode;

    public FdoPinnedCertificatePath(ReadOnlyMemory<byte> trustAnchor, X509RevocationMode revocationMode)
    {
#if NETSTANDARD2_1
        if (revocationMode is not
            (X509RevocationMode.NoCheck or X509RevocationMode.Offline or X509RevocationMode.Online))
        {
            throw new ArgumentOutOfRangeException(nameof(revocationMode));
        }
#endif
        using X509Certificate2 certificate = FdoDerEncoding.LoadCertificate(trustAnchor);
        _trustAnchor = certificate.RawData;
        _revocationMode = revocationMode;
    }

    public void Validate(
        IReadOnlyList<ReadOnlyMemory<byte>> encodedCertificates, string role, bool requireSigning = false)
    {
        var certificates = new List<X509Certificate2>(encodedCertificates.Count);
        try
        {
            foreach (ReadOnlyMemory<byte> encoded in encodedCertificates)
            {
                certificates.Add(FdoDerEncoding.LoadCertificate(encoded));
            }

            if (requireSigning)
            {
                FdoDerEncoding.RequireSigningKeyUsage(certificates[0]);
            }

#if NETSTANDARD2_1
            var path = new ReadOnlyMemory<byte>[certificates.Count];
            for (int i = 0; i < path.Length; i++)
            {
                path[i] = certificates[i].RawData;
            }

            if (!ValidateStandard(path))
            {
                throw new CryptographicException(
                    $"The {role} certificate path did not validate against the configured trust anchor.");
            }
#else
            using X509Certificate2 anchor = FdoDerEncoding.LoadCertificate(_trustAnchor);
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(anchor);
            chain.ChainPolicy.RevocationMode = _revocationMode;
            chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            for (int i = 1; i < certificates.Count; i++)
            {
                chain.ChainPolicy.ExtraStore.Add(certificates[i]);
            }

            if (!chain.Build(certificates[0]))
            {
                throw new CryptographicException(
                    $"The {role} certificate path did not validate against the configured trust anchor.");
            }

            int pathLength = chain.ChainElements.Count;
            if (pathLength == 0 ||
                (pathLength != certificates.Count && pathLength != certificates.Count + 1) ||
                !chain.ChainElements[pathLength - 1].Certificate.RawData.AsSpan().SequenceEqual(_trustAnchor))
            {
                throw new CryptographicException(
                    $"The {role} certificate path does not match the supplied chain and trust anchor.");
            }

            for (int i = 0; i < certificates.Count; i++)
            {
                if (!chain.ChainElements[i].Certificate.RawData.AsSpan().SequenceEqual(certificates[i].RawData))
                {
                    throw new CryptographicException(
                        $"The {role} certificate path does not match the supplied chain order.");
                }
            }
#endif
        }
        finally
        {
            foreach (X509Certificate2 certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }

#if NETSTANDARD2_1
    private bool ValidateStandard(IReadOnlyList<ReadOnlyMemory<byte>> certificates)
    {
        if (FdoPlatform.IsWindows())
        {
            return FdoWindowsCertificatePath.Verify(certificates, _trustAnchor, _revocationMode) == 0;
        }

        if (!FdoPlatform.IsLinux())
        {
            throw new PlatformNotSupportedException(
                "The private voucher certificate policy requires Windows or Linux.");
        }

        if (FdoLinuxCertificatePath.Verify(certificates, _trustAnchor, revocationLists: null) != 0)
        {
            return false;
        }

        if (_revocationMode == X509RevocationMode.NoCheck ||
            (certificates.Count == 1 && certificates[0].Span.SequenceEqual(_trustAnchor)))
        {
            return true;
        }

        try
        {
            string? directory = FdoLinuxRevocationCacheDirectory.OpenUserDirectory(
                create: _revocationMode == X509RevocationMode.Online);
            if (directory is null)
            {
                return false;
            }

            using var checker = new FdoLinuxRevocationStatus(directory);
            var verdict = checker.CheckValidatedPathAsync(certificates, _trustAnchor, _revocationMode,
                TimeSpan.FromSeconds(15), CancellationToken.None).GetAwaiter().GetResult();
            return verdict == FdoLinuxCertificatePath.RevocationVerdict.Good;
        }
        catch (Exception exception) when (exception is IOException or InvalidDataException or HttpRequestException or
            OperationCanceledException or AsnContentException)
        {
            throw new CryptographicException("Could not establish revocation status for the voucher path.", exception);
        }
    }
#endif
}
