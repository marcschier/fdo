// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Enrollment;
using Fdo.Initialization;
using Fdo.RecoveryProbe;
using Fdo.Serialization;
using Fdo.TestFixtures;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace Fdo.PackageConsumer;

internal static class VoucherRevocationProbe
{
    private enum CrlEvidence
    {
        Current,
        Missing,
        ExpiredRevoking,
        InvalidSignatureRevoking,
    }

    public static async Task RunAsync()
    {
        string? originalCache = Environment.GetEnvironmentVariable("XDG_CACHE_HOME");
        DirectoryInfo? cache = null;
        if (OperatingSystem.IsLinux())
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            cache = Directory.CreateDirectory(Path.Combine(home, $"fdo-packed-revocation-{Guid.NewGuid():N}"),
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            Environment.SetEnvironmentVariable("XDG_CACHE_HOME", cache.FullName);
        }

        try
        {
            await CheckVoucherAsync(revoked: false).ConfigureAwait(false);
            await CheckVoucherAsync(revoked: true).ConfigureAwait(false);
            if (OperatingSystem.IsLinux())
            {
                await CheckVoucherAsync(revoked: false, CrlEvidence.Missing).ConfigureAwait(false);
                await CheckVoucherAsync(revoked: true, CrlEvidence.Missing).ConfigureAwait(false);
                await CheckVoucherAsync(revoked: true, CrlEvidence.ExpiredRevoking).ConfigureAwait(false);
                await CheckVoucherAsync(revoked: false, CrlEvidence.InvalidSignatureRevoking).ConfigureAwait(false);
            }
        }
        finally
        {
            if (cache is not null)
            {
                Environment.SetEnvironmentVariable("XDG_CACHE_HOME", originalCache);
                cache.Delete(recursive: true);
            }
        }
    }

    private static async Task CheckVoucherAsync(bool revoked, CrlEvidence crlEvidence = CrlEvidence.Current)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using RSA issuerKey = RSA.Create(2048);
        using ECDsa deviceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa manufacturerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var ca = new CertificateRequest($"CN=Packed FDO revocation issuer {Guid.NewGuid():N}", issuerKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        ca.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using X509Certificate2 issuer = ca.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));

        string path = $"/{Guid.NewGuid():N}.crl";
        const string ocspPath = "/ocsp";
        int crlRequests = 0;
        int ocspRequests = 0;
        byte[]? crl = null;
        byte[]? ocsp = null;
        bool hasOcsp = crlEvidence != CrlEvidence.Current;
        await using WebApplication app = HttpReplacementProbe.CreateClearHttpServer();
        app.MapGet(path, IResult () =>
        {
            int attempt = Interlocked.Increment(ref crlRequests);
            if (crlEvidence == CrlEvidence.Missing ||
                (crlEvidence == CrlEvidence.ExpiredRevoking && attempt > 1))
            {
                return Results.NotFound();
            }

            return Results.Bytes(Volatile.Read(ref crl)
                ?? throw new InvalidOperationException("The fixture CRL has not been issued."), "application/pkix-crl");
        });
        if (hasOcsp)
        {
            app.MapGet($"{ocspPath}/{{**request}}", (string request) =>
            {
                if (request.Length == 0 || Volatile.Read(ref crlRequests) == 0)
                {
                    throw new InvalidOperationException("The fixture expected an OCSP GET after a CRL attempt.");
                }

                Interlocked.Increment(ref ocspRequests);
                return Results.Bytes(Volatile.Read(ref ocsp)
                    ?? throw new InvalidOperationException("The fixture OCSP response has not been signed."),
                    "application/ocsp-response");
            });
        }

        await app.StartAsync(timeout.Token).ConfigureAwait(false);
        var address = new Uri(app.Urls.Single());

        var issuance = new CertificateRequest("CN=Packed FDO Device", deviceKey, HashAlgorithmName.SHA256);
        issuance.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        issuance.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        issuance.CertificateExtensions.Add(
            CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([new Uri(address, path).AbsoluteUri]));
        if (hasOcsp)
        {
            issuance.CertificateExtensions.Add(OcspFixture.CreateOcspAccess(new Uri(address, ocspPath)));
        }

        byte[] serial = [1, 2, 3];
        using X509Certificate2 leaf = issuance.Create(issuer.SubjectName,
            X509SignatureGenerator.CreateForRSA(issuerKey, RSASignaturePadding.Pkcs1),
            now.AddHours(-2), now.AddHours(2), serial);
        string verdict = revoked ? "revoked" : "good";
        if (hasOcsp)
        {
            string ocspVerdict = crlEvidence == CrlEvidence.Missing ? verdict : "good";
            Volatile.Write(ref ocsp,
                OcspFixture.WriteResponse(leaf, issuer, issuer, now, ocspVerdict, includeSigner: false));
        }

        if (crlEvidence != CrlEvidence.Missing)
        {
            var list = new CertificateRevocationListBuilder();
            if (revoked || crlEvidence == CrlEvidence.InvalidSignatureRevoking)
            {
                list.AddEntry(serial, revocationTime: now.AddMinutes(-20), reason: X509RevocationReason.KeyCompromise);
            }

            DateTimeOffset nextUpdate = crlEvidence == CrlEvidence.ExpiredRevoking
                ? now.AddMinutes(-5) : now.AddHours(1);
            byte[] signedCrl = list.Build(issuer, BigInteger.One, nextUpdate, HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1, thisUpdate: now.AddMinutes(-30));
            if (crlEvidence == CrlEvidence.InvalidSignatureRevoking)
            {
                signedCrl[^1] ^= 1;
            }

            Volatile.Write(ref crl, signedCrl);
        }

        string evidence = crlEvidence switch
        {
            CrlEvidence.Missing => "signed OCSP after an HTTP 404 CRL",
            CrlEvidence.ExpiredRevoking => "expired signed revoking CRL without fetching available good OCSP",
            CrlEvidence.InvalidSignatureRevoking => "signed good OCSP after a CRL with an invalid signature",
            _ => "current signed CRL",
        };
        DirectoryInfo directory = Directory.CreateTempSubdirectory("fdo-packed-trust-");
        try
        {
            var journal = new RecoveryJournal(directory.FullName);
            journal.WriteSecret("di-key", RandomNumberGenerator.GetBytes(32));
            byte[] routes = Convert.FromHexString("8182810E82054A696C6F63616C686F7374");
            var manufacturer = new ManufacturingHost(FdoManufacturerInitializeProposal.CreateFdo11(
                "packed-revocation-fixture", manufacturerKey, [leaf.RawData], routes),
                new RecoveryJournal.SecretHandle(journal, "di-key"));
            _ = await manufacturer.RunAsync(deviceKey, timeout.Token).ConfigureAwait(false);
            ReadOnlyMemory<byte> manufacturerPublicKey = new FdoPublicKeyCodec().Encode(manufacturerKey);

            if (!TryAdmit(X509RevocationMode.NoCheck) || TryAdmit(X509RevocationMode.Offline) ||
                !SawRequests(0, 0))
            {
                throw new InvalidOperationException("The packed Owner did not honor cold offline or NoCheck policy.");
            }

            int expectedOcsp = crlEvidence is CrlEvidence.Missing or CrlEvidence.InvalidSignatureRevoking ? 1 : 0;
            if (TryAdmit(X509RevocationMode.Online) == revoked || !SawRequests(1, expectedOcsp))
            {
                throw new InvalidOperationException($"The packed Owner did not check {evidence} online.");
            }

            if (TryAdmit(X509RevocationMode.Offline) == revoked || !TryAdmit(X509RevocationMode.NoCheck) ||
                !SawRequests(1, expectedOcsp))
            {
                throw new InvalidOperationException("The packed Owner did not preserve the cached revocation verdict.");
            }

            if (crlEvidence == CrlEvidence.ExpiredRevoking &&
                (TryAdmit(X509RevocationMode.Online) || !SawRequests(2, 0)))
            {
                throw new InvalidOperationException(
                    "The packed Owner did not retain the verified revocation when the CRL refresh returned 404.");
            }

            bool SawRequests(int expectedCrl, int expectedOcsp) =>
                Volatile.Read(ref crlRequests) == expectedCrl && Volatile.Read(ref ocspRequests) == expectedOcsp;

            bool TryAdmit(X509RevocationMode mode)
            {
                try
                {
                    using Fdo11OwnerReuseSession owner = Fdo11OwnerReuseSession.CreateForInitialOwner(
                        manufacturer.Voucher, manufacturerKey, manufacturerPublicKey, issuer.RawData,
                        mode, bypassDirectiveIndex: 0);
                    return true;
                }
                catch (CryptographicException exception) when (exception.Message.Contains(
                    "certificate path did not validate against the configured trust anchor", StringComparison.Ordinal))
                {
                    return false;
                }
            }
        }
        finally
        {
            directory.Delete(recursive: true);
        }

        await app.StopAsync(timeout.Token).ConfigureAwait(false);
        Console.WriteLine($"Packed Standard Owner verified {verdict} status using {evidence}; " +
            "warm Offline preserved the admission decision without network access.");
    }
}
