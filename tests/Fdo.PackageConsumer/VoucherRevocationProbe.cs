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
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace Fdo.PackageConsumer;

internal static class VoucherRevocationProbe
{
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

    private static async Task CheckVoucherAsync(bool revoked)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using RSA issuerKey = RSA.Create(2048);
        using ECDsa deviceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa manufacturerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var ca = new CertificateRequest($"CN=Packed FDO CRL issuer {Guid.NewGuid():N}", issuerKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        ca.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using X509Certificate2 issuer = ca.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));

        string path = $"/{Guid.NewGuid():N}.crl";
        int requests = 0;
        byte[]? crl = null;
        await using WebApplication app = HttpReplacementProbe.CreateClearHttpServer();
        app.MapGet(path, () =>
        {
            Interlocked.Increment(ref requests);
            return Results.Bytes(Volatile.Read(ref crl)
                ?? throw new InvalidOperationException("The fixture CRL has not been issued."), "application/pkix-crl");
        });
        await app.StartAsync(timeout.Token).ConfigureAwait(false);
        var endpoint = new Uri(new Uri(app.Urls.Single()), path);

        var issuance = new CertificateRequest("CN=Packed FDO Device", deviceKey, HashAlgorithmName.SHA256);
        issuance.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        issuance.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        issuance.CertificateExtensions.Add(
            CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([endpoint.AbsoluteUri]));
        byte[] serial = [1, 2, 3];
        using X509Certificate2 leaf = issuance.Create(issuer.SubjectName,
            X509SignatureGenerator.CreateForRSA(issuerKey, RSASignaturePadding.Pkcs1),
            now.AddHours(-2), now.AddHours(2), serial);
        var list = new CertificateRevocationListBuilder();
        if (revoked)
        {
            list.AddEntry(serial, revocationTime: now.AddMinutes(-20), reason: X509RevocationReason.KeyCompromise);
        }

        Volatile.Write(ref crl, list.Build(issuer, BigInteger.One, now.AddHours(1), HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1, thisUpdate: now.AddMinutes(-30)));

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
                Volatile.Read(ref requests) != 0)
            {
                throw new InvalidOperationException("The packed Owner did not honor cold offline or NoCheck policy.");
            }

            if (TryAdmit(X509RevocationMode.Online) == revoked || Volatile.Read(ref requests) != 1)
            {
                throw new InvalidOperationException("The packed Owner did not check the signed CRL online.");
            }

            if (TryAdmit(X509RevocationMode.Offline) == revoked || !TryAdmit(X509RevocationMode.NoCheck) ||
                Volatile.Read(ref requests) != 1)
            {
                throw new InvalidOperationException("The packed Owner did not preserve the cached revocation verdict.");
            }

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
        string verdict = revoked ? "revoked" : "good";
        Console.WriteLine($"Packed Standard Owner verified {verdict} CRL status online and reused it offline.");
    }
}
