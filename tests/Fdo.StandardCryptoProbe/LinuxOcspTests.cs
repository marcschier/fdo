// Copyright (c) marcschier. Licensed under the MIT License.

extern alias PortablePrimitives;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Formats.Asn1;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using LinuxChain = PortablePrimitives::Fdo.Cryptography.FdoLinuxCertificatePath;
using RevocationStatus = PortablePrimitives::Fdo.Cryptography.FdoLinuxRevocationStatus;
using RevocationLocations = PortablePrimitives::Fdo.Cryptography.FdoLinuxRevocationLocations;
using RevocationCache = PortablePrimitives::Fdo.Cryptography.FdoLinuxRevocationCache;

namespace Fdo.StandardCryptoProbe;

[UnsupportedOSPlatform("browser")]
public sealed class LinuxOcspTests
{
    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public async Task OcspGetCarriesTheExactIssuerHashesAndCertificateSerial()
    {
        using RSA issuerKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 issuer = Authority("OCSP issuer", issuerKey, 0)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var issuance = new CertificateRequest("CN=OCSP Device", leafKey, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        byte[] serial = [0x00, 0x85, 0x17];
        using X509Certificate2 leaf = issuance.Create(issuer, now.AddHours(-1), now.AddHours(1), serial);

        var responder = new Uri("http://ocsp.invalid/service/?channel=fixture");
        byte[] encoded = LinuxChain.EncodeOcspRequest(leaf.RawData, issuer.RawData);
        Uri get = RevocationLocations.CreateOcspGetUri(responder, encoded);
        await Assert.That(get.GetLeftPart(UriPartial.Authority)).IsEqualTo(responder.GetLeftPart(UriPartial.Authority));
        await Assert.That(get.Query).IsEqualTo(responder.Query);
        string expectedPath = "/service/" + Uri.EscapeDataString(Convert.ToBase64String(encoded));
        await Assert.That(get.AbsolutePath).IsEqualTo(expectedPath);
        byte[] requestBytes = Convert.FromBase64String(Uri.UnescapeDataString(get.Segments[^1]));
        var der = new AsnReader(requestBytes, AsnEncodingRules.DER);
        AsnReader request = der.ReadSequence();
        AsnReader tbs = request.ReadSequence();
        AsnReader requests = tbs.ReadSequence();
        AsnReader onlyRequest = requests.ReadSequence();
        AsnReader identifier = onlyRequest.ReadSequence();
        AsnReader algorithm = identifier.ReadSequence();
        await Assert.That(algorithm.ReadObjectIdentifier()).IsEqualTo("1.3.14.3.2.26");
        if (algorithm.HasData)
        {
            algorithm.ReadNull();
        }

        algorithm.ThrowIfNotEmpty();
        await Assert.That(identifier.ReadOctetString().AsSpan()
            .SequenceEqual(SHA1.HashData(issuer.SubjectName.RawData))).IsTrue();
        await Assert.That(identifier.ReadOctetString().AsSpan()
            .SequenceEqual(SHA1.HashData(issuer.GetPublicKey()))).IsTrue();
        await Assert.That(identifier.ReadIntegerBytes().Span.SequenceEqual(serial)).IsTrue();
        identifier.ThrowIfNotEmpty();
        onlyRequest.ThrowIfNotEmpty();
        requests.ThrowIfNotEmpty();
        tbs.ThrowIfNotEmpty();
        request.ThrowIfNotEmpty();
        der.ThrowIfNotEmpty();
    }

    [Test]
    public async Task RevocationLocationsDistinguishCrlAndOcspFromIssuerDownloads()
    {
        using RSA key = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var request = new CertificateRequest("CN=Revocation locations", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        const string crl = "http://crl.invalid/primary.crl";
        const string ocsp = "http://ocsp.invalid/primary";
        request.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(
            ["https://crl.invalid/not-selected", "http://user@crl.invalid/p", crl, "http://crl.invalid/second.crl"]));
        var aia = new AsnWriter(AsnEncodingRules.DER);
        using (aia.PushSequence())
        {
            WriteAccess("1.3.6.1.5.5.7.48.2", "http://issuer.invalid/download.der");
            WriteAccess("1.3.6.1.5.5.7.48.1", "http://ocsp.invalid/ignore#fragment");
            WriteAccess("1.3.6.1.5.5.7.48.1", ocsp);
            WriteAccess("1.3.6.1.5.5.7.48.1", "http://ocsp.invalid/second");
        }

        request.CertificateExtensions.Add(new X509Extension("1.3.6.1.5.5.7.1.1", aia.Encode(), false));
        using X509Certificate2 certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using X509Certificate2 withoutLocations = Authority("No locations", key, 0)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        await Assert.That(RevocationLocations.FindCrl(certificate)?.AbsoluteUri).IsEqualTo(crl);
        await Assert.That(RevocationLocations.FindOcsp(certificate)?.AbsoluteUri).IsEqualTo(ocsp);
        await Assert.That(RevocationLocations.FindCrl(withoutLocations)).IsNull();
        await Assert.That(RevocationLocations.FindOcsp(withoutLocations)).IsNull();

        void WriteAccess(string method, string uri)
        {
            using (aia.PushSequence())
            {
                aia.WriteObjectIdentifier(method);
                aia.WriteCharacterString(UniversalTagNumber.IA5String, uri, Context(6));
            }
        }
    }

    [Test]
    [Arguments("good", 4, true)]
    [Arguments("revoked", 3, true)]
    [Arguments("unknown", 1, false)]
    [Arguments("expired", 2, false)]
    [Arguments("future", 2, false)]
    [Arguments("no-next-update", 4, false)]
    [Arguments("old-good", 4, false)]
    [Arguments("delegated-signer", 4, true)]
    [Arguments("responder-without-eku", 0, false)]
    [Arguments("responder-with-wrong-issuer", 0, false)]
    [Arguments("wrong-serial", 0, false)]
    [Arguments("wrong-signer", 0, false)]
    [Arguments("duplicate-id", 0, false)]
    [Arguments("damaged-signature", 0, false)]
    [Arguments("trailing-data", 0, false)]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public async Task SuppliedOcspMustMatchValidatedCertificateAndAuthorizedSigner(
        string scenario, int expectedVerdict, bool expectedCacheable)
    {
        using RSA rootKey = RSA.Create(2048);
        using RSA issuerKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        using RSA responderKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 root = Authority("OCSP root", rootKey, 1)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using X509Certificate2 issuerOnly = Authority("OCSP issuer", issuerKey, 0)
            .Create(root, now.AddHours(-12), now.AddHours(12), [1]);
        using X509Certificate2 issuer = issuerOnly.CopyWithPrivateKey(issuerKey);
        var issuance = new CertificateRequest("CN=OCSP Device", leafKey, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        using X509Certificate2 leaf = issuance.Create(issuer, now.AddHours(-1), now.AddHours(1), [2]);

        bool delegated = scenario is "delegated-signer" or "responder-without-eku" or "responder-with-wrong-issuer";
        using X509Certificate2? responder = delegated
            ? CreateResponder(responderKey, scenario == "responder-with-wrong-issuer" ? root : issuer,
                now, scenario != "responder-without-eku")
            : null;
        X509Certificate2 signer = responder ?? (scenario == "wrong-signer" ? root : issuer);
        byte[] response = WriteResponse(leaf, issuer, signer, now, scenario, delegated);
        if (scenario == "trailing-data")
        {
            response = [.. response, 0];
        }

        var result = LinuxChain.VerifyOcsp([leaf.RawData, issuer.RawData], root.RawData, 0, response);
        await Assert.That((int)result.Verdict).IsEqualTo(expectedVerdict);
        await Assert.That(result.Cacheable).IsEqualTo(expectedCacheable);
    }

    [Test]
    [Arguments("good", 4, 4)]
    [Arguments("revoked", 3, 3)]
    [Arguments("unknown", 1, 0)]
    [Arguments("expired", 2, 0)]
    [Arguments("damaged-signature", 0, 0)]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public async Task OnlineFetchesSignedOcspAndOfflineReusesOnlyEligibleEvidence(
        string scenario, int onlineVerdict, int offlineVerdict)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        TimeSpan budget = TimeSpan.FromSeconds(8);
        using RSA issuerKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 issuer = Authority("OCSP cache issuer", issuerKey, 0)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using X509Certificate2 wrongAnchor = Authority("Unrelated anchor", issuerKey, 0)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var issuance = new CertificateRequest("CN=OCSP cache Device", leafKey, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var responder = new Uri($"http://{listener.LocalEndpoint}/status");
        issuance.CertificateExtensions.Add(CreateOcspAccess(responder));
        using X509Certificate2 leaf = issuance.Create(issuer, now.AddHours(-1), now.AddHours(1), [2]);
        using X509Certificate2 otherLeaf = issuance.Create(issuer, now.AddHours(-1), now.AddHours(1), [3]);
        IReadOnlyList<ReadOnlyMemory<byte>> path = [leaf.RawData];
        using var status = new RevocationStatus();
        byte[] anchor = issuer.RawData;

        Task<LinuxChain.RevocationVerdict> CheckAsync(X509RevocationMode mode) =>
            status.CheckOcspAsync(path, anchor, 0, mode, budget, deadline.Token);

        await Assert.That((int)await CheckAsync(X509RevocationMode.Offline)).IsEqualTo(0);
        var invalidPath = await status.CheckOcspAsync(path, wrongAnchor.RawData, 0, X509RevocationMode.Online,
            budget, deadline.Token);
        await Assert.That((int)invalidPath).IsEqualTo(0);
        await Assert.That(listener.Pending()).IsFalse();

        Task<LinuxChain.RevocationVerdict> online = CheckAsync(X509RevocationMode.Online);
        byte[] expected = LinuxChain.EncodeOcspRequest(leaf.RawData, anchor);
        Uri get = RevocationLocations.CreateOcspGetUri(responder, expected);
        byte[] response = WriteResponse(leaf, issuer, issuer, now, scenario, includeSigner: false);
        await ServeEvidenceAsync(listener, get, "application/ocsp-response", response, deadline.Token);

        await Assert.That((int)await online).IsEqualTo(onlineVerdict);
        await Assert.That((int)await CheckAsync(X509RevocationMode.Offline)).IsEqualTo(offlineVerdict);
        var otherStatus = await status.CheckOcspAsync([otherLeaf.RawData], anchor, 0, X509RevocationMode.Offline,
            budget, deadline.Token);
        await Assert.That((int)otherStatus).IsEqualTo(0);
        if (offlineVerdict != 0)
        {
            await Assert.That((int)await CheckAsync(X509RevocationMode.Online)).IsEqualTo(onlineVerdict);
        }

        await Assert.That(listener.Pending()).IsFalse();
    }

    [Test]
    [Arguments("no-crl", "good", 4, 4)]
    [Arguments("http-error", "good", 4, 4)]
    [Arguments("damaged-crl", "good", 4, 4)]
    [Arguments("expired-unlisted", "revoked", 3, 3)]
    [Arguments("no-crl", "unknown", 1, 0)]
    [Arguments("current-good", "", 4, 4)]
    [Arguments("current-revoked", "", 3, 3)]
    [Arguments("expired-revoked", "", 3, 3)]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public async Task VoucherPathUsesOcspOnlyWhenCrlLeavesStatusUnknown(
        string crlState, string ocspState, int onlineVerdict, int offlineVerdict)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        TimeSpan budget = TimeSpan.FromSeconds(8);
        using RSA issuerKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 issuer = Authority("Path revocation issuer", issuerKey, 0)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var issuance = new CertificateRequest("CN=Path revocation device", leafKey, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var crlUri = new Uri($"http://{listener.LocalEndpoint}/issuer.crl");
        var ocspUri = new Uri($"http://{listener.LocalEndpoint}/status");
        if (crlState != "no-crl")
        {
            issuance.CertificateExtensions.Add(
                CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([crlUri.AbsoluteUri]));
        }

        issuance.CertificateExtensions.Add(CreateOcspAccess(ocspUri));
        using X509Certificate2 leaf = issuance.Create(issuer, now.AddHours(-1), now.AddHours(1), [2]);
        byte[] anchor = issuer.RawData;
        IReadOnlyList<ReadOnlyMemory<byte>> path = [leaf.RawData, anchor];
        using var status = new RevocationStatus();
        Task<LinuxChain.RevocationVerdict> CheckAsync(X509RevocationMode mode) =>
            status.CheckPathAsync(path, anchor, mode, budget, deadline.Token);

        await Assert.That((int)await CheckAsync(X509RevocationMode.Offline)).IsEqualTo(0);
        await Assert.That((int)await CheckAsync(X509RevocationMode.NoCheck)).IsEqualTo(4);
        await Assert.That(listener.Pending()).IsFalse();

        Uri get = RevocationLocations.CreateOcspGetUri(ocspUri, LinuxChain.EncodeOcspRequest(leaf.RawData, anchor));
        bool revokedCrl = crlState.EndsWith("-revoked", StringComparison.Ordinal);
        if (revokedCrl)
        {
            Task<LinuxChain.RevocationVerdict> cachedGood = status.CheckOcspAsync(
                path, anchor, 0, X509RevocationMode.Online, budget, deadline.Token);
            byte[] good = WriteResponse(leaf, issuer, issuer, now, "good", includeSigner: false);
            await ServeEvidenceAsync(listener, get, "application/ocsp-response", good, deadline.Token);
            await Assert.That((int)await cachedGood).IsEqualTo(4);
        }

        Task<LinuxChain.RevocationVerdict> online = CheckAsync(X509RevocationMode.Online);
        if (crlState != "no-crl")
        {
            byte[] crl = PrivateChainTests.BuildVoucherCrl(issuer, leaf, now, revokedCrl,
                expired: crlState.StartsWith("expired", StringComparison.Ordinal));
            if (crlState == "damaged-crl")
            {
                crl[^1] ^= 1;
            }

            await ServeEvidenceAsync(listener, crlUri, "application/pkix-crl", crl, deadline.Token,
                notFound: crlState == "http-error");
        }

        if (ocspState.Length != 0)
        {
            byte[] ocsp = WriteResponse(leaf, issuer, issuer, now, ocspState, includeSigner: false);
            await ServeEvidenceAsync(listener, get, "application/ocsp-response", ocsp, deadline.Token);
        }

        await Assert.That((int)await online).IsEqualTo(onlineVerdict);
        await Assert.That((int)await CheckAsync(X509RevocationMode.Offline)).IsEqualTo(offlineVerdict);
        if (crlState == "expired-revoked")
        {
            Task<LinuxChain.RevocationVerdict> refresh = CheckAsync(X509RevocationMode.Online);
            await ServeEvidenceAsync(listener, crlUri, "application/pkix-crl", [], deadline.Token, notFound: true);
            await Assert.That((int)await refresh).IsEqualTo(3);
        }

        await Assert.That(listener.Pending()).IsFalse();
    }

    [Test]
    [Arguments("good", 4)]
    [Arguments("unknown", 1)]
    [Arguments("revoked", 3)]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public async Task VoucherPathRequiresStatusForTheIntermediateAsWellAsTheLeaf(
        string intermediateStatus, int expected)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using RSA rootKey = RSA.Create(2048);
        using RSA issuerKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 root = Authority("Path status root", rootKey, 1)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var issuerUri = new Uri($"http://{listener.LocalEndpoint}/issuer");
        var leafUri = new Uri($"http://{listener.LocalEndpoint}/leaf");
        CertificateRequest intermediate = Authority("Path status intermediate", issuerKey, 0);
        intermediate.CertificateExtensions.Add(CreateOcspAccess(issuerUri));
        using X509Certificate2 publicIssuer = intermediate.Create(root, now.AddHours(-12), now.AddHours(12), [1]);
        using X509Certificate2 issuer = publicIssuer.CopyWithPrivateKey(issuerKey);
        var issuance = new CertificateRequest("CN=Path status device", leafKey, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        issuance.CertificateExtensions.Add(CreateOcspAccess(leafUri));
        using X509Certificate2 leaf = issuance.Create(issuer, now.AddHours(-1), now.AddHours(1), [2]);

        using var status = new RevocationStatus();
        Task<LinuxChain.RevocationVerdict> online = status.CheckPathAsync([leaf.RawData, issuer.RawData], root.RawData,
            X509RevocationMode.Online, TimeSpan.FromSeconds(8), deadline.Token);
        await ServeOcspAsync(issuerUri, issuer, root, intermediateStatus);
        if (intermediateStatus != "revoked")
        {
            await ServeOcspAsync(leafUri, leaf, issuer, "good");
        }

        await Assert.That((int)await online).IsEqualTo(expected);
        await Assert.That(listener.Pending()).IsFalse();

        Task ServeOcspAsync(Uri uri, X509Certificate2 target, X509Certificate2 signer, string result)
        {
            Uri get = RevocationLocations.CreateOcspGetUri(uri,
                LinuxChain.EncodeOcspRequest(target.RawData, signer.RawData));
            byte[] response = WriteResponse(target, signer, signer, now, result, includeSigner: false);
            return ServeEvidenceAsync(listener, get, "application/ocsp-response", response, deadline.Token);
        }
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(true, false)]
    [Arguments(true, true)]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public async Task IndependentProcessRevalidatesPersistedEvidenceWithoutNetwork(bool crl, bool expiredRevoked)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        TimeSpan budget = TimeSpan.FromSeconds(8);
        using RSA issuerKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 issuer = Authority("Persistent revocation issuer", issuerKey, 0)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var issuance = new CertificateRequest("CN=Persistent revocation device", leafKey, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var location = new Uri($"http://{listener.LocalEndpoint}/status");
        issuance.CertificateExtensions.Add(crl
            ? CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([location.AbsoluteUri])
            : CreateOcspAccess(location));
        using X509Certificate2 leaf = issuance.Create(issuer, now.AddHours(-1), now.AddHours(1), [2]);
        using X509Certificate2 otherLeaf = issuance.Create(issuer, now.AddHours(-1), now.AddHours(1), [3]);
        byte[] anchor = issuer.RawData;
        IReadOnlyList<ReadOnlyMemory<byte>> path = [leaf.RawData];
        var expected = expiredRevoked ? LinuxChain.RevocationVerdict.Revoked : LinuxChain.RevocationVerdict.Good;

        DirectoryInfo directory = Directory.CreateTempSubdirectory("fdo-revocation-");
        try
        {
            using (var original = new RevocationStatus(directory.FullName))
            {
                Task<LinuxChain.RevocationVerdict> online = original.CheckPathAsync(
                    path, anchor, X509RevocationMode.Online, budget, deadline.Token);
                byte[] evidence = crl
                    ? PrivateChainTests.BuildVoucherCrl(issuer, leaf, now, expiredRevoked, expiredRevoked)
                    : WriteResponse(leaf, issuer, issuer, now, "good", includeSigner: false);
                Uri request = crl ? location : RevocationLocations.CreateOcspGetUri(
                    location, LinuxChain.EncodeOcspRequest(leaf.RawData, anchor));
                await ServeEvidenceAsync(listener, request,
                    crl ? "application/pkix-crl" : "application/ocsp-response", evidence, deadline.Token);
                await Assert.That(await online).IsEqualTo(expected);
            }

            await Assert.That(await CheckOfflineAsync(leaf.RawData)).IsEqualTo(expected);
            await Assert.That(await CheckOfflineAsync(otherLeaf.RawData))
                .IsEqualTo(LinuxChain.RevocationVerdict.Invalid);
            FileInfo[] stored = directory.GetFiles("*.evidence");
            await Assert.That(stored.Length).IsEqualTo(1);
            byte[] unusable;
            if (crl)
            {
                unusable = await File.ReadAllBytesAsync(stored[0].FullName, deadline.Token);
                unusable[^1] ^= 1;
            }
            else
            {
                unusable = WriteResponse(otherLeaf, issuer, issuer, now, "good", includeSigner: false);
            }

            await File.WriteAllBytesAsync(stored[0].FullName, unusable, deadline.Token);
            await Assert.That(await CheckOfflineAsync(leaf.RawData)).IsEqualTo(LinuxChain.RevocationVerdict.Invalid);
            await Assert.That(listener.Pending()).IsFalse();

            async Task<LinuxChain.RevocationVerdict> CheckOfflineAsync(byte[] certificate)
            {
                using Process reader = StartCacheProbe("offline", directory.FullName,
                    Convert.ToBase64String(certificate), Convert.ToBase64String(anchor));
                try
                {
                    string? output = await reader.StandardOutput.ReadLineAsync(deadline.Token);
                    await reader.WaitForExitAsync(deadline.Token);
                    await Assert.That(reader.ExitCode).IsEqualTo(0);
                    return (LinuxChain.RevocationVerdict)int.Parse(output ?? "", CultureInfo.InvariantCulture);
                }
                finally
                {
                    await StopCacheProbeAsync(reader);
                }
            }
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public async Task InterruptedDiskCacheWriterLeavesPublishedEvidenceAndReleasesLock()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("fdo-revocation-writer-");
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            const int limit = RevocationCache.MaximumBytes;
            var cache = new RevocationCache(directory.FullName);
            _ = cache.KeepOrWrite("fixture", [7], limit, _ => false);
            using Process writer = StartCacheProbe("hold-writer", directory.FullName);
            try
            {
                await Assert.That(await writer.StandardOutput.ReadLineAsync(deadline.Token)).IsEqualTo("locked");
                await Assert.That(cache.Read("fixture", limit).AsSpan().SequenceEqual(new byte[] { 7 })).IsTrue();
                bool blocked = false;
                try
                {
                    _ = cache.KeepOrWrite("fixture", [8], limit, _ => false);
                }
                catch (CryptographicException exception) when (exception.InnerException is IOException)
                {
                    blocked = true;
                }

                await Assert.That(blocked).IsTrue();
            }
            finally
            {
                await StopCacheProbeAsync(writer);
            }

            var reopened = new RevocationCache(directory.FullName);
            string pending = Path.Combine(directory.FullName, "write.pending");
            await Assert.That(File.Exists(pending)).IsTrue();
            await Assert.That(reopened.Read("fixture", limit).AsSpan().SequenceEqual(new byte[] { 7 })).IsTrue();
            _ = reopened.KeepOrWrite("fixture", [9], limit, _ => false);
            await Assert.That(reopened.Read("fixture", limit).AsSpan().SequenceEqual(new byte[] { 9 })).IsTrue();
            await Assert.That(File.Exists(pending)).IsFalse();
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public async Task LinuxUserCacheSelectionCreatesPrivateDirectoriesOnlyOnline(bool relativeXdg)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new PlatformNotSupportedException();
        }

        const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        DirectoryInfo home = CreateUserCacheFixture();
        try
        {
            string xdg = relativeXdg ? "relative" : Path.Combine(home.FullName, "custom-cache");
            string cacheHome = relativeXdg ? Path.Combine(home.FullName, ".cache") : xdg;
            string expected = Path.Combine(cacheHome, "fdo-revocation-v1");
            var before = await RunUserCacheProbeAsync(home.FullName, xdg, "offline", deadline.Token);
            await Assert.That(before).IsEqualTo((0, "missing"));
            await Assert.That(Directory.Exists(cacheHome)).IsFalse();

            var online = await RunUserCacheProbeAsync(home.FullName, xdg, "online", deadline.Token);
            await Assert.That(online).IsEqualTo((0, expected));
            await Assert.That(File.GetUnixFileMode(expected)).IsEqualTo(ownerOnly);
            await Assert.That(File.GetUnixFileMode(cacheHome)).IsEqualTo(ownerOnly);
            var after = await RunUserCacheProbeAsync(home.FullName, xdg, "offline", deadline.Token);
            await Assert.That(after).IsEqualTo((0, expected));
        }
        finally
        {
            home.Delete(recursive: true);
        }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public async Task LinuxSharedVoucherPolicyPreservesRevocationModes(bool revoked)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new PlatformNotSupportedException();
        }

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using RSA issuerKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 issuer = Authority("Linux voucher policy issuer", issuerKey, 0)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using X509Certificate2 unrelated = Authority("Unrelated voucher root", issuerKey, 0)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var issuance = new CertificateRequest("CN=Linux voucher policy device", leafKey, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var crlUri = new Uri($"http://{listener.LocalEndpoint}/issuer.crl");
        issuance.CertificateExtensions.Add(
            CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([crlUri.AbsoluteUri]));
        using X509Certificate2 leaf = issuance.Create(issuer, now.AddHours(-1), now.AddHours(1), [2]);
        byte[] issuedCrl = PrivateChainTests.BuildVoucherCrl(issuer, leaf, now, revoked, expired: false);

        DirectoryInfo home = CreateUserCacheFixture();
        try
        {
            string xdg = Path.Combine(home.FullName, "xdg");
            await Assert.That(await CheckAsync("NoCheck", issuer)).IsEqualTo(0);
            await Assert.That(await CheckAsync("Offline", issuer)).IsEqualTo(3);
            await Assert.That(await CheckAsync("Online", unrelated)).IsEqualTo(3);
            await Assert.That(Directory.Exists(xdg)).IsFalse();
            await Assert.That(listener.Pending()).IsFalse();

            Task<int> online = CheckAsync("Online", issuer);
            await ServeEvidenceAsync(listener, crlUri, "application/pkix-crl", issuedCrl, deadline.Token);
            int expected = revoked ? 3 : 0;
            await Assert.That(await online).IsEqualTo(expected);
            await Assert.That(await CheckAsync("Offline", issuer)).IsEqualTo(expected);
            await Assert.That(await CheckAsync("NoCheck", issuer)).IsEqualTo(0);
            await Assert.That(listener.Pending()).IsFalse();

            async Task<int> CheckAsync(string mode, X509Certificate2 anchor)
            {
                using Process probe = StartCacheProbe(
                    ["voucher-policy", mode,
                        Convert.ToBase64String(leaf.RawData), Convert.ToBase64String(anchor.RawData)],
                    info => info.Environment["XDG_CACHE_HOME"] = xdg);
                try
                {
                    await probe.WaitForExitAsync(deadline.Token);
                    return probe.ExitCode;
                }
                finally
                {
                    await StopCacheProbeAsync(probe);
                }
            }
        }
        finally
        {
            home.Delete(recursive: true);
        }
    }

    [Test]
    [Arguments("leaf-link")]
    [Arguments("ancestor-link")]
    [Arguments("writable-ancestor")]
    [Arguments("nonprivate-leaf")]
    [Arguments("file-leaf")]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public async Task LinuxUserCacheRejectsUntrustedDirectoryTopology(string scenario)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new PlatformNotSupportedException();
        }

        const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        DirectoryInfo home = CreateUserCacheFixture();
        try
        {
            string cacheHome = Path.Combine(home.FullName, "xdg");
            string leaf = Path.Combine(cacheHome, "fdo-revocation-v1");
            string target = Path.Combine(home.FullName, "target");
            _ = Directory.CreateDirectory(target, ownerOnly);
            if (scenario == "ancestor-link")
            {
                _ = Directory.CreateSymbolicLink(cacheHome, target);
            }
            else
            {
                _ = Directory.CreateDirectory(cacheHome, ownerOnly);
                switch (scenario)
                {
                    case "leaf-link":
                        _ = Directory.CreateSymbolicLink(leaf, target);
                        break;
                    case "writable-ancestor":
                        File.SetUnixFileMode(cacheHome, ownerOnly | UnixFileMode.GroupWrite);
                        break;
                    case "nonprivate-leaf":
                        _ = Directory.CreateDirectory(leaf, ownerOnly);
                        File.SetUnixFileMode(leaf, ownerOnly | UnixFileMode.OtherExecute);
                        break;
                    case "file-leaf":
                        await File.WriteAllTextAsync(leaf, "not a directory", deadline.Token);
                        break;
                }
            }

            var offline = await RunUserCacheProbeAsync(home.FullName, cacheHome, "offline", deadline.Token);
            var online = await RunUserCacheProbeAsync(home.FullName, cacheHome, "online", deadline.Token);
            await Assert.That(offline).IsEqualTo((1, (string?)null));
            await Assert.That(online).IsEqualTo((1, (string?)null));
            await Assert.That(Directory.GetFileSystemEntries(target).Length).IsEqualTo(0);
        }
        finally
        {
            home.Delete(recursive: true);
        }
    }

    [SupportedOSPlatform("linux")]
    private static DirectoryInfo CreateUserCacheFixture()
    {
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string location = Path.Combine(home, $"fdo-cache-fixture-{Guid.NewGuid():N}");
        return Directory.CreateDirectory(location, UnixFileMode.UserRead | UnixFileMode.UserWrite |
            UnixFileMode.UserExecute);
    }

    private static async Task<(int ExitCode, string? Output)> RunUserCacheProbeAsync(
        string home, string xdg, string mode, CancellationToken cancellationToken)
    {
        using Process probe = StartCacheProbe(["user-directory", mode], info =>
        {
            info.Environment["HOME"] = home;
            info.Environment["XDG_CACHE_HOME"] = xdg;
        });
        try
        {
            string? output = await probe.StandardOutput.ReadLineAsync(cancellationToken);
            await probe.WaitForExitAsync(cancellationToken);
            return (probe.ExitCode, output);
        }
        finally
        {
            await StopCacheProbeAsync(probe);
        }
    }

    private static Process StartCacheProbe(params string[] args) => StartCacheProbe(args, configure: null);

    private static Process StartCacheProbe(string[] args, Action<ProcessStartInfo>? configure)
    {
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
        var startInfo = new ProcessStartInfo(host) { UseShellExecute = false, RedirectStandardOutput = true };
        string testAssembly = typeof(LinuxOcspTests).Assembly.Location;
        startInfo.ArgumentList.Add("exec");
        startInfo.ArgumentList.Add("--runtimeconfig");
        startInfo.ArgumentList.Add(Path.ChangeExtension(testAssembly, ".runtimeconfig.json"));
        startInfo.ArgumentList.Add("--depsfile");
        startInfo.ArgumentList.Add(Path.ChangeExtension(testAssembly, ".deps.json"));
        startInfo.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "Fdo.StandardRevocationProbe.dll"));
        foreach (string arg in args)
        {
            startInfo.ArgumentList.Add(arg);
        }

        configure?.Invoke(startInfo);
        return Process.Start(startInfo) ?? throw new InvalidOperationException("Could not start the revocation probe.");
    }

    private static async Task StopCacheProbeAsync(Process process)
    {
        if (!process.HasExited)
        {
            process.Kill();
        }

        await process.WaitForExitAsync();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public async Task DiskEvidenceCacheEvictsOldestAtItsByteAndEntryLimits(bool limitByBytes)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("fdo-revocation-limit-");
        try
        {
            var cache = new RevocationCache(directory.FullName);
            const int limit = RevocationCache.MaximumBytes;
            byte[] data = new byte[limitByBytes ? limit / 2 : 1];
            int capacity = limitByBytes ? 2 : RevocationCache.MaximumEntries;
            for (int i = 0; i <= capacity; i++)
            {
                string key = FormattableString.Invariant($"entry-{i:D3}");
                _ = cache.KeepOrWrite(key, data, limit, _ => false);
                File.SetLastWriteTimeUtc(Path.Combine(directory.FullName, key + ".evidence"),
                    DateTime.UnixEpoch.AddSeconds(i));
            }

            await Assert.That(cache.Read("entry-000", limit)).IsNull();
            await Assert.That(cache.Read("entry-001", limit)?.Length).IsEqualTo(data.Length);
            await Assert.That(directory.GetFiles("*.evidence").Length).IsEqualTo(capacity);
            await Assert.That(cache.KeepOrWrite("entry-001", [42], limit, _ => false)).IsFalse();
            await Assert.That(cache.Read("entry-001", limit).AsSpan().SequenceEqual(new byte[] { 42 })).IsTrue();
            await Assert.That(directory.GetFiles("*.evidence").Length).IsEqualTo(capacity);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static async Task ServeEvidenceAsync(
        TcpListener listener, Uri uri, string mediaType, byte[] body, CancellationToken cancellationToken,
        bool notFound = false)
    {
        using Socket peer = await listener.AcceptSocketAsync(cancellationToken);
        await using var stream = new NetworkStream(peer);
        using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
        string? request = await reader.ReadLineAsync(cancellationToken);
        await Assert.That(request).IsEqualTo($"GET {uri.PathAndQuery} HTTP/1.1");
        string? line;
        do
        {
            line = await reader.ReadLineAsync(cancellationToken);
        }
        while (!string.IsNullOrEmpty(line));
        await Assert.That(line).IsEqualTo(string.Empty);

        string status = notFound ? "404 Not Found" : "200 OK";
        string prefix = $"HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: {mediaType}\r\n";
        byte[] headers = Encoding.ASCII.GetBytes(
            prefix + FormattableString.Invariant($"Content-Length: {body.Length}\r\n\r\n"));
        await stream.WriteAsync(headers, cancellationToken);
        await stream.WriteAsync(body, cancellationToken);
    }

    private static X509Extension CreateOcspAccess(Uri responder)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1");
            writer.WriteCharacterString(UniversalTagNumber.IA5String, responder.AbsoluteUri, Context(6));
        }

        return new X509Extension("1.3.6.1.5.5.7.1.1", writer.Encode(), false);
    }

    private static X509Certificate2 CreateResponder(
        RSA key, X509Certificate2 issuer, DateTimeOffset now, bool includeOcspEku)
    {
        var request = new CertificateRequest("CN=OCSP responder", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        if (includeOcspEku)
        {
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new("1.3.6.1.5.5.7.3.9") }, false));
        }

        using X509Certificate2 certificate = request.Create(issuer, now.AddHours(-1), now.AddHours(1), [3]);
        return certificate.CopyWithPrivateKey(key);
    }

    private static CertificateRequest Authority(string name, RSA key, int pathLength)
    {
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, pathLength, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        return request;
    }

    private static byte[] WriteResponse(
        X509Certificate2 leaf, X509Certificate2 issuer, X509Certificate2 signer,
        DateTimeOffset now, string scenario, bool includeSigner)
    {
        var status = new AsnWriter(AsnEncodingRules.DER);
        using (status.PushSequence())
        {
            using (status.PushSequence())
            {
                WriteAlgorithm(status, "1.3.14.3.2.26");
                status.WriteOctetString(SHA1.HashData(issuer.SubjectName.RawData));
                status.WriteOctetString(SHA1.HashData(issuer.GetPublicKey()));
                byte[] serial = scenario == "wrong-serial" ? [9] : leaf.SerialNumberBytes.ToArray();
                status.WriteIntegerUnsigned(serial);
            }

            if (scenario == "revoked")
            {
                using (status.PushSequence(Context(1, constructed: true)))
                {
                    status.WriteGeneralizedTime(now.AddMinutes(-20), omitFractionalSeconds: true);
                }
            }
            else
            {
                status.WriteNull(Context(scenario == "unknown" ? 2 : 0));
            }

            DateTimeOffset thisUpdate = scenario switch
            {
                "future" => now.AddMinutes(10),
                "old-good" => now.AddDays(-5),
                _ => now.AddMinutes(-10),
            };
            status.WriteGeneralizedTime(thisUpdate, omitFractionalSeconds: true);
            if (scenario != "no-next-update")
            {
                using (status.PushSequence(Context(0, constructed: true)))
                {
                    status.WriteGeneralizedTime(scenario == "expired" ? now.AddMinutes(-1) : now.AddHours(1),
                        omitFractionalSeconds: true);
                }
            }
        }

        byte[] singleResponse = status.Encode();
        var data = new AsnWriter(AsnEncodingRules.DER);
        using (data.PushSequence())
        {
            using (data.PushSequence(Context(1, constructed: true)))
            {
                data.WriteEncodedValue(signer.SubjectName.RawData);
            }

            data.WriteGeneralizedTime(now.AddMinutes(-1), omitFractionalSeconds: true);
            using (data.PushSequence())
            {
                data.WriteEncodedValue(singleResponse);
                if (scenario == "duplicate-id")
                {
                    data.WriteEncodedValue(singleResponse);
                }
            }
        }

        byte[] signed = data.Encode();
        using RSA key = signer.GetRSAPrivateKey()
            ?? throw new InvalidOperationException("The fixture responder must have its signing key.");
        byte[] signature = key.SignData(signed, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (scenario == "damaged-signature")
        {
            signature[^1] ^= 1;
        }

        var basic = new AsnWriter(AsnEncodingRules.DER);
        using (basic.PushSequence())
        {
            basic.WriteEncodedValue(signed);
            WriteAlgorithm(basic, "1.2.840.113549.1.1.11");
            basic.WriteBitString(signature);
            if (includeSigner)
            {
                using (basic.PushSequence(Context(0, constructed: true)))
                using (basic.PushSequence())
                {
                    basic.WriteEncodedValue(signer.RawData);
                }
            }
        }

        var response = new AsnWriter(AsnEncodingRules.DER);
        using (response.PushSequence())
        {
            response.WriteEnumeratedValue(ResponseStatus.Successful);
            using (response.PushSequence(Context(0, constructed: true)))
            using (response.PushSequence())
            {
                response.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1.1");
                response.WriteOctetString(basic.Encode());
            }
        }

        return response.Encode();
    }

    private static Asn1Tag Context(int number, bool constructed = false) =>
        new(TagClass.ContextSpecific, number, constructed);

    private static void WriteAlgorithm(AsnWriter writer, string oid)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            writer.WriteNull();
        }
    }

    private enum ResponseStatus
    {
        Successful,
    }
}
