// Copyright (c) marcschier. Licensed under the MIT License.

extern alias PortablePrimitives;

using System;
using System.Collections.Generic;
#if FDO_WINDOWS_OPENSSL_TLS_PROBE
using System.Diagnostics;
using System.Linq;
using System.Net.Http;
using PortablePrimitives::Fdo.StandardCryptoProbe;
#endif
using System.Formats.Asn1;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Numerics;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using PortablePrimitives::Fdo.Cryptography;
using PortablePrimitives::Fdo.Transport.Http;
using TestOs = TUnit.Core.Enums.OS;
using RevocationVerdict = PortablePrimitives::Fdo.Cryptography.FdoLinuxCertificatePath.RevocationVerdict;

namespace Fdo.StandardCryptoProbe;

[UnsupportedOSPlatform("browser")]
public sealed class PrivateChainTests
{
    private const string DnsName = "standard-private-chain.invalid";
    private const int IssuerNotFound = 20;
    private const int InvalidPurpose = 26;
    private const int HostnameMismatch = 62;
    private const int LeafPinMismatch = -1;
    private const uint UntrustedRoot = 0x800B0109;
    private const uint IncompleteChain = 0x800B010A;
    private const uint NameMismatch = 0x800B010F;
    private const uint WrongUsage = 0x800B0110;
#if FDO_WINDOWS_OPENSSL_TLS_PROBE
    internal const TestOs NativeTlsHosts = TestOs.Windows;
#else
    internal const TestOs NativeTlsHosts = TestOs.Linux;
#endif

    [Test]
    [Arguments("valid", 0, 0U)]
    [Arguments("wrong-root", IssuerNotFound, UntrustedRoot)]
    [Arguments("missing-issuer", IssuerNotFound, UntrustedRoot)]
    [Arguments("wrong-name", HostnameMismatch, NameMismatch)]
    [Arguments("client-only", InvalidPurpose, WrongUsage)]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux | TUnit.Core.Enums.OS.Windows)]
    public async Task PrivateStoreUsesOnlyExplicitChainWithoutFetchingIssuer(
        string scenario, int expectedOpenSsl, uint expectedWindows)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        string issuerUri = $"http://{listener.LocalEndpoint}/issuer.der";
        using RSA rootKey = RSA.Create(2048);
        using RSA unrelatedKey = RSA.Create(2048);
        using RSA issuerKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 root = Authority("Fixture root", rootKey, 1)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using X509Certificate2 unrelated = Authority("Unrelated root", unrelatedKey, 1)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using X509Certificate2 issuerOnly = Authority("Fixture issuer", issuerKey, 0)
            .Create(root, now.AddHours(-12), now.AddHours(12), [1]);
        using X509Certificate2 issuer = issuerOnly.CopyWithPrivateKey(issuerKey);

        using X509Certificate2 leaf = CreateLeaf(leafKey, issuer, now, issuerUri, scenario == "client-only");

        byte[] anchor = scenario == "wrong-root" ? unrelated.RawData : root.RawData;
        byte[]? suppliedIssuer = scenario == "missing-issuer" ? null : issuer.RawData;
        string target = scenario == "wrong-name" ? "other-private-chain.invalid" : DnsName;
        if (OperatingSystem.IsWindows())
        {
            uint actual = FdoWindowsCertificatePath.VerifyServer(leaf.RawData, anchor, suppliedIssuer, target);
            if (expectedWindows == UntrustedRoot && actual == IncompleteChain)
            {
                actual = UntrustedRoot;
            }

            await Assert.That(actual).IsEqualTo(expectedWindows);
        }
        else
        {
            int actual = FdoLinuxCertificatePath.VerifyServer(leaf.RawData, anchor, suppliedIssuer, target);
            await Assert.That(actual).IsEqualTo(expectedOpenSsl);
        }

        await Assert.That(listener.Pending()).IsFalse();
    }

    [Test]
    [TUnit.Core.RunOn(TestOs.Windows)]
    public async Task WindowsVoucherPathRequiresExactSuppliedOrderAndAllowsExplicitRoot()
    {
        using RSA rootKey = RSA.Create(2048);
        using RSA issuerKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 root = Authority("Fixture root", rootKey, 1)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using X509Certificate2 publicIssuer = Authority("Fixture issuer", issuerKey, 0)
            .Create(root, now.AddHours(-12), now.AddHours(12), [1]);
        using X509Certificate2 issuer = publicIssuer.CopyWithPrivateKey(issuerKey);
        using X509Certificate2 leaf = CreateLeaf(leafKey, issuer, now, issuerUri: null, clientOnly: true);
        byte[] anchor = root.RawData;

        await Assert.That(FdoWindowsCertificatePath.Verify([leaf.RawData, issuer.RawData], anchor,
            X509RevocationMode.NoCheck)).IsEqualTo(0U);
        await Assert.That(FdoWindowsCertificatePath.Verify([leaf.RawData, issuer.RawData, anchor], anchor,
            X509RevocationMode.NoCheck)).IsEqualTo(0U);
        await Assert.That(FdoWindowsCertificatePath.Verify([leaf.RawData], anchor,
            X509RevocationMode.NoCheck)).IsNotEqualTo(0U);
        bool rejected = false;
        try
        {
            _ = FdoWindowsCertificatePath.Verify([leaf.RawData, anchor, issuer.RawData], anchor,
                X509RevocationMode.NoCheck);
        }
        catch (CryptographicException ex) when (ex.Message.Contains("supplied certificate leaf order",
            StringComparison.Ordinal))
        {
            rejected = true;
        }

        await Assert.That(rejected).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    [TUnit.Core.RunOn(TestOs.Windows)]
    public async Task WindowsVoucherPathPreservesOfflineAndOnlineRevocation(bool revoked)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using RSA rootKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 root = Authority("Revocation root", rootKey, 0)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var issuance = new CertificateRequest("CN=Voucher Device", leafKey, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        byte[] serial = [1, 2, 3];
        string uri = $"http://{listener.LocalEndpoint}/{Guid.NewGuid():N}.crl";
        issuance.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([uri]));
        using X509Certificate2 leaf = issuance.Create(root, now.AddHours(-1), now.AddHours(1), serial);
        var builder = new CertificateRevocationListBuilder();
        if (revoked)
        {
            builder.AddEntry(serial, revocationTime: now.AddMinutes(-5), reason: X509RevocationReason.KeyCompromise);
        }

        byte[] crl = builder.Build(root, BigInteger.One, now.AddHours(1), HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1, thisUpdate: now.AddMinutes(-10));
        IReadOnlyList<ReadOnlyMemory<byte>> path = [leaf.RawData];
        byte[] anchor = root.RawData;
        await Assert.That(FdoWindowsCertificatePath.Verify(path, anchor, X509RevocationMode.NoCheck)).IsEqualTo(0U);
        await Assert.That(ValidateVoucherPath(X509RevocationMode.NoCheck)).IsTrue();
        await Assert.That(ValidateVoucherPath(X509RevocationMode.Offline)).IsFalse();
        await Assert.That(listener.Pending()).IsFalse();

        Task<bool> online = Task.Run(() => ValidateVoucherPath(X509RevocationMode.Online), deadline.Token);
        await ServeCrlAsync(listener, new Uri(uri), crl, deadline.Token);

        const uint revokedError = 0x80092010; // CRYPT_E_REVOKED
        uint expected = revoked ? revokedError : 0U;
        await Assert.That(await online.WaitAsync(deadline.Token)).IsEqualTo(!revoked);
        await Assert.That(ValidateVoucherPath(X509RevocationMode.Offline)).IsEqualTo(!revoked);
        uint offline = FdoWindowsCertificatePath.Verify(path, anchor, X509RevocationMode.Offline);
        await Assert.That(offline).IsEqualTo(expected);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.Offline;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        await Assert.That(chain.Build(leaf)).IsEqualTo(!revoked);
        bool platformReportsRevoked = Array.Exists(chain.ChainStatus,
            status => (status.Status & X509ChainStatusFlags.Revoked) != 0);
        await Assert.That(platformReportsRevoked).IsEqualTo(revoked);
        await Assert.That(FdoWindowsCertificatePath.Verify(path, anchor, X509RevocationMode.NoCheck)).IsEqualTo(0U);
        await Assert.That(listener.Pending()).IsFalse();

        bool ValidateVoucherPath(X509RevocationMode mode)
        {
            try
            {
                new FdoPinnedCertificatePath(anchor, mode).Validate(path, "Device");
                return true;
            }
            catch (CryptographicException)
            {
                return false;
            }
        }
    }

    [Test]
    [Arguments("valid", 0)]
    [Arguments("missing-leaf-crl", 3)]
    [Arguments("missing-issuer-crl", 3)]
    [Arguments("revoked-leaf", 23)]
    [Arguments("revoked-issuer", 23)]
    [Arguments("expired-crl", 12)]
    [Arguments("tampered-crl", 8)]
    [TUnit.Core.RunOn(TestOs.Linux)]
    public async Task LinuxVoucherPathChecksSignedCrlForEachNonRootCertificate(string scenario, int expected)
    {
        using RSA rootKey = RSA.Create(2048);
        using RSA issuerKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 root = Authority("Fixture root", rootKey, 1)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using X509Certificate2 publicIssuer = Authority("Fixture issuer", issuerKey, 0)
            .Create(root, now.AddHours(-12), now.AddHours(12), [1]);
        using X509Certificate2 issuer = publicIssuer.CopyWithPrivateKey(issuerKey);
        using X509Certificate2 leaf = CreateLeaf(leafKey, issuer, now, issuerUri: null, clientOnly: true);
        byte[] anchor = root.RawData;
        IReadOnlyList<ReadOnlyMemory<byte>> path = [leaf.RawData, issuer.RawData];
        var lists = new List<ReadOnlyMemory<byte>>();
        if (scenario != "missing-leaf-crl")
        {
            byte[] leafCrl = BuildVoucherCrl(issuer, leaf, now, scenario == "revoked-leaf", scenario == "expired-crl");
            if (scenario == "tampered-crl")
            {
                leafCrl[^1] ^= 1;
            }

            lists.Add(leafCrl);
        }

        if (scenario != "missing-issuer-crl")
        {
            lists.Add(BuildVoucherCrl(root, issuer, now, scenario == "revoked-issuer", expired: false));
        }

        await Assert.That(FdoLinuxCertificatePath.Verify(path, anchor, lists)).IsEqualTo(expected);
        await Assert.That(FdoLinuxCertificatePath.Verify(path, anchor, revocationLists: null)).IsEqualTo(0);
        if (scenario == "valid")
        {
            IReadOnlyList<ReadOnlyMemory<byte>> includingRoot = [leaf.RawData, issuer.RawData, anchor];
            await Assert.That(FdoLinuxCertificatePath.Verify(includingRoot, anchor, lists)).IsEqualTo(0);
            await Assert.That(FdoLinuxCertificatePath.Verify([leaf.RawData], anchor, lists))
                .IsEqualTo(IssuerNotFound);
            bool rejected = false;
            try
            {
                _ = FdoLinuxCertificatePath.Verify([leaf.RawData, anchor, issuer.RawData], anchor, lists);
            }
            catch (CryptographicException ex) when (ex.Message.Contains("supplied certificate leaf order",
                StringComparison.Ordinal))
            {
                rejected = true;
            }

            await Assert.That(rejected).IsTrue();
        }
    }

    [Test]
    [Arguments("good-leaf", 0, 4, 4)]
    [Arguments("revoked-leaf", 0, 3, 3)]
    [Arguments("revoked-issuer", 1, 3, 3)]
    [Arguments("wrong-issuer", 0, 1, 1)]
    [Arguments("expired", 0, 1, 1)]
    [Arguments("expired-revoked", 0, 3, 3)]
    [Arguments("expired-revoked", 1, 3, 3)]
    [Arguments("expired-revoked-tampered", 0, 1, 1)]
    [Arguments("future-revoked", 0, 1, 1)]
    [Arguments("tampered", 0, 1, 1)]
    [Arguments("trailing-data", 0, 1, 1)]
    [Arguments("no-next-current", 0, 4, 4)]
    [Arguments("no-next-revoked", 1, 3, 3)]
    [Arguments("no-next-stale", 0, 1, 1)]
    [Arguments("no-next-stale-revoked", 0, 3, 3)]
    [Arguments("no-next-stale-revoked-tampered", 0, 1, 1)]
    [Arguments("no-next-future-revoked", 0, 1, 1)]
    [Arguments("pem-good", 0, 4, 4)]
    [Arguments("pem-crlf", 0, 4, 4)]
    [Arguments("pem-revoked", 1, 3, 3)]
    [Arguments("pem-wrong-label", 0, 1, 1)]
    [Arguments("pem-invalid-base64", 0, 1, 1)]
    [Arguments("pem-trailing-text", 0, 1, 1)]
    [Arguments("pem-trailing-der", 0, 1, 1)]
    [Arguments("pem-two-blocks", 0, 1, 1)]
    [TUnit.Core.RunOn(TestOs.Linux)]
    public async Task LinuxOnlineFetchesCrlForExactDepthAndOfflineReusesOnlyVerifiedEvidence(
        string scenario, int depth, int expectedOnline, int expectedOffline)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using RSA rootKey = RSA.Create(2048);
        using RSA issuerKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 root = Authority("CRL cache root", rootKey, 1)
            .CreateSelfSigned(now.AddDays(-7), now.AddDays(1));
        var issuerUri = new Uri($"http://{listener.LocalEndpoint}/issuer.crl");
        var leafUri = new Uri($"http://{listener.LocalEndpoint}/leaf.crl");
        CertificateRequest intermediate = Authority("CRL cache issuer", issuerKey, 0);
        intermediate.CertificateExtensions.Add(
            CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([issuerUri.AbsoluteUri]));
        using X509Certificate2 publicIssuer = intermediate.Create(root, now.AddDays(-6), now.AddHours(12), [1]);
        using X509Certificate2 issuer = publicIssuer.CopyWithPrivateKey(issuerKey);
        var issuance = new CertificateRequest("CN=CRL cache Device", leafKey, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        issuance.CertificateExtensions.Add(
            CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([leafUri.AbsoluteUri]));
        using X509Certificate2 leaf = issuance.Create(issuer, now.AddDays(-5), now.AddHours(1), [2]);

        X509Certificate2 signer = depth == 1 || scenario == "wrong-issuer" ? root : issuer;
        X509Certificate2 target = depth == 1 ? issuer : leaf;
        DateTimeOffset? issued = scenario switch
        {
            "no-next-future-revoked" => now.AddMinutes(10),
            _ when scenario.StartsWith("no-next-stale", StringComparison.Ordinal) => now.AddDays(-3).AddMinutes(-2),
            _ when scenario.StartsWith("no-next-", StringComparison.Ordinal) => now.AddDays(-3).AddMinutes(2),
            _ => null,
        };
        byte[] response = BuildVoucherCrl(signer, target, issued ?? now,
            scenario.Contains("revoked", StringComparison.Ordinal),
            scenario.StartsWith("expired", StringComparison.Ordinal), notYetValid: scenario == "future-revoked");
        if (issued is { } time)
        {
            response = WriteCrlWithoutNextUpdate(response, signer, time);
        }

        if (scenario.EndsWith("tampered", StringComparison.Ordinal))
        {
            response[^1] ^= 1;
        }
        else if (scenario == "trailing-data")
        {
            response = [.. response, 0];
        }

        if (scenario.StartsWith("pem-", StringComparison.Ordinal))
        {
            string pem = PemEncoding.WriteString("X509 CRL", response);
            response = Encoding.ASCII.GetBytes(scenario switch
            {
                "pem-crlf" => " \r\n" + pem.Replace("\n", "\r\n", StringComparison.Ordinal) + "\r\n\t",
                "pem-wrong-label" => PemEncoding.WriteString("CERTIFICATE", response),
                "pem-invalid-base64" => "-----BEGIN X509 CRL-----\n!@#$\n-----END X509 CRL-----",
                "pem-trailing-text" => pem + "\nextra",
                "pem-trailing-der" => PemEncoding.WriteString("X509 CRL", [.. response, 0]),
                "pem-two-blocks" => pem + "\n" + pem,
                _ => pem,
            });
        }

        IReadOnlyList<ReadOnlyMemory<byte>> path = [leaf.RawData, issuer.RawData];
        byte[] anchor = root.RawData;
        using var status = new FdoLinuxRevocationStatus();
        Task<RevocationVerdict> CheckAsync(int position, X509RevocationMode mode) =>
            status.CheckCrlAsync(path, anchor, position, mode, TimeSpan.FromSeconds(8), deadline.Token);

        await Assert.That(await CheckAsync(depth, X509RevocationMode.Offline)).IsEqualTo(RevocationVerdict.Unknown);
        await Assert.That(listener.Pending()).IsFalse();
        Task<RevocationVerdict> online = CheckAsync(depth, X509RevocationMode.Online);
        await ServeCrlAsync(listener, depth == 1 ? issuerUri : leafUri, response, deadline.Token);
        await Assert.That(await online.WaitAsync(deadline.Token)).IsEqualTo((RevocationVerdict)expectedOnline);
        await Assert.That(await CheckAsync(depth, X509RevocationMode.Offline))
            .IsEqualTo((RevocationVerdict)expectedOffline);
        await Assert.That(await CheckAsync(1 - depth, X509RevocationMode.Offline))
            .IsEqualTo(RevocationVerdict.Unknown);
        await Assert.That(await status.CheckOcspAsync(path, anchor, depth, X509RevocationMode.Offline,
            TimeSpan.FromSeconds(8), deadline.Token)).IsEqualTo(RevocationVerdict.Invalid);
        await Assert.That(listener.Pending()).IsFalse();
    }

    private static byte[] WriteCrlWithoutNextUpdate(byte[] original, X509Certificate2 issuer, DateTimeOffset issued)
    {
        var input = new AsnReader(original, AsnEncodingRules.DER);
        AsnReader certificateList = input.ReadSequence();
        AsnReader tbs = certificateList.ReadSequence();
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(tbs.ReadInteger());
            writer.WriteEncodedValue(tbs.ReadEncodedValue().Span);
            writer.WriteEncodedValue(tbs.ReadEncodedValue().Span);
            _ = tbs.ReadUtcTime();
            _ = tbs.ReadUtcTime();
            writer.WriteUtcTime(issued);
            while (tbs.HasData)
            {
                writer.WriteEncodedValue(tbs.ReadEncodedValue().Span);
            }
        }

        byte[] signed = writer.Encode();
        writer.Reset();
        using RSA key = issuer.GetRSAPrivateKey()
            ?? throw new InvalidOperationException("The CRL fixture issuer must have its signing key.");
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(signed);
            writer.WriteEncodedValue(certificateList.ReadEncodedValue().Span);
            writer.WriteBitString(key.SignData(signed, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }

        return writer.Encode();
    }

    private static async Task ServeCrlAsync(
        TcpListener listener, Uri uri, byte[] crl, CancellationToken cancellationToken)
    {
        using Socket peer = await listener.AcceptSocketAsync(cancellationToken);
        await using var stream = new NetworkStream(peer);
        var request = new byte[4096];
        int length = 0;
        do
        {
            if (length == request.Length)
            {
                throw new InvalidDataException("The fixture CRL request exceeded its header limit.");
            }

            await stream.ReadExactlyAsync(request.AsMemory(length, 1), cancellationToken);
            length++;
        }
        while (length < 4 || !request.AsSpan(length - 4, 4).SequenceEqual("\r\n\r\n"u8));

        await Assert.That(Encoding.ASCII.GetString(request, 0, length)
            .StartsWith($"GET {uri.PathAndQuery} HTTP/", StringComparison.Ordinal)).IsTrue();
        byte[] headers = Encoding.ASCII.GetBytes(FormattableString.Invariant(
            $"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {crl.Length}\r\n\r\n"));
        await stream.WriteAsync(headers, cancellationToken);
        await stream.WriteAsync(crl, cancellationToken);
    }

    internal static byte[] BuildVoucherCrl(
        X509Certificate2 issuer, X509Certificate2 target, DateTimeOffset now, bool revoked, bool expired,
        bool notYetValid = false)
    {
        var builder = new CertificateRevocationListBuilder();
        if (revoked)
        {
            builder.AddEntry(target, now.AddMinutes(-20), X509RevocationReason.KeyCompromise);
        }

        DateTimeOffset nextUpdate = expired ? now.AddMinutes(-1) : now.AddHours(1);
        DateTimeOffset thisUpdate = notYetValid ? now.AddMinutes(30) : now.AddMinutes(-30);
        return builder.Build(issuer, BigInteger.One, nextUpdate, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1, thisUpdate: thisUpdate);
    }

    private static CertificateRequest Authority(string name, RSA key, int pathLength)
    {
        var request = new CertificateRequest($"CN={name} {Guid.NewGuid():N}", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, pathLength, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request;
    }

    [Test]
    [Arguments("valid", 0)]
    [Arguments("wrong-root", IssuerNotFound)]
    [Arguments("no-alpn", 0)]
    [Arguments("no-alpn-wrong-root", IssuerNotFound)]
    [Arguments("pin-match", 0)]
    [Arguments("pin-mismatch", LeafPinMismatch)]
    [Arguments("pin-wrong-root", IssuerNotFound)]
    [Arguments("missing-issuer", IssuerNotFound)]
    [Arguments("wrong-name", HostnameMismatch)]
    [Arguments("client-only", InvalidPurpose)]
    [TUnit.Core.RunOn(NativeTlsHosts)]
    public async Task PrivateTlsRequiresConfiguredChainBeforeWritingToApprovedIp(string scenario, int expected)
    {
        using var issuerListener = new TcpListener(IPAddress.Loopback, 0);
        issuerListener.Start();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using RSA rootKey = RSA.Create(2048);
        using RSA unrelatedKey = RSA.Create(2048);
        using RSA issuerKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 root = Authority("Fixture root", rootKey, 1)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using X509Certificate2 unrelated = Authority("Unrelated root", unrelatedKey, 1)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using X509Certificate2 issuerOnly = Authority("Fixture issuer", issuerKey, 0)
            .Create(root, now.AddHours(-12), now.AddHours(12), [1]);
        using X509Certificate2 issuer = issuerOnly.CopyWithPrivateKey(issuerKey);
        // The Schannel test server must not attempt to retrieve its deliberately omitted certificate.
        string? issuerUri = OperatingSystem.IsWindows() && scenario == "missing-issuer"
            ? null : $"http://{issuerListener.LocalEndpoint}/issuer.der";
        using X509Certificate2 leaf = CreateLeaf(leafKey, issuer, now, issuerUri, scenario == "client-only");
        using X509Certificate2 serverCertificate = StandardHttpCandidateTests.UseTlsServerKey(leaf, leafKey);
        var chain = new X509Certificate2Collection();
        if (scenario != "missing-issuer")
        {
            chain.Add(issuer);
            chain.Add(root);
        }

        SslStreamCertificateContext certificateContext = SslStreamCertificateContext.Create(
            serverCertificate, chain, offline: true);
        bool includesIssuer = false;
        foreach (X509Certificate2 intermediate in certificateContext.IntermediateCertificates)
        {
            includesIssuer |= intermediate.RawData.AsSpan().SequenceEqual(issuer.RawData);
        }

        await Assert.That(includesIssuer).IsEqualTo(scenario != "missing-issuer");
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        byte[] post = Encoding.ASCII.GetBytes(FormattableString.Invariant(
            $"POST /fdo/101/msg/30 HTTP/1.1\r\nHost: {DnsName}:{endpoint.Port}\r\nContent-Length: 1\r\n\r\n"));
        post = [.. post, 0x80];
        var received = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool sendingStarted = false;
        bool pinEvaluated = false;
        bool pinSawLeaf = false;
        byte[] expectedPin = SHA256.HashData(scenario == "pin-mismatch" ? issuer.RawData : leaf.RawData);
        Func<ReadOnlyMemory<byte>, bool>? pin = scenario.StartsWith("pin-", StringComparison.Ordinal)
            ? CheckPin : null;
        string target = scenario == "wrong-name" ? "other-private-chain.invalid" : DnsName;
        bool noAlpn = scenario.StartsWith("no-alpn", StringComparison.Ordinal);
        bool wrongRoot = scenario.EndsWith("wrong-root", StringComparison.Ordinal);
        Task sending = FdoOpenSslTlsTransport.SendAsync(endpoint, target,
            wrongRoot ? unrelated.RawData : root.RawData,
            post, () => sendingStarted = true, received.Task.WaitAsync(timeout.Token), timeout.Token, pin);

        using Socket peer = await listener.AcceptSocketAsync(timeout.Token);
        await using var tls = new SslStream(new NetworkStream(peer));
        try
        {
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificateContext = certificateContext,
                ApplicationProtocols = noAlpn ? null : [SslApplicationProtocol.Http11],
            }, timeout.Token);

            if (expected == 0)
            {
                var negotiated = noAlpn ? default : SslApplicationProtocol.Http11;
                await Assert.That(tls.NegotiatedApplicationProtocol).IsEqualTo(negotiated);
                var bytes = new byte[post.Length];
                await tls.ReadExactlyAsync(bytes, timeout.Token);
                await Assert.That(bytes.AsSpan().SequenceEqual(post)).IsTrue();
                await Assert.That(tls.TargetHostName).IsEqualTo(DnsName);
            }
        }
        catch (AuthenticationException) when (expected != 0)
        {
            // The server can receive the client's certificate rejection as a handshake alert.
        }
        finally
        {
            received.SetResult();
        }

        if (expected == 0)
        {
            await sending;
#if FDO_WINDOWS_OPENSSL_TLS_PROBE
            if (OperatingSystem.IsWindows())
            {
                await VerifyWindowsTlsModulesAsync();
            }
#endif
        }
        else
        {
            string signature = expected.ToString(CultureInfo.InvariantCulture);
            try
            {
                await sending;
                throw new InvalidOperationException("The private TLS probe accepted an invalid server chain.");
            }
            catch (AuthenticationException ex)
            {
                if (expected == LeafPinMismatch)
                {
                    await Assert.That(ex.Message.Contains("configured leaf pin", StringComparison.Ordinal)).IsTrue();
                }
                else
                {
                    string suffix = $"verification result {signature}.";
                    await Assert.That(ex.Message.EndsWith(suffix, StringComparison.Ordinal)).IsTrue();
                }
            }
        }

        await Assert.That(sendingStarted).IsEqualTo(expected == 0);
        await Assert.That(pinEvaluated).IsEqualTo(scenario is "pin-match" or "pin-mismatch");
        await Assert.That(pinSawLeaf).IsEqualTo(pinEvaluated);
        await Assert.That(listener.Pending()).IsFalse();
        await Assert.That(issuerListener.Pending()).IsFalse();

        bool CheckPin(ReadOnlyMemory<byte> encoded)
        {
            pinEvaluated = true;
            pinSawLeaf = encoded.Span.SequenceEqual(leaf.RawData);
            return CryptographicOperations.FixedTimeEquals(SHA256.HashData(encoded.Span), expectedPin);
        }
    }

    [Test]
    [TUnit.Core.RunOn(NativeTlsHosts)]
    public async Task PrivateTlsCancelsAStalledHandshakeWithoutWritingOrReconnecting()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        using RSA rootKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 root = Authority("Fixture root", rootKey, 1)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        bool sendingStarted = false;
        Task sending = FdoOpenSslTlsTransport.SendAsync(endpoint, DnsName, root.RawData, [0x80],
            () => sendingStarted = true, received: null, cancellation.Token);
        using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
        await using var connection = new NetworkStream(peer);
        byte[] recordType = new byte[1];
        await connection.ReadExactlyAsync(recordType, deadline.Token);
        await Assert.That(recordType[0]).IsEqualTo((byte)0x16);
        await cancellation.CancelAsync();
        try
        {
            await sending.WaitAsync(deadline.Token);
            throw new InvalidOperationException("The private TLS probe did not cancel its handshake.");
        }
        catch (OperationCanceledException ex)
        {
            await Assert.That(ex.CancellationToken).IsEqualTo(cancellation.Token);
        }

        await Assert.That(deadline.IsCancellationRequested).IsFalse();
        await Assert.That(sendingStarted).IsFalse();
        await Assert.That(listener.Pending()).IsFalse();
    }

    [Test]
    [Arguments("response")]
    [Arguments("close-notify")]
    [Arguments("abrupt-close")]
    [Arguments("cancel")]
    [TUnit.Core.RunOn(NativeTlsHosts)]
    public async Task PrivateTlsDoesNotReplayPostWhileWaitingForResponse(string completion)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        using RSA rootKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 root = Authority("Fixture root", rootKey, 0)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using X509Certificate2 leaf = CreateLeaf(leafKey, root, now, issuerUri: null, clientOnly: false);
        using X509Certificate2 certificate = StandardHttpCandidateTests.UseTlsServerKey(leaf, leafKey);
        SslStreamCertificateContext context = SslStreamCertificateContext.Create(certificate, null, offline: true);
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        byte[] post = Encoding.ASCII.GetBytes(FormattableString.Invariant(
            $"POST /fdo/101/msg/30 HTTP/1.1\r\nHost: {DnsName}:{endpoint.Port}\r\nContent-Length: 1\r\n\r\n"));
        post = [.. post, 0x80];
        var blocked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<int> exchange = FdoOpenSslTlsTransport.ExchangeFirstByteAsync(
            endpoint, DnsName, root.RawData, post, blocked.SetResult, cancellation.Token);

        using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
        await using var tls = new SslStream(new NetworkStream(peer));
        await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificateContext = context,
            ApplicationProtocols = [SslApplicationProtocol.Http11],
        }, deadline.Token);
        var received = new byte[post.Length];
        await tls.ReadExactlyAsync(received, deadline.Token);
        await Assert.That(received.AsSpan().SequenceEqual(post)).IsTrue();
        await blocked.Task.WaitAsync(deadline.Token);
        await Assert.That(exchange.IsCompleted).IsFalse();

        switch (completion)
        {
            case "response":
                await tls.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), deadline.Token);
                await Assert.That(await exchange).IsEqualTo((int)'H');
                break;
            case "close-notify":
                await tls.ShutdownAsync().WaitAsync(deadline.Token);
                await Assert.That(await exchange).IsEqualTo(-1);
                break;
            case "abrupt-close":
                peer.Shutdown(SocketShutdown.Both);
                try
                {
                    await exchange;
                    throw new InvalidOperationException("The private TLS probe treated TCP closure as clean TLS EOF.");
                }
                catch (IOException ex)
                {
                    await Assert.That(ex.Message.StartsWith("OpenSSL could not read the response:",
                        StringComparison.Ordinal)).IsTrue();
                }

                break;
            case "cancel":
                await cancellation.CancelAsync();
                try
                {
                    await exchange.WaitAsync(deadline.Token);
                    throw new InvalidOperationException("The private TLS probe did not cancel its response read.");
                }
                catch (OperationCanceledException ex)
                {
                    await Assert.That(ex.CancellationToken).IsEqualTo(cancellation.Token);
                }

                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(completion));
        }

        await Assert.That(deadline.IsCancellationRequested).IsFalse();
        await Assert.That(listener.Pending()).IsFalse();
    }

    [Test]
    [Arguments("fixed")]
    [Arguments("repeated-unrelated-headers")]
    [Arguments("chunked")]
    [Arguments("chunk-metadata")]
    [Arguments("ambiguous")]
    [Arguments("duplicate")]
    [Arguments("oversized")]
    [Arguments("truncated")]
    [Arguments("truncated-chunk")]
    [Arguments("http10")]
    [Arguments("close")]
    [Arguments("close-oversized")]
    [Arguments("no-content")]
    [Arguments("interim")]
    [Arguments("interim-framing")]
    [Arguments("interim-excess")]
    [Arguments("upgrade")]
    [TUnit.Core.RunOn(NativeTlsHosts)]
    public async Task PrivateTlsReadsBoundedHttpResponseWithoutReplayingPost(string framing)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using RSA rootKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 root = Authority("Fixture root", rootKey, 0)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using X509Certificate2 leaf = CreateLeaf(leafKey, root, now, issuerUri: null, clientOnly: false);
        using X509Certificate2 certificate = StandardHttpCandidateTests.UseTlsServerKey(leaf, leafKey);
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        byte[] post = Encoding.ASCII.GetBytes(FormattableString.Invariant(
            $"POST /fdo/101/msg/30 HTTP/1.1\r\nHost: {DnsName}:{endpoint.Port}\r\nContent-Length: 1\r\n\r\n"));
        post = [.. post, 0x80];
        Task<FdoBoundedHttpResponse.Response> exchange = FdoOpenSslTlsTransport.ExchangeHttpResponseAsync(
            endpoint, DnsName, root.RawData, post, bodyLimit: 3, deadline.Token);

        using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
        await using var tls = new SslStream(new NetworkStream(peer));
        await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificateContext = SslStreamCertificateContext.Create(certificate, null, offline: true),
            ApplicationProtocols = [SslApplicationProtocol.Http11],
        }, deadline.Token);
        var received = new byte[post.Length];
        await tls.ReadExactlyAsync(received, deadline.Token);
        await Assert.That(received.AsSpan().SequenceEqual(post)).IsTrue();

        string status = framing switch
        {
            "chunked" => "500 Internal Server Error",
            "no-content" => "204 No Content",
            _ => "200 OK",
        };
        string version = framing == "http10" ? "HTTP/1.0" : "HTTP/1.1";
        const string fields = "Content-Type: application/cbor\r\nMessage-Type: 255\r\n" +
            "Authorization: Bearer fixture\r\n";
        string framingHeader = framing switch
        {
            "chunked" or "chunk-metadata" or "truncated-chunk" => "Transfer-Encoding: chunked",
            "ambiguous" => "Content-Length: 3\r\nTransfer-Encoding: chunked",
            "duplicate" => "Content-Length: 3\r\ncontent-length: 3",
            "oversized" => "Content-Length: 4",
            "close" or "close-oversized" or "no-content" => "",
            _ => "Content-Length: 3",
        };
        string boundary = framingHeader.Length == 0 ? "\r\n" : $"{framingHeader}\r\n\r\n";
        var wire = new StringBuilder();
        if (framing == "interim-excess")
        {
            for (int i = 0; i < 17; i++)
            {
                wire.Append("HTTP/1.1 100 Continue\r\n\r\n");
            }
        }
        else
        {
            wire.Append(framing switch
            {
                "interim" => "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nMessage-Type: 66\r\n\r\n",
                "interim-framing" => "HTTP/1.1 100 Continue\r\nContent-Length: 3\r\n\r\n",
                "upgrade" => "HTTP/1.1 101 Switching Protocols\r\nUpgrade: fixture\r\n\r\n",
                _ => "",
            });
        }

        wire.Append($"{version} {status}\r\n{fields}");
        if (framing == "repeated-unrelated-headers")
        {
            wire.Append("Set-Cookie: fixture=one\r\nset-cookie: second=two\r\nVia: 1.1 fixture\r\nVia: 1.0 proxy\r\n");
        }

        wire.Append(boundary);
        await tls.WriteAsync(Encoding.ASCII.GetBytes(wire.ToString()), deadline.Token);

        if (framing is "fixed" or "repeated-unrelated-headers" or "chunked" or "chunk-metadata" or
            "http10" or "close" or "interim" or "no-content")
        {
            if (framing == "chunked")
            {
                await tls.WriteAsync(new byte[] { (byte)'1', 13, 10, 0x82, 13, 10 }, deadline.Token);
                await tls.WriteAsync(new byte[] { (byte)'2', 13, 10, 0x01, 0x02, 13, 10 }, deadline.Token);
                await tls.WriteAsync("0\r\n\r\n"u8.ToArray(), deadline.Token);
            }
            else if (framing == "chunk-metadata")
            {
                byte[] first = [.. "1 ; ignored = \"a;b\\\"c\" ; flag\r\n"u8, 0x82, .. "\r\n"u8];
                byte[] second = [.. "2;label=token\r\n"u8, 0x01, 0x02, .. "\r\n"u8];
                await tls.WriteAsync(first, deadline.Token);
                await tls.WriteAsync(second, deadline.Token);
                await tls.WriteAsync(
                    "0;final=yes\r\nServer-Timing: fixture\r\nMessage-Type: 0\r\n\r\n"u8.ToArray(), deadline.Token);
            }
            else if (framing != "no-content")
            {
                await tls.WriteAsync(new byte[] { 0x82 }, deadline.Token);
                await tls.WriteAsync(new byte[] { 0x01, 0x02 }, deadline.Token);
                if (framing == "close")
                {
                    await tls.ShutdownAsync().WaitAsync(deadline.Token);
                }
            }

            FdoBoundedHttpResponse.Response response = await exchange;
            await Assert.That(response.StatusCode).IsEqualTo(framing switch
            {
                "chunked" => 500,
                "no-content" => 204,
                _ => 200,
            });
            await Assert.That(response.Headers["content-type"]).IsEqualTo("application/cbor");
            await Assert.That(response.Headers["message-type"]).IsEqualTo("255");
            await Assert.That(response.Headers["authorization"]).IsEqualTo("Bearer fixture");
            await Assert.That(response.Headers.ContainsKey("Server-Timing")).IsFalse();
            await Assert.That(response.Headers.ContainsKey("Set-Cookie")).IsFalse();
            await Assert.That(response.Headers.ContainsKey("Via")).IsFalse();
            byte[] expected = framing == "no-content" ? [] : [0x82, 0x01, 0x02];
            await Assert.That(response.Body.AsSpan().SequenceEqual(expected)).IsTrue();
        }
        else if (framing == "close-oversized")
        {
            await tls.WriteAsync(new byte[] { 0x82, 0x01, 0x02, 0x00 }, deadline.Token);
            await RequireResponseFailureAsync<FdoBoundedHttpResponse.BodyLimitException>(exchange);
        }
        else if (framing is "truncated" or "truncated-chunk")
        {
            byte[] partial = framing == "truncated" ? [0x82] : [(byte)'3', 13, 10, 0x82];
            await tls.WriteAsync(partial, deadline.Token);
            await tls.ShutdownAsync().WaitAsync(deadline.Token);
            await RequireResponseFailureAsync<EndOfStreamException>(exchange);
        }
        else if (framing == "oversized")
        {
            await RequireResponseFailureAsync<FdoBoundedHttpResponse.BodyLimitException>(exchange);
        }
        else
        {
            await RequireResponseFailureAsync<InvalidDataException>(exchange);
        }

        await Assert.That(listener.Pending()).IsFalse();
    }

    private static async Task RequireResponseFailureAsync<T>(Task response) where T : Exception
    {
        try
        {
            await response;
        }
        catch (T)
        {
            return;
        }

        throw new InvalidOperationException($"Expected {typeof(T).Name} for invalid response framing.");
    }

#if FDO_WINDOWS_OPENSSL_TLS_PROBE
    [Test]
    [TUnit.Core.RunOn(TestOs.Windows)]
    public async Task WindowsPlatformPrivateTlsRejectsMissingIssuerWithoutFetchingAiaOrWritingPost()
    {
        using var issuerListener = new TcpListener(IPAddress.Loopback, 0);
        issuerListener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using RSA rootKey = RSA.Create(2048);
        using RSA issuerKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 root = Authority("Windows private TLS trust root", rootKey, 1)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using X509Certificate2 issuer = Authority("Windows omitted intermediate", issuerKey, 0)
            .Create(root, now.AddHours(-12), now.AddHours(12), [1]);
        using X509Certificate2 signingIssuer = issuer.CopyWithPrivateKey(issuerKey);
        string aia = $"http://{issuerListener.LocalEndpoint}/issuer.der";
        using X509Certificate2 leaf = CreateLeaf(leafKey, signingIssuer, now, aia, clientOnly: false);

        DirectoryInfo directory = Directory.CreateTempSubdirectory("fdo-tls-aia-");
        try
        {
            string leafPath = Path.Combine(directory.FullName, "leaf.pem");
            string keyPath = Path.Combine(directory.FullName, "key.pem");
            await File.WriteAllTextAsync(leafPath, leaf.ExportCertificatePem(), deadline.Token);
            await File.WriteAllTextAsync(keyPath, leafKey.ExportPkcs8PrivateKeyPem(), deadline.Token);
            using Process server = StartLeafOnlyServer(leafPath, keyPath);
            try
            {
                IPEndPoint endpoint = await ReadLoopbackAddressAsync(server, deadline.Token);
                var target = new UriBuilder(Uri.UriSchemeHttps, DnsName, endpoint.Port, "/fdo/101/msg/30").Uri;
                using HttpRequestMessage request = StandardHttpCandidate.CreatePost(target, [0x80]);
                var exchange = new FdoStandardHttpExchange(endpoint, root.RawData, null);
                AuthenticationException? rejected = null;
                try
                {
                    using HttpResponseMessage _ = await exchange.SendAsync(request, 3, deadline.Token);
                }
                catch (HttpRequestException exception) when (exception.InnerException is AuthenticationException auth)
                {
                    rejected = auth;
                }
                catch (OperationCanceledException exception) when (issuerListener.Pending())
                {
                    throw new InvalidOperationException("The private TLS client attempted an issuer download.",
                        exception);
                }

                await Assert.That(rejected?.Message.Contains("PartialChain", StringComparison.Ordinal) == true)
                    .IsTrue();
                await server.WaitForExitAsync(deadline.Token);
                await Assert.That(issuerListener.Pending()).IsFalse();
                await Assert.That(deadline.IsCancellationRequested).IsFalse();
            }
            finally
            {
                await StandardRuntimeProbeProcess.StopAsync(server);
            }
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static Process StartLeafOnlyServer(string leafPath, string keyPath)
    {
        string executable = Environment.GetEnvironmentVariable("FDO_STANDARD_TLS_TEST_SERVER")
            ?? throw new InvalidOperationException("The private TLS test requires the hosted OpenSSL executable.");
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
        };
        foreach (string argument in new[]
        {
            "s_server", "-accept", "127.0.0.1:0", "-naccept", "1", "-cert", leafPath, "-key", keyPath,
            "-rev", "-alpn", "http/1.1", "-no-CAfile", "-no-CApath", "-no-CAstore",
        })
        {
            start.ArgumentList.Add(argument);
        }

        return Process.Start(start) ?? throw new InvalidOperationException("Could not start the leaf-only server.");
    }

    private static async Task<IPEndPoint> ReadLoopbackAddressAsync(Process server, CancellationToken token)
    {
        const string prefix = "ACCEPT ";
        while (await server.StandardOutput.ReadLineAsync(token) is { } line)
        {
            if (line.StartsWith(prefix, StringComparison.Ordinal) &&
                IPEndPoint.TryParse(line.AsSpan(prefix.Length).Trim(), out IPEndPoint? endpoint) &&
                endpoint.Address.Equals(IPAddress.Loopback) && endpoint.Port != 0)
            {
                return endpoint;
            }
        }

        throw new InvalidOperationException("The leaf-only server did not start a loopback listener.");
    }

    private static async Task VerifyWindowsTlsModulesAsync()
    {
        using Process process = Process.GetCurrentProcess();
        foreach (string variable in new[] { "FDO_STANDARD_TLS_PROVIDER", "FDO_STANDARD_DH_PROVIDER" })
        {
            string path = Environment.GetEnvironmentVariable(variable)
                ?? throw new InvalidOperationException($"Missing the explicit provider path in {variable}.");
            await Assert.That(process.Modules.Cast<ProcessModule>().Any(module =>
                string.Equals(module.FileName, path, StringComparison.OrdinalIgnoreCase))).IsTrue();
        }
    }
#endif

    private static X509Certificate2 CreateLeaf(
        RSA key, X509Certificate2 issuer, DateTimeOffset now, string? issuerUri, bool clientOnly)
    {
        var request = new CertificateRequest($"CN={DnsName}", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(DnsName);
        request.CertificateExtensions.Add(names.Build());
        string usage = clientOnly ? "1.3.6.1.5.5.7.3.2" : "1.3.6.1.5.5.7.3.1";
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(usage) }, false));
        if (issuerUri is not null)
        {
            request.CertificateExtensions.Add(CaIssuers(issuerUri));
        }

        return request.Create(issuer, now.AddHours(-1), now.AddHours(1), [2]);
    }

    private static X509Extension CaIssuers(string uri)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("1.3.6.1.5.5.7.48.2");
            writer.WriteCharacterString(UniversalTagNumber.IA5String, uri, new Asn1Tag(TagClass.ContextSpecific, 6));
        }

        return new X509Extension("1.3.6.1.5.5.7.1.1", writer.Encode(), false);
    }
}
