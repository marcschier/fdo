// Copyright (c) marcschier. Licensed under the MIT License.

extern alias PortablePrimitives;

using System;
using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using PortablePrimitives::Fdo.StandardCryptoProbe;

namespace Fdo.StandardCryptoProbe;

[UnsupportedOSPlatform("browser")]
public sealed class PrivateChainTests
{
    private const string DnsName = "standard-private-chain.invalid";
    private const int IssuerNotFound = 20;
    private const int InvalidPurpose = 26;
    private const int HostnameMismatch = 62;
    private const uint UntrustedRoot = 0x800B0109;
    private const uint IncompleteChain = 0x800B010A;
    private const uint NameMismatch = 0x800B010F;
    private const uint WrongUsage = 0x800B0110;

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

        var request = new CertificateRequest($"CN={DnsName}", leafKey, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(DnsName);
        request.CertificateExtensions.Add(names.Build());
        string usage = scenario == "client-only" ? "1.3.6.1.5.5.7.3.2" : "1.3.6.1.5.5.7.3.1";
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(usage) }, false));
        request.CertificateExtensions.Add(CaIssuers(issuerUri));
        using X509Certificate2 leaf = request.Create(issuer, now.AddHours(-1), now.AddHours(1), [2]);

        byte[] anchor = scenario == "wrong-root" ? unrelated.RawData : root.RawData;
        byte[]? suppliedIssuer = scenario == "missing-issuer" ? null : issuer.RawData;
        string target = scenario == "wrong-name" ? "other-private-chain.invalid" : DnsName;
        if (OperatingSystem.IsWindows())
        {
            uint actual = WindowsPrivateChainProbe.VerifyServer(leaf.RawData, anchor, suppliedIssuer, target);
            if (expectedWindows == UntrustedRoot && actual == IncompleteChain)
            {
                actual = UntrustedRoot;
            }

            await Assert.That(actual).IsEqualTo(expectedWindows);
        }
        else
        {
            int actual = LinuxPrivateChainProbe.VerifyServer(leaf.RawData, anchor, suppliedIssuer, target);
            await Assert.That(actual).IsEqualTo(expectedOpenSsl);
        }

        await Assert.That(listener.Pending()).IsFalse();
    }

    private static CertificateRequest Authority(string name, RSA key, int pathLength)
    {
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, pathLength, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        return request;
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
