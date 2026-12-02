// Copyright (c) marcschier. Licensed under the MIT License.

#if FDO_NATIVE_TRANSPORT_PROBE
extern alias PortablePrimitives;

using System;
using System.Net;
using System.Net.Http;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using PortablePrimitives::Fdo.Transport.Http;

namespace Fdo.Tests.Transport;

[UnsupportedOSPlatform("browser")]
internal static class StandardNativeHttpProbe
{
    public static X509Certificate2 CreateRoot()
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN=FDO transport probe CA {Guid.NewGuid():N}", rsa,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
    }

    public static X509Certificate2 CreateServerCertificate(X509Certificate2 root, string host)
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN={host}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(host);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.1") }, critical: false));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 leaf = request.Create(root, now.AddHours(-1), now.AddHours(1), [1]);
        X509Certificate2 certificate = leaf.CopyWithPrivateKey(rsa);
        if (!OperatingSystem.IsWindows())
        {
            return certificate;
        }

        using (certificate)
        {
            const string password = "fdo-loopback-fixture";
            byte[] pfx = certificate.Export(X509ContentType.Pkcs12, password);
            try
            {
                return X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.UserKeySet);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pfx);
            }
        }
    }

    internal sealed class Handler(Uri origin, byte[] root, int limit)
        : DelegatingHandler(new HttpClientHandler { AllowAutoRedirect = false })
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri is not { } target ||
                !string.Equals(target.GetLeftPart(UriPartial.Authority), origin.GetLeftPart(UriPartial.Authority),
                    StringComparison.Ordinal))
            {
                throw new InvalidOperationException("The fixture accepts only a CBOR POST to the approved origin.");
            }

            var exchange = new FdoStandardHttpExchange(new IPEndPoint(IPAddress.Loopback, origin.Port), root, null);
            return exchange.SendAsync(request, limit, cancellationToken);
        }
    }
}
#endif
