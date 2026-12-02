// Copyright (c) marcschier. Licensed under the MIT License.

#if FDO_NATIVE_TRANSPORT_PROBE
extern alias PortablePrimitives;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using PortablePrimitives::Fdo.StandardCryptoProbe;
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
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri is not { } target || request.Content is not { } content ||
                !string.Equals(target.GetLeftPart(UriPartial.Authority), origin.GetLeftPart(UriPartial.Authority),
                    StringComparison.Ordinal) ||
                request.Method != HttpMethod.Post || request.Version != HttpVersion.Version11 ||
                content.Headers.ContentType?.MediaType != "application/cbor")
            {
                throw new InvalidOperationException("The fixture accepts only a CBOR POST to the approved origin.");
            }

            byte[] body = await content.ReadAsByteArrayAsync(cancellationToken);
            string authorization = request.Headers.TryGetValues("Authorization", out IEnumerable<string>? values)
                ? values.Single() : string.Empty;
            if (authorization.Any(character => character is < ' ' or > '~'))
            {
                throw new InvalidDataException("The fixture received a non-ASCII authorization value.");
            }

            string token = authorization.Length == 0 ? string.Empty : $"Authorization: {authorization}\r\n";
            string length = body.Length.ToString(CultureInfo.InvariantCulture);
            byte[] headers = Encoding.ASCII.GetBytes(
                $"POST {target.PathAndQuery} HTTP/1.1\r\nHost: {target.Authority}\r\n" +
                $"Content-Type: application/cbor\r\n{token}Content-Length: {length}\r\nConnection: close\r\n\r\n");
            FdoBoundedHttpResponse.Response reply = await LinuxPrivateTlsProbe.ExchangeHttpResponseAsync(
                new IPEndPoint(IPAddress.Loopback, origin.Port), origin.IdnHost, root, [.. headers, .. body],
                limit, cancellationToken);
            var response = new HttpResponseMessage((HttpStatusCode)reply.StatusCode)
            {
                Content = new ByteArrayContent(reply.Body),
                RequestMessage = request,
                Version = HttpVersion.Version11,
            };
            foreach (string field in new[] { "Content-Type", "Message-Type", "Authorization" })
            {
                if (reply.Headers.TryGetValue(field, out string? value))
                {
                    if (field == "Content-Type")
                    {
                        response.Content.Headers.Add(field, value);
                    }
                    else
                    {
                        response.Headers.TryAddWithoutValidation(field, value);
                    }
                }
            }

            return response;
        }
    }
}
#endif
