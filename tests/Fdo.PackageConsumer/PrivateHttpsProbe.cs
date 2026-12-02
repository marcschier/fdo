// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Initialization;
using Fdo.Samples;
using Fdo.Transport;
using Fdo.Transport.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;
using Microsoft.Extensions.Logging;

namespace Fdo.PackageConsumer;

internal static class PrivateHttpsProbe
{
    public static async Task RunAsync()
    {
        await RunAsync(advertiseAlpn: true).ConfigureAwait(false);
        await RunAsync(advertiseAlpn: false).ConfigureAwait(false);
    }

    private static async Task RunAsync(bool advertiseAlpn)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using RSA rootKey = RSA.Create(2048);
        using RSA wrongRootKey = RSA.Create(2048);
        using RSA serverKey = RSA.Create(2048);
        using X509Certificate2 root = CreateAuthority($"FDO consumer TLS root {Guid.NewGuid():N}", rootKey, now);
        using X509Certificate2 wrongRoot = CreateAuthority("Unrelated consumer TLS root", wrongRootKey, now);
        var issuance = new CertificateRequest("CN=FDO consumer TLS peer", serverKey, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var addresses = new SubjectAlternativeNameBuilder();
        addresses.AddIpAddress(IPAddress.Loopback);
        addresses.AddDnsName(HttpReplacementProbe.OwnerHost);
        issuance.CertificateExtensions.Add(addresses.Build());
        issuance.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.1") }, critical: false));
        using X509Certificate2 leaf = issuance.Create(root, now.AddMinutes(-4), now.AddMinutes(55), [1]);
        using X509Certificate2 server = BindServerKey(leaf, serverKey);

        using var fixture = new ManufacturingFixture();
        using FdoManufacturerInitializeSession manufacturer = fixture.CreateManufacturer();
        using var binding = FdoHttpServerSession.ForManufacturer(manufacturer, ManufacturingFixture.MaxMessageSize);
        using var gate = new SemaphoreSlim(1, 1);
        int requests = 0;
        await using WebApplication app = CreateLoopbackServer(server, advertiseAlpn);
        app.Run(context =>
        {
            ITlsApplicationProtocolFeature negotiated = context.Features.Get<ITlsApplicationProtocolFeature>()
                ?? throw new InvalidOperationException("The private HTTPS fixture did not report ALPN.");
            ReadOnlySpan<byte> expected = advertiseAlpn ? "http/1.1"u8 : ReadOnlySpan<byte>.Empty;
            if (!negotiated.ApplicationProtocol.Span.SequenceEqual(expected))
            {
                throw new InvalidOperationException("The private HTTPS fixture negotiated the wrong ALPN mode.");
            }

            Interlocked.Increment(ref requests);
            return HttpLoopback.Program.ProcessAsync(context, binding, gate);
        });
        await app.StartAsync(timeout.Token).ConfigureAwait(false);

        var address = new Uri(app.Urls.Single());
        var trust = new FdoHttpPrivateTrust(root.RawData);
        await RequireTlsRejectionAsync(address, new FdoHttpPrivateTrust(wrongRoot.RawData), timeout.Token)
            .ConfigureAwait(false);
        Uri wrongName = new UriBuilder(address) { Host = "localhost" }.Uri;
        await RequireTlsRejectionAsync(wrongName, trust, timeout.Token).ConfigureAwait(false);
        if (Volatile.Read(ref requests) != 0 || manufacturer.PersistedVoucher is not null)
        {
            throw new InvalidOperationException("An untrusted HTTPS peer received a Device Initialize POST.");
        }

        FdoDeviceInitializeCredential credential =
            await fixture.InitializeAsync(address, trust, timeout.Token).ConfigureAwait(false);
        await gate.WaitAsync(timeout.Token).ConfigureAwait(false);
        gate.Release();
        if (Volatile.Read(ref requests) != 2 || credential.ProtocolVersion != 200 || !manufacturer.DoneHandoffConfirmed)
        {
            throw new InvalidOperationException("Private HTTPS did not complete exactly two FDO 2.0 DI requests.");
        }

        fixture.Transfer(credential);
        string alpn = advertiseAlpn ? "with ALPN" : "without ALPN";
        Console.WriteLine($"Packed Standard private HTTPS DI passed {alpn}; wrong CA and name sent no POST.");
        if (advertiseAlpn && Environment.GetEnvironmentVariable("FDO_PACKAGE_CONSUMER_WINDOWS_SYSTEM_TRUST") == "1")
        {
            if (!OperatingSystem.IsWindows() ||
                Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
                Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted")
            {
                throw new InvalidOperationException("The system-trust test requires a GitHub-hosted Windows runner.");
            }

            await RunWindowsSystemTrustAsync(address, root, server, timeout.Token).ConfigureAwait(false);
            if (Volatile.Read(ref requests) != 2)
            {
                throw new InvalidOperationException("A rejected system-trust connection sent a POST.");
            }
        }

        await app.StopAsync(timeout.Token).ConfigureAwait(false);
        if (advertiseAlpn)
        {
            await HttpReplacementProbe.RunPrivateHttpsAsync(server, trust).ConfigureAwait(false);
        }
    }

    private static async Task RunWindowsSystemTrustAsync(
        Uri loopback, X509Certificate2 root, X509Certificate2 server, CancellationToken token)
    {
        await RequireBoundSystemTrustRejectionAsync(HttpReplacementProbe.OwnerHost).ConfigureAwait(false);
        using var rootCertificate = new X509Certificate2(root.RawData);
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
        if (ContainsRoot())
        {
            throw new InvalidOperationException("The fresh fixture root is already in the current user's store.");
        }

        try
        {
            store.Add(rootCertificate);
            await RequireBoundSystemTrustRejectionAsync("wrong-packed-standard-owner.invalid").ConfigureAwait(false);
            await HttpReplacementProbe.RunSystemHttpsAsync(server).ConfigureAwait(false);
        }
        finally
        {
            store.Remove(rootCertificate);
            if (ContainsRoot())
            {
                throw new InvalidOperationException("The temporary fixture root remains in the current user's store.");
            }
        }

        Console.WriteLine("Packed Standard approved-IP system HTTPS rejected untrusted CA and wrong name before POST.");

        bool ContainsRoot()
        {
            X509Certificate2Collection certificates = store.Certificates;
            try
            {
                return certificates.Any(certificate =>
                    string.Equals(certificate.Thumbprint, rootCertificate.Thumbprint, StringComparison.Ordinal));
            }
            finally
            {
                foreach (X509Certificate2 certificate in certificates)
                {
                    certificate.Dispose();
                }
            }
        }

        async Task RequireBoundSystemTrustRejectionAsync(string host)
        {
            Uri target = new UriBuilder(loopback) { Host = host, Path = "/fdo/200/msg/10" }.Uri;
            using var client = FdoHttpClient.CreatePaired(resolvedEndpoint:
                new IPEndPoint(IPAddress.Loopback, target.Port));
            using var request = new HttpRequestMessage(HttpMethod.Post, target)
            {
                Content = new ByteArrayContent([0x81, 0x41, 0xf6]),
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/cbor");
            try
            {
                using HttpResponseMessage response = await client.SendAsync(
                    request, ManufacturingFixture.MaxMessageSize, token).ConfigureAwait(false);
            }
            catch (HttpRequestException exception) when (exception.InnerException is AuthenticationException)
            {
                return;
            }

            throw new InvalidOperationException("Expected approved-IP system TLS to reject the certificate.");
        }
    }

    internal static WebApplication CreateLoopbackServer(
        X509Certificate2 certificate, bool advertiseAlpn, string? expectedServerName = null)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0, endpoint =>
        {
            endpoint.Protocols = HttpProtocols.Http1;
            endpoint.UseHttps(options =>
            {
                options.ServerCertificate = certificate;
                if (expectedServerName is not null)
                {
                    options.ServerCertificateSelector = (_, name) =>
                        string.Equals(name, expectedServerName, StringComparison.Ordinal) ? certificate :
                        throw new InvalidOperationException("The direct HTTPS client did not send the Owner DNS name.");
                }

                if (!advertiseAlpn)
                {
                    options.OnAuthenticate = (_, tls) => tls.ApplicationProtocols = null;
                }
            });
        }));
        return builder.Build();
    }

    private static X509Certificate2 BindServerKey(X509Certificate2 leaf, RSA key)
    {
        X509Certificate2 certificate = leaf.CopyWithPrivateKey(key);
        if (!OperatingSystem.IsWindows())
        {
            return certificate;
        }

        using (certificate)
        {
            // Schannel needs a user key container for the loopback server key.
            const string password = "fdo-loopback-fixture";
            byte[] pkcs12 = certificate.Export(X509ContentType.Pkcs12, password);
            try
            {
                return new X509Certificate2(pkcs12, password, X509KeyStorageFlags.UserKeySet);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs12);
            }
        }
    }

    private static async Task RequireTlsRejectionAsync(Uri address, FdoHttpPrivateTrust trust, CancellationToken token)
    {
        using var device = new ManufacturingFixture();
        try
        {
            _ = await device.InitializeAsync(address, trust, token).ConfigureAwait(false);
        }
        catch (FdoTransportException exception) when (exception.Failure == FdoTransportFailure.Network &&
            exception.InnerException is HttpRequestException { InnerException: AuthenticationException })
        {
            return;
        }

        throw new InvalidOperationException("Expected private HTTPS certificate validation to reject the peer.");
    }

    private static X509Certificate2 CreateAuthority(string name, RSA key, DateTimeOffset now)
    {
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, critical: true));
        return request.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(1));
    }
}
