// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Linq;
using System.Net;
using System.Net.Http;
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
using Microsoft.Extensions.Logging;

namespace Fdo.PackageConsumer;

internal static class PrivateHttpsProbe
{
    public static async Task RunAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using RSA rootKey = RSA.Create(2048);
        using RSA wrongRootKey = RSA.Create(2048);
        using RSA serverKey = RSA.Create(2048);
        using X509Certificate2 root = CreateAuthority("FDO consumer TLS root", rootKey, now);
        using X509Certificate2 wrongRoot = CreateAuthority("Unrelated consumer TLS root", wrongRootKey, now);
        var issuance = new CertificateRequest("CN=FDO consumer TLS peer", serverKey, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var addresses = new SubjectAlternativeNameBuilder();
        addresses.AddIpAddress(IPAddress.Loopback);
        issuance.CertificateExtensions.Add(addresses.Build());
        issuance.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.1") }, critical: false));
        using X509Certificate2 leaf = issuance.Create(root, now.AddMinutes(-4), now.AddMinutes(55), [1]);
        using X509Certificate2 server = leaf.CopyWithPrivateKey(serverKey);

        using var fixture = new ManufacturingFixture();
        using FdoManufacturerInitializeSession manufacturer = fixture.CreateManufacturer();
        using var binding = FdoHttpServerSession.ForManufacturer(manufacturer, ManufacturingFixture.MaxMessageSize);
        using var gate = new SemaphoreSlim(1, 1);
        int requests = 0;
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0, endpoint =>
        {
            endpoint.Protocols = HttpProtocols.Http1AndHttp2;
            endpoint.UseHttps(server);
        }));
        await using WebApplication app = builder.Build();
        app.Run(context =>
        {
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
        await app.StopAsync(timeout.Token).ConfigureAwait(false);
        Console.WriteLine("Packed Standard private HTTPS DI passed; wrong CA and wrong name sent no POST.");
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
