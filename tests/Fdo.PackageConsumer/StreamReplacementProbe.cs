// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Enrollment;
using Fdo.Initialization;
using Fdo.RecoveryProbe;
using Fdo.Transport;

namespace Fdo.PackageConsumer;

internal static class StreamReplacementProbe
{
    public static async Task RunAsync((X509Certificate2 Server, X509Certificate2 Root)? tls = null)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        DirectoryInfo directory = Directory.CreateTempSubdirectory("fdo-packed-stream-");
        try
        {
            await RecoveryProbe.Program.RunReplacementFixtureAsync(new RecoveryJournal(directory.FullName),
                "packed-stream", (owner, device, _, _, token) => ExchangeAsync(owner, device, token),
                Fdo11CipherSuite.A128Gcm, RecoveryProbe.Program.OwnerKeyProfile.Ecdsa, timeout.Token)
                .ConfigureAwait(false);
        }
        finally
        {
            directory.Delete(recursive: true);
        }

        async Task ExchangeAsync(Fdo11OwnerReplacementSession owner, Fdo11DeviceReplacementSession device,
            CancellationToken token)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            await Task.WhenAll(ServeAsync(listener, owner, token),
                ConnectAsync((IPEndPoint)listener.LocalEndpoint, device, token)).ConfigureAwait(false);
            if (owner.CommittedReplacement is not { } commit || !owner.CommitStarted ||
                !device.Done2Authenticated ||
                !device.TryGetCompletedCredential(out FdoDeviceInitializeCredential? credential) ||
                credential.ProtocolVersion != 101 ||
                !credential.DeviceGuid.Span.SequenceEqual(commit.ReplacementDeviceGuid.Span) ||
                !credential.EncodedVoucherHeaderTag.Span.SequenceEqual(commit.EncodedVoucherHeaderTag.Span))
            {
                throw new InvalidOperationException("The packed stream roles did not agree on the replacement.");
            }

            string transport = tls is null ? "TCP" : "host-authenticated TLS";
            Console.WriteLine(
                $"Packed Standard TO2 over {transport} authenticated Done2 and matched the Owner commit.");
        }

        async Task ServeAsync(TcpListener listener, Fdo11OwnerReplacementSession owner, CancellationToken token)
        {
            using TcpClient peer = await listener.AcceptTcpClientAsync(token).ConfigureAwait(false);
            await using NetworkStream network = peer.GetStream();
            await using var secure = tls is null ? null : new SslStream(network, leaveInnerStreamOpen: true);
            if (secure is not null && tls is { } authentication)
            {
                await secure.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = authentication.Server,
                }, token).ConfigureAwait(false);
            }

            await Fdo11Stream.ServeOwnerReplacementAsync(owner, (Stream?)secure ?? network, token)
                .ConfigureAwait(false);
        }

        async Task ConnectAsync(IPEndPoint endpoint, Fdo11DeviceReplacementSession device, CancellationToken token)
        {
            using var client = new TcpClient();
            await client.ConnectAsync(endpoint.Address, endpoint.Port, token).ConfigureAwait(false);
            await using NetworkStream network = client.GetStream();
            await using var secure = tls is null ? null : new SslStream(network, leaveInnerStreamOpen: true);
            if (secure is not null && tls is { } authentication)
            {
                var policy = new X509ChainPolicy
                {
                    TrustMode = X509ChainTrustMode.CustomRootTrust,
                    RevocationMode = X509RevocationMode.NoCheck,
                    DisableCertificateDownloads = true,
                };
                policy.CustomTrustStore.Add(authentication.Root);
                policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
                await secure.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = HttpReplacementProbe.OwnerHost,
                    CertificateChainPolicy = policy,
                }, token).ConfigureAwait(false);
            }

            await Fdo11Stream.RunDeviceReplacementAsync(device, (Stream?)secure ?? network, token)
                .ConfigureAwait(false);
        }
    }
}
