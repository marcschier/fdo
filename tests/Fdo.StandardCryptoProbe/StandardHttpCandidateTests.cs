// Copyright (c) marcschier. Licensed under the MIT License.

extern alias PortablePrimitives;

using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using PortablePrimitives::Fdo.StandardCryptoProbe;
using PortablePrimitives::Fdo.Transport.Http;

namespace Fdo.StandardCryptoProbe;

[UnsupportedOSPlatform("browser")]
public sealed class StandardHttpCandidateTests
{
    private const string TlsHost = "fdo-standard-probe.invalid";
    private const string ChunkedResponse = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    private static readonly byte[] s_postBody = [0x82, 0x01, 0x02];

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Windows)]
    public async Task StandardPrivateTlsSetsAnExclusiveRootAndDisablesIssuerDownloadsBeforeHandshake()
    {
        using X509Certificate2 root = CreateAuthority("FDO Standard exclusive TLS root");
        var options = new SslClientAuthenticationOptions { TargetHost = TlsHost };
        FdoStandardPrivateTlsPolicy.Apply(options, root);
        X509ChainPolicy policy = options.CertificateChainPolicy
            ?? throw new InvalidOperationException("The private TLS policy was not installed.");

        await Assert.That(policy.TrustMode).IsEqualTo(X509ChainTrustMode.CustomRootTrust);
        await Assert.That(policy.DisableCertificateDownloads).IsTrue();
        await Assert.That(policy.RevocationMode).IsEqualTo(X509RevocationMode.NoCheck);
        await Assert.That(policy.CustomTrustStore.Count).IsEqualTo(1);
        await Assert.That(policy.CustomTrustStore[0].RawData.AsSpan().SequenceEqual(root.RawData)).IsTrue();
        await Assert.That(policy.ApplicationPolicy.Count).IsEqualTo(1);
        await Assert.That(policy.ApplicationPolicy[0].Value).IsEqualTo("1.3.6.1.5.5.7.3.1");
    }

    [Test]
    public async Task HttpClientHandlerSendsHttp11AndDoesNotReplayPostAfterPeerEof()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using HttpClient client = StandardHttpCandidate.CreateClient();
        using HttpRequestMessage request = CreatePost(listener);
        Task<HttpResponseMessage> sending = StandardHttpCandidate.SendAsync(client, request, deadline.Token);

        using (Socket peer = await listener.AcceptSocketAsync(deadline.Token))
        {
            await using var stream = new NetworkStream(peer);
            await VerifyRequestAsync(stream, expectedAuthority: null, deadline.Token);
        }

        await RequireFailureAsync<HttpRequestException>(sending);
        await Assert.That(listener.Pending()).IsFalse();
    }

    [Test]
    [Arguments("1;\r\nx\r\n0\r\n\r\n")]
    [Arguments("1;name=\r\nx\r\n0\r\n\r\n")]
    [Arguments("1;name=\"unfinished\r\nx\r\n0\r\n\r\n")]
    [Arguments("1;name=token\r\nx\r\n0\r\nNot a header\r\n\r\n")]
    public async Task ChunkedResponseRejectsMalformedExtensionsAndTrailerFields(string body)
    {
        await RequireFailureAsync<InvalidDataException>(ReadChunkedAsync(body));
    }

    [Test]
    [Arguments(0)]
    [Arguments(1)]
    public async Task ChunkExtensionsAndTrailersShareTheResponseMetadataLimit(int excess)
    {
        string prefix = $"1;label={new string('a', 8192)}\r\nx\r\n0\r\nExample: ";
        const string end = "\r\n\r\n";
        int trailerValueLength = 16 * 1024 - (ChunkedResponse.Length + prefix.Length - 1 + end.Length);
        Task<FdoBoundedHttpResponse.Response> reading = ReadChunkedAsync(
            prefix + new string('b', trailerValueLength + excess) + end);
        if (excess == 0)
        {
            FdoBoundedHttpResponse.Response response = await reading;
            await Assert.That(response.Body.AsSpan().SequenceEqual("x"u8)).IsTrue();
            await Assert.That(response.Headers.ContainsKey("Example")).IsFalse();
        }
        else
        {
            await RequireFailureAsync<InvalidDataException>(reading);
        }
    }

    [Test]
    public async Task ChunkedResponseRequiresATerminatingTrailerBoundary()
    {
        await RequireFailureAsync<EndOfStreamException>(ReadChunkedAsync("1\r\nx\r\n0\r\nExample: value\r\n"));
    }

    [Test]
    [Arguments("Message-Type", "255")]
    [Arguments("Authorization", "Bearer fixture")]
    [Arguments("Content-Type", "application/cbor")]
    [Arguments("Content-Length", "1")]
    [Arguments("Transfer-Encoding", "chunked")]
    [Arguments("Content-Encoding", "gzip")]
    [Arguments("Location", "/elsewhere")]
    public async Task ResponseRejectsRepeatedFieldsUsedByFramingOrFdo(string field, string value)
    {
        string duplicate = $"{field}: {value}\r\n{field.ToLowerInvariant()}: {value}\r\n";
        string response = $"HTTP/1.1 200 OK\r\n{duplicate}\r\nx";
        InvalidDataException failure = await RequireFailureAsync<InvalidDataException>(ReadResponseAsync(response));
        await Assert.That(failure.Message)
            .IsEqualTo("An HTTP framing or FDO response header occurred more than once.");
    }

    private static Task<FdoBoundedHttpResponse.Response> ReadChunkedAsync(string body) =>
        ReadResponseAsync(ChunkedResponse + body);

    private static async Task<FdoBoundedHttpResponse.Response> ReadResponseAsync(string response)
    {
        using var wire = new MemoryStream(Encoding.ASCII.GetBytes(response));
        return await FdoBoundedHttpResponse.ReadAsync(
            (buffer, token) => wire.ReadAsync(buffer, 0, buffer.Length, token), 1, CancellationToken.None);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task DirectStandardHttpKeepsDnsAuthorityAndDoesNotFollowRedirectOrReplayAfterEof(bool redirect)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var redirectTarget = new TcpListener(IPAddress.Loopback, 0);
        redirectTarget.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        string authority = FormattableString.Invariant($"{TlsHost}:{endpoint.Port}");
        using HttpRequestMessage request = StandardHttpCandidate.CreatePost(
            new Uri($"http://{authority}/fdo/101/msg/30"), s_postBody);
        var exchange = new FdoStandardHttpExchange(endpoint, default, null);
        Task<HttpResponseMessage> sending = exchange.SendAsync(request, s_postBody.Length, deadline.Token);

        using (Socket peer = await listener.AcceptSocketAsync(deadline.Token))
        {
            await using var stream = new NetworkStream(peer);
            await VerifyRequestAsync(stream, authority, deadline.Token);
            if (redirect)
            {
                string fields = $"HTTP/1.1 302 Found\r\nLocation: http://{redirectTarget.LocalEndpoint}/elsewhere\r\n";
                byte[] headers = Encoding.ASCII.GetBytes(fields + "Content-Length: 100\r\n\r\n");
                await stream.WriteAsync(headers, deadline.Token);
                using HttpResponseMessage response = await sending.WaitAsync(deadline.Token);
                await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Found);
                await Assert.That(response.Headers.Location?.AbsolutePath).IsEqualTo("/elsewhere");
                await Assert.That(response.RequestMessage == request).IsTrue();
            }
        }

        if (!redirect)
        {
            await RequireFailureAsync<HttpRequestException>(sending.WaitAsync(deadline.Token));
        }

        await Assert.That(listener.Pending()).IsFalse();
        await Assert.That(redirectTarget.Pending()).IsFalse();
    }

    [Test]
    [Arguments("verified")]
    [Arguments("no-alpn")]
    [Arguments("wrong-root")]
    [Arguments("wrong-name")]
    [Arguments("wrong-pin")]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Linux)]
    public async Task BoundStandardSystemTlsAuthenticatesDnsNameAndPinBeforePosting(string scenario)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using X509Certificate2 root = CreateAuthority("FDO Standard isolated system trust");
        using X509Certificate2 wrongRoot = CreateAuthority("Unrelated FDO system trust");
        using X509Certificate2 certificate = CreateTlsCertificate(root);
        DirectoryInfo directory = Directory.CreateTempSubdirectory("fdo-tls-trust-");
        try
        {
            string trust = Path.Combine(directory.FullName, "roots.pem");
            string bundle = (scenario == "wrong-root" ? wrongRoot : root).ExportCertificatePem();
            await File.WriteAllTextAsync(trust, bundle, deadline.Token);
            string name = scenario == "wrong-name" ? "wrong-fdo-probe.invalid" : TlsHost;
            var endpoint = (IPEndPoint)listener.LocalEndpoint;
            string authority = FormattableString.Invariant($"{name}:{endpoint.Port}");
            byte[] pinSource = scenario == "wrong-pin" ? root.RawData : certificate.RawData;
            string pin = scenario == "no-alpn" ? "" : Convert.ToHexString(SHA256.HashData(pinSource));
            using Process client = StandardRuntimeProbeProcess.Start(
                ["system-https", $"https://{authority}/fdo/101/msg/30", pin], info =>
                {
                    info.Environment["SSL_CERT_FILE"] = trust;
                    info.Environment["SSL_CERT_DIR"] = directory.FullName;
                });
            try
            {
                using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
                await using var secure = new SslStream(new NetworkStream(peer));
                bool succeeds = scenario is "verified" or "no-alpn";
                try
                {
                    await secure.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = certificate,
                        ApplicationProtocols = scenario == "no-alpn" ? null : [SslApplicationProtocol.Http11],
                    }, deadline.Token);
                    if (succeeds)
                    {
                        await Assert.That(secure.TargetHostName).IsEqualTo(TlsHost);
                        await VerifyRequestAsync(secure, authority, deadline.Token);
                        byte[] reply = [.. "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n"u8, 0x80];
                        await secure.WriteAsync(reply, deadline.Token);
                    }
                    else
                    {
                        int read = await secure.ReadAsync(new byte[1], deadline.Token);
                        await Assert.That(read).IsEqualTo(0);
                    }
                }
                catch (Exception exception) when (!succeeds && exception is (AuthenticationException or IOException))
                {
                    // The server may observe the client's rejection as a TLS alert or closed connection.
                }

                await client.WaitForExitAsync(deadline.Token);
                await Assert.That(client.ExitCode).IsEqualTo(succeeds ? 0 : 3);
                await Assert.That(listener.Pending()).IsFalse();
            }
            finally
            {
                await StandardRuntimeProbeProcess.StopAsync(client);
            }
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task HttpClientHandlerCancelsWhileWaitingForHeadersOrReadingBody(bool sendHeaders)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        using HttpClient client = StandardHttpCandidate.CreateClient();
        using HttpRequestMessage request = CreatePost(listener);
        Task<HttpResponseMessage> sending = StandardHttpCandidate.SendAsync(client, request, cancellation.Token);

        using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
        await using var connection = new NetworkStream(peer);
        await VerifyRequestAsync(connection, expectedAuthority: null, deadline.Token);
        if (sendHeaders)
        {
            await connection.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n"u8.ToArray(), deadline.Token);
            using HttpResponseMessage response = await sending;
            Task<Stream> opening = FdoStandardHttpContent.OpenStreamAsync(response.Content, cancellation.Token);
            await Assert.That(opening.IsCompletedSuccessfully).IsTrue();
            await using Stream body = await opening.WaitAsync(deadline.Token);
            Task read = body.ReadAsync(new byte[1].AsMemory(), cancellation.Token).AsTask();
            await Assert.That(read.IsCompleted).IsFalse();
            cancellation.Cancel();
            await RequireFailureAsync<OperationCanceledException>(read.WaitAsync(deadline.Token));
        }
        else
        {
            cancellation.Cancel();
            await RequireFailureAsync<OperationCanceledException>(sending.WaitAsync(deadline.Token));
        }

        await Assert.That(deadline.IsCancellationRequested).IsFalse();
        await Assert.That(listener.Pending()).IsFalse();
    }

    [Test]
    public async Task ResponseStreamOpeningReturnsCallerCancellationAndDisposesLateStream()
    {
        using var content = new PendingContent();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var cancellation = new CancellationTokenSource();
        Task<Stream> opening = FdoStandardHttpContent.OpenStreamAsync(content, cancellation.Token);
        await Assert.That(content.OpenCalls).IsEqualTo(1);
        await Assert.That(opening.IsCompleted).IsFalse();
        cancellation.Cancel();
        try
        {
            _ = await opening.WaitAsync(deadline.Token);
            throw new InvalidOperationException("The response stream opening did not cancel.");
        }
        catch (OperationCanceledException exception)
        {
            await Assert.That(exception.CancellationToken).IsEqualTo(cancellation.Token);
        }

        using var late = new DisposalObservedStream();
        content.Opening.SetResult(late);
        await late.Disposed.Task.WaitAsync(deadline.Token);
    }

    [Test]
    public async Task PreCanceledResponseStreamDoesNotStartContentFactory()
    {
        using var content = new PendingContent();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await RequireFailureAsync<OperationCanceledException>(
            FdoStandardHttpContent.OpenStreamAsync(content, cancellation.Token));
        await Assert.That(content.OpenCalls).IsEqualTo(0);
    }

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Windows | TUnit.Core.Enums.OS.Linux)]
    public async Task BoundTlsUsesDnsNameAndHttp11OnTheApprovedIp()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using X509Certificate2 root = CreateAuthority("FDO Standard TLS test root");
        using X509Certificate2 certificate = CreateTlsCertificate(root);
        IPEndPoint endpoint = (IPEndPoint)listener.LocalEndpoint;
        string authority = FormattableString.Invariant($"{TlsHost}:{endpoint.Port}");
        var received = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task request = SendTlsPostAsync(endpoint, TlsHost, authority, root, null, received.Task, deadline.Token);

        using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
        await using var tls = new SslStream(new NetworkStream(peer));
        string? serverName = null;
        await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ApplicationProtocols = [SslApplicationProtocol.Http11],
            ServerCertificateSelectionCallback = (_, host) =>
            {
                serverName = host;
                return certificate;
            },
        }, deadline.Token);

        try
        {
            await VerifyRequestAsync(tls, authority, deadline.Token);
        }
        finally
        {
            received.SetResult();
        }

        await request;
        await Assert.That(serverName).IsEqualTo(TlsHost);
        await Assert.That(tls.NegotiatedApplicationProtocol).IsEqualTo(SslApplicationProtocol.Http11);
        await Assert.That(listener.Pending()).IsFalse();
    }

    [Test]
    [Arguments("wrong-name")]
    [Arguments("wrong-root")]
    [Arguments("http2-only")]
    [Arguments("no-alpn")]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Windows | TUnit.Core.Enums.OS.Linux)]
    public async Task BoundTlsRejectsNameRootOrAlpnMismatchBeforeSending(string fault)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using X509Certificate2 root = CreateAuthority("FDO Standard TLS test root");
        using X509Certificate2 otherRoot = CreateAuthority("Unrelated TLS test root");
        using X509Certificate2 certificate = CreateTlsCertificate(root);
        IPEndPoint endpoint = (IPEndPoint)listener.LocalEndpoint;
        string target = fault == "wrong-name" ? "other-standard-probe.invalid" : TlsHost;
        string authority = FormattableString.Invariant($"{target}:{endpoint.Port}");
        bool sendingStarted = false;
        Task request = SendTlsPostAsync(endpoint, target, authority, fault == "wrong-root" ? otherRoot : root,
            () => sendingStarted = true, received: null, deadline.Token);

        using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
        await using var tls = new SslStream(new NetworkStream(peer));
        try
        {
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ApplicationProtocols = fault switch
                {
                    "http2-only" => [SslApplicationProtocol.Http2],
                    "no-alpn" => null,
                    _ => [SslApplicationProtocol.Http11],
                },
                ServerCertificate = certificate,
            }, deadline.Token);
        }
        catch (AuthenticationException)
        {
            // Either endpoint can report the TLS alert before a stream is established.
        }

        await RequireFailureAsync<AuthenticationException>(request);
        await Assert.That(sendingStarted).IsFalse();
        await Assert.That(listener.Pending()).IsFalse();
    }

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Windows | TUnit.Core.Enums.OS.Linux)]
    public async Task BoundTlsCancelsAfterClientHelloWithoutAnotherConnection()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        using X509Certificate2 root = CreateAuthority("FDO Standard TLS test root");
        IPEndPoint endpoint = (IPEndPoint)listener.LocalEndpoint;
        string authority = FormattableString.Invariant($"{TlsHost}:{endpoint.Port}");
        Task request = SendTlsPostAsync(endpoint, TlsHost, authority, root, null, null, cancellation.Token);

        using Socket peer = await listener.AcceptSocketAsync(deadline.Token);
        await using var connection = new NetworkStream(peer);
        byte[] recordType = new byte[1];
        await connection.ReadExactlyAsync(recordType, deadline.Token);
        await Assert.That(recordType[0]).IsEqualTo((byte)0x16);
        await cancellation.CancelAsync();
        await RequireFailureAsync<OperationCanceledException>(request.WaitAsync(deadline.Token));
        await Assert.That(deadline.IsCancellationRequested).IsFalse();
        await Assert.That(listener.Pending()).IsFalse();
    }

    private static async Task SendTlsPostAsync(
        IPEndPoint endpoint, string targetHost, string authority, X509Certificate2 trustedRoot,
        Action? onSending, Task? received, CancellationToken token)
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true,
        };
        policy.CustomTrustStore.Add(trustedRoot);
        policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        await using SslStream tls = await StandardHttpCandidate.OpenBoundHttp11Async(
            endpoint, targetHost, new SslClientAuthenticationOptions { CertificateChainPolicy = policy }, token);
        byte[] headers = Encoding.ASCII.GetBytes("POST /fdo/101/msg/30 HTTP/1.1\r\n" +
            $"Host: {authority}\r\nContent-Length: 3\r\nContent-Type: application/cbor\r\n\r\n");
        onSending?.Invoke();
        await tls.WriteAsync(headers, token);
        await tls.WriteAsync(s_postBody, token);
        if (received is not null)
        {
            await received.WaitAsync(token);
        }
    }

    private static X509Certificate2 CreateAuthority(string name)
    {
        using RSA key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
    }

    private static X509Certificate2 CreateTlsCertificate(X509Certificate2 root)
    {
        using RSA key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={TlsHost}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(TlsHost);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.1") }, critical: false));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 leaf = request.Create(root, now.AddHours(-1), now.AddHours(1), [1]);
        return UseTlsServerKey(leaf, key);
    }

    internal static X509Certificate2 UseTlsServerKey(X509Certificate2 leaf, RSA key)
    {
        if (!OperatingSystem.IsWindows())
        {
            return leaf.CopyWithPrivateKey(key);
        }

        using X509Certificate2 ephemeral = leaf.CopyWithPrivateKey(key);
        const string password = "fdo-loopback-fixture";
        byte[] pfx = ephemeral.Export(X509ContentType.Pkcs12, password);
        try
        {
            // Schannel needs a user key container, not the ephemeral private key.
            return new X509Certificate2(pfx, password, X509KeyStorageFlags.UserKeySet);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfx);
        }
    }

    private static HttpRequestMessage CreatePost(TcpListener listener) =>
        StandardHttpCandidate.CreatePost(new Uri($"http://{listener.LocalEndpoint}/fdo/101/msg/30"), s_postBody);

    private static async Task VerifyRequestAsync(Stream stream, string? expectedAuthority, CancellationToken token)
    {
        byte[] header = new byte[4096];
        int length = 0;
        do
        {
            if (length == header.Length)
            {
                throw new InvalidDataException("The request headers exceeded the fixture limit.");
            }

            await stream.ReadExactlyAsync(header.AsMemory(length, 1), token);
            length++;
        }
        while (length < 4 || !header.AsSpan(length - 4, 4).SequenceEqual("\r\n\r\n"u8));

        string fields = Encoding.ASCII.GetString(header, 0, length);
        await Assert.That(fields.StartsWith("POST /fdo/101/msg/30 HTTP/1.1\r\n", StringComparison.Ordinal)).IsTrue();
        await Assert.That(fields.Contains("\r\nContent-Length: 3\r\n", StringComparison.OrdinalIgnoreCase)).IsTrue();
        await Assert.That(fields.Contains("\r\nExpect:", StringComparison.OrdinalIgnoreCase)).IsFalse();
        if (expectedAuthority is not null)
        {
            await Assert.That(fields.Contains($"\r\nHost: {expectedAuthority}\r\n", StringComparison.Ordinal)).IsTrue();
        }

        byte[] body = new byte[s_postBody.Length];
        await stream.ReadExactlyAsync(body, token);
        await Assert.That(body.AsSpan().SequenceEqual(s_postBody)).IsTrue();
    }

    private static async Task<T> RequireFailureAsync<T>(Task operation)
        where T : Exception
    {
        try
        {
            await operation;
        }
        catch (T exception)
        {
            return exception;
        }

        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }

    private sealed class PendingContent : HttpContent
    {
        public TaskCompletionSource<Stream> Opening { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int OpenCalls { get; private set; }

        protected override Task<Stream> CreateContentReadStreamAsync()
        {
            OpenCalls++;
            return Opening.Task;
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            throw new InvalidOperationException("The stream-opening path must not buffer this fixture.");

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private sealed class DisposalObservedStream : MemoryStream
    {
        public TaskCompletionSource Disposed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing)
            {
                Disposed.TrySetResult();
            }
        }
    }
}
