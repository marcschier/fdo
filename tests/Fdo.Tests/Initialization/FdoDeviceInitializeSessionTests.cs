// Copyright (c) marcschier. Licensed under the MIT License.

#if FDO_NATIVE_TRANSPORT_PROBE
extern alias PortablePrimitives;
#endif

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
#if FDO_NATIVE_TRANSPORT_PROBE
using System.Globalization;
#endif
using System.IO;
#if FDO_NATIVE_TRANSPORT_PROBE
using System.Linq;
#endif
using System.Net;
#if FDO_NATIVE_TRANSPORT_PROBE
using System.Net.Http;
#endif
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
#if FDO_NATIVE_TRANSPORT_PROBE
using System.Text;
#endif
using System.Threading;
using System.Threading.Tasks;
using Fdo.Cryptography;
using Fdo.Enrollment;
using Fdo.Initialization;
using Fdo.Ownership;
using Fdo.Serialization;
using Fdo.Tests.Recovery;
using Fdo.Tests.Transport;
using Fdo.Transport;
using Fdo.Transport.Http;
#if FDO_NATIVE_TRANSPORT_PROBE
using PortablePrimitives::Fdo.StandardCryptoProbe;
#endif

namespace Fdo.Tests.Initialization;

[UnsupportedOSPlatform("browser")]
public sealed class FdoDeviceInitializeSessionTests
{
#if FDO_NATIVE_TRANSPORT_PROBE
    [Test]
    [Arguments(101)]
    [Arguments(200)]
    public async Task InitializesOverStandardNativeTls(int version)
    {
        const string host = "standard-fdo-di.invalid";
        const int limit = 8192;
        using var fixture = new Fixture(protocolVersion: (ushort)version);
        using var listener = new LoopbackHttpServer();
        var address = new UriBuilder(Uri.UriSchemeHttps, host, listener.Address.Port, "manufacturing/").Uri;
        fixture.AuthorizedHttpAddress = address;
        using X509Certificate2 root = CreateProbeRoot();
        using X509Certificate2 server = CreateProbeCertificate(root, host);
        using var binding = FdoHttpServerSession.ForManufacturer(fixture.Manufacturer, limit, "/manufacturing");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var hosts = new List<string?>();
        Task<IReadOnlyList<RecordedRequest>> serving = listener.ServeSessionAsync(
            binding, timeout.Token, serverCertificate: server, onHost: hosts.Add, offerHttp11Alpn: true);
        using var handler = new StandardNativeDiHandler(address, root.RawData, limit);
        using var http = new FdoHttpClient(handler);
        var httpSession = new FdoHttpClientSession(http, address, FdoProtocolKind.DeviceInitialize,
            version == 101 ? FdoProtocolVersion.V11 : FdoProtocolVersion.V20, limit);
        Task<FdoDeviceInitializeCredential> installing = fixture.Device.RunAsync(
            httpSession.CreateInitializeTransport(), timeout.Token).AsTask();

        await Task.WhenAll(serving, installing);
        IReadOnlyList<RecordedRequest> requests = await serving;
        FdoDeviceInitializeCredential installed = await installing;
        FdoManufacturerInitializeVoucher retained = fixture.HostVoucher
            ?? throw new InvalidOperationException("The Manufacturer did not persist a voucher.");
        await Assert.That(requests.Count).IsEqualTo(2);
        string prefix = $"/manufacturing/fdo/{version.ToString(CultureInfo.InvariantCulture)}/msg/";
        await Assert.That(requests[0].Uri!.AbsolutePath).IsEqualTo(prefix + "10");
        await Assert.That(requests[1].Uri!.AbsolutePath).IsEqualTo(prefix + "12");
        await Assert.That(requests[0].Authorization).IsNull();
        await Assert.That(requests[1].Authorization!.StartsWith("Bearer ", StringComparison.Ordinal)).IsTrue();
        await Assert.That(hosts.SequenceEqual(new[] { address.Authority, address.Authority })).IsTrue();
        await Assert.That(installed.ProtocolVersion).IsEqualTo((ushort)version);
        await Assert.That(installed.DeviceGuid.Span.SequenceEqual(retained.DeviceGuid.Span)).IsTrue();
        await Assert.That(fixture.HostInstalled == installed).IsTrue();
        await Assert.That(fixture.Events.IndexOf("persist") < fixture.Events.IndexOf("install")).IsTrue();
        byte[] expected = HMACSHA256.HashData(fixture.Secret, fixture.LastHmacInput!);
        FdoHashValue persisted = FdoHashValue.Decode(retained.EncodedVoucherHeaderHmac);
        await Assert.That(persisted.Encode().Span.SequenceEqual(
            new FdoHashValue(FdoHashAlgorithm.HmacSha256, expected).Encode().Span)).IsTrue();
        await Assert.That(binding.IsComplete && fixture.Manufacturer.DoneHandoffConfirmed).IsTrue();
        await Assert.That(fixture.Device.DoneReceived).IsTrue();
        await Assert.That(listener.HasPendingConnection).IsFalse();
    }

    private static X509Certificate2 CreateProbeRoot()
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=FDO transport probe CA", rsa, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
    }

    private static X509Certificate2 CreateProbeCertificate(X509Certificate2 root, string host)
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

    private sealed class StandardNativeDiHandler(Uri origin, byte[] root, int limit)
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
                throw new InvalidOperationException("The DI fixture accepts only a CBOR POST to the approved origin.");
            }

            byte[] body = await content.ReadAsByteArrayAsync(cancellationToken);
            string authorization = request.Headers.TryGetValues("Authorization", out IEnumerable<string>? values)
                ? values.Single() : string.Empty;
            if (authorization.Any(character => character is < ' ' or > '~'))
            {
                throw new InvalidDataException("The DI fixture received a non-ASCII authorization value.");
            }

            string token = authorization.Length == 0 ? string.Empty : $"Authorization: {authorization}\r\n";
            string length = body.Length.ToString(CultureInfo.InvariantCulture);
            byte[] headers = Encoding.ASCII.GetBytes(
                $"POST {target.PathAndQuery} HTTP/1.1\r\nHost: {target.Authority}\r\n" +
                $"Content-Type: application/cbor\r\n{token}Content-Length: {length}\r\nConnection: close\r\n\r\n");
            BoundedHttpResponseProbe.Response reply = await LinuxPrivateTlsProbe.ExchangeHttpResponseAsync(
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
#endif

    [Test]
    [Arguments(256)]
    [Arguments(384)]
    public async Task Fdo11CertificateBackedDiPersistsVoucherBeforeInstallingCredential(int keySize)
    {
        using var fixture = new Fixture(
            deviceCurve: keySize, manufacturerCurve: keySize, protocolVersion: 101);
        FdoDeviceInitializeCredential credential = await fixture.RunAsync();
        FdoManufacturerInitializeVoucher persisted = fixture.HostVoucher!;
        FdoManufacturerInitializeRequest request = fixture.ManufacturerRequest!;
        Fdo11VoucherCodec.Voucher voucher = Fdo11VoucherCodec.Decode(persisted.EncodedVoucher, 0, 0);

        await Assert.That(credential.ProtocolVersion).IsEqualTo((ushort)101);
        await Assert.That(request.ProtocolVersion).IsEqualTo((ushort)101);
        await Assert.That(request.CapabilityFlags.IsEmpty).IsTrue();
        await Assert.That(credential.DeviceGuid.Span.SequenceEqual(voucher.Header.DeviceGuid.Span)).IsTrue();
        await Assert.That(fixture.LastHmacInput!.AsSpan().SequenceEqual(voucher.Header.Contents.Span)).IsTrue();
        await Assert.That(fixture.Events.IndexOf("persist") < fixture.Events.IndexOf("install")).IsTrue();
        Fdo11VoucherCodec.VerifyCertificateChainHash(voucher);
    }

    [Test]
    [Arguments(256, false)]
    [Arguments(384, false)]
    [Arguments(256, true)]
    [Arguments(384, true)]
    public async Task Fdo11InstallsTheHashOfTheExactNonSpkiInitialOwnerKey(int keySize, bool cose)
    {
        using var fixture = new Fixture(
            deviceCurve: keySize, manufacturerCurve: keySize, protocolVersion: 101);
        var request = new CertificateRequest("CN=FDO initial Owner", fixture.ManufacturerKey,
            keySize == 256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 certificate = request.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(1));
        IReadOnlyList<ReadOnlyMemory<byte>> ownerChain = [certificate.RawData];
        fixture.InitialOwnerCertificates = cose ? null : ownerChain;
        fixture.UseCoseOwnerKey = cose;

        FdoDeviceInitializeCredential installed = await fixture.RunAsync();

        Fdo11VoucherCodec.Voucher retained = Fdo11VoucherCodec.Decode(fixture.HostVoucher!.EncodedVoucher, 0, 0);
        var keys = new FdoPublicKeyCodec();
        ReadOnlyMemory<byte> exactKey = cose
            ? keys.EncodeFdo11CoseKey(fixture.ManufacturerKey) : keys.EncodeCertificateChain(ownerChain);
        var digest = keySize == 256 ? FdoHashAlgorithm.Sha256 : FdoHashAlgorithm.Sha384;
        ReadOnlyMemory<byte> expectedHash = FdoHashValue.ComputeDigest(digest, exactKey.Span).Encode();
        ReadOnlyMemory<byte> spkiHash = FdoHashValue.ComputeDigest(
            digest, keys.Encode(fixture.ManufacturerKey).Span).Encode();
        await Assert.That(retained.Header.ManufacturerKey.Span.SequenceEqual(exactKey.Span)).IsTrue();
        await Assert.That(installed.EncodedManufacturerKeyHash.Span.SequenceEqual(expectedHash.Span)).IsTrue();
        await Assert.That(installed.EncodedManufacturerKeyHash.Span.SequenceEqual(spkiHash.Span)).IsFalse();
        Fdo11VoucherCodec.VerifyCertificateChainHash(retained);
    }

    [Test]
    public async Task Fdo11DeviceDoesNotInstallWhenDoneUsesTheWrongVersion()
    {
        using var fixture = new Fixture(protocolVersion: 101);
        fixture.RewriteDone = response =>
            new FdoDeviceInitializeResponse(200, response.MessageType, response.EncodedBody);

        await CatchAsync<CborContentException>(() => fixture.RunAsync());

        await Assert.That(fixture.HostVoucher).IsNotNull();
        await Assert.That(fixture.Device.DoneReceived).IsFalse();
        await Assert.That(fixture.HostInstalled).IsNull();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task Fdo11ManufacturerReturnsTerminalErrorForMalformedRequest(bool afterAppStart)
    {
        using var fixture = new Fixture(protocolVersion: 101);
        using var binding = FdoHttpServerSession.ForManufacturer(fixture.Manufacturer);
        string? token = null;
        if (afterAppStart)
        {
            ReadOnlyMemory<byte> start = new FdoDeviceInitializeCodec().EncodeFdo11AppStart(null);
            FdoHttpServerResponse credentials = await SendAsync(binding, 10, start, null);
            token = credentials.Authorization ?? throw new InvalidOperationException("DI did not allocate a token.");
            binding.ConfirmResponseSent();
        }

        byte previous = afterAppStart ? (byte)12 : (byte)10;
        byte[] malformed = [0x80];
        FdoHttpServerResponse response = await SendAsync(binding, previous, malformed, token);
        FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(response.EncodedBody);

        await Assert.That(response.MessageType).IsEqualTo((ushort)255);
        await Assert.That(response.StatusCode).IsEqualTo(500);
        await Assert.That(response.Authorization).IsEqualTo(token);
        await Assert.That(response.IsTerminal).IsTrue();
        await Assert.That(error.ErrorCode).IsEqualTo((ushort)100);
        await Assert.That(error.PreviousMessageId).IsEqualTo(previous);
        await Assert.That(fixture.Manufacturer.PreparationStarted).IsEqualTo(afterAppStart);
        await Assert.That(fixture.Manufacturer.VoucherPersistenceStarted).IsFalse();
        await Assert.That(fixture.Manufacturer.DoneHandoffConfirmed).IsFalse();
        await CatchAsync<ObjectDisposedException>(() =>
            SendAsync(binding, previous, malformed, token));

        static async Task<FdoHttpServerResponse> SendAsync(
            FdoHttpServerSession binding, byte type, ReadOnlyMemory<byte> body, string? authorization)
        {
            await using var stream = new MemoryStream(body.ToArray(), writable: false);
            return await binding.ProcessAsync(new FdoHttpServerRequest
            {
                Method = "POST",
                Target = type == 10 ? "/fdo/101/msg/10" : "/fdo/101/msg/12",
                ContentTypeValues = ["application/cbor"],
                AuthorizationValues = authorization is null ? [] : [authorization],
                ContentLength = body.Length,
                Body = stream,
            });
        }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task Fdo11InvalidTokenDoesNotReadTheBodyRevealTheTokenOrEndTheSession(bool omitToken)
    {
        using var fixture = new Fixture(protocolVersion: 101);
        using var binding = FdoHttpServerSession.ForManufacturer(fixture.Manufacturer);
        await using var start = new MemoryStream(new FdoDeviceInitializeCodec().EncodeFdo11AppStart(null).ToArray());
        FdoHttpServerResponse hello = await binding.ProcessAsync(new FdoHttpServerRequest
        {
            Method = "POST",
            Target = "/fdo/101/msg/10",
            ContentTypeValues = ["application/cbor"],
            ContentLength = start.Length,
            Body = start,
        });
        binding.ConfirmResponseSent();
        string token = hello.Authorization ?? throw new InvalidOperationException("DI did not allocate a token.");
        await using var unread = new MemoryStream();

        FdoHttpServerResponse rejected = await PostHmacAsync(unread, omitToken ? [] : ["Bearer wrong"]);

        await Assert.That(rejected.StatusCode).IsEqualTo(500);
        await Assert.That(rejected.MessageType).IsEqualTo(FdoMessageTypes.Error);
        await Assert.That(rejected.Authorization).IsNull();
        await Assert.That(rejected.IsTerminal && !rejected.EndsBinding).IsTrue();
        FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(rejected.EncodedBody);
        await Assert.That(error.ErrorCode).IsEqualTo(FdoErrorCodes.InvalidToken);
        await Assert.That(error.PreviousMessageId).IsEqualTo((byte)FdoMessageTypes.DISetHmac);
        await Assert.That(fixture.Manufacturer.VoucherPersistenceStarted).IsFalse();

        await using var malformed = new MemoryStream([0x80], writable: false);
        FdoHttpServerResponse reply = await PostHmacAsync(malformed, [token]);
        await Assert.That(reply.Authorization).IsEqualTo(token);
        await Assert.That(reply.EndsBinding).IsTrue();
        FdoErrorMessageCodec.ErrorMessage admitted = new FdoErrorMessageCodec().DecodeFdo11(reply.EncodedBody);
        await Assert.That(admitted.ErrorCode).IsEqualTo(FdoErrorCodes.MessageBodyError);

        ValueTask<FdoHttpServerResponse> PostHmacAsync(MemoryStream body, string[] authorization) =>
            binding.ProcessAsync(new FdoHttpServerRequest
            {
                Method = "POST",
                Target = "/fdo/101/msg/12",
                ContentTypeValues = ["application/cbor"],
                AuthorizationValues = authorization,
                ContentLength = body.Length,
                Body = body,
            });
    }

    [Test]
    public async Task Fdo11DeviceReportsMalformedSetCredentialsBeforeStaging()
    {
        using var fixture = new Fixture(protocolVersion: 101);
        using var listener = new LoopbackHttpServer();
        fixture.AuthorizedHttpAddress = listener.Address;
        using var binding = FdoHttpServerSession.ForManufacturer(fixture.Manufacturer);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Task<IReadOnlyList<RecordedRequest>> serving = listener.ServeSessionAsync(
            binding, timeout.Token, transformResponse: response =>
                response.MessageType == 11 ? new byte[] { 0x80 } : response.EncodedBody);

        await CatchAsync<CborContentException>(() =>
            FdoHttp.RunDeviceInitializeAsync(fixture.Device, listener.Address, 8192, timeout.Token).AsTask());
        IReadOnlyList<RecordedRequest> requests = await serving;

        await Assert.That(requests.Count).IsEqualTo(2);
        await Assert.That(requests[1].Uri!.AbsolutePath).IsEqualTo("/fdo/101/msg/255");
        await Assert.That(requests[1].Authorization).IsNotNull();
        FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(requests[1].Body);
        await Assert.That(error.ErrorCode).IsEqualTo((ushort)100);
        await Assert.That(error.PreviousMessageId).IsEqualTo((byte)11);
        await Assert.That(fixture.Device.StagingStarted).IsFalse();
        await Assert.That(fixture.Manufacturer.VoucherPersistenceStarted).IsFalse();
    }

    [Test]
    public async Task Fdo11MalformedDoneReportsOneErrorWithoutInstallingOrUndoingThePersistedVoucher()
    {
        using var fixture = new Fixture(protocolVersion: 101);
        using var listener = new LoopbackHttpServer();
        fixture.AuthorizedHttpAddress = listener.Address;
        using var binding = FdoHttpServerSession.ForManufacturer(fixture.Manufacturer);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Task<IReadOnlyList<RecordedRequest>> serving = listener.ServeSessionAsync(
            binding, timeout.Token, transformResponse: response =>
                response.MessageType == 13 ? new byte[] { 0x81, 0x00 } : response.EncodedBody, acceptFinalError: true);

        await CatchAsync<CborContentException>(() =>
            FdoHttp.RunDeviceInitializeAsync(fixture.Device, listener.Address, 8192, timeout.Token).AsTask());
        IReadOnlyList<RecordedRequest> requests = await serving;

        await Assert.That(requests.Count).IsEqualTo(3);
        RecordedRequest report = requests[2];
        await Assert.That(report.Uri!.AbsolutePath).IsEqualTo("/fdo/101/msg/255");
        string token = requests[1].Authorization ?? throw new InvalidOperationException("DI did not allocate a token.");
        await Assert.That(report.Authorization).IsEqualTo(token);
        FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(report.Body);
        await Assert.That(error.ErrorCode).IsEqualTo((ushort)100);
        await Assert.That(error.PreviousMessageId).IsEqualTo((byte)13);
        await Assert.That(fixture.Manufacturer.DoneHandoffConfirmed).IsTrue();
        await Assert.That(fixture.Manufacturer.PersistedVoucher).IsNotNull();
        await Assert.That(fixture.Device.CredentialStaged).IsTrue();
        await Assert.That(fixture.Device.DoneReceived).IsFalse();
        await Assert.That(fixture.Device.InstallationStarted).IsFalse();

        await using var body = new MemoryStream(report.Body, writable: false);
        await CatchAsync<ObjectDisposedException>(() => binding.ProcessAsync(new FdoHttpServerRequest
        {
            Method = "POST",
            Target = "/fdo/101/msg/255",
            ContentTypeValues = ["application/cbor"],
            AuthorizationValues = [token],
            ContentLength = report.Body.Length,
            Body = body,
        }).AsTask());
    }

    [Test]
    [Arguments(13)]
    [Arguments(11)]
    public async Task Fdo11StreamChecksThePrecedingMessageInAnErrorAfterDone(int previous)
    {
        using var fixture = new Fixture(protocolVersion: 101);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port, timeout.Token);
        await using NetworkStream stream = client.GetStream();
        using TcpClient server = await listener.AcceptTcpClientAsync(timeout.Token);
        await using NetworkStream peer = server.GetStream();
        Task serving = Fdo11Stream.ServeManufacturerAsync(
            fixture.Manufacturer, peer, TimeSpan.FromSeconds(10), timeout.Token).AsTask();
        var codec = new FdoDeviceInitializeCodec();
        await Fdo11StreamFraming.WriteAsync(stream, FdoMessageTypes.DIAppStart,
            null, codec.EncodeFdo11AppStart(null), timeout.Token);
        var credentials = await Fdo11StreamFraming.ReadAsync(stream, timeout.Token);
        await Assert.That(credentials?.MessageType).IsEqualTo((ushort?)FdoMessageTypes.DISetCredentials);
        FdoHashValue hmac = FdoHashValue.ComputeHmac(FdoHashAlgorithm.HmacSha256, new byte[32], [1]);
        await Fdo11StreamFraming.WriteAsync(stream, FdoMessageTypes.DISetHmac,
            null, codec.EncodeSetHmac(hmac), timeout.Token);
        var done = await Fdo11StreamFraming.ReadAsync(stream, timeout.Token);
        await Assert.That(done?.MessageType).IsEqualTo((ushort?)FdoMessageTypes.DIDone);
        ReadOnlyMemory<byte> error = new FdoErrorMessageCodec().Encode(
            FdoErrorCodes.MessageBodyError, (byte)previous, 1);
        await Fdo11StreamFraming.WriteAsync(stream, FdoMessageTypes.Error, null, error, timeout.Token);

        FdoTransportException rejected = await CatchAsync<FdoTransportException>(() => serving);
        bool correlated = previous == FdoMessageTypes.DIDone;
        await Assert.That(rejected.Failure)
            .IsEqualTo(correlated ? FdoTransportFailure.PeerError : FdoTransportFailure.InvalidRequest);
        await Assert.That(rejected.PreviousMessageId).IsEqualTo(correlated ? (byte?)previous : null);
        await Assert.That(fixture.Manufacturer.DoneHandoffConfirmed).IsTrue();
        await Assert.That(fixture.Manufacturer.PersistedVoucher).IsNotNull();
        server.Client.Shutdown(SocketShutdown.Send);
        await Assert.That(await Fdo11StreamFraming.ReadAsync(stream, timeout.Token)).IsNull();
    }

    [Test]
    [Arguments(false, 200)]
    [Arguments(true, 200)]
    [Arguments(false, 101)]
    [Arguments(true, 101)]
    public async Task InitializesOverHttpWithHostAuthorizationAndSeparateHandoff(bool hasManufacturingInfo, int version)
    {
        byte[] encodedInfo = Convert.FromHexString("6673657269616C");
        ReadOnlyMemory<byte>? manufacturingInfo = null;
        if (hasManufacturingInfo)
        {
            manufacturingInfo = encodedInfo;
        }

        using var fixture = new Fixture(manufacturingInfo: manufacturingInfo, protocolVersion: (ushort)version);
        using var listener = new LoopbackHttpServer();
        Uri address = new(listener.Address, "manufacturing/");
        fixture.AuthorizedHttpAddress = address;
        using var binding = FdoHttpServerSession.ForManufacturer(fixture.Manufacturer, 8192, "/manufacturing");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Task<IReadOnlyList<RecordedRequest>> serving = listener.ServeSessionAsync(binding, timeout.Token);

        FdoDeviceInitializeCredential credential = await FdoHttp.RunDeviceInitializeAsync(
            fixture.Device, address, 8192, timeout.Token);
        IReadOnlyList<RecordedRequest> requests = await serving;

        await Assert.That(requests.Count).IsEqualTo(2);
        string versionPath = version == 101 ? "/manufacturing/fdo/101/msg/" : "/manufacturing/fdo/200/msg/";
        await Assert.That(requests[0].Uri!.AbsolutePath).IsEqualTo(versionPath + "10");
        await Assert.That(requests[1].Uri!.AbsolutePath).IsEqualTo(versionPath + "12");
        await Assert.That(credential.ProtocolVersion).IsEqualTo((ushort)version);
        await Assert.That(requests[0].Authorization).IsNull();
        await Assert.That(requests[1].Authorization!.StartsWith("Bearer ", StringComparison.Ordinal)).IsTrue();
        await Assert.That(fixture.Events.IndexOf("device-authorize") < fixture.Events.IndexOf("stage")).IsTrue();
        await Assert.That(fixture.Events.IndexOf("persist") < fixture.Events.IndexOf("install")).IsTrue();
        await Assert.That(fixture.HostVoucher).IsNotNull();
        await Assert.That(fixture.HostInstalled == credential).IsTrue();
        ReadOnlyMemory<byte>? receivedInfo = fixture.ManufacturerRequest!.EncodedDeviceMfgInfo;
        await Assert.That(receivedInfo.HasValue).IsEqualTo(hasManufacturingInfo);
        if (hasManufacturingInfo)
        {
            await Assert.That(receivedInfo.GetValueOrDefault().Span.SequenceEqual(encodedInfo)).IsTrue();
        }

        await Assert.That(fixture.Manufacturer.DoneHandoffConfirmed).IsTrue();
        await Assert.That(fixture.Device.DoneReceived).IsTrue();
        await Assert.That(binding.IsComplete).IsTrue();
    }

    [Test]
    public async Task LostHttpDiDoneLeavesTheVoucherAndStagedCredentialForReconciliation()
    {
        using var fixture = new Fixture();
        using var listener = new LoopbackHttpServer();
        fixture.AuthorizedHttpAddress = listener.Address;
        using var binding = FdoHttpServerSession.ForManufacturer(fixture.Manufacturer, 8192);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Task<IReadOnlyList<RecordedRequest>> serving = listener.ServeSessionAsync(binding, timeout.Token, 12);

        await CatchAsync<Fdo.Transport.FdoTransportException>(() =>
            FdoHttp.RunDeviceInitializeAsync(fixture.Device, listener.Address, 8192, timeout.Token).AsTask());
        IReadOnlyList<RecordedRequest> requests = await serving;

        await Assert.That(requests.Count).IsEqualTo(2);
        await Assert.That(listener.HasPendingConnection).IsFalse();
        await Assert.That(fixture.Manufacturer.PersistedVoucher).IsNotNull();
        await Assert.That(fixture.Manufacturer.DoneProduced).IsTrue();
        await Assert.That(fixture.Manufacturer.DoneHandoffConfirmed).IsFalse();
        await Assert.That(fixture.Device.CredentialStaged).IsTrue();
        await Assert.That(fixture.Device.DoneReceived).IsFalse();
        await Assert.That(fixture.Device.InstallationStarted).IsFalse();
        await Assert.That(fixture.HostInstalled).IsNull();
    }

    [Test]
    [Arguments(256, 256)]
    [Arguments(256, 384)]
    [Arguments(384, 256)]
    [Arguments(384, 384)]
    public async Task PersistsMatchingVoucherBeforeDoneAndInstallsCredentialAfterward(
        int deviceCurve, int manufacturerCurve)
    {
        using var fixture = new Fixture(deviceCurve, manufacturerCurve);
        FdoDeviceInitializeCredential credential = await fixture.RunAsync();
        FdoManufacturerInitializeVoucher voucher = fixture.Manufacturer.PersistedVoucher!;
        var codec = new FdoCborCodec();
        ReadOnlyMemory<byte> header = codec.ReadByteStringPayload(voucher.EncodedVoucherHeaderTag);
        FdoHashValue hmac = FdoHashValue.Decode(voucher.EncodedVoucherHeaderHmac);
        FdoHashAlgorithm expectedHmac = fixture.Algorithm == FdoDeviceHmacAlgorithm.HmacSha256
            ? FdoHashAlgorithm.HmacSha256 : FdoHashAlgorithm.HmacSha384;
        FdoHashAlgorithm expectedDigest = fixture.Algorithm == FdoDeviceHmacAlgorithm.HmacSha256
            ? FdoHashAlgorithm.Sha256 : FdoHashAlgorithm.Sha384;
        ReadOnlyMemory<byte> manufacturerKey = new FdoPublicKeyCodec().Encode(fixture.ManufacturerKey);

        await Assert.That(fixture.Events.IndexOf("device-authorize") < fixture.Events.IndexOf("wire:10")).IsTrue();
        await Assert.That(fixture.Events.IndexOf("manufacturer-authorize") < fixture.Events.IndexOf("wire:11")).IsTrue();
        await Assert.That(fixture.Events.IndexOf("stage") < fixture.Events.IndexOf("hmac")).IsTrue();
        await Assert.That(fixture.Events.IndexOf("hmac") < fixture.Events.IndexOf("wire:12")).IsTrue();
        await Assert.That(fixture.Events.IndexOf("persist") < fixture.Events.IndexOf("wire:13")).IsTrue();
        await Assert.That(fixture.Events.IndexOf("wire:13") < fixture.Events.IndexOf("install")).IsTrue();
        await Assert.That(fixture.Device.CredentialStaged).IsTrue();
        await Assert.That(fixture.Device.SetHmacSendStarted).IsTrue();
        await Assert.That(fixture.Device.DoneReceived).IsTrue();
        await Assert.That(fixture.Device.InstallationStarted).IsTrue();
        await Assert.That(fixture.Device.InstalledCredential == credential).IsTrue();
        await Assert.That(fixture.Manufacturer.DoneProduced).IsTrue();
        await Assert.That(fixture.Manufacturer.DoneHandoffConfirmed).IsTrue();
        await Assert.That(credential.Active).IsTrue();
        await Assert.That(credential.ProtocolVersion).IsEqualTo((ushort)200);
        await Assert.That(credential.DeviceInfo).IsEqualTo("test-device");
        await Assert.That(credential.DeviceGuid.Span.SequenceEqual(voucher.DeviceGuid.Span)).IsTrue();
        await Assert.That(credential.EncodedVoucherHeaderTag.Span
            .SequenceEqual(voucher.EncodedVoucherHeaderTag.Span)).IsTrue();
        await Assert.That(ReferenceEquals(credential.VoucherHmacSecret, fixture)).IsTrue();
        await Assert.That(ReferenceEquals(fixture.StagedCredential, credential)).IsTrue();
        await Assert.That(fixture.LastHmacInput!.AsSpan().SequenceEqual(header.Span)).IsTrue();
        await Assert.That(hmac.MatchesHmac(expectedHmac, fixture.Secret, header.Span)).IsTrue();
        await Assert.That(FdoHashValue.Decode(credential.EncodedManufacturerKeyHash)
            .MatchesDigest(expectedDigest, manufacturerKey.Span)).IsTrue();

        var reader = new CborReader(voucher.EncodedVoucher, CborConformanceMode.Canonical);
        await Assert.That(reader.ReadStartArray()).IsEqualTo(5);
        await Assert.That(reader.ReadUInt64()).IsEqualTo(200UL);
        await Assert.That(reader.ReadEncodedValue().Span.SequenceEqual(voucher.EncodedVoucherHeaderTag.Span)).IsTrue();
        await Assert.That(reader.ReadEncodedValue().Span.SequenceEqual(voucher.EncodedVoucherHeaderHmac.Span)).IsTrue();
        await Assert.That(reader.ReadEncodedValue().Span.SequenceEqual(voucher.EncodedDeviceCertificateChain.Span)).IsTrue();
        await Assert.That(reader.ReadStartArray()).IsEqualTo(0);
        reader.ReadEndArray();
        reader.ReadEndArray();
        await Assert.That(reader.BytesRemaining).IsEqualTo(0);

        using var verifier = new FdoOwnershipVoucherChainVerifier(
            voucher.EncodedVoucherHeaderTag, voucher.EncodedVoucherHeaderHmac, 0);
        verifier.CheckDeviceCertificateChain(voucher.EncodedDeviceCertificateChain);
        verifier.CheckDeviceCredentials(
            credential.DeviceGuid.Span, FdoHashValue.Decode(credential.EncodedManufacturerKeyHash),
            expectedHmac, fixture.Secret);
        verifier.CompleteDeviceChecks(manufacturerKey);
    }

    [Test]
    [Arguments(256, 2048, false)]
    [Arguments(256, 2048, true)]
    [Arguments(256, 3072, false)]
    [Arguments(384, 3072, false)]
    public async Task InitializesAndTransfersAnRsaVoucher(
        int deviceCurve, int rsaSize, bool restricted)
    {
        using var fixture = new Fixture(deviceCurve);
        using RSA manufacturer = RSA.Create(rsaSize);
        using RSA owner = RSA.Create(rsaSize);
        fixture.RsaManufacturerKey = manufacturer;
        fixture.RestrictedRsa = restricted;

        FdoDeviceInitializeCredential credential = await fixture.RunAsync();
        FdoManufacturerInitializeVoucher voucher = fixture.Manufacturer.PersistedVoucher!;
        var keys = new FdoPublicKeyCodec();
        ReadOnlyMemory<byte> manufacturerKey = keys.EncodeRsa(manufacturer, restricted);
        ReadOnlyMemory<byte> ownerKey = keys.EncodeRsa(owner, restricted);
        FdoHashAlgorithm expectedDigest = deviceCurve == 384
            ? FdoHashAlgorithm.Sha384 : FdoHashAlgorithm.Sha256;
        FdoHashAlgorithm expectedHmac = deviceCurve == 384
            ? FdoHashAlgorithm.HmacSha384 : FdoHashAlgorithm.HmacSha256;
        FdoTransferredOwnershipVoucher transferred = FdoOwnershipVoucherTransfer.ExtendRsa(
            voucher.EncodedVoucher, manufacturer, owner);
        using var verifier = new FdoOwnershipVoucherChainVerifier(
            transferred.EncodedVoucherHeaderTag, transferred.EncodedVoucherHeaderHmac, 1);
        verifier.CheckDeviceCredentials(
            credential.DeviceGuid.Span, FdoHashValue.Decode(credential.EncodedManufacturerKeyHash),
            expectedHmac, fixture.Secret);
        verifier.AppendEntry(0, transferred.EncodedVoucherEntries[0]);
        verifier.CompleteDeviceChecks(ownerKey);

        await Assert.That(credential.Active).IsTrue();
        await Assert.That(FdoHashValue.Decode(credential.EncodedManufacturerKeyHash)
            .MatchesDigest(expectedDigest, manufacturerKey.Span)).IsTrue();
        await Assert.That(FdoHashValue.Decode(voucher.EncodedVoucherHeaderHmac).Algorithm).IsEqualTo(expectedHmac);
    }

    [Test]
    public async Task RejectsRsaTransferWithAnIncorrectSignerOrChangedSize()
    {
        using var fixture = new Fixture();
        using RSA manufacturer = RSA.Create(2048);
        using RSA wrongSigner = RSA.Create(2048);
        using RSA largerOwner = RSA.Create(3072);
        fixture.RsaManufacturerKey = manufacturer;
        await fixture.RunAsync();
        ReadOnlyMemory<byte> voucher = fixture.Manufacturer.PersistedVoucher!.EncodedVoucher;

        await Assert.That(Throws<CryptographicException>(() =>
            FdoOwnershipVoucherTransfer.ExtendRsa(voucher, wrongSigner, manufacturer))).IsTrue();
        await Assert.That(Throws<CryptographicException>(() =>
            FdoOwnershipVoucherTransfer.ExtendRsa(voucher, manufacturer, largerOwner))).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task BothHostsAuthorizeBeforeTheirFirstInitializationAction(bool rejectManufacturer)
    {
        using var fixture = new Fixture(manufacturingInfo: Convert.FromHexString("6673657269616C"));
        fixture.RejectDeviceAuthorization = !rejectManufacturer;
        fixture.RejectManufacturerAuthorization = rejectManufacturer;

        await CatchAsync<InvalidOperationException>(() => fixture.RunAsync());

        await Assert.That(fixture.Device.StagingStarted).IsFalse();
        await Assert.That(fixture.Device.ReservationStarted).IsTrue();
        await Assert.That(fixture.Device.ReservationConfirmed).IsEqualTo(rejectManufacturer);
        await Assert.That(fixture.Device.SetHmacSendStarted).IsFalse();
        await Assert.That(fixture.Manufacturer.VoucherPersistenceStarted).IsFalse();
        await Assert.That(fixture.HostInstalled).IsNull();
        await Assert.That(fixture.Events.Contains("wire:10")).IsEqualTo(rejectManufacturer);
        if (rejectManufacturer)
        {
            ReadOnlyMemory<byte>? received = fixture.ManufacturerRequest!.EncodedDeviceMfgInfo;
            await Assert.That(received.HasValue).IsTrue();
            await Assert.That(received.GetValueOrDefault().Span
                .SequenceEqual(Convert.FromHexString("6673657269616C"))).IsTrue();
            await Assert.That(fixture.ProposalCount).IsEqualTo(0);
        }
    }

    [Test]
    [Arguments("stage")]
    [Arguments("persist")]
    [Arguments("install")]
    public async Task ThrowingPersistenceCallbacksLeaveObservableUnknownOutcomes(string failure)
    {
        using var fixture = new Fixture();
        fixture.ThrowAfterStage = failure == "stage";
        fixture.ThrowAfterPersist = failure == "persist";
        fixture.ThrowAfterInstall = failure == "install";

        await CatchAsync<InvalidOperationException>(() => fixture.RunAsync());

        await Assert.That(fixture.StagedCredential).IsNotNull();
        await Assert.That(fixture.Device.StagingStarted).IsTrue();
        await Assert.That(fixture.Device.CredentialStaged).IsEqualTo(failure != "stage");
        await Assert.That(fixture.LastHmacInput is not null).IsEqualTo(failure != "stage");
        await Assert.That(fixture.Device.SetHmacSendStarted).IsEqualTo(failure != "stage");
        await Assert.That(fixture.Manufacturer.VoucherPersistenceStarted).IsEqualTo(failure != "stage");
        await Assert.That(fixture.HostVoucher is not null).IsEqualTo(failure != "stage");
        await Assert.That(fixture.Manufacturer.PersistedVoucher is not null).IsEqualTo(failure == "install");
        await Assert.That(fixture.Manufacturer.DoneProduced).IsEqualTo(failure == "install");
        await Assert.That(fixture.Device.DoneReceived).IsEqualTo(failure == "install");
        await Assert.That(fixture.Device.InstallationStarted).IsEqualTo(failure == "install");
        await Assert.That(fixture.HostInstalled is not null).IsEqualTo(failure == "install");
        await Assert.That(fixture.Device.InstalledCredential).IsNull();
    }

    [Test]
    public async Task LostDoneRetainsBothSidesForReconciliationWithoutRegenerating()
    {
        using var fixture = new Fixture();
        fixture.DropDone = true;

        await CatchAsync<IOException>(() => fixture.RunAsync());

        await Assert.That(fixture.Device.CredentialStaged).IsTrue();
        await Assert.That(fixture.Device.SetHmacSendStarted).IsTrue();
        await Assert.That(fixture.Device.DoneReceived).IsFalse();
        await Assert.That(fixture.Device.InstallationStarted).IsFalse();
        await Assert.That(fixture.Manufacturer.PersistedVoucher).IsNotNull();
        await Assert.That(fixture.Manufacturer.DoneProduced).IsTrue();
        await Assert.That(fixture.Manufacturer.DoneHandoffConfirmed).IsFalse();
        await Assert.That(fixture.HostInstalled).IsNull();

        await CatchAsync<InvalidOperationException>(() => fixture.RunAsync());
        FdoDeviceInitializeSession another = fixture.CreateDevice();
        await CatchAsync<InvalidOperationException>(() => another.RunAsync(fixture).AsTask());
        using FdoManufacturerInitializeSession anotherManufacturer = fixture.CreateManufacturer();
        ReadOnlyMemory<byte> appStart = new FdoDeviceInitializeCodec().EncodeAppStart(
            new FdoDeviceInitializeCodec.AppStart(new byte[] { 4 }, Array.Empty<string>(), null));
        await CatchAsync<InvalidOperationException>(() => anotherManufacturer.ProcessAsync(
            200, FdoDeviceInitializeMessageType.AppStart, appStart).AsTask());
        await Assert.That(fixture.ProposalCount).IsEqualTo(1);
        await Assert.That(ReferenceEquals(fixture.HostVoucher, fixture.Manufacturer.PersistedVoucher)).IsTrue();
    }

    [Test]
    [Arguments(101)]
    [Arguments(200)]
    public async Task ReopensBothDiJournalsAndStartsFreshOnlyAfterReconciliation(int version)
    {
        using var deviceJournal = new DurableRoleJournal();
        using var stationJournal = new DurableRoleJournal();
        using ECDsa deviceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa stationKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DurableRoleJournal.Writer interruptedDevice = deviceJournal.FenceAndOpen();
        DurableRoleJournal.Writer interruptedStation = stationJournal.FenceAndOpen();
        Guid previousDeviceRun;
        Guid previousStationRun;
        ReadOnlyMemory<byte> previousGuid;
        using (var interrupted = new Fixture(borrowedKeys: (deviceKey, stationKey), protocolVersion: (ushort)version)
        {
            DropDone = true,
            DeviceEffect = RecordWithVersion(interruptedDevice, 0),
            StationEffect = RecordWithVersion(interruptedStation, 0),
        })
        {
            previousDeviceRun = interrupted.Device.RunId;
            previousStationRun = interrupted.Manufacturer.RunId;
            await CatchAsync<IOException>(() => interrupted.RunAsync());
            previousGuid = interrupted.HostVoucher!.DeviceGuid;
        }

        DurableRoleJournal.Writer recoveredDevice = deviceJournal.FenceAndOpen();
        DurableRoleJournal.Writer recoveredStation = stationJournal.FenceAndOpen();
        var oldDevice = deviceJournal.ReadEffects();
        var oldStation = stationJournal.ReadEffects();
        await Assert.That(oldDevice.Length).IsEqualTo(2);
        await Assert.That(oldDevice[0].Operation).IsEqualTo("reserve");
        await Assert.That(oldDevice[1].Operation).IsEqualTo("stage");
        await Assert.That(oldStation.Length).IsEqualTo(1);
        await Assert.That(oldStation[0].Operation).IsEqualTo("voucher");
        await Assert.That(oldStation[0].Input).IsEqualTo(oldDevice[1].Input);
        await Assert.That(Throws<InvalidOperationException>(() =>
            interruptedDevice.Record(previousDeviceRun, "install", oldDevice[1].Input, 2))).IsTrue();
        await Assert.That(Throws<InvalidOperationException>(() =>
            interruptedStation.Record(previousStationRun, "voucher", oldStation[0].Input, 1))).IsTrue();
        await Assert.That(Throws<InvalidOperationException>(() =>
            recoveredDevice.Record(previousDeviceRun, "install", oldDevice[1].Input, 1))).IsTrue();
        await Assert.That(deviceJournal.ReadEffects().Length).IsEqualTo(2);

        // The host quarantines the unused staged credential and matching voucher;
        // it does not manufacture evidence that DI.Done reached the Device.
        recoveredDevice.Record(previousDeviceRun, "quarantine", oldDevice[1].Input, 2);
        recoveredStation.Record(previousStationRun, "quarantine", oldStation[0].Input, 1);
        using var fresh = new Fixture(borrowedKeys: (deviceKey, stationKey), protocolVersion: (ushort)version)
        {
            DeviceEffect = RecordWithVersion(recoveredDevice, 3),
            StationEffect = RecordWithVersion(recoveredStation, 2),
        };
        FdoDeviceInitializeCredential installed = await fresh.RunAsync();

        var newDevice = deviceJournal.ReadEffects();
        var newStation = stationJournal.ReadEffects();
        await Assert.That(fresh.Device.RunId != previousDeviceRun).IsTrue();
        await Assert.That(fresh.Manufacturer.RunId != previousStationRun).IsTrue();
        await Assert.That(installed.ProtocolVersion).IsEqualTo((ushort)version);
        await Assert.That(installed.DeviceGuid.Span.SequenceEqual(previousGuid.Span)).IsFalse();
        await Assert.That(newDevice.Length).IsEqualTo(6);
        await Assert.That(newStation.Length).IsEqualTo(3);
        await Assert.That(newDevice[^1].RunId).IsEqualTo(fresh.Device.RunId);
        await Assert.That(newDevice[^1].Operation).IsEqualTo("install");
        await Assert.That(newDevice[^1].Input).IsEqualTo(newStation[^1].Input);
        await Assert.That(newDevice[^1].Input != oldDevice[1].Input).IsTrue();
    }

    private static Action<Guid, string, ReadOnlyMemory<byte>> RecordWithVersion(
        DurableRoleJournal.Writer writer, int version) =>
        (runId, operation, input) =>
        {
            writer.Record(runId, operation, Convert.ToHexString(SHA256.HashData(input.Span)), version);
            version++;
        };

    [Test]
    [Arguments("stage")]
    [Arguments("persist")]
    public async Task CancellationAfterDurableWorkDoesNotAdvanceThePeer(string cancelAt)
    {
        using var fixture = new Fixture();
        using var cancellation = new CancellationTokenSource();
        fixture.CancelAfterStage = cancelAt == "stage" ? cancellation : null;
        fixture.CancelAfterPersist = cancelAt == "persist" ? cancellation : null;

        await CatchAsync<OperationCanceledException>(() => fixture.RunAsync(cancellation.Token));

        await Assert.That(fixture.Device.CredentialStaged).IsTrue();
        await Assert.That(fixture.Device.SetHmacSendStarted).IsEqualTo(cancelAt == "persist");
        await Assert.That(fixture.Manufacturer.PersistedVoucher is not null).IsEqualTo(cancelAt == "persist");
        await Assert.That(fixture.Manufacturer.DoneProduced).IsFalse();
        await Assert.That(fixture.Device.DoneReceived).IsFalse();
        await Assert.That(fixture.HostInstalled).IsNull();
    }

    [Test]
    [Arguments("missing")]
    [Arguments("owner-only")]
    [Arguments("duplicate")]
    [Arguments("not-text")]
    public async Task RequiresAnUnambiguousDeviceApplicableLocalDnsEntry(string scenario)
    {
        using var fixture = new Fixture();
        byte[] rendezvous = scenario switch
        {
            "missing" => Rendezvous((5, Text("other.example"))),
            "owner-only" => Rendezvous((1, new byte[] { 0xF6 }), (5, Text("rvserver.local"))),
            "duplicate" => Rendezvous((5, Text("rvserver.local")), (5, Text("other.example"))),
            _ => Rendezvous((5, new byte[] { 0x01 })),
        };
        fixture.RewriteSetCredentials = body => ReplaceHeaderField(body, 2, rendezvous);

        await CatchAsync<CborContentException>(() => fixture.RunAsync());

        await Assert.That(fixture.Device.StagingStarted).IsFalse();
        await Assert.That(fixture.Device.SetHmacSendStarted).IsFalse();
        await Assert.That(fixture.Manufacturer.VoucherPersistenceStarted).IsFalse();
        await Assert.That(fixture.HostInstalled).IsNull();
        await Assert.That(Throws<CborContentException>(() => FdoManufacturerInitializeProposal.Create(
            "device", fixture.ManufacturerKey, fixture.Certificates, rendezvous))).IsTrue();
    }

    [Test]
    [Arguments("version")]
    [Arguments("guid")]
    [Arguments("manufacturer-key")]
    [Arguments("chain-hmac")]
    public async Task RejectsMalformedVoucherHeaderBeforeStaging(string scenario)
    {
        using var fixture = new Fixture();
        int index = scenario switch
        {
            "version" => 0,
            "guid" => 1,
            "manufacturer-key" => 4,
            _ => 5,
        };
        byte[] replacement = scenario switch
        {
            "version" => Convert.FromHexString("1864"),
            "guid" => EncodeBytes(new byte[15]),
            "manufacturer-key" => new byte[] { 0x80 },
            _ => new FdoHashValue(FdoHashAlgorithm.HmacSha256, new byte[32]).Encode().ToArray(),
        };
        fixture.RewriteSetCredentials = body => ReplaceHeaderField(body, index, replacement);

        await CatchAsync<CborContentException>(() => fixture.RunAsync());

        await Assert.That(fixture.Device.StagingStarted).IsFalse();
        await Assert.That(fixture.Device.SetHmacSendStarted).IsFalse();
        await Assert.That(fixture.Manufacturer.VoucherPersistenceStarted).IsFalse();
    }

    [Test]
    [Arguments("declared-size")]
    [Arguments("wrong-algorithm")]
    [Arguments("short-output")]
    public async Task RejectsInvalidOpaqueSecretMetadataAndHmacOutput(string scenario)
    {
        using var fixture = new Fixture();
        fixture.OverrideKeySize = scenario == "declared-size" ? 31 : null;
        fixture.OverrideAlgorithm = scenario == "wrong-algorithm" ? FdoDeviceHmacAlgorithm.HmacSha384 : null;
        fixture.ShortHmacOutput = scenario == "short-output";
        if (scenario == "wrong-algorithm")
        {
            fixture.OverrideKeySize = 64;
        }

        if (scenario == "wrong-algorithm")
        {
            await CatchAsync<CryptographicException>(() => fixture.RunAsync());
        }
        else
        {
            await CatchAsync<ArgumentException>(() => fixture.RunAsync());
        }

        await Assert.That(fixture.Device.StagingStarted).IsEqualTo(scenario == "short-output");
        await Assert.That(fixture.Device.CredentialStaged).IsEqualTo(scenario == "short-output");
        await Assert.That(fixture.Device.SetHmacSendStarted).IsFalse();
        await Assert.That(fixture.Manufacturer.VoucherPersistenceStarted).IsFalse();
        await Assert.That(fixture.Events.Contains("wire:10")).IsEqualTo(scenario != "declared-size");
    }

    [Test]
    [Arguments("algorithm")]
    [Arguments("size")]
    public async Task RejectsOpaqueSecretMetadataChangedDuringStaging(string field)
    {
        using var fixture = new Fixture();
        fixture.AfterStage = () =>
        {
            if (field == "algorithm")
            {
                fixture.OverrideAlgorithm = FdoDeviceHmacAlgorithm.HmacSha384;
            }
            else
            {
                fixture.OverrideKeySize = 31;
            }
        };

        if (field == "algorithm")
        {
            await CatchAsync<CryptographicException>(() => fixture.RunAsync());
        }
        else
        {
            await CatchAsync<ArgumentException>(() => fixture.RunAsync());
        }

        await Assert.That(fixture.Device.CredentialStaged).IsTrue();
        await Assert.That(fixture.Events.Contains("hmac")).IsFalse();
        await Assert.That(fixture.Device.SetHmacSendStarted).IsFalse();
        await Assert.That(fixture.Manufacturer.VoucherPersistenceStarted).IsFalse();
        await Assert.That(fixture.Device.InstallationStarted).IsFalse();
    }

    [Test]
    public async Task ManufacturerRejectsHmacAlgorithmMismatchBeforeVoucherPersistence()
    {
        using var fixture = new Fixture();
        fixture.RewriteSetHmac = _ => new FdoDeviceInitializeCodec().EncodeSetHmac(
            new FdoHashValue(FdoHashAlgorithm.HmacSha384, new byte[48]));

        await CatchAsync<CryptographicException>(() => fixture.RunAsync());

        await Assert.That(fixture.Device.CredentialStaged).IsTrue();
        await Assert.That(fixture.Device.SetHmacSendStarted).IsTrue();
        await Assert.That(fixture.Manufacturer.VoucherPersistenceStarted).IsFalse();
        await Assert.That(fixture.Device.InstallationStarted).IsFalse();
    }

    [Test]
    [Arguments("bad-body")]
    [Arguments("wrong-type")]
    [Arguments("wrong-version")]
    public async Task DeviceDoesNotInstallAfterAnInvalidDone(string scenario)
    {
        using var fixture = new Fixture();
        fixture.RewriteDone = response => scenario switch
        {
            "bad-body" => new FdoDeviceInitializeResponse(200, FdoDeviceInitializeMessageType.Done, new byte[] { 0x81, 0xF6 }),
            "wrong-type" => new FdoDeviceInitializeResponse(200, FdoDeviceInitializeMessageType.SetCredentials, response.EncodedBody),
            _ => new FdoDeviceInitializeResponse(100, FdoDeviceInitializeMessageType.Done, response.EncodedBody),
        };

        await CatchAsync<CborContentException>(() => fixture.RunAsync());

        await Assert.That(fixture.Manufacturer.PersistedVoucher).IsNotNull();
        await Assert.That(fixture.Manufacturer.DoneHandoffConfirmed).IsTrue();
        await Assert.That(fixture.Device.CredentialStaged).IsTrue();
        await Assert.That(fixture.Device.DoneReceived).IsFalse();
        await Assert.That(fixture.Device.InstallationStarted).IsFalse();
        await Assert.That(fixture.HostInstalled).IsNull();
    }

    [Test]
    [Arguments("missing-version")]
    [Arguments("vendor")]
    [Arguments("wrong-type")]
    [Arguments("wrong-version")]
    public async Task RejectsUnexpectedInitialResponseBeforeStaging(string scenario)
    {
        using var fixture = new Fixture();
        fixture.RewriteCredentialsResponse = response =>
        {
            if (scenario == "wrong-type")
            {
                return new FdoDeviceInitializeResponse(200, FdoDeviceInitializeMessageType.Done, response.EncodedBody);
            }

            if (scenario == "wrong-version")
            {
                return new FdoDeviceInitializeResponse(100, response.MessageType, response.EncodedBody);
            }

            var codec = new FdoDeviceInitializeCodec();
            FdoDeviceInitializeCodec.SetCredentials message = codec.DecodeSetCredentials(response.EncodedBody);
            byte[] flags = scenario == "missing-version" ? new byte[] { 1 } : new byte[] { 4 };
            string[] vendors = scenario == "vendor" ? new[] { "com.example.feature" } : Array.Empty<string>();
            ReadOnlyMemory<byte> body = codec.EncodeSetCredentials(
                new FdoDeviceInitializeCodec.SetCredentials(flags, vendors, message.EncodedHeaderTag));
            return new FdoDeviceInitializeResponse(200, response.MessageType, body);
        };

        await CatchAsync<CborContentException>(() => fixture.RunAsync());

        await Assert.That(fixture.Device.ReservationConfirmed).IsTrue();
        await Assert.That(fixture.Device.StagingStarted).IsFalse();
        await Assert.That(fixture.Device.SetHmacSendStarted).IsFalse();
        await Assert.That(fixture.Manufacturer.VoucherPersistenceStarted).IsFalse();
    }

    [Test]
    public async Task DeviceMessageLimitIncludesTheExactEncodedResponse()
    {
        using var atLimit = new Fixture();
        ushort size = SetCredentialsSize(atLimit);
        FdoDeviceInitializeSession device = atLimit.CreateDevice(size);
        FdoDeviceInitializeCredential credential = await device.RunAsync(atLimit);
        await Assert.That(credential.DeviceGuid.Span.SequenceEqual(atLimit.HostVoucher!.DeviceGuid.Span)).IsTrue();

        using var overLimit = new Fixture();
        ushort oneLess = checked((ushort)(SetCredentialsSize(overLimit) - 1));
        FdoDeviceInitializeSession constrained = overLimit.CreateDevice(oneLess);
        await CatchAsync<CborContentException>(() => constrained.RunAsync(overLimit).AsTask());
        await Assert.That(constrained.StagingStarted).IsFalse();
        await Assert.That(constrained.SetHmacSendStarted).IsFalse();
        await Assert.That(overLimit.Manufacturer.VoucherPersistenceStarted).IsFalse();
    }

    [Test]
    public async Task ExplicitBypassStillRetainsTheLocalRendezvousDirective()
    {
        using var fixture = new Fixture();
        byte[] rendezvous = Rendezvous((5, Text("rvserver.local")), (14, new byte[] { 0xF6 }));
        fixture.ProposalRendezvous = rendezvous;

        FdoDeviceInitializeCredential credential = await fixture.RunAsync();

        await Assert.That(credential.EncodedRendezvousInfo.Span.SequenceEqual(rendezvous)).IsTrue();
        await Assert.That(FdoInitializationFields.ReadHeader(credential.EncodedVoucherHeaderTag).HasLocalRendezvous).IsTrue();
        await Assert.That(fixture.HostVoucher!.DeviceGuid.Span.SequenceEqual(credential.DeviceGuid.Span)).IsTrue();
    }

    [Test]
    public async Task ManufacturerRequiresResponseHandoffBeforeTheNextRequest()
    {
        using var fixture = new Fixture();
        ReadOnlyMemory<byte> appStart = new FdoDeviceInitializeCodec().EncodeAppStart(
            new FdoDeviceInitializeCodec.AppStart(new byte[] { 4 }, Array.Empty<string>(), null));
        FdoDeviceInitializeResponse response = await fixture.Manufacturer.ProcessAsync(
            200, FdoDeviceInitializeMessageType.AppStart, appStart);

        await Assert.That(response.MessageType).IsEqualTo(FdoDeviceInitializeMessageType.SetCredentials);
        await CatchAsync<InvalidOperationException>(() => fixture.Manufacturer.ProcessAsync(
            200, FdoDeviceInitializeMessageType.SetHmac, new byte[] { 0x80 }).AsTask());
        await Assert.That(Throws<InvalidOperationException>(fixture.Manufacturer.ConfirmResponseSent)).IsTrue();
        await Assert.That(fixture.Manufacturer.VoucherPersistenceStarted).IsFalse();
        await Assert.That(fixture.ProposalCount).IsEqualTo(1);
    }

    [Test]
    public async Task ActiveCredentialOrUnresolvedReservationIsNotOverwritten()
    {
        using var active = new Fixture();
        active.DeviceActive = true;
        await CatchAsync<InvalidOperationException>(() => active.RunAsync());
        await Assert.That(active.Events.Contains("wire:10")).IsFalse();
        await Assert.That(active.ProposalCount).IsEqualTo(0);

        using var pending = new Fixture();
        pending.ManufacturerReserved = true;
        await CatchAsync<InvalidOperationException>(() => pending.RunAsync());
        await Assert.That(pending.ProposalCount).IsEqualTo(0);
        await Assert.That(pending.Device.StagingStarted).IsFalse();
        await Assert.That(pending.HostVoucher).IsNull();
    }

    [Test]
    public async Task ProposalRequiresUsableDeviceCertificateAndPreservesOwnedData()
    {
        using var fixture = new Fixture();
        await Assert.That(Throws<CryptographicException>(() => FdoManufacturerInitializeProposal.Create(
            "device", fixture.ManufacturerKey, new ReadOnlyMemory<byte>[] { new byte[] { 0x30, 0x00 } }))).IsTrue();
        using X509Certificate2 noSigning = CreateCertificate(fixture.DeviceKey, X509KeyUsageFlags.KeyEncipherment);
        await Assert.That(Throws<CryptographicException>(() => FdoManufacturerInitializeProposal.Create(
            "device", fixture.ManufacturerKey, new ReadOnlyMemory<byte>[] { noSigning.RawData }))).IsTrue();

        FdoDeviceInitializeCredential credential = await fixture.RunAsync();
        byte[] expected = credential.DeviceGuid.ToArray();
        ReadOnlyMemory<byte> exposed = credential.DeviceGuid;
        await Assert.That(MemoryMarshal.TryGetArray(exposed, out ArraySegment<byte> segment)).IsTrue();
        Array.Fill(segment.Array!, (byte)0, segment.Offset, segment.Count);
        await Assert.That(credential.DeviceGuid.Span.SequenceEqual(expected)).IsTrue();
        await Assert.That(fixture.HostVoucher!.DeviceGuid.Span.SequenceEqual(expected)).IsTrue();
    }

    [Test]
    public async Task BothRolesRequireExplicitSelectionOfTheHeaderHmacConvention()
    {
        using var fixture = new Fixture();
        await Assert.That(Throws<InvalidOperationException>(() => _ = new FdoDeviceInitializeSession(
            new FdoDeviceInitializeOptions
            {
                AttestationKey = fixture.DeviceKey,
                Handler = fixture,
                UseVoucherHeaderHmac = false,
            }))).IsTrue();
        await Assert.That(Throws<InvalidOperationException>(() => _ = new FdoManufacturerInitializeSession(
            new FdoManufacturerInitializeOptions
            {
                Handler = fixture,
                UseVoucherHeaderHmac = false,
            }))).IsTrue();
        await Assert.That(fixture.Events.Count).IsEqualTo(0);
    }

    private static ushort SetCredentialsSize(Fixture fixture)
    {
        FdoManufacturerInitializeProposal proposal = FdoManufacturerInitializeProposal.Create(
            "test-device", fixture.ManufacturerKey, fixture.Certificates);
        ReadOnlyMemory<byte> body = new FdoDeviceInitializeCodec().EncodeSetCredentials(
            new FdoDeviceInitializeCodec.SetCredentials(
                new byte[] { 4 }, Array.Empty<string>(), proposal.EncodedVoucherHeaderTag));
        return checked((ushort)body.Length);
    }

    private static byte[] ReplaceHeaderField(ReadOnlyMemory<byte> encodedMessage, int index, byte[] replacement)
    {
        var codec = new FdoDeviceInitializeCodec();
        FdoDeviceInitializeCodec.SetCredentials message = codec.DecodeSetCredentials(encodedMessage);
        ReadOnlyMemory<byte> header = new FdoCborCodec().ReadByteStringPayload(message.EncodedHeaderTag);
        var reader = new CborReader(header, CborConformanceMode.Canonical);
        _ = reader.ReadStartArray();
        var fields = new byte[6][];
        for (int i = 0; i < fields.Length; i++)
        {
            fields[i] = reader.ReadEncodedValue().ToArray();
        }

        fields[index] = replacement;
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(fields.Length);
        foreach (byte[] field in fields)
        {
            writer.WriteEncodedValue(field);
        }

        writer.WriteEndArray();
        var wrapper = new CborWriter(CborConformanceMode.Canonical);
        wrapper.WriteByteString(writer.Encode());
        return codec.EncodeSetCredentials(new FdoDeviceInitializeCodec.SetCredentials(
            message.CapabilityFlags, message.VendorCapabilities, wrapper.Encode())).ToArray();
    }

    private static byte[] Rendezvous(params (int Tag, byte[] Value)[] instructions)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(1);
        writer.WriteStartArray(instructions.Length);
        foreach ((int tag, byte[] value) in instructions)
        {
            writer.WriteStartArray(2);
            writer.WriteInt32(tag);
            writer.WriteByteString(value);
            writer.WriteEndArray();
        }

        writer.WriteEndArray();
        writer.WriteEndArray();
        return writer.Encode();
    }

    private static byte[] Text(string value)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteTextString(value);
        return writer.Encode();
    }

    private static byte[] EncodeBytes(byte[] value)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteByteString(value);
        return writer.Encode();
    }

    private static X509Certificate2 CreateCertificate(ECDsa key, X509KeyUsageFlags keyUsage)
    {
        HashAlgorithmName hash = key.KeySize == 384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256;
        var request = new CertificateRequest("CN=FDO test device", key, hash);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    private static async Task<TException> CatchAsync<TException>(Func<Task> action)
        where TException : Exception
    {
        try
        {
            await action();
        }
        catch (TException exception)
        {
            return exception;
        }

        throw new InvalidOperationException($"Expected {typeof(TException).Name}.");
    }

    private static bool Throws<TException>(Action action)
        where TException : Exception
    {
        try
        {
            action();
            return false;
        }
        catch (TException)
        {
            return true;
        }
    }

    private sealed class Fixture :
        IDisposable,
        IFdoDeviceInitializeHandler,
        IFdoDeviceInitializeHmacSecret,
        IFdoManufacturerInitializeHandler,
        IFdoDeviceInitializeTransport
    {
        private readonly X509Certificate2 _certificate;
        private readonly bool _ownsKeys;
        private readonly ushort _protocolVersion;
        private bool _deviceReserved;

        public Fixture(
            int deviceCurve = 256,
            int manufacturerCurve = 256,
            ReadOnlyMemory<byte>? manufacturingInfo = null,
            (ECDsa Device, ECDsa Manufacturer)? borrowedKeys = null,
            ushort protocolVersion = 200)
        {
            _protocolVersion = protocolVersion;
            _ownsKeys = borrowedKeys is null;
            DeviceKey = borrowedKeys?.Device ??
                ECDsa.Create(deviceCurve == 256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384);
            ManufacturerKey = borrowedKeys?.Manufacturer ??
                ECDsa.Create(manufacturerCurve == 256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384);
            _certificate = CreateCertificate(DeviceKey, X509KeyUsageFlags.DigitalSignature);
            Certificates = new ReadOnlyMemory<byte>[] { _certificate.RawData };
            SelectedAlgorithm = deviceCurve == 384 || manufacturerCurve == 384
                ? FdoDeviceHmacAlgorithm.HmacSha384 : FdoDeviceHmacAlgorithm.HmacSha256;
            Secret = RandomNumberGenerator.GetBytes(SelectedAlgorithm == FdoDeviceHmacAlgorithm.HmacSha256 ? 32 : 64);
            ManufacturingInfo = manufacturingInfo;
            Manufacturer = CreateManufacturer();
            Device = CreateDevice();
        }

        public List<string> Events { get; } = [];
        public ECDsa DeviceKey { get; }
        public ECDsa ManufacturerKey { get; }
        public IReadOnlyList<ReadOnlyMemory<byte>>? InitialOwnerCertificates { get; set; }
        public bool UseCoseOwnerKey { get; set; }
        public RSA? RsaManufacturerKey { get; set; }
        public bool RestrictedRsa { get; set; }
        public IReadOnlyList<ReadOnlyMemory<byte>> Certificates { get; }
        public byte[] Secret { get; }
        public FdoDeviceHmacAlgorithm SelectedAlgorithm { get; }
        public FdoDeviceInitializeSession Device { get; }
        public FdoManufacturerInitializeSession Manufacturer { get; }
        public FdoDeviceInitializeCredential? StagedCredential { get; private set; }
        public FdoDeviceInitializeCredential? HostInstalled { get; private set; }
        public FdoManufacturerInitializeVoucher? HostVoucher { get; private set; }
        public FdoManufacturerInitializeRequest? ManufacturerRequest { get; private set; }
        public byte[]? LastHmacInput { get; private set; }
        public ReadOnlyMemory<byte>? ManufacturingInfo { get; set; }
        public FdoDeviceHmacAlgorithm? OverrideAlgorithm { get; set; }
        public int? OverrideKeySize { get; set; }
        public bool ShortHmacOutput { get; set; }
        public bool RejectDeviceAuthorization { get; set; }
        public bool RejectManufacturerAuthorization { get; set; }
        public Uri? AuthorizedHttpAddress { get; set; }
        public bool DeviceActive { get; set; }
        public bool ManufacturerReserved { get; set; }
        public bool ThrowAfterStage { get; set; }
        public bool ThrowAfterPersist { get; set; }
        public bool ThrowAfterInstall { get; set; }
        public bool DropDone { get; set; }
        public Action? AfterStage { get; set; }
        public Action<Guid, string, ReadOnlyMemory<byte>>? DeviceEffect { get; init; }
        public Action<Guid, string, ReadOnlyMemory<byte>>? StationEffect { get; init; }
        public CancellationTokenSource? CancelAfterStage { get; set; }
        public CancellationTokenSource? CancelAfterPersist { get; set; }
        public Func<ReadOnlyMemory<byte>, ReadOnlyMemory<byte>>? RewriteSetCredentials { get; set; }
        public Func<FdoDeviceInitializeResponse, FdoDeviceInitializeResponse>? RewriteCredentialsResponse { get; set; }
        public Func<ReadOnlyMemory<byte>, ReadOnlyMemory<byte>>? RewriteSetHmac { get; set; }
        public Func<FdoDeviceInitializeResponse, FdoDeviceInitializeResponse>? RewriteDone { get; set; }
        public ReadOnlyMemory<byte>? ProposalRendezvous { get; set; }
        public int ProposalCount { get; private set; }
        public FdoDeviceHmacAlgorithm Algorithm => OverrideAlgorithm ?? SelectedAlgorithm;
        public int KeySizeInBytes => OverrideKeySize ?? Secret.Length;

        public FdoManufacturerInitializeSession CreateManufacturer() => new(new FdoManufacturerInitializeOptions
        {
            Handler = this,
            ProtocolVersion = _protocolVersion,
            UseVoucherHeaderHmac = true,
        });

        public FdoDeviceInitializeSession CreateDevice(ushort maxMessageSize = ushort.MaxValue) => new(new FdoDeviceInitializeOptions
        {
            AttestationKey = DeviceKey,
            Handler = this,
            ProtocolVersion = _protocolVersion,
            EncodedDeviceMfgInfo = ManufacturingInfo,
            UseVoucherHeaderHmac = true,
            MaxMessageSize = maxMessageSize,
        });

        public Task<FdoDeviceInitializeCredential> RunAsync(CancellationToken cancellationToken = default) =>
            Device.RunAsync(this, cancellationToken).AsTask();

        public ValueTask<IFdoDeviceInitializeHmacSecret> AuthorizeAndReserveAsync(
            Guid runId,
            IFdoDeviceInitializeTransport transport,
            CancellationToken cancellationToken)
        {
            Events.Add("device-authorize");
            bool authorizedTransport = ReferenceEquals(transport, this) ||
                (AuthorizedHttpAddress is not null && transport is IFdoHttpPeer peer &&
                 peer.BaseAddress == AuthorizedHttpAddress);
            if (!authorizedTransport || RejectDeviceAuthorization || DeviceActive || _deviceReserved)
            {
                throw new InvalidOperationException("The Device or station is not authorized for initialization.");
            }

            DeviceEffect?.Invoke(runId, "reserve", ReadOnlyMemory<byte>.Empty);
            _deviceReserved = true;
            return ValueTask.FromResult<IFdoDeviceInitializeHmacSecret>(this);
        }

        public ValueTask<ReadOnlyMemory<byte>> ComputeAsync(
            ReadOnlyMemory<byte> encodedHeaderContents,
            CancellationToken cancellationToken)
        {
            Events.Add("hmac");
            LastHmacInput = encodedHeaderContents.ToArray();
            byte[] hmac = SelectedAlgorithm == FdoDeviceHmacAlgorithm.HmacSha256
                ? HMACSHA256.HashData(Secret, encodedHeaderContents.Span)
                : HMACSHA384.HashData(Secret, encodedHeaderContents.Span);
            return ValueTask.FromResult<ReadOnlyMemory<byte>>(ShortHmacOutput ? hmac[..^1] : hmac);
        }

        public ValueTask StageAsync(FdoDeviceInitializeCredential credential, CancellationToken cancellationToken)
        {
            Events.Add("stage");
            DeviceEffect?.Invoke(credential.RunId, "stage", credential.EncodedVoucherHeaderTag);
            StagedCredential = credential;
            if (ThrowAfterStage)
            {
                throw new InvalidOperationException("Staging outcome is unknown.");
            }

            AfterStage?.Invoke();
            CancelAfterStage?.Cancel();
            return ValueTask.CompletedTask;
        }

        public ValueTask InstallAsync(FdoDeviceInitializeCredential credential, CancellationToken cancellationToken)
        {
            Events.Add("install");
            if (!ReferenceEquals(credential, StagedCredential) || DeviceActive)
            {
                throw new InvalidOperationException("The staged credential no longer matches.");
            }

            DeviceEffect?.Invoke(credential.RunId, "install", credential.EncodedVoucherHeaderTag);
            HostInstalled = credential;
            DeviceActive = true;
            if (ThrowAfterInstall)
            {
                throw new InvalidOperationException("Installation outcome is unknown.");
            }

            return ValueTask.CompletedTask;
        }

        public ValueTask<FdoManufacturerInitializeProposal> AuthorizeAndPrepareAsync(
            FdoManufacturerInitializeRequest request,
            CancellationToken cancellationToken)
        {
            Events.Add("manufacturer-authorize");
            ManufacturerRequest = request;
            if (RejectManufacturerAuthorization || ManufacturerReserved)
            {
                throw new InvalidOperationException("The Device is not authorized for this station.");
            }

            ManufacturerReserved = true;
            ProposalCount++;
            if (_protocolVersion == 101)
            {
                byte[] routes = Convert.FromHexString("818182054A696C6F63616C686F7374");
                FdoManufacturerInitializeProposal fdo11;
                if (InitialOwnerCertificates is { } ownerChain)
                {
                    fdo11 = FdoManufacturerInitializeProposal.CreateFdo11WithOwnerCertificateChain(
                        "test-device", ownerChain, Certificates, routes);
                }
                else if (UseCoseOwnerKey)
                {
                    fdo11 = FdoManufacturerInitializeProposal.CreateFdo11WithCoseKey(
                        "test-device", ManufacturerKey, Certificates, routes);
                }
                else
                {
                    fdo11 = FdoManufacturerInitializeProposal.CreateFdo11(
                        "test-device", ManufacturerKey, Certificates, routes);
                }

                return ValueTask.FromResult(fdo11);
            }

            FdoManufacturerInitializeProposal proposal = RsaManufacturerKey is RSA rsa
                ? FdoManufacturerInitializeProposal.CreateRsa(
                    "test-device", rsa, Certificates, RestrictedRsa, ProposalRendezvous)
                : FdoManufacturerInitializeProposal.Create(
                    "test-device", ManufacturerKey, Certificates, ProposalRendezvous);
            return ValueTask.FromResult(proposal);
        }

        public ValueTask PersistVoucherAsync(FdoManufacturerInitializeVoucher voucher, CancellationToken cancellationToken)
        {
            Events.Add("persist");
            StationEffect?.Invoke(voucher.RunId, "voucher", voucher.EncodedVoucherHeaderTag);
            HostVoucher = voucher;
            if (ThrowAfterPersist)
            {
                throw new InvalidOperationException("Voucher persistence outcome is unknown.");
            }

            CancelAfterPersist?.Cancel();
            return ValueTask.CompletedTask;
        }

        public async ValueTask<FdoDeviceInitializeResponse> SendAsync(
            ushort protocolVersion,
            FdoDeviceInitializeMessageType messageType,
            ReadOnlyMemory<byte> encodedBody,
            CancellationToken cancellationToken)
        {
            Events.Add($"wire:{(ushort)messageType}");
            ReadOnlyMemory<byte> body = messageType == FdoDeviceInitializeMessageType.SetHmac && RewriteSetHmac is not null
                ? RewriteSetHmac(encodedBody) : encodedBody;
            FdoDeviceInitializeResponse response = await Manufacturer.ProcessAsync(
                protocolVersion, messageType, body, cancellationToken);
            Events.Add($"wire:{(ushort)response.MessageType}");
            if (DropDone && response.MessageType == FdoDeviceInitializeMessageType.Done)
            {
                throw new IOException("The response delivery is uncertain.");
            }

            Manufacturer.ConfirmResponseSent();
            if (response.MessageType == FdoDeviceInitializeMessageType.SetCredentials)
            {
                if (RewriteSetCredentials is not null)
                {
                    response = new FdoDeviceInitializeResponse(
                        response.ProtocolVersion, response.MessageType, RewriteSetCredentials(response.EncodedBody));
                }

                if (RewriteCredentialsResponse is not null)
                {
                    response = RewriteCredentialsResponse(response);
                }
            }

            return response.MessageType == FdoDeviceInitializeMessageType.Done && RewriteDone is not null
                ? RewriteDone(response) : response;
        }

        public void Dispose()
        {
            Manufacturer.Dispose();
            if (_ownsKeys)
            {
                DeviceKey.Dispose();
                ManufacturerKey.Dispose();
            }
            _certificate.Dispose();
            CryptographicOperations.ZeroMemory(Secret);
        }
    }
}
