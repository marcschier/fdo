// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Diagnostics;
using System.Formats.Cbor;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Ownership;
using Fdo.Rendezvous;
using Fdo.Transport.Http;

namespace Fdo.PeerProbe;

internal static partial class Program
{
    private static async Task RunReverseRegistrationAsync(
        Uri address, FdoTransferredOwnershipVoucher voucher, ReadOnlyMemory<byte> deviceGuid, ECDsa deviceKey,
        ReadOnlyMemory<byte> encodedOwnerKey, ReadOnlyMemory<byte> trustedManufacturerKey,
        ReadOnlyMemory<byte> trustAnchor, DateTimeOffset now, bool rsaChain, CancellationToken cancellationToken)
    {
        const string voucherPath = "reverse-voucher.pem";
        const string ownerDns = "go-to0-owner.local";
        const ushort ownerPort = 8081;
        const uint lifetime = 120;
        string pem = PemEncoding.WriteString("OWNERSHIP VOUCHER", voucher.EncodedVoucher.Span);
        await File.WriteAllTextAsync(voucherPath, pem,
            cancellationToken).ConfigureAwait(false);
        await RunGoOwnerAsync(cancellationToken, "-import-voucher", voucherPath).ConfigureAwait(false);

        var store = new ReverseRegistrationStore();
        var options = new FdoRendezvousServerOptions
        {
            ProtocolVersion = 101,
            TrustedManufacturerKey = trustedManufacturerKey,
            DeviceTrustAnchor = trustAnchor,
            DeviceRevocationMode = X509RevocationMode.NoCheck,
            Fdo11OwnerCertificateTrust = rsaChain
                ? new Fdo11OwnerCertificateTrust(trustAnchor, X509RevocationMode.NoCheck) : null,
            RegistrationStore = store,
            MaxWaitSeconds = lifetime,
            MaxVoucherEntries = 1,
            MaxMessageSize = MaxMessageSize,
            TimeProvider = new FixtureClock(now), // Assert the exact lifetime without a wall-clock rounding race.
            UseProvisionalPairedProfile = false
        };
        using HttpListener listener = StartReverseListener(address);

        var registration = new FdoRendezvousServerSession(options, FdoRendezvousProtocol.OwnerRegistration);
        using var registrationBinding = FdoHttpServerSession.ForRendezvous(registration, MaxMessageSize);
        string guid = Convert.ToHexString(deviceGuid.Span);
        (FdoHttpServerResponse accept, _) = await ExchangeReverseAsync(listener, registrationBinding,
            token => RunGoOwnerAsync(token, "-to0", address.AbsoluteUri, "-to0-guid", guid,
                "-ext-http", $"{ownerDns}:{ownerPort.ToString(CultureInfo.InvariantCulture)}"),
            cancellationToken).ConfigureAwait(false);
        var accepted = new CborReader(accept.EncodedBody, CborConformanceMode.Canonical);
        if (accept.MessageType != (ushort)FdoRendezvousMessageType.AcceptOwner ||
            accepted.ReadStartArray() != 1 || accepted.ReadUInt32() != lifetime)
        {
            throw new InvalidOperationException("The Go Owner did not receive the expected bounded TO0 response.");
        }

        accepted.ReadEndArray();
        FdoRendezvousRegistration? stored = store.Registration;
        if (!registration.RegistrationWriteStarted || !registration.FinalResponseHandoffConfirmed ||
            stored is null || !ReferenceEquals(stored, registration.StoredRegistration) ||
            !stored.DeviceGuid.Span.SequenceEqual(deviceGuid.Span) ||
            !stored.EncodedManufacturerKey.Span.SequenceEqual(trustedManufacturerKey.Span) ||
            !stored.EncodedOwnerKey.Span.SequenceEqual(encodedOwnerKey.Span) ||
            !stored.EncodedDeviceCertificateChain.Span.SequenceEqual(voucher.EncodedDeviceCertificateChain.Span) ||
            stored.ExpiresAt != now.AddSeconds(lifetime))
        {
            throw new InvalidOperationException(".NET Rendezvous did not store and acknowledge the Go registration.");
        }

        Console.WriteLine("version=101 phase=TO0 outcome=complete owner=go rendezvous=dotnet");
        if (rsaChain)
        {
            Console.WriteLine("version=101 owner-key=RSA2048RESTR-X5CHAIN private-root=verified");
        }

        var lookup = new FdoDeviceRendezvousSession(new FdoDeviceRendezvousOptions
        {
            ProtocolVersion = 101,
            DeviceGuid = deviceGuid,
            AttestationKey = deviceKey,
            MaxMessageSize = MaxMessageSize,
            UseProvisionalPairedProfile = false
        });
        var lookupServer = new FdoRendezvousServerSession(options, FdoRendezvousProtocol.DeviceLookup);
        using var lookupBinding = FdoHttpServerSession.ForRendezvous(lookupServer, MaxMessageSize);
        (_, FdoDeviceRendezvousResult result) = await ExchangeReverseAsync(listener, lookupBinding,
            token => FdoHttp.RunDeviceRendezvousAsync(lookup, address, MaxMessageSize, token).AsTask(),
            cancellationToken).ConfigureAwait(false);
        FdoRendezvousAddress candidate = result.CandidateAddress;
        if (!lookupServer.FinalResponseHandoffConfirmed || result.ProtocolVersion != 101 ||
            !result.SignedRedirect.Span.SequenceEqual(stored.SignedRedirect.Span) ||
            candidate.Protocol != FdoRendezvousTransportProtocol.Http || candidate.IpAddress is not null ||
            candidate.DnsName != ownerDns || candidate.Port != ownerPort)
        {
            throw new InvalidOperationException("TO1 did not return the Go Owner's exact signed redirect.");
        }

        Console.WriteLine("version=101 phase=TO1 outcome=complete registration=go-owner device=dotnet");
    }

    private static HttpListener StartReverseListener(Uri address)
    {
        var listener = new HttpListener();
        try
        {
            listener.Prefixes.Add(address.AbsoluteUri);
            listener.Start();
            return listener;
        }
        catch
        {
            listener.Close();
            throw;
        }
    }

    private static Task<(FdoHttpServerResponse Response, T Result)> ExchangeReverseAsync<T>(
        HttpListener listener, FdoHttpServerSession binding, Func<CancellationToken, Task<T>> runClient,
        CancellationToken cancellationToken) =>
        ExchangeReverseAsync(token => ServeReversePeerAsync(listener, binding, token), runClient, cancellationToken);

    private static async Task<(TServer Response, TClient Result)> ExchangeReverseAsync<TServer, TClient>(
        Func<CancellationToken, Task<TServer>> runServer, Func<CancellationToken, Task<TClient>> runClient,
        CancellationToken cancellationToken)
    {
        using var exchange = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task<TServer> server = runServer(exchange.Token);
        Task<TClient> client = runClient(exchange.Token);
        Task first = await Task.WhenAny(server, client).ConfigureAwait(false);
        if (!first.IsCompletedSuccessfully)
        {
            await exchange.CancelAsync().ConfigureAwait(false);
        }

        try
        {
            await Task.WhenAll(server, client).ConfigureAwait(false);
        }
        catch when (!first.IsCompletedSuccessfully)
        {
            await first.ConfigureAwait(false);
            throw;
        }

        return (await server.ConfigureAwait(false), await client.ConfigureAwait(false));
    }

    private static async Task<FdoHttpServerResponse> ServeReversePeerAsync(
        HttpListener listener, FdoHttpServerSession binding, CancellationToken cancellationToken, int maxRequests = 2)
    {
        for (int i = 0; i < maxRequests; i++)
        {
            HttpListenerContext context = await listener.GetContextAsync().WaitAsync(cancellationToken)
                .ConfigureAwait(false);
            HttpListenerRequest request = context.Request;
            HttpListenerResponse response = context.Response;
            FdoHttpServerResponse reply;
            try
            {
                if (!IPAddress.Loopback.Equals(request.RemoteEndPoint?.Address) ||
                    request.ContentLength64 is <= 0 or > MaxMessageSize ||
                    request.Headers["Transfer-Encoding"] is not null)
                {
                    throw new InvalidOperationException("The fixture requires a bounded loopback HTTP request.");
                }

                reply = await binding.ProcessAsync(new FdoHttpServerRequest
                {
                    Method = request.HttpMethod,
                    Target = request.RawUrl ?? string.Empty,
                    ContentLength = request.ContentLength64,
                    ContentTypeValues = request.Headers.GetValues("Content-Type") ?? [],
                    AuthorizationValues = request.Headers.GetValues("Authorization") ?? [],
                    Body = request.InputStream
                }, cancellationToken).ConfigureAwait(false);

                ReadOnlyMemory<byte> body = reply.EncodedBody;
                response.StatusCode = reply.StatusCode;
                response.ContentType = "application/cbor";
                response.KeepAlive = false;
                if (reply.Authorization is string authorization)
                {
                    response.Headers["Authorization"] = authorization;
                }

                response.Headers["Message-Type"] = reply.MessageType.ToString(CultureInfo.InvariantCulture);
                response.ContentLength64 = body.Length;
                await response.OutputStream.WriteAsync(body, cancellationToken).ConfigureAwait(false);
                response.Close();
            }
            catch
            {
                response.Abort();
                throw;
            }

            if (reply.IsTerminal)
            {
                throw new InvalidOperationException("The reverse exchange ended with an FDO Error.");
            }

            binding.ConfirmResponseSent();
            if (binding.IsComplete)
            {
                return reply;
            }
        }

        throw new InvalidOperationException("The reverse exchange exceeded its request limit.");
    }

    private static Task<string> RunGoOwnerAsync(CancellationToken cancellationToken, params string[] arguments) =>
        RunGoPeerAsync(cancellationToken, ["server", "-db", "reverse-owner.db", .. arguments]);

    private static Task<string> RunGoPeerAsync(CancellationToken cancellationToken, params string[] arguments) =>
        RunGoPeerAsync(false, arguments, cancellationToken);

    private static async Task<string> RunGoPeerAsync(
        bool requireNoTo2Error, string[] arguments, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
#if FDO_WINDOWS_SYMCRYPT_WIRE_PEER
        string peerPath = Environment.GetEnvironmentVariable("FDO_WINDOWS_GO_PEER")
            ?? throw new InvalidOperationException("The Windows peer path was not supplied by the test harness.");
        if (!Path.IsPathFullyQualified(peerPath) || !File.Exists(peerPath))
        {
            throw new InvalidOperationException("The Windows Go peer must be an existing absolute path.");
        }
#else
        const string peerPath = "/inputs/fdo-go-peer";
#endif
        var startInfo = new ProcessStartInfo(peerPath)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = requireNoTo2Error,
        };
#if FDO_WINDOWS_SYMCRYPT_WIRE_PEER
        startInfo.Environment.Clear();
        startInfo.Environment["SystemRoot"] = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        startInfo.Environment["TMP"] = Environment.CurrentDirectory;
        startInfo.Environment["TEMP"] = Environment.CurrentDirectory;
#endif
        foreach (string argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        using Process process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Could not start the pinned Go peer.");
        Task<string> output = process.StandardOutput.ReadToEndAsync(cancellationToken);
        Task<string>? error = requireNoTo2Error ? process.StandardError.ReadToEndAsync(cancellationToken) : null;
        try
        {
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            if (!process.HasExited)
            {
                process.Kill();
                await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
            }

            throw;
        }

        string result = await output.ConfigureAwait(false);
        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException($"Go peer {arguments[0]} exited with code {process.ExitCode}.");
        }

        if (error is not null && (await error.ConfigureAwait(false)).Contains("TO2 failed", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("The Go Device reported TO2 failure.");
        }

        return result;
    }

    private sealed class FixtureClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class ReverseRegistrationStore : IFdoRendezvousRegistrationStore
    {
        public FdoRendezvousRegistration? Registration { get; private set; }

        public ValueTask StoreAsync(FdoRendezvousRegistration registration, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Registration is not null)
            {
                throw new InvalidOperationException("The fixture permits exactly one registration.");
            }

            Registration = registration;
            return ValueTask.CompletedTask;
        }

        public ValueTask<FdoRendezvousRegistration?> FindAsync(
            ReadOnlyMemory<byte> deviceGuid, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            FdoRendezvousRegistration? stored = Registration;
            return ValueTask.FromResult(stored?.DeviceGuid.Span.SequenceEqual(deviceGuid.Span) == true
                ? stored : null);
        }
    }
}
