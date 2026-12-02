// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Concurrent;
using System.Formats.Cbor;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Enrollment;
using Fdo.Initialization;
using Fdo.RecoveryProbe;
using Fdo.Transport;
using Fdo.Transport.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using OwnerKeyProfile = Fdo.RecoveryProbe.Program.OwnerKeyProfile;

namespace Fdo.PackageConsumer;

internal static class HttpReplacementProbe
{
    internal const string OwnerHost = "packed-standard-owner.invalid";
    private const string HelloPath = "/fdo/101/msg/60";
    private const string ProofPath = "/fdo/101/msg/64";
    private const string DonePath = "/fdo/101/msg/70";

    private enum ProofRejection
    {
        None = 0,
        Malformed = 1,
        InvalidSignature = 2,
        MalformedExchange = 3,
    }

    public static async Task RunClearHttpAsync()
    {
        foreach (Fdo11CipherSuite suite in Enum.GetValues<Fdo11CipherSuite>())
        {
            await RunCasesAsync(CreateClearHttpServer, trust: null, suite).ConfigureAwait(false);
        }

        await RunAsync(CreateClearHttpServer, trust: null, Fdo11CipherSuite.A128Gcm, dropDone2: false,
            OwnerKeyProfile.Rsa2048Restricted).ConfigureAwait(false);
        await RunAsync(CreateClearHttpServer, trust: null, Fdo11CipherSuite.A128Gcm, dropDone2: false,
            OwnerKeyProfile.RsaPkcs3072).ConfigureAwait(false);

        foreach (ProofRejection rejection in new[]
        {
            ProofRejection.Malformed, ProofRejection.InvalidSignature, ProofRejection.MalformedExchange
        })
        {
            await RunAsync(CreateClearHttpServer, trust: null, Fdo11CipherSuite.A128Gcm, dropDone2: false,
                rejectProof: rejection).ConfigureAwait(false);
        }
    }

    public static Task RunPrivateHttpsAsync(X509Certificate2 certificate, FdoHttpPrivateTrust trust) =>
        RunCasesAsync(() => PrivateHttpsProbe.CreateLoopbackServer(certificate, advertiseAlpn: true),
            trust, Fdo11CipherSuite.A128Gcm);

    public static Task RunSystemHttpsAsync(X509Certificate2 certificate, string? rejectedHost = null) =>
        RunAsync(() => PrivateHttpsProbe.CreateLoopbackServer(certificate, advertiseAlpn: true,
                expectedServerName: rejectedHost is null ? OwnerHost : null),
            trust: null, Fdo11CipherSuite.A128Gcm, dropDone2: false, evidence: "Packed Standard system-trust",
            rejectedHost: rejectedHost);

    public static async Task RunFiniteFieldDhAsync(string evidence = "Packed Standard")
    {
        await RunAsync(CreateClearHttpServer, trust: null, Fdo11CipherSuite.A128Gcm, dropDone2: false,
            OwnerKeyProfile.RsaPss2048, evidence).ConfigureAwait(false);
        await RunAsync(CreateClearHttpServer, trust: null, Fdo11CipherSuite.A128Gcm, dropDone2: false,
            OwnerKeyProfile.RsaPss3072, evidence).ConfigureAwait(false);
    }

    private static async Task RunCasesAsync(
        Func<WebApplication> createServer, FdoHttpPrivateTrust? trust, Fdo11CipherSuite suite)
    {
        await RunAsync(createServer, trust, suite, dropDone2: false).ConfigureAwait(false);
        await RunAsync(createServer, trust, suite, dropDone2: true).ConfigureAwait(false);
    }

    private static async Task RunAsync(
        Func<WebApplication> createServer, FdoHttpPrivateTrust? trust, Fdo11CipherSuite suite, bool dropDone2,
        OwnerKeyProfile keyProfile = OwnerKeyProfile.Ecdsa, string evidence = "Packed Standard",
        string? rejectedHost = null, ProofRejection rejectProof = ProofRejection.None)
    {
        (string expectedExchange, string? ownerKey) = keyProfile switch
        {
            OwnerKeyProfile.Ecdsa => ("ECDH256", null),
            OwnerKeyProfile.Rsa2048Restricted => ("ASYMKEX2048", "RSA2048RESTR"),
            OwnerKeyProfile.RsaPkcs3072 => ("ASYMKEX3072", "RSAPKCS-3072"),
            OwnerKeyProfile.RsaPss2048 => ("DHKEXid14", "RSA-PSS"),
            OwnerKeyProfile.RsaPss3072 => ("DHKEXid15", "RSA-PSS"),
            _ => throw new ArgumentOutOfRangeException(nameof(keyProfile)),
        };
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        DirectoryInfo directory = Directory.CreateTempSubdirectory("fdo-packed-replacement-");
        try
        {
            await RecoveryProbe.Program.RunReplacementFixtureAsync(new RecoveryJournal(directory.FullName),
                "packed-http", (owner, device, _, _, token) => ExchangeAsync(owner, device, token),
                suite, keyProfile, timeout.Token).ConfigureAwait(false);
        }
        finally
        {
            directory.Delete(recursive: true);
        }

        async Task ExchangeAsync(Fdo11OwnerReplacementSession owner, Fdo11DeviceReplacementSession device,
            CancellationToken token)
        {
            using var binding = FdoHttpServerSession.ForFdo11OwnerReplacement(owner);
            using var gate = new SemaphoreSlim(1, 1);
            var requests = new ConcurrentQueue<(string? Path, string Authority, string Authorization)>();
            (string Exchange, int Cipher)? observedOffer = null;
            bool dropped = false;
            bool proofRejected = false;
            await using WebApplication app = createServer();
            app.Run(async context =>
            {
                requests.Enqueue((context.Request.Path.Value, context.Request.Host.Value,
                    context.Request.Headers.Authorization.ToString()));
                if (context.Request.Path == HelloPath)
                {
                    observedOffer = await ReadOfferAsync(context.Request).ConfigureAwait(false);
                }

                if (rejectProof != ProofRejection.None && context.Request.Path == ProofPath)
                {
                    await gate.WaitAsync(context.RequestAborted).ConfigureAwait(false);
                    try
                    {
                        FdoHttpServerResponse? rejection = await RejectProofAsync(context.Request, binding, rejectProof)
                            .ConfigureAwait(false);
                        if (rejection is null)
                        {
                            context.Abort();
                        }
                        else
                        {
                            context.Response.StatusCode = rejection.StatusCode;
                            context.Response.ContentType = "application/cbor";
                            context.Response.ContentLength = rejection.EncodedBody.Length;
                            context.Response.Headers.Authorization = rejection.Authorization;
                            context.Response.Headers["Message-Type"] = "255";
                            await context.Response.Body.WriteAsync(rejection.EncodedBody, context.RequestAborted)
                                .ConfigureAwait(false);
                        }

                        proofRejected = true;
                    }
                    finally
                    {
                        gate.Release();
                    }

                    return;
                }

                if (dropDone2 && context.Request.Path == DonePath)
                {
                    CancellationToken aborted = context.RequestAborted;
                    await gate.WaitAsync(aborted).ConfigureAwait(false);
                    try
                    {
                        FdoHttpServerResponse response = await binding.ProcessAsync(
                            HttpLoopback.Program.CreateRequest(context.Request), aborted).ConfigureAwait(false);
                        if (response.MessageType != (ushort)FdoTo2MessageType.Done2 ||
                            owner.CommittedReplacement is null || binding.IsComplete)
                        {
                            throw new InvalidOperationException("The Owner did not commit before producing Done2.");
                        }

                        dropped = true;
                        context.Abort();
                    }
                    finally
                    {
                        gate.Release();
                    }

                    return;
                }

                await HttpLoopback.Program.ProcessAsync(context, binding, gate).ConfigureAwait(false);
            });
            await app.StartAsync(token).ConfigureAwait(false);
            Uri address = new UriBuilder(app.Urls.Single()) { Host = rejectedHost ?? OwnerHost }.Uri;
            bool networkFailure = false;
            bool abortReceived = false;
            bool tlsRejected = false;
            try
            {
                await FdoHttp.RunFdo11DeviceReplacementAsync(device, address, IPAddress.Loopback, trust, token)
                    .ConfigureAwait(false);
            }
            catch (FdoTransportException exception) when ((dropDone2 || IsSilentProofRejection(rejectProof)) &&
                exception.Failure == FdoTransportFailure.Network)
            {
                networkFailure = true;
            }
            catch (FdoTransportException exception) when (rejectProof == ProofRejection.InvalidSignature &&
                exception.Failure == FdoTransportFailure.PeerError && exception.PeerErrorCode == 101 &&
                exception.PreviousMessageId == (byte)FdoTo2MessageType.ProveDevice11)
            {
                abortReceived = true;
            }
            catch (FdoTransportException exception) when (rejectedHost is not null &&
                exception.Failure == FdoTransportFailure.Network &&
                exception.GetBaseException() is AuthenticationException)
            {
                tlsRejected = true;
            }

            await gate.WaitAsync(token).ConfigureAwait(false);
            gate.Release();
            await app.StopAsync(token).ConfigureAwait(false);

            if (rejectedHost is not null)
            {
                if (!tlsRejected || !requests.IsEmpty || owner.CommitStarted ||
                    device.ActivatedReplacement is not null || device.TryGetCompletedCredential(out _))
                {
                    throw new InvalidOperationException("The rejected HTTPS connection advanced the TO2 exchange.");
                }

                return;
            }

            if (observedOffer != (expectedExchange, (int)suite))
            {
                throw new InvalidOperationException(
                    $"HelloDevice did not offer the requested key exchange and {suite}.");
            }

            if (rejectProof != ProofRejection.None)
            {
                if (!proofRejected || networkFailure != IsSilentProofRejection(rejectProof) ||
                    abortReceived != (rejectProof == ProofRejection.InvalidSignature) ||
                    binding.IsComplete || owner.CommitStarted ||
                    device.StagedReplacement is not null || device.ActivationStarted || device.Done2Authenticated ||
                    device.TryGetCompletedCredential(out _) ||
                    !requests.Select(request => request.Path).SequenceEqual([HelloPath, ProofPath]))
                {
                    throw new InvalidOperationException("The rejected Device proof advanced the TO2 exchange.");
                }

                Console.WriteLine($"Packed Standard rejected {rejectProof} with "
                    + (abortReceived ? "terminal Error 101, without commit." : "no response or commit."));
                return;
            }

            if (owner.CommittedReplacement is not { } commit || device.ActivatedReplacement is null ||
                dropped != dropDone2 || networkFailure != dropDone2 || binding.IsComplete == dropDone2 ||
                device.Done2Authenticated == dropDone2)
            {
                throw new InvalidOperationException("The packed HTTP replacement did not reach the expected state.");
            }

            bool completed = device.TryGetCompletedCredential(out FdoDeviceInitializeCredential? credential);
            if (completed == dropDone2 || (completed &&
                (credential is null || !MatchesCommit(credential, commit))))
            {
                throw new InvalidOperationException("The Device exposed a credential inconsistent with Done2.");
            }

            var recorded = requests.ToArray();
            if (recorded.Length < 3 || recorded[0].Path != HelloPath || recorded[0].Authorization.Length != 0 ||
                recorded[^1].Path != DonePath || recorded.Count(request => request.Path == DonePath) != 1 ||
                !recorded[1].Authorization.StartsWith("Bearer ", StringComparison.Ordinal) ||
                recorded.Skip(1).Any(request => request.Authorization != recorded[1].Authorization) ||
                recorded.Any(request => request.Authority != address.Authority))
            {
                throw new InvalidOperationException(
                    "The packed HTTP exchange changed authority, token, or Done count.");
            }

            string exchange = ownerKey is null ? "" : $", {expectedExchange}, {ownerKey}";
            string label = $"{evidence} protected TO2 ({address.Scheme}, {suite}{exchange})";
            Console.WriteLine(dropDone2
                ? $"{label} lost Done2 without replay or releasing a credential."
                : $"{label} authenticated Done2 and matched the Owner commit.");
        }
    }

    private static async Task<FdoHttpServerResponse?> RejectProofAsync(
        HttpRequest request, FdoHttpServerSession binding, ProofRejection rejection)
    {
        if (request.ContentLength is not (>= 1 and <= 256))
        {
            throw new InvalidOperationException("The fixture expected a bounded FDO Device proof.");
        }

        byte[] proof = new byte[(int)request.ContentLength.Value];
        await request.Body.ReadExactlyAsync(proof, request.HttpContext.RequestAborted).ConfigureAwait(false);
        // The fixture's tagged proof ends in the definite-length ECDSA signature byte string.
        byte[] body = rejection switch
        {
            ProofRejection.Malformed => [0xf6],
            ProofRejection.MalformedExchange => WithShortDeviceContribution(proof),
            _ => proof,
        };
        if (rejection == ProofRejection.InvalidSignature)
        {
            proof[^1] ^= 1;
        }

        FdoHttpServerRequest original = HttpLoopback.Program.CreateRequest(request);
        using var stream = new MemoryStream(body, writable: false);
        FdoHttpServerResponse response;
        try
        {
            response = await binding.ProcessAsync(new FdoHttpServerRequest
            {
                Method = original.Method,
                Target = original.Target,
                AuthorizationValues = original.AuthorizationValues,
                ContentTypeValues = original.ContentTypeValues,
                ContentLength = body.Length,
                Body = stream,
            }, request.HttpContext.RequestAborted).ConfigureAwait(false);
        }
        catch (CborContentException) when (rejection == ProofRejection.Malformed)
        {
            return null;
        }
        catch (CryptographicException exception) when (rejection == ProofRejection.MalformedExchange &&
            exception.Message == "The ECDH parameter has an invalid field length.")
        {
            return null;
        }

        if (rejection != ProofRejection.InvalidSignature || response.MessageType != (ushort)FdoTo2MessageType.Error ||
            response.StatusCode != 500 || !response.EndsBinding ||
            response.Authorization is null || response.Authorization != request.Headers.Authorization.ToString())
        {
            throw new InvalidOperationException("The packed Owner did not return the expected terminal proof Error.");
        }

        return response;
    }

    private static bool IsSilentProofRejection(ProofRejection rejection) =>
        rejection is ProofRejection.Malformed or ProofRejection.MalformedExchange;

    private static byte[] WithShortDeviceContribution(byte[] proof)
    {
        var envelope = new CborReader(proof, CborConformanceMode.Canonical);
        CborTag tag = envelope.ReadTag();
        int? envelopeSize = envelope.ReadStartArray();
        ReadOnlyMemory<byte> protectedHeader = envelope.ReadEncodedValue();
        ReadOnlyMemory<byte> unprotectedHeader = envelope.ReadEncodedValue();
        var claims = new CborReader(envelope.ReadByteString(), CborConformanceMode.Canonical);
        ReadOnlyMemory<byte> signature = envelope.ReadEncodedValue();
        envelope.ReadEndArray();

        const int exchangeLabel = -257;
        int? count = claims.ReadStartMap();
        var payload = new CborWriter(CborConformanceMode.Canonical);
        payload.WriteStartMap(count);
        bool replaced = false;
        while (claims.PeekState() != CborReaderState.EndMap)
        {
            int label = claims.ReadInt32();
            payload.WriteInt32(label);
            if (label != exchangeLabel)
            {
                payload.WriteEncodedValue(claims.ReadEncodedValue().Span);
                continue;
            }

            if (claims.ReadStartArray() != 1 || claims.ReadByteString().Length <= 1)
            {
                throw new InvalidOperationException("The fixture expected a full Device contribution.");
            }

            claims.ReadEndArray();
            payload.WriteStartArray(1);
            payload.WriteByteString([1]);
            payload.WriteEndArray();
            replaced = true;
        }

        claims.ReadEndMap();
        payload.WriteEndMap();
        if (!replaced)
        {
            throw new InvalidOperationException("The fixture did not find the Device contribution.");
        }

        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteTag(tag);
        writer.WriteStartArray(envelopeSize);
        writer.WriteEncodedValue(protectedHeader.Span);
        writer.WriteEncodedValue(unprotectedHeader.Span);
        // Keep the original signature: the altered claims must not qualify for the clear signature Error.
        writer.WriteByteString(payload.Encode());
        writer.WriteEncodedValue(signature.Span);
        writer.WriteEndArray();
        return writer.Encode();
    }

    private static async Task<(string Exchange, int Cipher)> ReadOfferAsync(HttpRequest request)
    {
        const int maxHelloBytes = 256;
        if (request.ContentLength is not (>= 1 and <= maxHelloBytes))
        {
            throw new InvalidOperationException("The fixture expected a bounded FDO HelloDevice request.");
        }

        request.EnableBuffering(bufferThreshold: maxHelloBytes, bufferLimit: maxHelloBytes);
        byte[] body = new byte[(int)request.ContentLength.Value];
        await request.Body.ReadExactlyAsync(body, request.HttpContext.RequestAborted).ConfigureAwait(false);
        request.Body.Position = 0;
        var hello = new CborReader(body, CborConformanceMode.Canonical);
        _ = hello.ReadStartArray();
        hello.SkipValue();
        hello.SkipValue();
        hello.SkipValue();
        return (hello.ReadTextString(), hello.ReadInt32());
    }

    internal static WebApplication CreateClearHttpServer()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0));
        return builder.Build();
    }

    private static bool MatchesCommit(FdoDeviceInitializeCredential credential, FdoOwnerReplacementCommit commit) =>
        credential.ProtocolVersion == 101 &&
        credential.DeviceGuid.Span.SequenceEqual(commit.ReplacementDeviceGuid.Span) &&
        credential.EncodedVoucherHeaderTag.Span.SequenceEqual(commit.EncodedVoucherHeaderTag.Span);
}
