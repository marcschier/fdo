// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Enrollment;
using Fdo.Initialization;
using Fdo.Ownership;
using Fdo.Serialization;

namespace Fdo.RecoveryProbe;

internal static partial class Program
{
    private static readonly byte[] Routes = Convert.FromHexString("8182810E82054A696C6F63616C686F7374");
    private static readonly FdoDeviceMetadata Metadata = new("test", "test", "1", "fixture", ":", "elf");
    private const string ReplacementSecretReference = "replacement-key-ref";

    internal enum OwnerKeyProfile
    {
        Ecdsa = 0,
        Rsa2048Restricted = 1,
        RsaPkcs3072 = 2,
        RsaPss2048 = 3,
        RsaPss3072 = 4,
    }

    private static Task WriteRunAsync(
        RecoveryJournal journal, string boundary, CancellationToken cancellationToken) =>
        RunReplacementFixtureAsync(journal, boundary, RunInProcessAsync, Fdo11CipherSuite.A128Gcm,
            OwnerKeyProfile.Ecdsa, cancellationToken);

    internal static async Task RunReplacementFixtureAsync(
        RecoveryJournal journal, string boundary,
        Func<Fdo11OwnerReplacementSession, Fdo11DeviceReplacementSession, RecoveryJournal, string, CancellationToken,
            Task> exchange,
        Fdo11CipherSuite cipherSuite, OwnerKeyProfile keyProfile, CancellationToken cancellationToken)
    {
        using ECDsa caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa deviceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using AsymmetricAlgorithm manufacturerKey = CreateOwnerKey(keyProfile);
        using AsymmetricAlgorithm replacementKey = CreateOwnerKey(keyProfile);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var ca = new CertificateRequest("CN=FDO recovery fixture CA", caKey, HashAlgorithmName.SHA256);
        ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        ca.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using X509Certificate2 anchor = ca.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var leaf = new CertificateRequest("CN=FDO recovery fixture Device", deviceKey, HashAlgorithmName.SHA256);
        leaf.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leaf.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        using X509Certificate2 certificate = leaf.Create(anchor, now.AddHours(-1), now.AddHours(1), [1, 2, 3]);
        var keys = new FdoPublicKeyCodec();
        journal.Write("anchor", anchor.RawData);
        journal.WriteSecret("device-key", deviceKey.ExportPkcs8PrivateKey());
        journal.WriteSecret("owner-key", replacementKey.ExportPkcs8PrivateKey());
        journal.WriteSecret("initial-key-ref", RandomNumberGenerator.GetBytes(32));

        const string deviceInfo = "recovery-fixture";
        ReadOnlyMemory<byte>[] chain = [certificate.RawData];
        bool restrictedRsa = keyProfile == OwnerKeyProfile.Rsa2048Restricted;
        (FdoManufacturerInitializeProposal proposal, ReadOnlyMemory<byte> trustedManufacturer) =
            (keyProfile, manufacturerKey) switch
        {
            (OwnerKeyProfile.RsaPss3072, RSA rsa) => (
                FdoManufacturerInitializeProposal.CreateFdo11WithCoseRsaPssKey(deviceInfo, rsa, chain, Routes),
                keys.EncodeFdo11RsaPssCoseKey(rsa)),
            (OwnerKeyProfile.RsaPss2048, RSA rsa) => (
                FdoManufacturerInitializeProposal.CreateFdo11RsaPss(deviceInfo, rsa, chain, Routes),
                keys.EncodeFdo11RsaPss(rsa)),
            (_, RSA rsa) => (FdoManufacturerInitializeProposal.CreateFdo11Rsa(
                deviceInfo, rsa, chain, Routes, restrictedRsa), keys.EncodeRsa(rsa, restrictedRsa)),
            (_, ECDsa ec) => (
                FdoManufacturerInitializeProposal.CreateFdo11(deviceInfo, ec, chain, Routes), keys.Encode(ec)),
            _ => throw new InvalidOperationException("The replacement fixture needs an ECDSA or RSA Owner key."),
        };
        var di = new ManufacturingHost(proposal,
            new RecoveryJournal.SecretHandle(journal, "initial-key-ref"));
        FdoDeviceInitializeCredential credential = await di.RunAsync(deviceKey, cancellationToken)
            .ConfigureAwait(false);
        journal.Record("active", credential.RunId, credential.EncodedVoucherHeaderTag.Span);
        ReadOnlyMemory<byte> nextOwner = replacementKey switch
        {
            RSA rsa when keyProfile is OwnerKeyProfile.RsaPss2048 or OwnerKeyProfile.RsaPss3072 =>
                keys.EncodeFdo11RsaPss(rsa),
            RSA rsa => keys.EncodeRsa(rsa, restrictedRsa),
            ECDsa ec => keys.Encode(ec),
            _ => throw new InvalidOperationException("The replacement fixture needs an ECDSA or RSA Owner key."),
        };
        var host = new ReplacementHost(journal, boundary, nextOwner, credential.DeviceGuid);
        var device = Fdo11DeviceReplacementSession.CreateWithRendezvousBypass(
            credential, 0, deviceKey, Metadata, host, cipherSuite);
        using Fdo11OwnerReplacementSession owner = Fdo11OwnerReplacementSession.CreateForInitialOwner(
            di.Voucher, manufacturerKey, trustedManufacturer, anchor.RawData, X509RevocationMode.NoCheck,
            replacementKey, Routes, host, bypassDirectiveIndex: 0, restrictedReplacementRsa: restrictedRsa);
        await exchange(owner, device, journal, boundary, cancellationToken).ConfigureAwait(false);
    }

    private static AsymmetricAlgorithm CreateOwnerKey(OwnerKeyProfile profile) => profile switch
    {
        OwnerKeyProfile.Ecdsa => ECDsa.Create(ECCurve.NamedCurves.nistP256),
        OwnerKeyProfile.Rsa2048Restricted or OwnerKeyProfile.RsaPss2048 => RSA.Create(2048),
        OwnerKeyProfile.RsaPkcs3072 or OwnerKeyProfile.RsaPss3072 => RSA.Create(3072),
        _ => throw new ArgumentOutOfRangeException(nameof(profile)),
    };

    private static async Task RunInProcessAsync(
        Fdo11OwnerReplacementSession owner, Fdo11DeviceReplacementSession device, RecoveryJournal journal,
        string boundary, CancellationToken cancellationToken)
    {
        var transport = new To2Transport(async (version, type, body, token) =>
        {
            FdoOwnerResponse response = await owner.ProcessAsync(version, type, body, token).ConfigureAwait(false);
            if (response.MessageType == FdoTo2MessageType.Done2)
            {
                journal.Write("handoff", new byte[] { 1 });
                await PauseAsync(boundary, "handoff", token).ConfigureAwait(false);
            }

            return response;
        });
        await device.RunAsync(transport, cancellationToken).ConfigureAwait(false);
        if (!device.TryGetCompletedCredential(out FdoDeviceInitializeCredential? completed) ||
            owner.CommittedReplacement is null)
        {
            throw new InvalidOperationException("The live replacement did not authenticate completion.");
        }

        journal.Record("done2", completed.RunId, completed.EncodedVoucherHeaderTag.Span);
        await PauseAsync(boundary, "done2", cancellationToken).ConfigureAwait(false);
    }

    private static async Task RecoverAsync(
        RecoveryJournal journal, string boundary, CancellationToken cancellationToken)
    {
        (Guid runId, ReadOnlyMemory<byte> stage) = journal.ReadRecord("stage");
        (Guid activeRun, ReadOnlyMemory<byte> active) = journal.ReadRecord("active");
        (Guid ownerRun, ReadOnlyMemory<byte> voucher) = journal.ReadRecord("commit");
        (Guid doneRun, ReadOnlyMemory<byte> done2) = journal.ReadRecord("done2");
        bool activated = boundary != "stage";
        bool committed = boundary is "commit" or "handoff" or "done2";
        bool handedOff = boundary is "handoff" or "done2";
        bool completed = boundary == "done2";
        if (runId == Guid.Empty || stage.IsEmpty || active.IsEmpty || activeRun == Guid.Empty ||
            (activeRun == runId) != activated || active.Span.SequenceEqual(stage.Span) != activated ||
            journal.Exists("commit") != committed ||
            (committed && (voucher.IsEmpty || ownerRun == Guid.Empty || ownerRun == runId)) ||
            journal.Exists("handoff") != handedOff || journal.Exists("done2") != completed ||
            (completed && (done2.IsEmpty || doneRun != runId)))
        {
            throw new InvalidOperationException("The reopened records do not match the interruption boundary.");
        }

        FdoDeviceInitializeCredential? recovered = await Fdo11ReplacementRecovery.RehydrateAuthorizedAsync(
            runId, stage, active, done2, voucher, new RecoveryJournal.SecretHandle(journal, ReplacementSecretReference),
            cancellationToken).ConfigureAwait(false);
        if (!completed)
        {
            if (recovered is not null)
            {
                throw new InvalidOperationException("An interrupted run released a completed credential.");
            }

            Console.WriteLine("recovery:incomplete");
            return;
        }

        if (recovered is null || recovered.RunId != runId ||
            !recovered.EncodedVoucherHeaderTag.Span.SequenceEqual(active.Span))
        {
            throw new InvalidOperationException("The completed credential could not be reconstructed.");
        }

        using ECDsa deviceKey = ECDsa.Create();
        using ECDsa ownerKey = ECDsa.Create();
        using ECDsa buyer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        journal.ReadKey("device-key", deviceKey);
        journal.ReadKey("owner-key", ownerKey);
        FdoTransferredOwnershipVoucher sold = FdoOwnershipVoucherTransfer.ExtendFdo11(voucher, ownerKey, buyer);
        var keys = new FdoPublicKeyCodec();
        using var owner = new Fdo11OwnerReuseSession(
            sold.EncodedVoucher, buyer, keys.Encode(ownerKey), journal.Read("anchor"), X509RevocationMode.NoCheck);
        var device = Fdo11DeviceReuseSession.CreateWithRendezvousBypass(recovered, 0, deviceKey, Metadata);
        var transport = new To2Transport((version, type, body, _) =>
            ValueTask.FromResult(owner.Process(version, type, body)));
        await device.RunAsync(transport, cancellationToken).ConfigureAwait(false);
        Console.WriteLine("resale:complete");
    }

    private static async ValueTask PauseAsync(string boundary, string reached, CancellationToken cancellationToken)
    {
        if (boundary == reached)
        {
            Console.WriteLine($"ready:{reached}");
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        }
    }

    private sealed class To2Transport(
        Func<ushort, FdoTo2MessageType, ReadOnlyMemory<byte>, CancellationToken, ValueTask<FdoOwnerResponse>> exchange)
        : IFdoDeviceTransport
    {
        public ValueTask<FdoOwnerResponse> SendAsync(
            ushort protocolVersion, FdoTo2MessageType messageType, ReadOnlyMemory<byte> encodedBody,
            CancellationToken cancellationToken) =>
            exchange(protocolVersion, messageType, encodedBody, cancellationToken);
    }

    private sealed class ReplacementHost(
        RecoveryJournal journal, string boundary, ReadOnlyMemory<byte> ownerKey, ReadOnlyMemory<byte> originalGuid)
        : IFdoDeviceReplacementHandler, IFdoOwnerReplacementHandler
    {
        public ValueTask<IFdoDeviceInitializeHmacSecret> ReserveSecretAsync(
            FdoDeviceReplacementProposal proposal, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!proposal.EncodedOwnerPublicKey.Span.SequenceEqual(ownerKey.Span) ||
                !proposal.EncodedRendezvousInfo.Span.SequenceEqual(Routes) ||
                !proposal.PreviousDeviceGuid.Span.SequenceEqual(originalGuid.Span) ||
                proposal.ReplacementDeviceGuid.Span.SequenceEqual(originalGuid.Span))
            {
                throw new InvalidOperationException("The replacement proposal does not match fixture authorization.");
            }

            journal.WriteSecret(ReplacementSecretReference, RandomNumberGenerator.GetBytes(32));
            return ValueTask.FromResult<IFdoDeviceInitializeHmacSecret>(
                new RecoveryJournal.SecretHandle(journal, ReplacementSecretReference));
        }

        public ValueTask StageAsync(FdoDeviceReplacementCredential credential, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            FdoDeviceReplacementProposal proposal = credential.Proposal;
            journal.Record("stage", proposal.RunId, proposal.EncodedVoucherHeaderTag.Span);
            return PauseAsync(boundary, "stage", cancellationToken);
        }

        public ValueTask ActivateAsync(FdoDeviceReplacementCredential credential, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            FdoDeviceReplacementProposal proposal = credential.Proposal;
            (Guid run, ReadOnlyMemory<byte> staged) = journal.ReadRecord("stage");
            if (run != proposal.RunId || !staged.Span.SequenceEqual(proposal.EncodedVoucherHeaderTag.Span))
            {
                throw new InvalidOperationException("The active credential must match the staged credential.");
            }

            journal.Record("active", run, staged.Span, replace: true);
            return PauseAsync(boundary, "activate", cancellationToken);
        }

        public ValueTask CommitAsync(FdoOwnerReplacementCommit replacement, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            (Guid _, ReadOnlyMemory<byte> active) = journal.ReadRecord("active");
            if (!active.Span.SequenceEqual(replacement.EncodedVoucherHeaderTag.Span))
            {
                throw new InvalidOperationException("The committed voucher must match the activated credential.");
            }

            journal.Record("commit", replacement.RunId, replacement.EncodedVoucher.Span);
            return PauseAsync(boundary, "commit", cancellationToken);
        }
    }
}
