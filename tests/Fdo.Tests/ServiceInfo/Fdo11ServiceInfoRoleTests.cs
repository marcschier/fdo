// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Cryptography;
using Fdo.Enrollment;
using Fdo.Initialization;
using Fdo.Ownership;
using Fdo.Serialization;
using Fdo.ServiceInfo;
using Fdo.Tests.Recovery;
using Fdo.Tests.Transport;
using Fdo.Transport;
using Fdo.Transport.Http;
using AuthenticationFixture = Fdo.Tests.Cryptography.FdoTo2OwnerDeviceAuthenticatorTests.Fixture;
using Entry = Fdo.Serialization.FdoServiceInfoCodec.Entry;

namespace Fdo.Tests.ServiceInfo;

public sealed class Fdo11ServiceInfoRoleTests
{
    private const int BypassDirective = 1;
    private const string Module = "test.metadata";
    private static readonly FdoDeviceMetadata Devmod = new("linux", "x64", "1", "fixture", ":", "elf");
    private static readonly KeyValuePair<string, string>[] Fields =
        [new("profile", new string('x', 750)), new("region", new string('y', 750))];

    [Test]
    public async Task ConfiguredModulesBatchBothDirectionsBeforeCompleting()
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        (FdoDeviceInitializeCredential credential, Fdo11VoucherHeader header, ReadOnlyMemory<byte> voucher) =
            Provision(keys);
        FdoDeviceMetadata metadata = Devmod with { BinarySerialNumber = new byte[] { 0x11, 0x22 } };
        var device = Fdo11DeviceReuseSession.CreateWithRendezvousBypass(
            credential, BypassDirective, keys.DeviceSigningKey, metadata);
        using var owner = Fdo11OwnerReuseSession.CreateForInitialOwner(
            voucher, keys.Voucher.Manufacturer, header.ManufacturerKey, keys.RootCertificate.RawData,
            X509RevocationMode.NoCheck, BypassDirective);
        Fdo11ServiceInfoValue[] chunks = [Chunk(3), Chunk(4)];
        var effects = new List<string>();
        IFdo11DeviceServiceInfoModule[] modules =
        [
            new DeviceModule("echo", message =>
            {
                if (message.Name == "active")
                {
                    effects.Add(message.EncodedValue.Span[0] == 0xF5 ? "device:active" : "device:disabled");
                    return [];
                }

                effects.Add("device:" + message.Name);
                return [message];
            }),
            new DeviceModule("last", message =>
            {
                effects.Add("last:" + message.Name);
                return [];
            }),
        ];
        device.ConfigureServiceInfoModules(modules);
        modules[0] = modules[1];
        owner.ConfigureServiceInfoModules(
        [
            new OwnerModule("missing", false, (_, _) => throw new InvalidOperationException("Not advertised.")),
            new OwnerModule("echo", true, (messages, inventory) =>
            {
                if (messages.Count == 0)
                {
                    if (!inventory.Single(field => field.Name == "sn").EncodedValue.Span
                        .SequenceEqual(new byte[] { 0x42, 0x11, 0x22 }) ||
                        inventory.Count(field => field.Name == "modules") != 3)
                    {
                        throw new InvalidOperationException("The handler did not receive all devmod fields.");
                    }

                    effects.Add("owner:send");
                    return new Fdo11ServiceInfoStep(false, chunks);
                }

                if (messages.Count != 2 || messages[0].Name != "part" || messages[1].Name != "part" ||
                    !messages[0].EncodedValue.Span.SequenceEqual(chunks[0].EncodedValue.Span) ||
                    !messages[1].EncodedValue.Span.SequenceEqual(chunks[1].EncodedValue.Span))
                {
                    throw new InvalidOperationException("Expected both original parts in one ordered response.");
                }

                effects.Add("owner:received");
                return new Fdo11ServiceInfoStep(true, []) { Deactivate = true };
            }),
            new OwnerModule("last", true, (messages, _) =>
            {
                if (messages.Count != 0)
                {
                    throw new InvalidOperationException("Activation acknowledgment is not application data.");
                }

                effects.Add("last:done");
                return new Fdo11ServiceInfoStep(true, []);
            }),
        ]);
        var transport = new RecordingTransport(
            (version, type, body, _) => ValueTask.FromResult(owner.Process(version, type, body)),
            () => owner.ReceivedServiceInfoMetadata is null);

        await device.RunAsync(transport);

        await Assert.That(transport.ServiceInfoRounds).IsEqualTo(7);
        await Assert.That(effects.SequenceEqual(
        [
            "device:active", "owner:send", "device:part", "device:part", "owner:received",
            "device:disabled", "last:active", "last:done",
        ])).IsTrue();
        await Assert.That(transport.SentDone2 && device.Done2Authenticated).IsTrue();
        await Assert.That(chunks[0].EncodedValue.Span.SequenceEqual(Chunk(3).EncodedValue.Span)).IsTrue();

        static Fdo11ServiceInfoValue Chunk(byte first)
        {
            var bytes = new byte[900];
            bytes[0] = first;
            var writer = new CborWriter(CborConformanceMode.Canonical);
            writer.WriteByteString(bytes);
            return new Fdo11ServiceInfoValue("part", writer.Encode());
        }
    }

    [Test]
    public async Task DeviceReportsUnavailableModulesAndRejectsMessagesAfterDeactivation()
    {
        var calls = new List<string>();
        using Fdo11ServiceInfoExchange.Device device = CreateDispatchDevice(message =>
        {
            calls.Add(message.Name);
            return [];
        });
        var codec = new FdoTo2ServiceInfoCodec();
        _ = device.CreateDeviceMessage();
        device.ReceiveOwner(codec.EncodeOwner(false, false,
        [
            new Entry("unknown:active", new byte[] { 0xF5 }),
            new Entry("unknown:query", new byte[] { 0 }),
            new Entry("test.metadata:active", new byte[] { 0xF5 }),
        ]));
        IReadOnlyList<Entry> response = codec.DecodeFdo11Device(device.CreateDeviceMessage()).ServiceInfo;
        await Assert.That(response.Select(entry => entry.Key).SequenceEqual(["unknown:active", Module + ":active"]))
            .IsTrue();
        await Assert.That(response[0].EncodedValue.Span.SequenceEqual(new byte[] { 0xF4 })).IsTrue();
        await Assert.That(response[1].EncodedValue.Span.SequenceEqual(new byte[] { 0xF5 })).IsTrue();
        device.ReceiveOwner(codec.EncodeOwner(false, false,
            [new Entry("test.metadata:active", new byte[] { 0xF4 })]));
        await Assert.That(codec.DecodeFdo11Device(device.CreateDeviceMessage()).ServiceInfo.Count).IsEqualTo(0);

        bool rejected = false;
        try
        {
            device.ReceiveOwner(codec.EncodeOwner(false, false,
                [new Entry("test.metadata:query", new byte[] { 0 })]));
        }
        catch (CborContentException)
        {
            rejected = true;
        }

        await Assert.That(rejected && calls.SequenceEqual(["active", "active"])).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RejectsInvalidTransferBeforeDispatchOrUnboundedModuleOutput(bool oversizedOutput)
    {
        int calls = 0;
        using Fdo11ServiceInfoExchange.Device device = CreateDispatchDevice(_ =>
        {
            calls++;
            var value = new Fdo11ServiceInfoValue("part", new byte[] { 0 });
            return Enumerable.Repeat(value, FdoServiceInfoBatches.MaxAssembledEntries).ToArray();
        });
        var codec = new FdoTo2ServiceInfoCodec();
        _ = device.CreateDeviceMessage();
        var active = new Entry("test.metadata:active", new byte[] { 0xF5 });
        var invalid = new Entry("devmod:active", new byte[] { 0xF5 });
        bool rejected = false;
        try
        {
            device.ReceiveOwner(codec.EncodeOwner(false, false, oversizedOutput ? [active] : [active, invalid]));
        }
        catch (CborContentException)
        {
            rejected = true;
        }

        await Assert.That(rejected).IsTrue();
        await Assert.That(calls).IsEqualTo(oversizedOutput ? 1 : 0);
    }

    private static Fdo11ServiceInfoExchange.Device CreateDispatchDevice(
        Func<Fdo11ServiceInfoValue, IReadOnlyList<Fdo11ServiceInfoValue>> receive)
    {
        var limits = new Fdo11ServiceInfoExchange.Limits(1300, 1300, 1300, 1300, length => length + 19L);
        IFdo11DeviceServiceInfoModule[] modules = [new DeviceModule(Module, receive)];
        return new Fdo11ServiceInfoExchange.Device(new byte[16], limits, Devmod,
            modules: Fdo11ServiceInfoDispatch.Snapshot(modules, static module => module.Name));
    }

    [Test]
    public async Task DeviceReportsMalformedOwnerProofBeforeProtectedTraffic()
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        (FdoDeviceInitializeCredential credential, Fdo11VoucherHeader header, ReadOnlyMemory<byte> voucher) =
            Provision(keys);
        var device = Fdo11DeviceReuseSession.CreateWithRendezvousBypass(
            credential, BypassDirective, keys.DeviceSigningKey, Devmod);
        using var owner = Fdo11OwnerReuseSession.CreateForInitialOwner(
            voucher, keys.Voucher.Manufacturer, header.ManufacturerKey, keys.RootCertificate.RawData,
            X509RevocationMode.NoCheck, BypassDirective);
        using var listener = new LoopbackHttpServer();
        using var binding = FdoHttpServerSession.ForFdo11OwnerReuse(owner);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Task<IReadOnlyList<RecordedRequest>> serving = listener.ServeSessionAsync(
            binding, timeout.Token, transformResponse: response =>
                response.MessageType == (ushort)FdoTo2MessageType.ProveOVHdr11
                    ? new byte[] { 0x80 } : response.EncodedBody);
        bool rejected = false;
        try
        {
            await FdoHttp.RunFdo11DeviceReuseAsync(device, listener.Address, cancellationToken: timeout.Token);
        }
        catch (CborContentException)
        {
            rejected = true;
        }

        IReadOnlyList<RecordedRequest> requests = await serving;
        await Assert.That(rejected).IsTrue();
        await Assert.That(requests.Count).IsEqualTo(2);
        await Assert.That(requests[1].Uri!.AbsolutePath).IsEqualTo("/fdo/101/msg/255");
        await Assert.That(requests[1].Authorization).IsNotNull();
        FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(requests[1].Body);
        await Assert.That(error.ErrorCode).IsEqualTo(FdoErrorCodes.MessageBodyError);
        await Assert.That(error.PreviousMessageId).IsEqualTo((byte)FdoTo2MessageType.ProveOVHdr11);
        await Assert.That(device.Done2Authenticated).IsFalse();
    }

    [Test]
    public async Task DeviceReportsInvalidVoucherEntryBeforeSendingItsProof()
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        (FdoDeviceInitializeCredential credential, Fdo11VoucherHeader header, ReadOnlyMemory<byte> voucher) =
            Provision(keys);
        FdoTransferredOwnershipVoucher transferred =
            FdoOwnershipVoucherTransfer.ExtendFdo11(voucher, keys.Voucher.Manufacturer, keys.Voucher.FinalOwner);
        var device = Fdo11DeviceReuseSession.CreateWithRendezvousBypass(
            credential, BypassDirective, keys.DeviceSigningKey, Devmod);
        using var owner = new Fdo11OwnerReuseSession(transferred.EncodedVoucher, keys.Voucher.FinalOwner,
            header.ManufacturerKey, keys.RootCertificate.RawData, X509RevocationMode.NoCheck);
        using var binding = FdoHttpServerSession.ForFdo11OwnerReuse(owner);
        using var listener = new LoopbackHttpServer();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Task<IReadOnlyList<RecordedRequest>> serving = listener.ServeSessionAsync(
            binding, timeout.Token, transformResponse: response =>
            {
                if (response.MessageType != (ushort)FdoTo2MessageType.OVNextEntry11)
                {
                    return response.EncodedBody;
                }

                byte[] damaged = response.EncodedBody.ToArray();
                damaged[^1] ^= 1;
                return damaged;
            });

        bool rejected = false;
        try
        {
            await FdoHttp.RunFdo11DeviceReuseAsync(device, listener.Address, cancellationToken: timeout.Token);
        }
        catch (CryptographicException)
        {
            rejected = true;
        }

        IReadOnlyList<RecordedRequest> requests = await serving;
        await Assert.That(rejected && !device.Done2Authenticated).IsTrue();
        await Assert.That(requests.Select(request => request.Uri!.AbsolutePath)
            .SequenceEqual(["/fdo/101/msg/60", "/fdo/101/msg/62", "/fdo/101/msg/255"])).IsTrue();
        await Assert.That(requests[2].Authorization).IsEqualTo(requests[1].Authorization);
        FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(requests[2].Body);
        await Assert.That(error.ErrorCode).IsEqualTo(FdoErrorCodes.InvalidMessageError);
        await Assert.That(error.PreviousMessageId).IsEqualTo((byte)FdoTo2MessageType.OVNextEntry11);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ReuseRolesRequireOptInAndDeliverMetadataAfterDone(bool optIn)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        (FdoDeviceInitializeCredential credential, Fdo11VoucherHeader header, ReadOnlyMemory<byte> voucher) =
            Provision(keys);
        var device = Fdo11DeviceReuseSession.CreateWithRendezvousBypass(
            credential, BypassDirective, keys.DeviceSigningKey, Devmod);
        using var owner = Fdo11OwnerReuseSession.CreateForInitialOwner(
            voucher, keys.Voucher.Manufacturer, header.ManufacturerKey, keys.RootCertificate.RawData,
            X509RevocationMode.NoCheck, BypassDirective);
        if (optIn)
        {
            KeyValuePair<string, string>[] fields = Fields.ToArray();
            device.AdvertiseServiceInfoMetadata(Module, fields);
            owner.RequestServiceInfoMetadata(Module);
            fields[0] = new("changed", "after configuration");
        }

        var transport = new RecordingTransport(
            (version, type, body, _) => ValueTask.FromResult(owner.Process(version, type, body)),
            () => owner.ReceivedServiceInfoMetadata is null);
        await device.RunAsync(transport);

        await Assert.That(transport.ServiceInfoRounds).IsEqualTo(optIn ? 3 : 1);
        await Assert.That(transport.MetadataHiddenDuringServiceInfo).IsTrue();
        await Assert.That(transport.SentDone2).IsTrue();
        await Assert.That(optIn
            ? owner.ReceivedServiceInfoMetadata?.SequenceEqual(Fields) == true
            : owner.ReceivedServiceInfoMetadata is null).IsTrue();
    }

    [Test]
    [Arguments(FdoTo2MessageType.OwnerServiceInfoReady11, false)]
    [Arguments(FdoTo2MessageType.OwnerServiceInfo11, false)]
    [Arguments(FdoTo2MessageType.Done2, false)]
    [Arguments(FdoTo2MessageType.Done2, true)]
    public async Task DeviceReportsOnlyAuthenticatedInvalidResponses(FdoTo2MessageType previous, bool tamper)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        (FdoDeviceInitializeCredential credential, _, ReadOnlyMemory<byte> voucher) = Provision(keys);
        var device = Fdo11DeviceReuseSession.CreateWithRendezvousBypass(
            credential, BypassDirective, keys.DeviceSigningKey, Devmod);
        using var peer = new ServiceInfoErrorPeer(keys, Fdo11VoucherCodec.Decode(voucher, 0, 0), previous, tamper);
        Exception? rejected = null;
        try
        {
            await device.RunAsync(peer);
        }
        catch (Exception exception) when (exception is CborContentException or CryptographicException)
        {
            rejected = exception;
        }

        bool done2 = previous == FdoTo2MessageType.Done2;
        await Assert.That(done2 ? rejected is CryptographicException : rejected is CborContentException).IsTrue();
        await Assert.That(peer.ErrorCount).IsEqualTo(tamper ? 0 : 1);
        await Assert.That(peer.Error?.PreviousMessageId).IsEqualTo(tamper ? null : (byte?)previous);
        ushort code = done2 ? FdoErrorCodes.InvalidMessageError : FdoErrorCodes.MessageBodyError;
        await Assert.That(peer.Error?.ErrorCode).IsEqualTo(tamper ? null : (ushort?)code);
        await Assert.That(device.Done2Authenticated).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RequiredMetadataGatesReplacementActivationAndOwnerCommit(bool advertised)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using ECDsa owner2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        (FdoDeviceInitializeCredential credential, Fdo11VoucherHeader header, ReadOnlyMemory<byte> voucher) =
            Provision(keys);
        var host = new ReplacementHost(false);
        var device = Fdo11DeviceReplacementSession.CreateWithRendezvousBypass(
            credential, BypassDirective, keys.DeviceSigningKey, Devmod, host);
        using var owner = Fdo11OwnerReplacementSession.CreateForInitialOwner(
            voucher, keys.Voucher.Manufacturer, header.ManufacturerKey, keys.RootCertificate.RawData,
            X509RevocationMode.NoCheck, owner2, header.RendezvousInfo, host, BypassDirective);
        owner.RequireServiceInfoMetadata(Module);
        if (advertised)
        {
            device.AdvertiseServiceInfoMetadata(Module, Fields);
        }

        var transport = new RecordingTransport(owner.ProcessAsync, () => owner.ReceivedServiceInfoMetadata is null);
        FdoTransportFailure? failure = null;
        try
        {
            await device.RunAsync(transport);
        }
        catch (FdoTransportException exception)
        {
            failure = exception.Failure;
        }

        await Assert.That(failure).IsEqualTo(advertised ? null : (FdoTransportFailure?)FdoTransportFailure.PeerError);
        await Assert.That(device.StagedReplacement).IsNotNull();
        await Assert.That(device.ActivationStarted).IsEqualTo(advertised);
        await Assert.That(owner.CommitStarted).IsEqualTo(advertised);
        await Assert.That(transport.SentDone2 && device.Done2Authenticated).IsEqualTo(advertised);
        await Assert.That(device.TryGetCompletedCredential(out _)).IsEqualTo(advertised);
        await Assert.That(advertised
            ? owner.ReceivedServiceInfoMetadata?.SequenceEqual(Fields) == true
            : owner.ReceivedServiceInfoMetadata is null).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RequiredHostModuleGatesReplacementActivationAndOwnerCommit(bool advertised)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using ECDsa owner2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        (FdoDeviceInitializeCredential credential, Fdo11VoucherHeader header, ReadOnlyMemory<byte> voucher) =
            Provision(keys);
        var host = new ReplacementHost(false);
        var device = Fdo11DeviceReplacementSession.CreateWithRendezvousBypass(
            credential, BypassDirective, keys.DeviceSigningKey, Devmod, host);
        using var owner = Fdo11OwnerReplacementSession.CreateForInitialOwner(
            voucher, keys.Voucher.Manufacturer, header.ManufacturerKey, keys.RootCertificate.RawData,
            X509RevocationMode.NoCheck, owner2, header.RendezvousInfo, host, BypassDirective);
        var calls = new List<string>();
        owner.ConfigureServiceInfoModules([new OwnerModule(Module, true, (_, _) =>
        {
            calls.Add("completed");
            return new Fdo11ServiceInfoStep(true, []);
        })]);
        if (advertised)
        {
            device.ConfigureServiceInfoModules([new DeviceModule(Module, message =>
            {
                calls.Add(message.Name);
                return [];
            })]);
        }

        var transport = new RecordingTransport(owner.ProcessAsync, () => owner.CommittedReplacement is null);
        FdoTransportException? failure = null;
        try
        {
            await device.RunAsync(transport);
        }
        catch (FdoTransportException exception)
        {
            failure = exception;
        }

        await Assert.That(failure?.Failure)
            .IsEqualTo(advertised ? null : (FdoTransportFailure?)FdoTransportFailure.PeerError);
        await Assert.That(failure?.PeerErrorCode)
            .IsEqualTo(advertised ? null : (ushort?)FdoErrorCodes.InvalidMessageError);
        await Assert.That(failure?.PreviousMessageId)
            .IsEqualTo(advertised ? null : (byte?)FdoTo2MessageType.DeviceServiceInfo11);
        await Assert.That(advertised ? calls.SequenceEqual(["active", "completed"]) : calls.Count == 0).IsTrue();
        await Assert.That(device.StagedReplacement).IsNotNull();
        await Assert.That(device.ActivationStarted).IsEqualTo(advertised);
        await Assert.That(owner.CommitStarted).IsEqualTo(advertised);
        await Assert.That(transport.SentDone2 && device.Done2Authenticated).IsEqualTo(advertised);
        await Assert.That(device.TryGetCompletedCredential(out _)).IsEqualTo(advertised);
    }

    [Test]
    [Arguments("stage", 1, 0)]
    [Arguments("activate", 2, 0)]
    [Arguments("commit", 2, 1)]
    public async Task ReplacementCancellationAfterADurableWriteDoesNotReleaseCredentials(
        string interruption, int expectedDeviceRecords, int expectedOwnerRecords)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using var deviceJournal = new DurableRoleJournal();
        using var ownerJournal = new DurableRoleJournal();
        using var cancellation = new CancellationTokenSource();
        using ECDsa owner2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DurableRoleJournal.Writer deviceWriter = deviceJournal.FenceAndOpen();
        DurableRoleJournal.Writer ownerWriter = ownerJournal.FenceAndOpen();
        (FdoDeviceInitializeCredential credential, Fdo11VoucherHeader header, ReadOnlyMemory<byte> voucher) =
            Provision(keys);
        var host = new ReplacementHost(false, RecordEffect);
        var device = Fdo11DeviceReplacementSession.CreateWithRendezvousBypass(
            credential, BypassDirective, keys.DeviceSigningKey, Devmod, host);
        using var owner = Fdo11OwnerReplacementSession.CreateForInitialOwner(
            voucher, keys.Voucher.Manufacturer, header.ManufacturerKey, keys.RootCertificate.RawData,
            X509RevocationMode.NoCheck, owner2, header.RendezvousInfo, host, BypassDirective);
        var transport = new RecordingTransport(owner.ProcessAsync, () => owner.ReceivedServiceInfoMetadata is null);
        bool canceled = false;
        try
        {
            await device.RunAsync(transport, cancellation.Token);
        }
        catch (OperationCanceledException exception) when (exception.CancellationToken == cancellation.Token)
        {
            canceled = true;
        }

        deviceJournal.FenceAndOpen();
        ownerJournal.FenceAndOpen();
        DurableRoleJournal.Effect[] deviceRecords = deviceJournal.ReadEffects();
        DurableRoleJournal.Effect[] ownerRecords = ownerJournal.ReadEffects();
        await Assert.That(canceled).IsTrue();
        await Assert.That(deviceRecords.Length).IsEqualTo(expectedDeviceRecords);
        await Assert.That(ownerRecords.Length).IsEqualTo(expectedOwnerRecords);
        await Assert.That(deviceRecords.All(effect => effect.RunId == device.RunId)).IsTrue();
        await Assert.That(ownerRecords.All(effect => effect.RunId == owner.RunId)).IsTrue();
        await Assert.That(device.StagedReplacement is not null).IsEqualTo(interruption != "stage");
        await Assert.That(device.ActivationStarted).IsEqualTo(interruption != "stage");
        await Assert.That(device.ActivatedReplacement is not null).IsEqualTo(interruption == "commit");
        await Assert.That(owner.CommitStarted).IsEqualTo(interruption == "commit");
        await Assert.That(owner.CommittedReplacement).IsNull();
        await Assert.That(transport.SentDone2 || device.Done2Authenticated).IsFalse();
        await Assert.That(device.TryGetCompletedCredential(out _)).IsFalse();

        void RecordEffect(Guid run, string operation, ReadOnlyMemory<byte> bytes)
        {
            string input = Convert.ToHexString(bytes.Span);
            if (operation == "commit")
            {
                ownerWriter.Record(run, operation, input, 0);
            }
            else
            {
                deviceWriter.Record(run, operation, input, operation == "stage" ? 0 : 1);
            }

            if (operation == interruption)
            {
                cancellation.Cancel();
                cancellation.Token.ThrowIfCancellationRequested();
            }
        }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ReplacementRolesPublishMetadataOnlyAfterCommit(bool rejectCommit)
    {
        if (!FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm))
        {
            return;
        }

        using var keys = new AuthenticationFixture();
        using ECDsa owner2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        (FdoDeviceInitializeCredential credential, Fdo11VoucherHeader header, ReadOnlyMemory<byte> voucher) =
            Provision(keys);
        var host = new ReplacementHost(rejectCommit);
        var device = Fdo11DeviceReplacementSession.CreateWithRendezvousBypass(
            credential, BypassDirective, keys.DeviceSigningKey, Devmod, host);
        using var owner = Fdo11OwnerReplacementSession.CreateForInitialOwner(
            voucher, keys.Voucher.Manufacturer, header.ManufacturerKey, keys.RootCertificate.RawData,
            X509RevocationMode.NoCheck, owner2, header.RendezvousInfo, host, BypassDirective);
        device.AdvertiseServiceInfoMetadata(Module, Fields);
        owner.RequestServiceInfoMetadata(Module);
        var transport = new RecordingTransport(owner.ProcessAsync, () => owner.ReceivedServiceInfoMetadata is null);
        bool rejected = false;
        try
        {
            await device.RunAsync(transport);
        }
        catch (InvalidOperationException failure) when (failure.Message == ReplacementHost.CommitRejected)
        {
            rejected = true;
        }

        await Assert.That(rejected).IsEqualTo(rejectCommit);
        await Assert.That(owner.CommitStarted && device.ActivationStarted).IsTrue();
        await Assert.That(transport.ServiceInfoRounds).IsEqualTo(3);
        await Assert.That(transport.MetadataHiddenDuringServiceInfo).IsTrue();
        await Assert.That(transport.SentDone2 && device.Done2Authenticated).IsEqualTo(!rejectCommit);
        await Assert.That(rejectCommit
            ? owner.ReceivedServiceInfoMetadata is null
            : owner.ReceivedServiceInfoMetadata?.SequenceEqual(Fields) == true).IsTrue();
    }

    private static (FdoDeviceInitializeCredential, Fdo11VoucherHeader, ReadOnlyMemory<byte>) Provision(
        AuthenticationFixture keys)
    {
        const string rendezvous = "828182054A696C6F63616C686F737482810E82054A696C6F63616C686F7374";
        FdoManufacturerInitializeProposal proposal = FdoManufacturerInitializeProposal.CreateFdo11(
            "service-info-fixture", keys.Voucher.Manufacturer, [keys.DeviceCertificate.RawData],
            Convert.FromHexString(rendezvous));
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(proposal.EncodedVoucherHeaderTag, new FdoCborCodec());
        var secret = new FixtureHmac(RandomNumberGenerator.GetBytes(32));
        FdoHashValue hmac = FdoHashValue.ComputeHmac(FdoHashAlgorithm.HmacSha256, secret.Bytes, header.Contents.Span);
        ReadOnlyMemory<byte> voucher = Fdo11VoucherCodec.EncodeNew(
            header.EncodedTag, hmac, proposal.EncodedDeviceCertificateChain);
        var credential = new FdoDeviceInitializeCredential(
            Guid.NewGuid(), 101, header.DeviceInfo, header.DeviceGuid, header.RendezvousInfo, header.EncodedTag,
            FdoHashValue.ComputeDigest(FdoHashAlgorithm.Sha256, header.ManufacturerKey.Span),
            FdoDeviceHmacAlgorithm.HmacSha256, secret);
        return (credential, header, voucher);
    }

    private sealed class DeviceModule(
        string name, Func<Fdo11ServiceInfoValue, IReadOnlyList<Fdo11ServiceInfoValue>> receive)
        : IFdo11DeviceServiceInfoModule
    {
        public string Name { get; } = name;

        public IReadOnlyList<Fdo11ServiceInfoValue> Receive(Fdo11ServiceInfoValue message) => receive(message);
    }

    private sealed class OwnerModule(
        string name, bool required,
        Func<IReadOnlyList<Fdo11ServiceInfoValue>, IReadOnlyList<Fdo11ServiceInfoValue>, Fdo11ServiceInfoStep> receive)
        : IFdo11OwnerServiceInfoModule
    {
        public string Name { get; } = name;
        public bool IsRequired { get; } = required;

        public Fdo11ServiceInfoStep Receive(
            IReadOnlyList<Fdo11ServiceInfoValue> messages, IReadOnlyList<Fdo11ServiceInfoValue> inventory) =>
            receive(messages, inventory);
    }

    private sealed class FixtureHmac(byte[] bytes) : IFdoDeviceInitializeHmacSecret
    {
        public byte[] Bytes => bytes;
        public FdoDeviceHmacAlgorithm Algorithm => FdoDeviceHmacAlgorithm.HmacSha256;
        public int KeySizeInBytes => bytes.Length;

        public ValueTask<ReadOnlyMemory<byte>> ComputeAsync(
            ReadOnlyMemory<byte> encodedHeaderContents, CancellationToken cancellationToken) =>
            ValueTask.FromResult<ReadOnlyMemory<byte>>(HMACSHA256.HashData(bytes, encodedHeaderContents.Span));
    }

    private sealed class ServiceInfoErrorPeer(
        AuthenticationFixture keys, Fdo11VoucherCodec.Voucher voucher, FdoTo2MessageType rejected, bool tamper) :
        IFdoDeviceTransport, IFdoDeviceErrorTransport, IDisposable
    {
        private readonly FdoEcdhKeyExchange _exchange =
            FdoEcdhKeyExchange.Create(FdoKeyExchangeSuite.Ecdh256, FdoEcdhParty.Owner);
        private readonly byte[] _nonce = RandomNumberGenerator.GetBytes(16);
        private readonly FdoTo2ServiceInfoCodec _codec = new();
        private IFdoTo2PairedChannel? _channel;
        private byte[]? _wrongSetupNonce;
        public FdoErrorMessageCodec.ErrorMessage? Error { get; private set; }
        public int ErrorCount { get; private set; }

        public ValueTask<FdoOwnerResponse> SendAsync(
            ushort protocolVersion, FdoTo2MessageType messageType,
            ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Fdo11VoucherHeader header = voucher.Header;
            FdoOwnerResponse response = messageType switch
            {
                FdoTo2MessageType.HelloDevice11 => Respond(FdoTo2MessageType.ProveOVHdr11,
                    Fdo11To2OwnerProofCodec.Encode(voucher, encodedBody, _nonce,
                        Fdo11To2HelloCodec.Decode(encodedBody).SignatureInfo, _exchange.ExportParameter(),
                        ushort.MaxValue, FdoHashAlgorithm.Sha256, keys.Voucher.Manufacturer)),
                FdoTo2MessageType.ProveDevice11 => Respond(FdoTo2MessageType.SetupDevice11, Setup(encodedBody)),
                FdoTo2MessageType.DeviceServiceInfoReady11 => Respond(FdoTo2MessageType.OwnerServiceInfoReady11,
                    ProtectedReply(encodedBody, rejected == FdoTo2MessageType.OwnerServiceInfoReady11
                        ? new byte[] { 0x80 } : _codec.EncodeFdo11OwnerReady(1300))),
                FdoTo2MessageType.DeviceServiceInfo11 when rejected != FdoTo2MessageType.OwnerServiceInfoReady11 =>
                    Respond(FdoTo2MessageType.OwnerServiceInfo11,
                        ProtectedReply(encodedBody, rejected == FdoTo2MessageType.OwnerServiceInfo11
                            ? new byte[] { 0x80 } : _codec.EncodeOwner(false, true, []))),
                FdoTo2MessageType.Done11 when rejected == FdoTo2MessageType.Done2 => Respond(
                    FdoTo2MessageType.Done2, Done2(encodedBody)),
                _ => throw new InvalidOperationException("The Device continued after the malformed response.")
            };
            return ValueTask.FromResult(response);

            FdoOwnerResponse Respond(FdoTo2MessageType type, ReadOnlyMemory<byte> body) =>
                new(protocolVersion, type, body);

            ReadOnlyMemory<byte> Setup(ReadOnlyMemory<byte> body)
            {
                Fdo11To2DeviceProofCodec.VerifiedProof proof = Fdo11To2DeviceProofCodec.Verify(
                    body, header.DeviceGuid.Span, _nonce, keys.DeviceSigningKey, FdoCoseSignatureAlgorithm.ES256,
                    FdoKeyExchangeSuite.Ecdh256)!;
                _wrongSetupNonce = proof.SetupNonce.ToArray();
                _wrongSetupNonce[0] ^= 1;
                _channel = Fdo11To2Protection.Create(
                    FdoTo2PairedRole.Owner, FdoCoseAeadAlgorithm.A128Gcm, _exchange, proof.KeyExchange.Span);
                return _channel.Seal(Fdo11To2SetupCodec.Sign(header.RendezvousInfo, header.DeviceGuid.Span,
                    proof.SetupNonce.Span, keys.Voucher.Manufacturer));
            }
        }

        private ReadOnlyMemory<byte> Done2(ReadOnlyMemory<byte> request)
        {
            ReadOnlyMemory<byte> response =
                ProtectedReply(request, FdoTo2CompletionCodec.EncodeFdo11Completion(_wrongSetupNonce!));
            if (!tamper)
            {
                return response;
            }

            byte[] modified = response.ToArray();
            modified[^1] ^= 1;
            return modified;
        }

        private ReadOnlyMemory<byte> ProtectedReply(ReadOnlyMemory<byte> request, ReadOnlyMemory<byte> body)
        {
            IFdoTo2PairedChannel channel = _channel ?? throw new InvalidOperationException("No protected channel.");
            CryptographicOperations.ZeroMemory(channel.Open(request));
            return channel.Seal(body);
        }

        public ValueTask SendErrorAsync(
            ushort protocolVersion, ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (protocolVersion != 101)
            {
                throw new InvalidOperationException("The Device sent an Error with the wrong version.");
            }

            IFdoTo2PairedChannel channel = _channel ?? throw new InvalidOperationException("No protected channel.");
            byte[] plaintext = channel.Open(encodedBody);
            try
            {
                Error = new FdoErrorMessageCodec().DecodeFdo11(plaintext);
                ErrorCount++;
                return ValueTask.CompletedTask;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }

        public void Dispose()
        {
            _channel?.Dispose();
            _exchange.Dispose();
        }
    }

    private sealed class ReplacementHost(
        bool rejectCommit, Action<Guid, string, ReadOnlyMemory<byte>>? onEffect = null) :
        IFdoDeviceReplacementHandler, IFdoOwnerReplacementHandler
    {
        public const string CommitRejected = "Test host rejected replacement.";

        public ValueTask<IFdoDeviceInitializeHmacSecret> ReserveSecretAsync(
            FdoDeviceReplacementProposal proposal, CancellationToken cancellationToken) =>
            ValueTask.FromResult<IFdoDeviceInitializeHmacSecret>(new FixtureHmac(RandomNumberGenerator.GetBytes(32)));

        public ValueTask StageAsync(FdoDeviceReplacementCredential credential, CancellationToken cancellationToken)
        {
            onEffect?.Invoke(credential.Proposal.RunId, "stage", credential.Proposal.EncodedVoucherHeaderTag);
            return ValueTask.CompletedTask;
        }

        public ValueTask ActivateAsync(
            FdoDeviceReplacementCredential credential, CancellationToken cancellationToken)
        {
            onEffect?.Invoke(credential.Proposal.RunId, "activate", credential.Proposal.EncodedVoucherHeaderTag);
            return ValueTask.CompletedTask;
        }

        public ValueTask CommitAsync(FdoOwnerReplacementCommit replacement, CancellationToken cancellationToken)
        {
            if (rejectCommit)
            {
                throw new InvalidOperationException(CommitRejected);
            }

            onEffect?.Invoke(replacement.RunId, "commit", replacement.EncodedVoucher);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class RecordingTransport(
        Func<ushort, FdoTo2MessageType, ReadOnlyMemory<byte>, CancellationToken, ValueTask<FdoOwnerResponse>> process,
        Func<bool> metadataHidden) : IFdoDeviceTransport
    {
        public int ServiceInfoRounds { get; private set; }
        public bool MetadataHiddenDuringServiceInfo { get; private set; } = true;
        public bool SentDone2 { get; private set; }

        public async ValueTask<FdoOwnerResponse> SendAsync(
            ushort protocolVersion, FdoTo2MessageType messageType,
            ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            FdoOwnerResponse response = await process(protocolVersion, messageType, encodedBody, cancellationToken);
            if (messageType == FdoTo2MessageType.DeviceServiceInfo11)
            {
                ServiceInfoRounds++;
                MetadataHiddenDuringServiceInfo &= metadataHidden();
            }

            SentDone2 |= response.MessageType == FdoTo2MessageType.Done2;
            return response;
        }
    }
}
