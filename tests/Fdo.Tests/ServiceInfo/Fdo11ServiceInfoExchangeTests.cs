// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Fdo.Enrollment;
using Fdo.Serialization;
using Entry = Fdo.Serialization.FdoServiceInfoCodec.Entry;
using Exchange = Fdo.ServiceInfo.Fdo11ServiceInfoExchange;

namespace Fdo.Tests.ServiceInfo;

public sealed class Fdo11ServiceInfoExchangeTests
{
    private static readonly byte[] Nonce = new byte[16];
    private static readonly FdoDeviceMetadata DeviceMetadata = new("test-os", "arch", "1", "fixture", ":", "elf");
    private static readonly FdoTo2ServiceInfoCodec Codec = new();
    private static readonly Exchange.Limits Limits = new(1300, 1300, 1300, 1300, length => length + 19L);

    [Test]
    public async Task SelectedMetadataWaitsForFinalInventoryAndActivationThenCompletes()
    {
        Exchange.Limits limits = Limits with { MaxDevicePlaintextBytes = 53, MaxDeviceSealedBytes = 72 };
        KeyValuePair<string, string>[] fields =
            [new("region", new string('a', 30)), new("profile", new string('b', 30))];
        using var device = new Exchange.Device(
            Nonce, limits, DeviceMetadata, new Exchange.MetadataModule("status", fields));
        using var owner = new Exchange.Owner(Nonce, limits, "status");

        int inventoryRounds = 0;
        int metadataRounds = 0;
        bool activated = false;
        for (int i = 0; i < 16 && !device.IsDone; i++)
        {
            ReadOnlyMemory<byte> request = device.CreateDeviceMessage();
            FdoTo2ServiceInfoCodec.DeviceServiceInfo sent = Codec.DecodeFdo11Device(request);
            ReadOnlyMemory<byte> reply = owner.ReceiveDevice(request);
            FdoTo2ServiceInfoCodec.OwnerServiceInfo received = Codec.DecodeOwner(reply);
            if (!activated)
            {
                inventoryRounds++;
                await Assert.That(sent.ServiceInfo.All(entry =>
                    entry.Key.StartsWith("devmod:", StringComparison.Ordinal))).IsTrue();
                if (sent.IsMoreServiceInfo)
                {
                    await Assert.That(owner.AdvertisedModules is null &&
                        !received.IsDone && received.ServiceInfo.Count == 0).IsTrue();
                }
                else
                {
                    await AssertActivation(received.ServiceInfo.Single(), "status", true);
                    activated = true;
                }
            }
            else
            {
                metadataRounds++;
                if (metadataRounds == 1)
                {
                    await AssertActivation(sent.ServiceInfo[0], "status", true);
                }

                if (sent.IsMoreServiceInfo)
                {
                    await Assert.That(owner.Metadata is null && !received.IsDone && received.ServiceInfo.Count == 0)
                        .IsTrue();
                }
            }

            device.ReceiveOwner(reply);
        }

        await Assert.That(inventoryRounds > 1 && metadataRounds > 1).IsTrue();
        await Assert.That(owner.AdvertisedModules?.SequenceEqual(["devmod", "status"]) == true).IsTrue();
        await Assert.That(owner.Metadata?.SequenceEqual(fields) == true).IsTrue();
        await Assert.That(device.IsDone && owner.IsDone).IsTrue();
        ReadOnlyMemory<byte> poll = device.CreateDeviceMessage();
        await Assert.That(Codec.DecodeFdo11Device(poll).ServiceInfo.Count).IsEqualTo(0);
        ReadOnlyMemory<byte> keepalive = owner.ReceiveDevice(poll);
        await Assert.That(Codec.DecodeOwner(keepalive) is { IsDone: true, ServiceInfo.Count: 0 }).IsTrue();
        device.ReceiveOwner(keepalive);
        ReadOnlyMemory<byte> done = FdoTo2CompletionCodec.EncodeFdo11Completion(Nonce);
        device.RecordDone(done);
        owner.RecordDone(done);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task OwnerDoesNotRequestAnUnadvertisedOrUnconfiguredModule(bool selectUnadvertised)
    {
        using var device = new Exchange.Device(Nonce, Limits, DeviceMetadata, Module());
        using var owner = new Exchange.Owner(Nonce, Limits, selectUnadvertised ? "unadvertised" : null);

        ReadOnlyMemory<byte> request = device.CreateDeviceMessage();
        ReadOnlyMemory<byte> reply = owner.ReceiveDevice(request);
        device.ReceiveOwner(reply);

        await Assert.That(owner.AdvertisedModules?.SequenceEqual(["devmod", "status"]) == true).IsTrue();
        await Assert.That(Codec.DecodeOwner(reply) is { IsDone: true, ServiceInfo.Count: 0 }).IsTrue();
        await Assert.That(owner.Metadata is null && device.IsDone).IsTrue();
    }

    [Test]
    public async Task UnconfiguredDeviceAcknowledgesThatApplicationModulesAreUnavailable()
    {
        using var device = new Exchange.Device(Nonce, Limits, DeviceMetadata);
        _ = device.CreateDeviceMessage();

        device.ReceiveOwner(OwnerMessage([Activation("status", true)]));
        var response = Codec.DecodeFdo11Device(device.CreateDeviceMessage());

        await AssertActivation(response.ServiceInfo.Single(), "status", false);
        await Assert.That(device.IsDone).IsFalse();
    }

    [Test]
    public async Task DeviceRepliesOnlyAfterFinalOwnerBatchAndIgnoresUnsupportedModuleData()
    {
        using var device = new Exchange.Device(Nonce, Limits, DeviceMetadata, Module());
        _ = device.CreateDeviceMessage();
        device.ReceiveOwner(OwnerMessage([Activation("unsupported", true)], more: true));

        FdoTo2ServiceInfoCodec.DeviceServiceInfo empty = Codec.DecodeFdo11Device(device.CreateDeviceMessage());
        await Assert.That(!empty.IsMoreServiceInfo && empty.ServiceInfo.Count == 0).IsTrue();
        device.ReceiveOwner(OwnerMessage([
            new Entry("unsupported:field", new byte[] { 0x03 }), Activation("status", true),
        ]));

        IReadOnlyList<Entry> response = Codec.DecodeFdo11Device(device.CreateDeviceMessage()).ServiceInfo;
        await Assert.That(response.Select(entry => entry.Key)
            .SequenceEqual(["unsupported:active", "status:active", "status:profile"])).IsTrue();
        await AssertActivation(response[0], "unsupported", false);
        await AssertActivation(response[1], "status", true);
    }

    [Test]
    [Arguments("status:active", 0x01, false)]
    [Arguments("status:active", 0xF4, false)]
    [Arguments("status:profile", 0xF5, false)]
    [Arguments("status:active", 0xF5, true)]
    [Arguments("devmod:active", 0xF5, false)]
    public async Task DeviceRejectsInvalidActivationAndCannotContinue(string key, int value, bool done)
    {
        using var device = new Exchange.Device(Nonce, Limits, DeviceMetadata, Module());
        _ = device.CreateDeviceMessage();

        await Assert.That(Throws<CborContentException>(() =>
            device.ReceiveOwner(OwnerMessage([new Entry(key, new byte[] { (byte)value })], done: done)))).IsTrue();
        await Assert.That(Throws<InvalidOperationException>(() => _ = device.CreateDeviceMessage())).IsTrue();
    }

    [Test]
    public async Task DisabledModuleCannotBeReactivated()
    {
        using var device = new Exchange.Device(Nonce, Limits, DeviceMetadata, Module());
        _ = device.CreateDeviceMessage();
        device.ReceiveOwner(OwnerMessage([Activation("status", true)]));
        await AssertActivation(Codec.DecodeFdo11Device(device.CreateDeviceMessage()).ServiceInfo[0], "status", true);
        device.ReceiveOwner(OwnerMessage([Activation("status", false)]));
        await Assert.That(Codec.DecodeFdo11Device(device.CreateDeviceMessage()).ServiceInfo.Count).IsEqualTo(0);

        await Assert.That(Throws<CborContentException>(() =>
            device.ReceiveOwner(OwnerMessage([Activation("status", true)])))).IsTrue();
    }

    [Test]
    public async Task OwnerCompletesWhenAnAdvertisedModuleDeclines()
    {
        using Exchange.Owner owner = StartOwner();

        ReadOnlyMemory<byte> reply = owner.ReceiveDevice(Codec.EncodeFdo11Device(false, [Activation("status", false)]));

        await Assert.That(Codec.DecodeOwner(reply) is { IsDone: true, ServiceInfo.Count: 0 }).IsTrue();
        await Assert.That(owner.Metadata is null).IsTrue();
    }

    [Test]
    [Arguments("missing")]
    [Arguments("false")]
    [Arguments("malformed")]
    [Arguments("nontext")]
    [Arguments("other-module")]
    [Arguments("duplicate")]
    public async Task OwnerRejectsInvalidMetadataResponses(string variant)
    {
        using Exchange.Owner owner = StartOwner();
        Entry text = Text("status:profile", "passive metadata");
        Entry active = Activation("status", true);
        Entry[] invalid = variant switch
        {
            "missing" => [text],
            "false" => [Activation("status", false), text],
            "malformed" => [new Entry("status:active", new byte[] { 0x01 })],
            "nontext" => [active, new Entry("status:profile", new byte[] { 0x01 })],
            "other-module" => [active, Text("other:profile", "not selected")],
            _ => [active, text, text],
        };
        ReadOnlyMemory<byte> request = Codec.EncodeFdo11Device(false, invalid);

        await Assert.That(Throws<CborContentException>(() => _ = owner.ReceiveDevice(request))).IsTrue();
        await Assert.That(owner.Metadata is null && !owner.IsDone).IsTrue();
        await Assert.That(Throws<InvalidOperationException>(() => _ = owner.ReceiveDevice(request))).IsTrue();
    }

    [Test]
    public async Task DeviceRequiresBothPlaintextAndProtectedSpaceForAnIndividualMetadataEntry()
    {
        string value = new('x', 80);
        var module = new Exchange.MetadataModule("status", [new("profile", value)]);
        int exact = Codec.EncodeFdo11Device(false, [Text("status:profile", value)]).Length;
        Exchange.Limits atLimit = Limits with { MaxDevicePlaintextBytes = exact, MaxDeviceSealedBytes = exact + 19 };
        using var device = new Exchange.Device(Nonce, atLimit, DeviceMetadata, module);
        while (Codec.DecodeFdo11Device(device.CreateDeviceMessage()).IsMoreServiceInfo)
        {
            device.ReceiveOwner(OwnerMessage([]));
        }

        device.ReceiveOwner(OwnerMessage([Activation("status", true)]));
        FdoTo2ServiceInfoCodec.DeviceServiceInfo first = Codec.DecodeFdo11Device(device.CreateDeviceMessage());
        await Assert.That(first.IsMoreServiceInfo).IsTrue();
        device.ReceiveOwner(OwnerMessage([]));
        await Assert.That(device.CreateDeviceMessage().Length).IsEqualTo(exact);

        await Assert.That(Throws<CborContentException>(() => _ = new Exchange.Device(Nonce,
            atLimit with { MaxDevicePlaintextBytes = exact - 1 }, DeviceMetadata, module))).IsTrue();
        await Assert.That(Throws<CborContentException>(() => _ = new Exchange.Device(Nonce,
            atLimit with { MaxDeviceSealedBytes = exact + 18 }, DeviceMetadata, module))).IsTrue();
    }

    [Test]
    public async Task DeviceRejectsAnOversizedOwnerTransferBeforeResponding()
    {
        using var device = new Exchange.Device(Nonce, Limits, DeviceMetadata, Module());
        Entry[] part = Enumerable.Range(0, 33).Select(i => Activation($"u{i}", true)).ToArray();
        _ = device.CreateDeviceMessage();
        device.ReceiveOwner(OwnerMessage(part, more: true));
        await Assert.That(Codec.DecodeFdo11Device(device.CreateDeviceMessage()).ServiceInfo.Count).IsEqualTo(0);

        await Assert.That(Throws<CborContentException>(() => device.ReceiveOwner(OwnerMessage(part)))).IsTrue();
        await Assert.That(Throws<InvalidOperationException>(() => _ = device.CreateDeviceMessage())).IsTrue();
    }

    [Test]
    public async Task OwnerRejectsOversizedPlaintextAndOutOfOrderDone()
    {
        using var device = new Exchange.Device(Nonce, Limits, DeviceMetadata);
        ReadOnlyMemory<byte> inventory = device.CreateDeviceMessage();
        using var owner = new Exchange.Owner(Nonce, Limits with { MaxDevicePlaintextBytes = inventory.Length - 1 });
        await Assert.That(Throws<CborContentException>(() => _ = owner.ReceiveDevice(inventory))).IsTrue();

        using Exchange.Owner waitingForMetadata = StartOwner();
        ReadOnlyMemory<byte> done = FdoTo2CompletionCodec.EncodeFdo11Completion(Nonce);
        await Assert.That(Throws<InvalidOperationException>(() => waitingForMetadata.RecordDone(done))).IsTrue();

        using var completed = new Exchange.Owner(Nonce, Limits);
        _ = completed.ReceiveDevice(inventory);
        ReadOnlyMemory<byte> wrongNonce = FdoTo2CompletionCodec.EncodeFdo11Completion(
            Convert.FromHexString("01000000000000000000000000000000"));
        await Assert.That(Throws<CryptographicException>(() => completed.RecordDone(wrongNonce))).IsTrue();
    }

    private static Exchange.Owner StartOwner()
    {
        using var device = new Exchange.Device(Nonce, Limits, DeviceMetadata, Module());
        var owner = new Exchange.Owner(Nonce, Limits, "status");
        _ = owner.ReceiveDevice(device.CreateDeviceMessage());
        return owner;
    }

    private static Exchange.MetadataModule Module() => new("status", [new("profile", "test")]);

    private static ReadOnlyMemory<byte> OwnerMessage(
        IReadOnlyList<Entry> entries, bool more = false, bool done = false) =>
        Codec.EncodeOwner(more, done, entries);

    private static Entry Activation(string module, bool active) =>
        new(module + ":active", new byte[] { active ? (byte)0xF5 : (byte)0xF4 });

    private static Entry Text(string key, string value)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteTextString(value);
        return new Entry(key, writer.Encode());
    }

    private static async Task AssertActivation(Entry entry, string module, bool active)
    {
        await Assert.That(entry.Key).IsEqualTo(module + ":active");
        await Assert.That(Convert.ToHexString(entry.EncodedValue.Span)).IsEqualTo(active ? "F5" : "F4");
    }

    private static bool Throws<TException>(Action operation)
        where TException : Exception
    {
        try
        {
            operation();
            return false;
        }
        catch (TException)
        {
            return true;
        }
    }
}
