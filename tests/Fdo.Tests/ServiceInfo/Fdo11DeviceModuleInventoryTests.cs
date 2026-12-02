// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Linq;
using System.Threading.Tasks;
using Fdo.Enrollment;
using Fdo.ServiceInfo;
using Entry = Fdo.Serialization.FdoServiceInfoCodec.Entry;

namespace Fdo.Tests.ServiceInfo;

public sealed class Fdo11DeviceModuleInventoryTests
{
    [Test]
    public async Task DeviceInventoryWritesTheModuleCountAndExactOffsetRanges()
    {
        var metadata = new FdoDeviceMetadata("Linux", "arm64", "1", "test", ":", "arm64");
        string[] names = ["devmod", "cert"];
        var entries = new List<Entry>(Fdo11DeviceModuleInventory.EncodeMetadata(metadata, names.Length));
        Entry first = Fdo11DeviceModuleInventory.EncodeModuleRange(names, 0, 1);
        Entry second = Fdo11DeviceModuleInventory.EncodeModuleRange(names, 1, 1);
        entries.Add(first);
        entries.Add(second);

        Entry count = entries.Single(entry => entry.Key == "devmod:nummodules");
        await Assert.That(Convert.ToHexString(count.EncodedValue.Span)).IsEqualTo("02");
        await Assert.That(Convert.ToHexString(first.EncodedValue.Span)).IsEqualTo("830001666465766D6F64");
        await Assert.That(Convert.ToHexString(second.EncodedValue.Span)).IsEqualTo("8301016463657274");
        await Assert.That(Fdo11DeviceModuleInventory.Read(entries, 2).SequenceEqual(names)).IsTrue();
    }

    [Test]
    [Arguments(false, "63534E31")]
    [Arguments(true, "4200FF")]
    public async Task InitialInventoryWritesStandardOptionalFieldsWithTheSelectedSerialType(
        bool binary, string encodedSerial)
    {
        var metadata = new FdoDeviceMetadata("Linux", "arm64", "1", "test", ":", "arm64")
        {
            SerialNumber = binary ? null : "SN1",
            BinarySerialNumber = binary
                ? new ReadOnlyMemory<byte>(new byte[] { 0x00, 0xFF }) : (ReadOnlyMemory<byte>?)null,
            PathSeparator = "/",
            Newline = "\r\n",
            TemporaryDirectory = "/tmp/",
            InstallationDirectory = "/opt/device/",
            ProgrammingEnvironments = "bin:py3",
            MudUrl = "https://device.example/mud.json",
        };
        Entry[] entries =
        [
            .. Fdo11DeviceModuleInventory.EncodeMetadata(metadata, 1),
            Fdo11DeviceModuleInventory.EncodeModuleRange(["devmod"], 0, 1),
        ];

        await Assert.That(Convert.ToHexString(entries.Single(entry => entry.Key == "devmod:sn").EncodedValue.Span))
            .IsEqualTo(encodedSerial);
        await Assert.That(ReadText("pathsep")).IsEqualTo("/");
        await Assert.That(ReadText("nl")).IsEqualTo("\r\n");
        await Assert.That(ReadText("tmp")).IsEqualTo("/tmp/");
        await Assert.That(ReadText("dir")).IsEqualTo("/opt/device/");
        await Assert.That(ReadText("progenv")).IsEqualTo("bin:py3");
        await Assert.That(ReadText("mudurl")).IsEqualTo("https://device.example/mud.json");
        await Assert.That(Fdo11DeviceModuleInventory.Read(entries, 1).Single()).IsEqualTo("devmod");

        string ReadText(string name) =>
            new CborReader(entries.Single(entry => entry.Key == "devmod:" + name).EncodedValue).ReadTextString();
    }

    [Test]
    public async Task InitialInventoryRejectsSimultaneousTextAndBinarySerialNumbers()
    {
        var metadata = new FdoDeviceMetadata("Linux", "arm64", "1", "test", ":", "arm64")
        {
            SerialNumber = "SN1",
            BinarySerialNumber = new byte[] { 1 },
        };

        bool rejected = false;
        try
        {
            _ = Fdo11DeviceModuleInventory.EncodeMetadata(metadata, 1);
        }
        catch (ArgumentException exception) when (exception.ParamName == nameof(metadata))
        {
            rejected = true;
        }

        await Assert.That(rejected).IsTrue();
    }

    [Test]
    public async Task InitialInventoryAssemblesRangesInIndexOrderAndAcceptsAnOptionalBinarySerial()
    {
        List<Entry> entries = Metadata();
        entries.Add(new Entry("devmod:sn", Convert.FromHexString("4101")));
        entries.Add(new Entry("devmod:modules", Convert.FromHexString("8301016463657274")));
        entries.Add(new Entry("devmod:modules", Convert.FromHexString("830001666465766D6F64")));

        IReadOnlyList<string> modules = Fdo11DeviceModuleInventory.Read(entries, 2);

        await Assert.That(modules.SequenceEqual(["devmod", "cert"])).IsTrue();
    }

    [Test]
    [Arguments(2, "8300016463657274")]
    [Arguments(3, "8302016463657274")]
    [Arguments(2, "8301026463657274")]
    [Arguments(1, "8301016463657274")]
    public async Task InitialInventoryRejectsOverlapGapsWrongCountsAndHostLimit(int limit, string secondRange)
    {
        List<Entry> entries = Metadata();
        entries.Add(new Entry("devmod:modules", Convert.FromHexString("830001666465766D6F64")));
        entries.Add(new Entry("devmod:modules", Convert.FromHexString(secondRange)));

        bool rejected = false;
        try
        {
            _ = Fdo11DeviceModuleInventory.Read(entries, limit);
        }
        catch (CborContentException)
        {
            rejected = true;
        }

        await Assert.That(rejected).IsTrue();
    }

    private static List<Entry> Metadata() =>
    [
        new("devmod:active", Convert.FromHexString("F5")),
        new("devmod:os", Convert.FromHexString("6141")),
        new("devmod:arch", Convert.FromHexString("6141")),
        new("devmod:version", Convert.FromHexString("6141")),
        new("devmod:device", Convert.FromHexString("6141")),
        new("devmod:sep", Convert.FromHexString("613A")),
        new("devmod:bin", Convert.FromHexString("6141")),
        new("devmod:nummodules", Convert.FromHexString("02")),
    ];
}
