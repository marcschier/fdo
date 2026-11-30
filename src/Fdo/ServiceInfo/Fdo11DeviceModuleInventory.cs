// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using Fdo.Enrollment;
using Entry = Fdo.Serialization.FdoServiceInfoCodec.Entry;

namespace Fdo.ServiceInfo;

/// <summary>Frames the devmod inventory carried by the initial FDO 1.1 Device ServiceInfo batches.</summary>
internal static class Fdo11DeviceModuleInventory
{
    /// <summary>
    /// Writes the metadata and module count. The caller follows it
    /// with ranges from <see cref="EncodeModuleRange"/> and applies the wire-size limit.
    /// </summary>
    /// <param name="metadata">The host's Device inventory metadata.</param>
    /// <param name="moduleCount">The total number of module names that will follow.</param>
    /// <exception cref="ArgumentOutOfRangeException">The module count is negative.</exception>
    public static IReadOnlyList<Entry> EncodeMetadata(FdoDeviceMetadata metadata, int moduleCount)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(moduleCount);
        RequireOneSerialNumber(metadata);

        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteUInt32((uint)moduleCount);
        var entries = new List<Entry>
        [
            new Entry("devmod:active", new byte[] { 0xF5 }),
            TextEntry("devmod:os", metadata.Os),
            TextEntry("devmod:arch", metadata.Architecture),
            TextEntry("devmod:version", metadata.Version),
            TextEntry("devmod:device", metadata.Device),
            TextEntry("devmod:sep", metadata.Separator),
            TextEntry("devmod:bin", metadata.BinaryFormats),
            new Entry("devmod:nummodules", writer.Encode()),
        ];
        if (metadata.BinarySerialNumber is { } serial)
        {
            writer.Reset();
            writer.WriteByteString(serial.Span);
            entries.Add(new Entry("devmod:sn", writer.Encode()));
        }

        AddText("devmod:sn", metadata.SerialNumber);
        AddText("devmod:pathsep", metadata.PathSeparator);
        AddText("devmod:nl", metadata.Newline);
        AddText("devmod:tmp", metadata.TemporaryDirectory);
        AddText("devmod:dir", metadata.InstallationDirectory);
        AddText("devmod:progenv", metadata.ProgrammingEnvironments);
        AddText("devmod:mudurl", metadata.MudUrl);
        return entries;

        void AddText(string key, string? value)
        {
            if (value is not null)
            {
                entries.Add(TextEntry(key, value));
            }
        }
    }

    public static void RequireOneSerialNumber(FdoDeviceMetadata metadata)
    {
        if (metadata.SerialNumber is not null && metadata.BinarySerialNumber is not null)
        {
            throw new ArgumentException("Specify either a text or a binary devmod serial number.", nameof(metadata));
        }
    }

    /// <summary>Writes one indexed range of module names for an initial ServiceInfo message.</summary>
    /// <param name="modules">The complete ordered module inventory.</param>
    /// <param name="offset">The zero-based index of the first name in this range.</param>
    /// <param name="count">The number of names to include.</param>
    /// <exception cref="ArgumentOutOfRangeException">The offset or count is outside the inventory.</exception>
    public static Entry EncodeModuleRange(IReadOnlyList<string> modules, int offset, int count)
    {
        if (offset < 0 || offset > modules.Count)
        {
            throw new ArgumentOutOfRangeException(nameof(offset));
        }

        if (count < 0 || count > modules.Count - offset)
        {
            throw new ArgumentOutOfRangeException(nameof(count));
        }

        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(checked(count + 2));
        writer.WriteUInt32((uint)offset);
        writer.WriteUInt32((uint)count);
        for (int i = 0; i < count; i++)
        {
            writer.WriteTextString(modules[offset + i]);
        }

        writer.WriteEndArray();
        return new Entry("devmod:modules", writer.Encode());
    }

    public static IReadOnlyList<string> Read(IReadOnlyList<Entry> entries, int maxModules)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxModules);

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var modules = new Dictionary<int, string>();
        int? declared = null;
        bool hasModuleList = false;
        int requiredFields = 0;
        foreach (Entry entry in entries)
        {
            if (!entry.Key.StartsWith("devmod:", StringComparison.Ordinal))
            {
                continue;
            }

            var reader = new CborReader(entry.EncodedValue, CborConformanceMode.Strict);
            if (entry.Key != "devmod:modules" && !seen.Add(entry.Key))
            {
                throw new CborContentException("A devmod field appears more than once.");
            }

            switch (entry.Key)
            {
                case "devmod:active":
                    if (reader.PeekState() != CborReaderState.Boolean || !reader.ReadBoolean())
                    {
                        throw new CborContentException("The devmod module must be active.");
                    }

                    requiredFields++;
                    break;
                case "devmod:os":
                case "devmod:arch":
                case "devmod:version":
                case "devmod:device":
                case "devmod:sep":
                case "devmod:bin":
                    _ = ReadText(reader);
                    requiredFields++;
                    break;
                case "devmod:nummodules":
                    declared = ReadCount(reader, maxModules);
                    break;
                case "devmod:modules":
                    ReadModuleRange(reader, modules, maxModules);
                    hasModuleList = true;
                    break;
                case "devmod:sn" when reader.PeekState() == CborReaderState.ByteString:
                    reader.SkipValue();
                    break;
                case "devmod:sn":
                case "devmod:pathsep":
                case "devmod:nl":
                case "devmod:tmp":
                case "devmod:dir":
                case "devmod:progenv":
                case "devmod:mudurl":
                    _ = ReadText(reader);
                    break;
                default:
                    reader.SkipValue();
                    break;
            }

            if (reader.BytesRemaining != 0)
            {
                throw new CborContentException("A devmod value contains trailing data.");
            }
        }

        if (requiredFields != 7 || declared is not int count || !hasModuleList || modules.Count != count)
        {
            throw new CborContentException("The initial Device ServiceInfo lacks a complete devmod inventory.");
        }

        var result = new string[count];
        for (int i = 0; i < result.Length; i++)
        {
            if (!modules.TryGetValue(i, out string? name))
            {
                throw new CborContentException("The announced module ranges do not cover the inventory.");
            }

            result[i] = name;
        }

        return Array.AsReadOnly(result);
    }

    private static void ReadModuleRange(CborReader reader, Dictionary<int, string> modules, int maxModules)
    {
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() is not int length || length < 2)
        {
            throw new CborContentException("devmod:modules requires an offset, a count, and module names.");
        }

        int offset = ReadCount(reader, maxModules);
        int count = ReadCount(reader, maxModules - offset);
        if (count != length - 2)
        {
            throw new CborContentException("The devmod module count does not match the range.");
        }

        for (int i = 0; i < count; i++)
        {
            if (!modules.TryAdd(offset + i, ReadText(reader)))
            {
                throw new CborContentException("The devmod module ranges overlap.");
            }
        }

        reader.ReadEndArray();
    }

    private static int ReadCount(CborReader reader, int max)
    {
        if (reader.PeekState() != CborReaderState.UnsignedInteger)
        {
            throw new CborContentException("A devmod count or offset must be unsigned.");
        }

        ulong count = reader.ReadUInt64();
        return count <= (ulong)max
            ? (int)count
            : throw new CborContentException("A devmod count or offset exceeds the inventory limit.");
    }

    private static string ReadText(CborReader reader) =>
        reader.PeekState() == CborReaderState.TextString
            ? reader.ReadTextString()
            : throw new CborContentException("A devmod metadata value or module name must be text.");

    private static Entry TextEntry(string key, string value)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteTextString(value);
        return new Entry(key, writer.Encode());
    }
}
