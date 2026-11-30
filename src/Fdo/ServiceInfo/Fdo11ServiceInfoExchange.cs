// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Formats.Cbor;
using System.Text;
using Fdo.Cryptography;
using Fdo.Enrollment;
using Fdo.Serialization;
using Fdo.Transport;
using Entry = Fdo.Serialization.FdoServiceInfoCodec.Entry;
using static Fdo.ServiceInfo.Fdo11ServiceInfoDispatch;

namespace Fdo.ServiceInfo;

/// <summary>
/// Runs the plaintext side of one FDO 1.1 ServiceInfo exchange. The roles must serialize calls,
/// authenticate and decrypt input, enforce actual protected-body limits, and close on failure.
/// Only explicitly configured modules handle application values. The exchange owns activation,
/// batching, and the transition to Done; it does not commit enrollment.
/// </summary>
internal static class Fdo11ServiceInfoExchange
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>Ready plaintext limits and general protected-body limits, by sender.</summary>
    /// <remarks>The protected-length predictor must match the role's channel.</remarks>
    /// <param name="MaxDevicePlaintextBytes">The Owner's Device ServiceInfo plaintext limit.</param>
    /// <param name="MaxOwnerPlaintextBytes">The Device's Owner ServiceInfo plaintext limit.</param>
    /// <param name="MaxDeviceSealedBytes">The Owner's protected-message receive limit.</param>
    /// <param name="MaxOwnerSealedBytes">The Device's protected-message receive limit.</param>
    /// <param name="SealedLength">Predicts the encoded protected body length.</param>
    public sealed record Limits(
        int MaxDevicePlaintextBytes,
        int MaxOwnerPlaintextBytes,
        int MaxDeviceSealedBytes,
        int MaxOwnerSealedBytes,
        Func<int, long> SealedLength);

    /// <summary>The module name and text fields agreed out of band by the host, not FDO-defined keys.</summary>
    public sealed class MetadataModule
    {
        public MetadataModule(string name, IReadOnlyList<KeyValuePair<string, string>> fields)
        {
            Name = ValidateModuleName(name);
            Entries = EncodeMetadata(Name, fields);
        }

        public string Name { get; }
        public IReadOnlyList<Entry> Entries { get; }
    }

    public sealed class Device : IDisposable
    {
        private readonly Wire _wire;
        private readonly string? _module;
        private readonly IReadOnlyList<Entry> _metadata;
        private readonly Fdo11ServiceInfoDispatch.Device? _dispatch;
        private readonly Queue<IReadOnlyList<Entry>> _outbound;
        private ModuleState _moduleState;

        public Device(
            ReadOnlyMemory<byte> ownerNonce, Limits limits, FdoDeviceMetadata metadata, MetadataModule? module = null,
            IReadOnlyList<KeyValuePair<string, IFdo11DeviceServiceInfoModule>>? modules = null)
        {
            ArgumentNullException.ThrowIfNull(metadata);
            string[] inventoryValues =
                [metadata.Os, metadata.Architecture, metadata.Version, metadata.Device, metadata.Separator,
                    metadata.BinaryFormats];
            foreach (string value in inventoryValues)
            {
                ValidateTextSize(value);
            }

            _wire = new Wire(ownerNonce, limits);
            _module = module?.Name;
            _metadata = module?.Entries ?? [];
            var names = new List<string> { Devmod };
            if (_module is not null)
            {
                _ = _wire.Split([Activation(_module, true), .. _metadata], device: true);
                names.Add(_module);
            }

            if (modules is not null)
            {
                _dispatch = new Fdo11ServiceInfoDispatch.Device(modules);
                foreach (KeyValuePair<string, IFdo11DeviceServiceInfoModule> entry in modules)
                {
                    names.Add(entry.Key);
                }
            }

            var inventory = new List<Entry>(Fdo11DeviceModuleInventory.EncodeMetadata(metadata, names.Count));
            for (int i = 0; i < names.Count; i++)
            {
                inventory.Add(Fdo11DeviceModuleInventory.EncodeModuleRange(names, i, 1));
            }

            _outbound = new Queue<IReadOnlyList<Entry>>(_wire.Split(inventory, device: true));
        }

        public bool IsDone { get; private set; }

        /// <summary>Returns the next Device plaintext, including empty polls or keepalives.</summary>
        public ReadOnlyMemory<byte> CreateDeviceMessage() => _wire.Run(() =>
        {
            bool more = _outbound.Count > 1;
            IReadOnlyList<Entry> entries = _outbound.TryDequeue(out IReadOnlyList<Entry>? batch) ? batch : [];
            try
            {
                ReadOnlyMemory<byte> plaintext = _wire.DeviceCodec.EncodeFdo11Device(more, entries);
                ClearEntries(_wire.State.RecordDevice(plaintext).ServiceInfo);
                return plaintext;
            }
            finally
            {
                ClearEntries(entries);
            }
        });

        /// <summary>Processes the authenticated Owner plaintext; no application work occurs mid-transfer.</summary>
        /// <param name="plaintext">The authenticated and decrypted Owner ServiceInfo body.</param>
        public void ReceiveOwner(ReadOnlyMemory<byte> plaintext) => _wire.Run(() =>
        {
            FdoTo2ServiceInfoCodec.OwnerServiceInfo message = _wire.State.RecordOwner(plaintext);
            _wire.Append(message.ServiceInfo);
            if (_module is null && _dispatch is null && message.ServiceInfo.Count != 0)
            {
                throw new NotSupportedException("This FDO 1.1 Device session accepts no Owner modules.");
            }

            if (!message.IsMoreServiceInfo && _wire.Inbound.Count != 0)
            {
                _wire.Consume(entries =>
                {
                    if (message.IsDone)
                    {
                        throw new CborContentException("The terminal Owner ServiceInfo must be empty in this profile.");
                    }

                    IReadOnlyList<Entry> reply = _dispatch is null ? Respond(entries) : _dispatch.Receive(entries);
                    Enqueue(_outbound, _wire, reply, device: true);

                    return true;
                });
            }

            IsDone = message.IsDone;
            return true;
        });

        public void RecordDone(ReadOnlyMemory<byte> plaintext) => _wire.RecordDone(plaintext);

        public void Dispose()
        {
            ClearQueue(_outbound);
            _wire.Close();
        }

        private List<Entry> Respond(IReadOnlyList<Entry> entries)
        {
            var response = new List<Entry>();
            var unavailable = new HashSet<string>(StringComparer.Ordinal);
            foreach (Entry entry in entries)
            {
                (string module, string message) = SplitKey(entry.Key);
                bool? active = message == Active ? ReadBoolean(entry.EncodedValue) : null;
                if (module == Devmod)
                {
                    throw new CborContentException("The initial devmod inventory is not an Owner application module.");
                }

                if (module != _module)
                {
                    if (unavailable.Add(module))
                    {
                        response.Add(Activation(module, false));
                    }

                    continue;
                }

                if (_moduleState == ModuleState.Disabled || active is null ||
                    (active == false && _moduleState != ModuleState.Active))
                {
                    throw new CborContentException("Invalid message or activation transition for the metadata module.");
                }

                if (active == false)
                {
                    _moduleState = ModuleState.Disabled;
                }
                else if (_moduleState == ModuleState.Inactive)
                {
                    _moduleState = ModuleState.Active;
                    response.Add(Activation(module, true));
                    foreach (Entry field in _metadata)
                    {
                        response.Add(new Entry(field.Key, field.EncodedValue.ToArray()));
                    }
                }
            }

            return response;
        }
    }

    public sealed class Owner : IDisposable
    {
        private readonly Wire _wire;
        private readonly string? _module;
        private readonly bool _required;
        private readonly Fdo11ServiceInfoDispatch.Owner? _dispatch;
        private readonly Queue<IReadOnlyList<Entry>> _outbound = new();

        public Owner(
            ReadOnlyMemory<byte> ownerNonce, Limits limits, string? metadataModule = null, bool required = false,
            Fdo11ServiceInfoDispatch.Owner? dispatch = null)
        {
            _wire = new Wire(ownerNonce, limits);
            _module = metadataModule is null ? null : ValidateModuleName(metadataModule);
            _required = required;
            _dispatch = dispatch;
        }

        /// <summary>The initial devmod module list, or null until the complete inventory arrives.</summary>
        public IReadOnlyList<string>? AdvertisedModules { get; private set; }

        /// <summary>The selected module's data, or null if not requested, not available, or still pending.</summary>
        public IReadOnlyList<KeyValuePair<string, string>>? Metadata { get; private set; }

        public bool IsDone { get; private set; }

        /// <summary>Processes the authenticated Device plaintext and returns the next Owner plaintext.</summary>
        /// <param name="plaintext">The authenticated and decrypted Device ServiceInfo body.</param>
        public ReadOnlyMemory<byte> ReceiveDevice(ReadOnlyMemory<byte> plaintext) => _wire.Run(() =>
        {
            FdoTo2ServiceInfoCodec.DeviceServiceInfo message = _wire.State.RecordDevice(plaintext);
            _wire.Append(message.ServiceInfo);
            if (message.IsMoreServiceInfo || IsDone)
            {
                return Reply(IsDone, []);
            }

            if (_outbound.Count != 0)
            {
                return SendQueued();
            }

            return _wire.Consume(entries =>
            {
                if (AdvertisedModules is null)
                {
                    if (_module is not null || _dispatch is not null)
                    {
                        foreach (Entry entry in entries)
                        {
                            if (SplitKey(entry.Key).Module != Devmod)
                            {
                                throw new CborContentException("Application data arrived before module selection.");
                            }
                        }
                    }

                    IReadOnlyList<string> modules = Fdo11DeviceModuleInventory.Read(entries, maxModules: 256);
                    ReadOnlyMemory<byte> reply;
                    if (_dispatch is not null)
                    {
                        reply = SendDispatchReply(_dispatch.Start(modules));
                    }
                    else if (_module is not null && Contains(modules, _module))
                    {
                        reply = Reply(false, [Activation(_module, true)]);
                    }
                    else
                    {
                        RequireAvailable();
                        reply = Reply(true, []);
                    }

                    AdvertisedModules = modules;
                    return reply;
                }

                if (_dispatch is not null)
                {
                    return SendDispatchReply(_dispatch.Receive(entries));
                }

                IReadOnlyList<KeyValuePair<string, string>>? metadata = ReadMetadata(entries, _module!);
                if (metadata is null)
                {
                    RequireAvailable();
                }

                ReadOnlyMemory<byte> done = Reply(true, []);
                Metadata = metadata;
                return done;
            });
        });

        public void RecordDone(ReadOnlyMemory<byte> plaintext) => _wire.RecordDone(plaintext);

        public void Dispose()
        {
            ClearQueue(_outbound);
            _wire.Close();
        }

        private ReadOnlyMemory<byte> SendDispatchReply((bool Done, IReadOnlyList<Entry> Entries) response)
        {
            if (response.Done)
            {
                return Reply(true, []);
            }

            Enqueue(_outbound, _wire, response.Entries, device: false);
            return SendQueued();
        }

        private ReadOnlyMemory<byte> SendQueued()
        {
            IReadOnlyList<Entry> batch = _outbound.Dequeue();
            try
            {
                return Reply(false, batch, more: _outbound.Count != 0);
            }
            finally
            {
                ClearEntries(batch);
            }
        }

        private void RequireAvailable()
        {
            if (_required)
            {
                throw new NotSupportedException("The Device did not provide the required ServiceInfo module.");
            }
        }

        private ReadOnlyMemory<byte> Reply(bool done, IReadOnlyList<Entry> entries, bool more = false)
        {
            _ = _wire.Split(entries, device: false);
            ReadOnlyMemory<byte> plaintext = _wire.OwnerCodec.EncodeOwner(more, done, entries);
            ClearEntries(_wire.State.RecordOwner(plaintext).ServiceInfo);
            IsDone = done;
            return plaintext;
        }
    }

    private static List<Entry> EncodeMetadata(
        string moduleName, IReadOnlyList<KeyValuePair<string, string>> fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        if (fields.Count >= FdoServiceInfoBatches.MaxAssembledEntries)
        {
            throw new CborContentException("The metadata module exceeds the ServiceInfo entry limit.");
        }

        var result = new List<Entry>();
        var names = new HashSet<string>(StringComparer.Ordinal);
        long size = 0;
        foreach (KeyValuePair<string, string> field in fields)
        {
            ValidateName(field.Key);
            ValidateTextSize(field.Value);
            if (field.Key == Active || !names.Add(field.Key))
            {
                throw new ArgumentException(
                    "Metadata field names must be distinct and cannot be active.", nameof(fields));
            }

            var writer = new CborWriter(CborConformanceMode.Canonical);
            writer.WriteTextString(field.Value);
            var entry = new Entry(moduleName + ":" + field.Key, writer.Encode());
            size += FdoServiceInfoBatches.GetFramedSize(entry);
            if (size > FdoServiceInfoBatches.MaxAssembledBytes)
            {
                throw new CborContentException("The metadata module exceeds the ServiceInfo byte limit.");
            }

            result.Add(entry);
        }

        return result;
    }

    private static ReadOnlyCollection<KeyValuePair<string, string>>? ReadMetadata(
        IReadOnlyList<Entry> entries, string module)
    {
        if (entries.Count == 0 || entries[0].Key != module + ":" + Active)
        {
            throw new CborContentException("The metadata module did not acknowledge activation before sending data.");
        }

        if (!ReadBoolean(entries[0].EncodedValue))
        {
            return entries.Count == 1
                ? null
                : throw new CborContentException("An unavailable module cannot send metadata.");
        }

        var metadata = new KeyValuePair<string, string>[entries.Count - 1];
        var names = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 1; i < entries.Count; i++)
        {
            (string source, string name) = SplitKey(entries[i].Key);
            var reader = new CborReader(entries[i].EncodedValue, CborConformanceMode.Strict);
            if (source != module || name == Active || name.Contains(':', StringComparison.Ordinal) ||
                !names.Add(name) || reader.PeekState() != CborReaderState.TextString)
            {
                throw new CborContentException("Invalid field in the selected module's metadata.");
            }

            metadata[i - 1] = new KeyValuePair<string, string>(name, reader.ReadTextString());
        }

        return Array.AsReadOnly(metadata);
    }

    internal static string ValidateModuleName(string name)
    {
        ValidateName(name);
        if (name == Devmod)
        {
            throw new ArgumentException("devmod is reserved for the initial Device inventory.", nameof(name));
        }

        return name;
    }

    private static void ValidateName(string name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > FdoServiceInfoBatches.MaxAssembledBytes ||
            name.Contains(':', StringComparison.Ordinal) ||
            StrictUtf8.GetByteCount(name) > FdoServiceInfoBatches.MaxAssembledBytes)
        {
            throw new ArgumentException("A metadata name must be nonempty, bounded, and cannot contain a colon.",
                nameof(name));
        }
    }

    private static void ValidateTextSize(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length > FdoServiceInfoBatches.MaxAssembledBytes ||
            StrictUtf8.GetByteCount(value) > FdoServiceInfoBatches.MaxAssembledBytes)
        {
            throw new CborContentException("A metadata field exceeds the ServiceInfo byte limit.");
        }
    }

    private static bool Contains(IReadOnlyList<string> modules, string name)
    {
        foreach (string module in modules)
        {
            if (module == name)
            {
                return true;
            }
        }

        return false;
    }

    private static void Enqueue(Queue<IReadOnlyList<Entry>> queue, Wire wire, IReadOnlyList<Entry> entries, bool device)
    {
        bool queued = false;
        try
        {
            foreach (IReadOnlyList<Entry> batch in wire.Split(entries, device))
            {
                queue.Enqueue(batch);
            }

            queued = true;
        }
        finally
        {
            if (!queued)
            {
                ClearEntries(entries);
            }
        }
    }

    private static void ClearQueue(Queue<IReadOnlyList<Entry>> queue)
    {
        while (queue.TryDequeue(out IReadOnlyList<Entry>? entries))
        {
            ClearEntries(entries);
        }
    }

    private enum ModuleState
    {
        Inactive = 0,
        Active = 1,
        Disabled = 2,
    }

    private sealed class Wire
    {
        private readonly Limits _limits;
        private bool _failed;

        public Wire(ReadOnlyMemory<byte> ownerNonce, Limits limits)
        {
            ArgumentNullException.ThrowIfNull(limits);
            ArgumentNullException.ThrowIfNull(limits.SealedLength);
            ArgumentOutOfRangeException.ThrowIfLessThan(limits.MaxDevicePlaintextBytes, 3);
            ArgumentOutOfRangeException.ThrowIfLessThan(limits.MaxOwnerPlaintextBytes, 4);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(limits.MaxDevicePlaintextBytes, ushort.MaxValue);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(limits.MaxOwnerPlaintextBytes, ushort.MaxValue);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limits.MaxDeviceSealedBytes);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limits.MaxOwnerSealedBytes);
            _limits = limits;
            State = new FdoTo2ServiceInfoState(ownerNonce, limits.MaxDevicePlaintextBytes,
                limits.MaxOwnerPlaintextBytes, FdoProtocolVersion.V11);
            DeviceCodec = new FdoTo2ServiceInfoCodec(maxEncodedBytes: limits.MaxDevicePlaintextBytes);
            OwnerCodec = new FdoTo2ServiceInfoCodec(maxEncodedBytes: limits.MaxOwnerPlaintextBytes);
            _ = Split([], device: true);
            _ = Split([], device: false);
        }

        public FdoTo2ServiceInfoState State { get; }

        public FdoTo2ServiceInfoCodec DeviceCodec { get; }

        public FdoTo2ServiceInfoCodec OwnerCodec { get; }

        public FdoServiceInfoBatches.Assembler Inbound { get; } = new();

        public IReadOnlyList<IReadOnlyList<Entry>> Split(IReadOnlyList<Entry> entries, bool device) =>
            FdoServiceInfoBatches.Split(entries,
                device ? _limits.MaxDevicePlaintextBytes : _limits.MaxOwnerPlaintextBytes, SealedLength,
                device ? _limits.MaxDeviceSealedBytes : _limits.MaxOwnerSealedBytes, fdo11Device: device);

        public T Run<T>(Func<T> operation)
        {
            if (_failed)
            {
                throw new InvalidOperationException("The FDO 1.1 ServiceInfo exchange has failed.");
            }

            bool completed = false;
            try
            {
                T result = operation();
                completed = true;
                return result;
            }
            finally
            {
                if (!completed)
                {
                    Close();
                }
            }
        }

        public void Append(IReadOnlyList<Entry> entries)
        {
            bool completed = false;
            try
            {
                Inbound.Append(entries);
                completed = true;
            }
            finally
            {
                if (!completed)
                {
                    ClearEntries(entries);
                }
            }
        }

        public T Consume<T>(Func<IReadOnlyList<Entry>, T> process)
        {
            IReadOnlyList<Entry> entries = Inbound.Take();
            try
            {
                return process(entries);
            }
            finally
            {
                ClearEntries(entries);
            }
        }

        public void RecordDone(ReadOnlyMemory<byte> plaintext) => Run(() => State.RecordDone(plaintext));

        public void Close()
        {
            _failed = true;
            Inbound.Clear();
        }

        private long SealedLength(int plaintext)
        {
            long length = _limits.SealedLength(plaintext);
            return length >= plaintext
                ? length
                : throw new InvalidOperationException("The protected ServiceInfo length is smaller than plaintext.");
        }
    }
}
