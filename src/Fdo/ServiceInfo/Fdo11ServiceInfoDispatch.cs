// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using Fdo.Cryptography;
using Fdo.Serialization;
using Entry = Fdo.Serialization.FdoServiceInfoCodec.Entry;

namespace Fdo.ServiceInfo;

internal static class Fdo11ServiceInfoDispatch
{
    /// <summary>Leaves room for all 15 devmod fields and the devmod name in the inventory.</summary>
    private const int MaxModules = FdoServiceInfoBatches.MaxAssembledEntries - 16;
    internal const string Active = "active";
    internal const string Devmod = "devmod";
    private static readonly FdoCborCodec Cbor = new();

    public static KeyValuePair<string, T>[] Snapshot<T>(IReadOnlyList<T> modules, Func<T, string> getName)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(modules);
        if (modules.Count > MaxModules)
        {
            throw new ArgumentOutOfRangeException(nameof(modules), "The ServiceInfo module count is out of range.");
        }

        var snapshot = new KeyValuePair<string, T>[modules.Count];
        var names = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < snapshot.Length; i++)
        {
            T module = modules[i] ?? throw new ArgumentException("Modules cannot be null.", nameof(modules));
            string name = Fdo11ServiceInfoExchange.ValidateModuleName(getName(module));
            if (!names.Add(name))
            {
                throw new ArgumentException("ServiceInfo module names must be distinct.", nameof(modules));
            }

            snapshot[i] = new KeyValuePair<string, T>(name, module);
        }

        return snapshot;
    }

    internal static Entry Activation(string module, bool active) =>
        new(module + ":" + Active, new byte[] { active ? (byte)0xF5 : (byte)0xF4 });

    internal static bool ReadBoolean(ReadOnlyMemory<byte> encoded) =>
        encoded.Length == 1 && encoded.Span[0] is 0xF4 or 0xF5
            ? encoded.Span[0] == 0xF5
            : throw new CborContentException("A module activation value must be a CBOR boolean.");

    internal static (string Module, string Message) SplitKey(string key)
    {
        int colon = key.IndexOf(':', StringComparison.Ordinal);
        return colon > 0 && colon < key.Length - 1
            ? (key[..colon], key[(colon + 1)..])
            : throw new CborContentException("A ServiceInfo key must contain a module and message name.");
    }

    internal static void ClearEntries(IReadOnlyList<Entry> entries)
    {
        foreach (Entry entry in entries)
        {
            FdoSecretBuffer.ClearOwned(entry.EncodedValue);
        }
    }

    public sealed class Device
    {
        private readonly Dictionary<string, DeviceModule> _modules = [];

        public Device(IReadOnlyList<KeyValuePair<string, IFdo11DeviceServiceInfoModule>> modules)
        {
            foreach (KeyValuePair<string, IFdo11DeviceServiceInfoModule> module in modules)
            {
                _modules.Add(module.Key, new DeviceModule(module.Value));
            }
        }

        public IReadOnlyList<Entry> Receive(IReadOnlyList<Entry> entries)
        {
            List<DeviceAction> actions = Prepare(entries);
            var output = new FdoServiceInfoBatches.Assembler();
            try
            {
                foreach (DeviceAction action in actions)
                {
                    if (action.Handler is null)
                    {
                        output.Append([Activation(action.Module, false)]);
                        continue;
                    }

                    if (action.Activation == true)
                    {
                        output.Append([Activation(action.Module, true)]);
                    }

                    IReadOnlyList<Fdo11ServiceInfoValue> response = action.Handler.Receive(action.Value)
                        ?? throw new InvalidOperationException("The Device module returned no response list.");
                    if (action.Activation == false && response.Count != 0)
                    {
                        throw new InvalidOperationException("A disabled Device module cannot send application data.");
                    }

                    AppendOutput(output, action.Module, response);
                }

                return output.Take();
            }
            finally
            {
                output.Clear();
            }
        }

        private List<DeviceAction> Prepare(IReadOnlyList<Entry> entries)
        {
            var actions = new List<DeviceAction>(entries.Count);
            var unavailable = new HashSet<string>(StringComparer.Ordinal);
            foreach (Entry entry in entries)
            {
                (string name, string message) = SplitKey(entry.Key);
                bool? active = message == Active ? ReadBoolean(entry.EncodedValue) : null;
                if (name == Devmod)
                {
                    throw new CborContentException("The initial devmod inventory is not an Owner application module.");
                }

                var value = new Fdo11ServiceInfoValue(message, entry.EncodedValue);
                if (!_modules.TryGetValue(name, out DeviceModule? module))
                {
                    if (unavailable.Add(name))
                    {
                        actions.Add(new DeviceAction(name, value, null, null));
                    }

                    continue;
                }

                switch (active)
                {
                    case true when module.State == DeviceState.Inactive:
                        module.State = DeviceState.Active;
                        break;
                    case true when module.State == DeviceState.Active:
                        continue;
                    case false when module.State == DeviceState.Active:
                        module.State = DeviceState.Disabled;
                        break;
                    case null when module.State == DeviceState.Active:
                        break;
                    default:
                        throw new CborContentException("Invalid ServiceInfo activation or message order.");
                }

                actions.Add(new DeviceAction(name, value, module.Handler, active));
            }

            return actions;
        }

        private enum DeviceState
        {
            Inactive = 0,
            Active = 1,
            Disabled = 2,
        }

        private sealed class DeviceModule(IFdo11DeviceServiceInfoModule handler)
        {
            public IFdo11DeviceServiceInfoModule Handler { get; } = handler;
            public DeviceState State { get; set; }
        }

        private readonly record struct DeviceAction(
            string Module, Fdo11ServiceInfoValue Value, IFdo11DeviceServiceInfoModule? Handler, bool? Activation);
    }

    public sealed class Owner(IReadOnlyList<KeyValuePair<string, IFdo11OwnerServiceInfoModule>> modules)
    {
        private readonly bool[] _required = CopyRequirements(modules);
        private HashSet<string>? _advertised;
        private IReadOnlyList<Fdo11ServiceInfoValue> _inventory = [];
        private int _index;
        private bool _awaitingActivation;
        private bool _awaitingDeactivation;

        public (bool Done, IReadOnlyList<Entry> Entries) Start(
            IReadOnlyList<string> advertised, IReadOnlyList<Entry> inventory)
        {
            _advertised = new HashSet<string>(advertised, StringComparer.Ordinal);
            for (int i = 0; i < modules.Count; i++)
            {
                if (_required[i] && !_advertised.Contains(modules[i].Key))
                {
                    throw new NotSupportedException("The Device did not advertise a required ServiceInfo module.");
                }
            }

            var values = new Fdo11ServiceInfoValue[inventory.Count];
            for (int i = 0; i < values.Length; i++)
            {
                (_, string message) = SplitKey(inventory[i].Key);
                values[i] = new Fdo11ServiceInfoValue(message, inventory[i].EncodedValue.ToArray());
            }

            _inventory = Array.AsReadOnly(values);
            return Next();
        }

        public (bool Done, IReadOnlyList<Entry> Entries) Receive(IReadOnlyList<Entry> entries)
        {
            KeyValuePair<string, IFdo11OwnerServiceInfoModule> selected = modules[_index];
            if (_awaitingDeactivation)
            {
                if (entries.Count != 0 && (entries.Count != 1 || entries[0].Key != selected.Key + ":" + Active ||
                    ReadBoolean(entries[0].EncodedValue)))
                {
                    throw new CborContentException("A disabled Device module cannot continue sending data.");
                }

                _awaitingDeactivation = false;
                _index++;
                return Next();
            }

            int offset = 0;
            if (_awaitingActivation)
            {
                if (entries.Count == 0 || entries[0].Key != selected.Key + ":" + Active)
                {
                    throw new CborContentException("The Device did not acknowledge the selected ServiceInfo module.");
                }

                if (!ReadBoolean(entries[0].EncodedValue))
                {
                    if (entries.Count != 1)
                    {
                        throw new CborContentException("An unavailable Device module cannot send application data.");
                    }

                    if (_required[_index])
                    {
                        throw new NotSupportedException("The Device declined a required ServiceInfo module.");
                    }

                    _index++;
                    return Next();
                }

                offset = 1;
                _awaitingActivation = false;
            }

            var values = new Fdo11ServiceInfoValue[entries.Count - offset];
            for (int i = 0; i < values.Length; i++)
            {
                Entry entry = entries[i + offset];
                (string name, string message) = SplitKey(entry.Key);
                if (name != selected.Key || message == Active)
                {
                    throw new CborContentException("Only application data from the selected module is allowed.");
                }

                values[i] = new Fdo11ServiceInfoValue(message, entry.EncodedValue);
            }

            Fdo11ServiceInfoStep step = selected.Value.Receive(Array.AsReadOnly(values), _inventory)
                ?? throw new InvalidOperationException("The Owner module returned no ServiceInfo step.");
            ArgumentNullException.ThrowIfNull(step.Values);
            if (step.Deactivate && (!step.IsComplete || step.Values.Count != 0))
            {
                throw new InvalidOperationException("Only a completed Owner module can request deactivation.");
            }

            if (step.Deactivate)
            {
                _awaitingDeactivation = true;
                return (false, [Activation(selected.Key, false)]);
            }

            if (step.IsComplete)
            {
                if (step.Values.Count != 0)
                {
                    throw new InvalidOperationException("A completed Owner module cannot send application data.");
                }

                _index++;
                return Next();
            }

            var output = new FdoServiceInfoBatches.Assembler();
            try
            {
                AppendOutput(output, selected.Key, step.Values);
                return (false, output.Take());
            }
            finally
            {
                output.Clear();
            }
        }

        public void ClearInventory()
        {
            foreach (Fdo11ServiceInfoValue value in _inventory)
            {
                FdoSecretBuffer.ClearOwned(value.EncodedValue);
            }

            _inventory = [];
        }

        private (bool Done, IReadOnlyList<Entry> Entries) Next()
        {
            while (_index < modules.Count)
            {
                string name = modules[_index].Key;
                if (_advertised!.Contains(name))
                {
                    _awaitingActivation = true;
                    return (false, [Activation(name, true)]);
                }

                _index++;
            }

            return (true, []);
        }

        private static bool[] CopyRequirements(
            IReadOnlyList<KeyValuePair<string, IFdo11OwnerServiceInfoModule>> modules)
        {
            var required = new bool[modules.Count];
            for (int i = 0; i < required.Length; i++)
            {
                required[i] = modules[i].Value.IsRequired;
            }

            return required;
        }
    }

    private static void AppendOutput(
        FdoServiceInfoBatches.Assembler output, string module, IReadOnlyList<Fdo11ServiceInfoValue> values)
    {
        if (values.Count > FdoServiceInfoBatches.MaxAssembledEntries - output.Count)
        {
            throw new CborContentException("The module output exceeds the ServiceInfo entry limit.");
        }

        for (int i = 0; i < values.Count; i++)
        {
            Fdo11ServiceInfoValue? value = values[i];
            if (value is null || string.IsNullOrEmpty(value.Name) || value.Name == Active ||
                value.Name.Length > FdoServiceInfoBatches.MaxAssembledBytes)
            {
                throw new InvalidOperationException("Invalid application message name in module output.");
            }

            ReadOnlyMemory<byte> encoded = Cbor.ValidateEmbeddedValueAndCopy(value.EncodedValue);
            bool added = false;
            try
            {
                output.Append([new Entry(module + ":" + value.Name, encoded)]);
                added = true;
            }
            finally
            {
                if (!added)
                {
                    FdoSecretBuffer.ClearOwned(encoded);
                }
            }
        }
    }
}
