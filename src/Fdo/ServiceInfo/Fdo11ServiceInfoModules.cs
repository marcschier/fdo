// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;

namespace Fdo.ServiceInfo;

/// <summary>One module message and its encoded CBOR value, without the module prefix.</summary>
/// <param name="Name">The message name within the module.</param>
/// <param name="EncodedValue">One encoded CBOR item, without its ServiceInfo byte-string wrapper.</param>
public sealed record Fdo11ServiceInfoValue(string Name, ReadOnlyMemory<byte> EncodedValue);

/// <summary>Host-owned behavior for one advertised FDO 1.1 Device module.</summary>
/// <remarks>Use a fresh handler for each run. Callbacks run synchronously and must not reenter the session.</remarks>
public interface IFdo11DeviceServiceInfoModule
{
    /// <summary>Gets the exact advertised module name.</summary>
    string Name { get; }

    /// <summary>Processes one authenticated message after its full transfer has been validated.</summary>
    /// <remarks>
    /// The library sends activation acknowledgments. Return no values on deactivation, and never return
    /// an active key. Copy any input bytes needed after the call; the library clears its input buffers.
    /// </remarks>
    /// <param name="message">The module message, including active for activation and deactivation.</param>
    IReadOnlyList<Fdo11ServiceInfoValue> Receive(Fdo11ServiceInfoValue message);
}

/// <summary>Host-owned behavior for one selected FDO 1.1 Owner module.</summary>
/// <remarks>Use a fresh handler for each run. Callbacks run synchronously and must not reenter the session.</remarks>
public interface IFdo11OwnerServiceInfoModule
{
    /// <summary>Gets the exact module name that the Device must advertise for selection.</summary>
    string Name { get; }

    /// <summary>Gets whether an absent or unavailable module prevents onboarding from completing.</summary>
    bool IsRequired { get; }

    /// <summary>Processes an ordered, complete response after successful activation.</summary>
    /// <remarks>
    /// The library handles activation and does not pass its acknowledgment to this method.
    /// Copy any input bytes needed after the call; the library clears its input buffers.
    /// </remarks>
    /// <param name="messages">The Device's application messages for this round, which may be empty.</param>
    /// <param name="inventory">The validated devmod messages from the initial Device transfer, in wire order.</param>
    Fdo11ServiceInfoStep Receive(
        IReadOnlyList<Fdo11ServiceInfoValue> messages, IReadOnlyList<Fdo11ServiceInfoValue> inventory);
}

/// <summary>The next action for a selected Owner module.</summary>
/// <param name="IsComplete">Whether the module has finished. A completed step must have no outbound values.</param>
/// <param name="Values">The ordered outbound values. An empty nonterminal step polls the Device.</param>
public sealed record Fdo11ServiceInfoStep(bool IsComplete, IReadOnlyList<Fdo11ServiceInfoValue> Values)
{
    /// <summary>Gets whether to send active=false before advancing from a completed module.</summary>
    public bool Deactivate { get; init; }
}
