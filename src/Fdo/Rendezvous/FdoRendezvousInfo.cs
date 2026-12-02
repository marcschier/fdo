// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Formats.Cbor;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using Fdo.Cryptography;
using Fdo.Serialization;

namespace Fdo.Rendezvous;

/// <summary>One untrusted Rendezvous Server endpoint from a directive.</summary>
public sealed class FdoRendezvousServerCandidate
{
    private readonly IPAddress? _resolvedAddress;

    internal FdoRendezvousServerCandidate(
        int directiveIndex, Uri baseAddress, Fdo11RendezvousTlsPins? tlsPins = null,
        IPAddress? resolvedAddress = null, Fdo11RendezvousNetworkSelection? networkSelection = null)
    {
        DirectiveIndex = directiveIndex;
        BaseAddress = baseAddress;
        TlsPins = tlsPins;
        NetworkSelection = networkSelection;
        _resolvedAddress = resolvedAddress is null ? null : CopyAddress(resolvedAddress);
    }

    /// <summary>The zero-based position of the directive in RendezvousInfo.</summary>
    public int DirectiveIndex { get; }

    /// <summary>The base address to consider under host policy.</summary>
    public Uri BaseAddress { get; }

    /// <summary>Additional certificate checks required on this version-101 Device candidate, if any.</summary>
    public Fdo11RendezvousTlsPins? TlsPins { get; }

    /// <summary>Device network instructions for the host, or null when no host action was requested.</summary>
    public Fdo11RendezvousNetworkSelection? NetworkSelection { get; }

    /// <summary>The host-resolved destination, or null when the host did not bind an address.</summary>
    public IPAddress? ResolvedAddress => _resolvedAddress is null ? null : CopyAddress(_resolvedAddress);

    private static IPAddress CopyAddress(IPAddress address) => address.AddressFamily == AddressFamily.InterNetworkV6
        ? new IPAddress(address.GetAddressBytes(), address.ScopeId)
        : new IPAddress(address.GetAddressBytes());
}

/// <summary>Device-side network selection requested by a version-101 rendezvous directive.</summary>
/// <remarks>The values do not authorize a connection. Do not log the Wi-Fi password.</remarks>
public sealed class Fdo11RendezvousNetworkSelection
{
    internal Fdo11RendezvousNetworkSelection(bool allowUserInput, string? wifiSsid, string? wifiPassword, byte? medium)
    {
        AllowUserInput = allowUserInput;
        WifiSsid = wifiSsid;
        WifiPassword = wifiPassword;
        Medium = medium;
    }

    /// <summary>Whether the Device can accept user-provided overrides for this directive.</summary>
    public bool AllowUserInput { get; }

    /// <summary>The Wi-Fi network name, if specified.</summary>
    public string? WifiSsid { get; }

    /// <summary>The Wi-Fi password, if specified. This value is not peer authentication.</summary>
    public string? WifiPassword { get; }

    /// <summary>The exact medium identifier, including device-dependent values, if specified.</summary>
    public byte? Medium { get; }
}

/// <summary>One role-applicable RendezvousInfo directive and its retry delay.</summary>
public sealed class FdoRendezvousDirective
{
    internal FdoRendezvousDirective(
        int directiveIndex,
        IReadOnlyList<FdoRendezvousServerCandidate> candidates,
        uint? delaySeconds)
    {
        DirectiveIndex = directiveIndex;
        Candidates = candidates;
        DelaySeconds = delaySeconds;
    }

    /// <summary>The zero-based position of the directive in RendezvousInfo.</summary>
    public int DirectiveIndex { get; }

    /// <summary>The untrusted endpoints, with the DNS name before the IP address.</summary>
    public IReadOnlyList<FdoRendezvousServerCandidate> Candidates { get; }

    /// <summary>The unjittered RVDelaysec value, or null when the directive has none.</summary>
    public uint? DelaySeconds { get; }
}

/// <summary>The role-applicable directives of one RendezvousInfo, in order.</summary>
public sealed class FdoRendezvousDirectiveSet
{
    private const int MaxAddressesPerName = 32;

    internal FdoRendezvousDirectiveSet(
        FdoRendezvousProtocol protocol,
        IReadOnlyList<FdoRendezvousDirective> directives)
    {
        Protocol = protocol;
        Directives = directives;
    }

    /// <summary>The role for which the directives were selected.</summary>
    public FdoRendezvousProtocol Protocol { get; }

    /// <summary>
    /// The directives that apply to the role. Directives for the other role
    /// are omitted and contribute no delay.
    /// </summary>
    public IReadOnlyList<FdoRendezvousDirective> Directives { get; }

    /// <summary>Expands each Device DNS candidate into an ordered snapshot of host-resolved IP addresses.</summary>
    /// <remarks>
    /// Resolve before calling this method. The resolver returns one to 32 addresses per DNS candidate.
    /// No system DNS fallback is used for a bound candidate. The original URI remains the authority for HTTP
    /// and TLS. The host still approves each destination before a connection, and controls snapshot freshness.
    /// For a host-managed bare stream, connect to <see cref="FdoRendezvousServerCandidate.ResolvedAddress"/>
    /// and keep authenticating the original name. Literal IP candidates and directive delays are unchanged.
    /// </remarks>
    /// <param name="resolveAddresses">Returns the host's ordered results for the supplied DNS URI.</param>
    /// <exception cref="InvalidOperationException">Only Device plans can expand DNS candidates.</exception>
    /// <exception cref="ArgumentException">A DNS candidate did not receive a valid bounded address list.</exception>
    public FdoRendezvousDirectiveSet BindDeviceDnsAddresses(Func<Uri, IReadOnlyList<IPAddress>> resolveAddresses)
    {
        FdoGuard.ThrowIfNull(resolveAddresses);
        if (Protocol != FdoRendezvousProtocol.DeviceLookup)
        {
            throw new InvalidOperationException("Only a Device plan can bind resolved Rendezvous destinations.");
        }

        return BindDnsAddresses(resolveAddresses);
    }

    /// <summary>Expands DNS candidates for either role into an ordered snapshot of host-resolved addresses.</summary>
    /// <remarks>
    /// The host approves each address separately. The original DNS name remains the HTTP authority
    /// and TLS peer name, and the transport must connect only to the bound address.
    /// </remarks>
    /// <param name="resolveAddresses">Returns one to 32 ordered addresses for the supplied DNS URI.</param>
    /// <exception cref="ArgumentException">A DNS candidate did not receive a valid bounded address list.</exception>
    public FdoRendezvousDirectiveSet BindDnsAddresses(Func<Uri, IReadOnlyList<IPAddress>> resolveAddresses)
    {
        FdoGuard.ThrowIfNull(resolveAddresses);
        var bound = new FdoRendezvousDirective[Directives.Count];
        for (int i = 0; i < bound.Length; i++)
        {
            FdoRendezvousDirective directive = Directives[i];
            var candidates = new List<FdoRendezvousServerCandidate>();
            foreach (FdoRendezvousServerCandidate candidate in directive.Candidates)
            {
                if (candidate.BaseAddress.HostNameType != UriHostNameType.Dns || candidate.ResolvedAddress is not null)
                {
                    candidates.Add(candidate);
                    continue;
                }

                IReadOnlyList<IPAddress> addresses = resolveAddresses(candidate.BaseAddress);
                if (addresses is null || addresses.Count is < 1 or > MaxAddressesPerName)
                {
                    throw new ArgumentException(
                        "Supply one to 32 addresses per DNS candidate.", nameof(resolveAddresses));
                }

                var seen = new HashSet<IPAddress>();
                foreach (IPAddress address in addresses)
                {
                    if (address is null ||
                        address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                    {
                        throw new ArgumentException("A bound DNS destination must be an IPv4 or IPv6 address.",
                            nameof(resolveAddresses));
                    }

                    var item = new FdoRendezvousServerCandidate(
                        candidate.DirectiveIndex, candidate.BaseAddress, candidate.TlsPins, address,
                        candidate.NetworkSelection);
                    if (seen.Add(item.ResolvedAddress!))
                    {
                        candidates.Add(item);
                    }
                }
            }

            bound[i] = new FdoRendezvousDirective(
                directive.DirectiveIndex, candidates.AsReadOnly(), directive.DelaySeconds);
        }

        return new FdoRendezvousDirectiveSet(Protocol, Array.AsReadOnly(bound));
    }
}

/// <summary>One host-defined external rendezvous mechanism from an FDO 1.1 bypass directive.</summary>
public sealed class Fdo11ExternalRendezvous
{
    private readonly byte[] _directive;

    internal Fdo11ExternalRendezvous(string mechanism, ReadOnlyMemory<byte> directive)
    {
        Mechanism = mechanism;
        _directive = directive.ToArray();
    }

    /// <summary>The untrusted mechanism name. A host must explicitly support it before using the parameters.</summary>
    public string Mechanism { get; }

    /// <summary>The exact embedded CBOR array, including the mechanism name and its parameters.</summary>
    public ReadOnlyMemory<byte> EncodedDirective => (byte[])_directive.Clone();
}

/// <summary>Parses the paired HTTP/HTTPS subset of FDO RendezvousInfo.</summary>
/// <remarks>
/// The returned endpoints are untrusted. Parsing performs no DNS lookup,
/// connection, retry, or bypass. The host applies network and resolution
/// policy and decides whether to start a role run. It must account for the
/// specification's retry delays before starting another run.
/// </remarks>
[UnsupportedOSPlatform("browser")]
public static class FdoRendezvousInfo
{
    private const int MaxDirectives = 256;
    private const int MaxInstructionsPerDirective = 16;

    /// <summary>
    /// Reads an encoded RendezvousInfo and returns role-applicable endpoints in
    /// directive order, with DNS before IP within a directive.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Input is limited to 65,535 encoded bytes, 256 directives, and 16
    /// instructions per directive. A Device-applicable rvserver.local DNS
    /// directive is required. Each instruction must use the paired
    /// [variable, bstr .cbor value] representation; no-argument markers use
    /// a wrapped CBOR null. Duplicate variables and malformed values are
    /// rejected. Structurally valid directives for the other role are skipped,
    /// as are known role-specific settings that do not apply to the caller
    /// in shared directives.
    /// Unsupported variables in an applicable directive, including certificate
    /// hashes, network-medium constraints, delays, bypass, and extensions,
    /// cause an exception rather than being ignored.
    /// </para>
    /// <para>
    /// Owners use HTTPS and RVOwnerPort; Devices use RVProtocol and RVDevPort.
    /// An omitted protocol selects HTTPS/443 unless the Device port is 80,
    /// which selects HTTP. A nonstandard Device port without an explicit
    /// protocol is not supported. RVProtRest selects HTTPS. The host must
    /// process DNS results and apply its own policy before connecting.
    /// </para>
    /// </remarks>
    /// <param name="encodedRendezvousInfo">The encoded RendezvousInfo array.</param>
    /// <param name="protocol">The Owner registration or Device lookup role.</param>
    /// <returns>Read-only endpoints in the order supplied by the directives.</returns>
    /// <exception cref="CborContentException">The input is malformed or exceeds a limit.</exception>
    /// <exception cref="NotSupportedException">An instruction or protocol is outside the paired subset.</exception>
    public static IReadOnlyList<FdoRendezvousServerCandidate> Parse(
        ReadOnlyMemory<byte> encodedRendezvousInfo,
        FdoRendezvousProtocol protocol)
    {
        var candidates = new List<FdoRendezvousServerCandidate>();
        foreach (FdoRendezvousDirective directive in ParseCore(encodedRendezvousInfo, protocol, allowDelay: false))
        {
            candidates.AddRange(directive.Candidates);
        }

        return candidates.AsReadOnly();
    }

    /// <summary>
    /// Reads an encoded RendezvousInfo and returns the role-applicable
    /// directives with their candidates and RVDelaysec values.
    /// </summary>
    /// <remarks>
    /// This method applies the same limits, role selection, and endpoint rules
    /// as <see cref="Parse"/>, and additionally accepts RVDelaysec (variable
    /// 13) as a uint32 number of seconds. A directive must still contain a DNS
    /// name or IP address, so a delay-only directive is rejected. All other
    /// unsupported variables in an applicable directive still cause an exception. Use the result with
    /// <see cref="FdoRendezvousAttemptPlan"/> to step bounded attempts.
    /// </remarks>
    /// <param name="encodedRendezvousInfo">The encoded RendezvousInfo array.</param>
    /// <param name="protocol">The Owner registration or Device lookup role.</param>
    /// <returns>The role-applicable directives in RendezvousInfo order.</returns>
    /// <exception cref="CborContentException">The input is malformed or exceeds a limit.</exception>
    /// <exception cref="NotSupportedException">An instruction or protocol is outside the paired subset.</exception>
    public static FdoRendezvousDirectiveSet ParseDirectives(
        ReadOnlyMemory<byte> encodedRendezvousInfo,
        FdoRendezvousProtocol protocol) =>
        new(protocol, ParseCore(encodedRendezvousInfo, protocol, allowDelay: true));

    /// <summary>Reads version-101 rendezvous directives in wire order, including host-managed transports.</summary>
    /// <remarks>
    /// The endpoints are untrusted and do not authorize a connection. Device-only
    /// and Owner-only markers select the role, and explicit delays are retained for
    /// the host. This parser does not require the FDO 2.0 local DNS directive.
    /// Bare streams use the <c>tcp</c> or <c>tls</c> URI scheme and require an
    /// explicit port; open them using the host's stream transport, not HTTP.
    /// CoAP over TCP and UDP use <c>coap+tcp</c> and <c>coap</c> respectively.
    /// These candidates require a host-supplied CoAP transport. Device network
    /// selection instructions likewise require the host to drive the attempt.
    /// Device certificate hashes are retained on the candidate and must be
    /// enforced by the transport. Hashes on a plaintext route and unsupported
    /// applicable instructions, including bypass, are rejected.
    /// </remarks>
    /// <param name="encodedRendezvousInfo">The encoded FDO 1.1 RendezvousInfo array.</param>
    /// <param name="protocol">The Owner registration or Device lookup role.</param>
    public static FdoRendezvousDirectiveSet ParseFdo11Directives(
        ReadOnlyMemory<byte> encodedRendezvousInfo,
        FdoRendezvousProtocol protocol) =>
        new(protocol, ParseCore(encodedRendezvousInfo, protocol, allowDelay: true, fdo11: true));

    /// <summary>Reads the external mechanism of an FDO 1.1 Device bypass directive, if used.</summary>
    /// <remarks>Parsing does not authorize or resolve an external mechanism or destination.</remarks>
    /// <param name="encoded">The encoded FDO 1.1 RendezvousInfo array.</param>
    /// <param name="directiveIndex">The zero-based index of the selected Device bypass directive.</param>
    /// <returns>The mechanism and its exact values, or null for a directly addressed directive.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The directive index is outside the encoded array.</exception>
    /// <exception cref="ArgumentException">The selected directive does not authorize Device bypass.</exception>
    /// <exception cref="CborContentException">The directive is malformed or has conflicting addresses.</exception>
    /// <exception cref="NotSupportedException">The directive contains unsupported settings.</exception>
    public static Fdo11ExternalRendezvous? ReadFdo11BypassDirective(ReadOnlyMemory<byte> encoded, int directiveIndex) =>
        ReadFdo11BypassDirective(encoded, directiveIndex, allowPins: false, out _);

    /// <summary>Reads the external mechanism and TLS pin requirements of a Device bypass directive.</summary>
    /// <remarks>The returned pins supplement normal TLS trust and do not authorize a destination.</remarks>
    /// <param name="encoded">The encoded FDO 1.1 RendezvousInfo array.</param>
    /// <param name="directiveIndex">The zero-based index of the selected Device bypass directive.</param>
    /// <param name="pins">The required peer certificate pins, or null if the directive does not specify any.</param>
    /// <returns>The mechanism and its exact values, or null for a directly addressed directive.</returns>
    public static Fdo11ExternalRendezvous? ReadFdo11BypassDirective(
        ReadOnlyMemory<byte> encoded, int directiveIndex, out Fdo11RendezvousTlsPins? pins) =>
        ReadFdo11BypassDirective(encoded, directiveIndex, allowPins: true, out pins);

    private static Fdo11ExternalRendezvous? ReadFdo11BypassDirective(
        ReadOnlyMemory<byte> encoded, int directiveIndex, bool allowPins, out Fdo11RendezvousTlsPins? pins)
    {
        var cbor = new FdoCborCodec();
        var reader = new CborReader(cbor.ValidateAndCopy(encoded), CborConformanceMode.Canonical);
        int directives = ReadArray(reader, MaxDirectives);
        if (directiveIndex < 0 || directiveIndex >= directives)
        {
            throw new ArgumentOutOfRangeException(nameof(directiveIndex));
        }

        for (int i = 0; i < directiveIndex; i++)
        {
            reader.SkipValue();
        }

        int count = ReadArray(reader, MaxInstructionsPerDirective);
        var seen = new HashSet<byte>();
        bool bypass = false;
        bool direct = false;
        ReadOnlyMemory<byte> protocol = default;
        FdoHashValue? leafPin = null;
        FdoHashValue? authorityPin = null;
        Fdo11ExternalRendezvous? external = null;
        for (int i = 0; i < count; i++)
        {
            (byte variable, ReadOnlyMemory<byte> value) = ReadInstruction(reader, cbor, fdo11: true);
            if (!seen.Add(variable))
            {
                throw new CborContentException("A rendezvous directive contains a duplicate variable.");
            }

            if (variable == 1)
            {
                throw new ArgumentException(
                    "An Owner-only directive cannot authorize Device bypass.", nameof(directiveIndex));
            }

            if (!allowPins && variable is (6 or 7))
            {
                throw new NotSupportedException("The selected bypass directive requires TLS certificate hashes.");
            }

            if (variable > 15)
            {
                throw new NotSupportedException("The selected bypass directive contains an unsupported variable.");
            }

            if (variable is 0 or 14 && !value.IsEmpty)
            {
                ReadMarker(new CborReader(value, CborConformanceMode.Strict));
            }

            bypass |= variable == 14;
            switch (variable)
            {
                case 2:
                    _ = ReadIpAddress(new CborReader(value, CborConformanceMode.Strict));
                    direct = true;
                    break;
                case 5:
                    _ = ReadDnsName(new CborReader(value, CborConformanceMode.Strict));
                    direct = true;
                    break;
                case 6:
                    leafPin = ReadCertificatePin(value);
                    break;
                case 7:
                    authorityPin = ReadCertificatePin(value);
                    break;
                case 12:
                    protocol = value;
                    break;
                case 15:
                    external = ReadExternalDirective(value);
                    break;
            }
        }

        if (!bypass)
        {
            throw new ArgumentException(
                "The selected directive does not authorize rendezvous bypass.", nameof(directiveIndex));
        }

        if (direct == (external is not null))
        {
            throw new CborContentException("A bypass directive must specify either a direct address or a mechanism.");
        }

        pins = null;
        if (leafPin is not null || authorityPin is not null)
        {
            if (!protocol.IsEmpty && ReadUnsigned(new CborReader(protocol, CborConformanceMode.Strict))
                is not (0 or 2 or 4))
            {
                throw new CborContentException("A Device certificate hash requires a TLS bypass route.");
            }

            pins = new Fdo11RendezvousTlsPins(leafPin, authorityPin);
        }

        return external;
    }

    private static Fdo11ExternalRendezvous ReadExternalDirective(ReadOnlyMemory<byte> encoded)
    {
        var reader = new CborReader(encoded, CborConformanceMode.Strict);
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() is not > 0 ||
            reader.PeekState() != CborReaderState.TextString)
        {
            throw new CborContentException("An external rendezvous array must start with a mechanism name.");
        }

        string mechanism = reader.ReadTextString();
        if (mechanism.Length == 0)
        {
            throw new CborContentException("The external rendezvous mechanism name must not be empty.");
        }

        return new Fdo11ExternalRendezvous(mechanism, encoded);
    }

    private static ReadOnlyCollection<FdoRendezvousDirective> ParseCore(
        ReadOnlyMemory<byte> encodedRendezvousInfo,
        FdoRendezvousProtocol protocol,
        bool allowDelay,
        bool fdo11 = false)
    {
        if (protocol is not (FdoRendezvousProtocol.OwnerRegistration or FdoRendezvousProtocol.DeviceLookup))
        {
            throw new ArgumentOutOfRangeException(nameof(protocol));
        }

        var cbor = new FdoCborCodec();
        var reader = new CborReader(cbor.ValidateAndCopy(encodedRendezvousInfo), CborConformanceMode.Canonical);
        int directiveCount = ReadArray(reader, MaxDirectives);
        var directives = new List<FdoRendezvousDirective>();
        bool hasLocal = false;
        for (int directiveIndex = 0; directiveIndex < directiveCount; directiveIndex++)
        {
            int instructionCount = ReadArray(reader, MaxInstructionsPerDirective);
            var seen = new HashSet<byte>();
            var instructions = new (byte Variable, ReadOnlyMemory<byte> Value)[instructionCount];
            bool deviceOnly = false;
            bool ownerOnly = false;
            for (int i = 0; i < instructionCount; i++)
            {
                (byte variable, ReadOnlyMemory<byte> encodedValue) = ReadInstruction(reader, cbor, fdo11);
                if (!seen.Add(variable))
                {
                    throw new CborContentException("A rendezvous directive contains a duplicate variable.");
                }

                instructions[i] = (variable, encodedValue);
                if (variable is 0 or 1)
                {
                    if (!encodedValue.IsEmpty)
                    {
                        ReadMarker(new CborReader(encodedValue, CborConformanceMode.Strict));
                    }

                    deviceOnly |= variable == 0;
                    ownerOnly |= variable == 1;
                }
            }

            reader.ReadEndArray();
            if (deviceOnly && ownerOnly)
            {
                throw new CborContentException("A rendezvous directive cannot be both Device-only and Owner-only.");
            }

            if ((protocol == FdoRendezvousProtocol.OwnerRegistration && deviceOnly) ||
                (protocol == FdoRendezvousProtocol.DeviceLookup && ownerOnly))
            {
                if (!fdo11 && !hasLocal && deviceOnly)
                {
                    foreach ((byte variable, ReadOnlyMemory<byte> encodedValue) in instructions)
                    {
                        if (variable == 5)
                        {
                            // The Device discovery requirement still applies to the whole document.
                            var value = new CborReader(encodedValue, CborConformanceMode.Strict);
                            hasLocal = value.PeekState() == CborReaderState.TextString &&
                                string.Equals(value.ReadTextString(), "rvserver.local", StringComparison.Ordinal);
                            break;
                        }
                    }
                }

                continue;
            }

            byte[]? ip = null;
            string? dns = null;
            ushort? devicePort = null;
            ushort? ownerPort = null;
            byte? deviceProtocol = null;
            bool allowUserInput = false;
            string? wifiSsid = null;
            string? wifiPassword = null;
            byte? medium = null;
            uint? delaySeconds = null;
            FdoHashValue? leafPin = null;
            FdoHashValue? authorityPin = null;
            foreach ((byte variable, ReadOnlyMemory<byte> encodedValue) in instructions)
            {
                var value = new CborReader(encodedValue, CborConformanceMode.Strict);
                switch (variable)
                {
                    case 0:
                    case 1:
                        break;
                    case 2:
                        ip = ReadIpAddress(value);
                        break;
                    case 3 when protocol == FdoRendezvousProtocol.DeviceLookup:
                        devicePort = ReadPort(value);
                        break;
                    case 4 when protocol == FdoRendezvousProtocol.OwnerRegistration:
                        ownerPort = ReadPort(value);
                        break;
                    case 5:
                        dns = ReadDnsName(value);
                        break;
                    case 6 when fdo11 && protocol == FdoRendezvousProtocol.DeviceLookup:
                        leafPin = ReadCertificatePin(encodedValue);
                        break;
                    case 7 when fdo11 && protocol == FdoRendezvousProtocol.DeviceLookup:
                        authorityPin = ReadCertificatePin(encodedValue);
                        break;
                    case 8 when fdo11 && protocol == FdoRendezvousProtocol.DeviceLookup:
                        if (value.PeekState() != CborReaderState.Boolean)
                        {
                            throw new CborContentException("RVUserInput must be a boolean.");
                        }

                        allowUserInput = value.ReadBoolean();
                        break;
                    case 9 when fdo11 && protocol == FdoRendezvousProtocol.DeviceLookup:
                        wifiSsid = ReadNetworkText(value);
                        break;
                    case 10 when fdo11 && protocol == FdoRendezvousProtocol.DeviceLookup:
                        wifiPassword = ReadNetworkText(value);
                        break;
                    case 11 when fdo11 && protocol == FdoRendezvousProtocol.DeviceLookup:
                        ulong selectedMedium = ReadUnsigned(value);
                        if (selectedMedium > byte.MaxValue)
                        {
                            throw new CborContentException("RVMedium must fit in uint8.");
                        }

                        medium = (byte)selectedMedium;
                        break;
                    case 12 when protocol == FdoRendezvousProtocol.DeviceLookup:
                        ulong selected = ReadUnsigned(value);
                        if (selected > (fdo11 ? 6u : 2u))
                        {
                            throw new NotSupportedException("The Device rendezvous protocol is unsupported.");
                        }

                        deviceProtocol = (byte)selected;
                        break;
                    case 3:
                    case 4:
                    case 12:
                        break;
                    case >= 6 and <= 11 or 14 or 15 when protocol == FdoRendezvousProtocol.OwnerRegistration:
                        break;
                    case 13 when allowDelay:
                        ulong delay = ReadUnsigned(value);
                        if (delay > uint.MaxValue)
                        {
                            throw new CborContentException("RVDelaysec must fit in uint32.");
                        }

                        delaySeconds = (uint)delay;
                        break;
                    default:
                        throw new NotSupportedException("The rendezvous variable is not supported by the paired profile.");
                }
            }

            if (dns is null && ip is null)
            {
                throw new CborContentException("A rendezvous directive requires a DNS name or IP address.");
            }

            if (!ownerOnly && string.Equals(dns, "rvserver.local", StringComparison.Ordinal))
            {
                hasLocal = true;
            }

            (string scheme, ushort port) = protocol == FdoRendezvousProtocol.OwnerRegistration
                ? (Uri.UriSchemeHttps, ownerPort ?? 443)
                : SelectDeviceEndpoint(deviceProtocol, devicePort, fdo11);
            Fdo11RendezvousTlsPins? tlsPins = null;
            if (leafPin is not null || authorityPin is not null)
            {
                if (scheme != Uri.UriSchemeHttps && scheme != "tls")
                {
                    throw new CborContentException("A Device certificate hash requires a TLS rendezvous route.");
                }

                tlsPins = new Fdo11RendezvousTlsPins(leafPin, authorityPin);
            }

            var candidates = new List<FdoRendezvousServerCandidate>(2);
            Fdo11RendezvousNetworkSelection? network = allowUserInput || wifiSsid is not null ||
                wifiPassword is not null || medium is not null
                ? new Fdo11RendezvousNetworkSelection(allowUserInput, wifiSsid, wifiPassword, medium) : null;
            if (dns is not null)
            {
                candidates.Add(new FdoRendezvousServerCandidate(
                    directiveIndex, new UriBuilder(scheme, dns, port).Uri, tlsPins, networkSelection: network));
            }

            if (ip is not null)
            {
                candidates.Add(new FdoRendezvousServerCandidate(
                    directiveIndex, new UriBuilder(scheme, new IPAddress(ip).ToString(), port).Uri, tlsPins,
                    networkSelection: network));
            }

            directives.Add(new FdoRendezvousDirective(directiveIndex, candidates.AsReadOnly(), delaySeconds));
        }

        reader.ReadEndArray();
        if (!fdo11 && !hasLocal)
        {
            throw new CborContentException("RendezvousInfo requires a Device-applicable rvserver.local DNS directive.");
        }

        return directives.AsReadOnly();
    }

    private static FdoHashValue ReadCertificatePin(ReadOnlyMemory<byte> encoded)
    {
        FdoHashValue hash = FdoHashValue.Decode(encoded);
        if (hash.Algorithm != FdoHashAlgorithm.Sha256)
        {
            throw new CborContentException("An FDO 1.1 rendezvous certificate hash must use SHA-256.");
        }

        return hash;
    }

    private static (byte Variable, ReadOnlyMemory<byte> Value) ReadInstruction(
        CborReader reader, FdoCborCodec cbor, bool fdo11)
    {
        int fields = ReadArray(reader, 2);
        ulong variable = ReadUnsigned(reader);
        if (variable > byte.MaxValue)
        {
            throw new CborContentException("A rendezvous variable must fit in uint8.");
        }

        if (fields == 1 && fdo11 && variable is 0 or 1 or 14)
        {
            reader.ReadEndArray();
            return ((byte)variable, default);
        }

        if (fields != 2 || reader.PeekState() != CborReaderState.ByteString)
        {
            throw new CborContentException("A rendezvous instruction requires a variable and a byte-string value.");
        }

        ReadOnlyMemory<byte> encoded = cbor.ValidateEmbeddedValueAndCopy(reader.ReadDefiniteLengthByteString());
        reader.ReadEndArray();
        return ((byte)variable, encoded);
    }

    /// <summary>Reads RendezvousInfo from an encoded Ownership Voucher header tag.</summary>
    /// <remarks>
    /// Parsing a voucher header does not authenticate it or establish trust in
    /// the returned endpoints. The host must verify and authorize the voucher
    /// independently before relying on its contents.
    /// </remarks>
    /// <param name="encodedVoucherHeaderTag">The CBOR byte string containing the voucher header.</param>
    /// <param name="protocol">The Owner registration or Device lookup role.</param>
    /// <returns>Read-only endpoints in directive order.</returns>
    public static IReadOnlyList<FdoRendezvousServerCandidate> ParseVoucherHeader(
        ReadOnlyMemory<byte> encodedVoucherHeaderTag,
        FdoRendezvousProtocol protocol)
    {
        var cbor = new FdoCborCodec();
        FdoOwnershipVoucherHeader header = FdoOwnershipVoucherHeader.Decode(encodedVoucherHeaderTag, cbor);
        return Parse(header.RendezvousInfo, protocol);
    }

    private static (string Scheme, ushort Port) SelectDeviceEndpoint(byte? protocol, ushort? port, bool fdo11)
    {
        if (fdo11 && protocol is 3 or 4)
        {
            return (protocol == 3 ? "tcp" : "tls",
                port ?? throw new CborContentException("A bare stream rendezvous directive requires a Device port."));
        }

        if (fdo11 && protocol is 5 or 6)
        {
            return (protocol == 5 ? "coap+tcp" : "coap", port ?? 5683);
        }

        bool https = protocol switch
        {
            0 or 2 => true,
            1 => false,
            null when fdo11 => true,
            null when port is null or 443 => true,
            null when port == 80 => false,
            null => throw new NotSupportedException(
                "A nonstandard Device port requires an explicit HTTP or HTTPS protocol."),
            _ => throw new NotSupportedException("The Device rendezvous protocol is not HTTP or HTTPS."),
        };
        return (https ? Uri.UriSchemeHttps : Uri.UriSchemeHttp, port ?? (https ? (ushort)443 : (ushort)80));
    }

    private static int ReadArray(CborReader reader, int maxCount)
    {
        if (reader.PeekState() != CborReaderState.StartArray)
        {
            throw new CborContentException("RendezvousInfo requires arrays of directives and instructions.");
        }

        int? count = reader.ReadStartArray();
        if (count is null or 0 || count > maxCount)
        {
            throw new CborContentException("A rendezvous array is empty, indefinite, or exceeds its limit.");
        }

        return count.Value;
    }

    private static ulong ReadUnsigned(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.UnsignedInteger)
        {
            throw new CborContentException("A rendezvous variable or value must be an unsigned integer.");
        }

        return reader.ReadUInt64();
    }

    private static void ReadMarker(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.Null)
        {
            throw new CborContentException("A paired rendezvous marker requires a wrapped CBOR null.");
        }

        reader.ReadNull();
    }

    private static byte[] ReadIpAddress(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.ByteString)
        {
            throw new CborContentException("A rendezvous IP address must be a byte string.");
        }

        byte[] address = reader.ReadDefiniteLengthByteString().ToArray();
        if (address.Length is not (4 or 16))
        {
            throw new CborContentException("A rendezvous IP address must contain 4 or 16 bytes.");
        }

        return address;
    }

    private static ushort ReadPort(CborReader reader)
    {
        ulong port = ReadUnsigned(reader);
        if (port is 0 or > ushort.MaxValue)
        {
            throw new CborContentException("A rendezvous port must be a nonzero uint16.");
        }

        return (ushort)port;
    }

    private static string ReadNetworkText(CborReader reader) =>
        reader.PeekState() == CborReaderState.TextString
            ? reader.ReadTextString()
            : throw new CborContentException("The Wi-Fi rendezvous instruction must be a text string.");

    private static string ReadDnsName(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.TextString)
        {
            throw new CborContentException("A rendezvous DNS name must be a text string.");
        }

        string name = reader.ReadTextString();
        if (Uri.CheckHostName(name) != UriHostNameType.Dns)
        {
            throw new CborContentException("A rendezvous DNS name is invalid.");
        }

        return name;
    }
}
