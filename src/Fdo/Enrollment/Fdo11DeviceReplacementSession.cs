// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Cryptography;
using Fdo.Initialization;
using Fdo.Ownership;
using Fdo.Rendezvous;
using Fdo.Serialization;
using Fdo.ServiceInfo;

namespace Fdo.Enrollment;

/// <summary>Runs protected, certificate-backed FDO 1.1 replacement.</summary>
/// <remarks>
/// The host explicitly selects replacement and supplies durable credential callbacks.
/// The Device activates the staged credential at Done, before receiving Done2. If the
/// exchange fails after activation starts, reconcile Device and Owner state before
/// any new run. This session does not retry and does not accept credential reuse.
/// </remarks>
[UnsupportedOSPlatform("browser")]
public sealed class Fdo11DeviceReplacementSession
{
    private readonly Fdo11DeviceReuseSession _session;

    /// <summary>Creates a single-use Device replacement session.</summary>
    /// <param name="credential">The installed version-101 Device credential.</param>
    /// <param name="redirect">The version-101 TO1 result from the same Device.</param>
    /// <param name="attestationKey">The Device's installed ECDSA key.</param>
    /// <param name="metadata">The host-provided devmod metadata.</param>
    /// <param name="replacementHandler">The host's authorization and durable storage callbacks.</param>
    public Fdo11DeviceReplacementSession(
        FdoDeviceInitializeCredential credential, FdoDeviceRendezvousResult redirect,
        ECDsa attestationKey, FdoDeviceMetadata metadata, IFdoDeviceReplacementHandler replacementHandler)
        : this(credential, redirect, attestationKey, metadata, replacementHandler, Fdo11CipherSuite.A128Gcm)
    {
    }

    /// <summary>Creates a single-use Device replacement session with the selected cipher.</summary>
    /// <param name="credential">The installed version-101 Device credential.</param>
    /// <param name="redirect">The version-101 TO1 result from the same Device.</param>
    /// <param name="attestationKey">The Device's installed ECDSA key.</param>
    /// <param name="metadata">The host-provided devmod metadata.</param>
    /// <param name="replacementHandler">The host's authorization and durable storage callbacks.</param>
    /// <param name="cipherSuite">The single cipher offered in HelloDevice.</param>
    /// <param name="useFiniteFieldDh">Selects DHKEX rather than RSA-OAEP for an RSA voucher Owner (Linux only).</param>
    public Fdo11DeviceReplacementSession(
        FdoDeviceInitializeCredential credential, FdoDeviceRendezvousResult redirect,
        ECDsa attestationKey, FdoDeviceMetadata metadata, IFdoDeviceReplacementHandler replacementHandler,
        Fdo11CipherSuite cipherSuite, bool useFiniteFieldDh = false)
    {
        ArgumentNullException.ThrowIfNull(replacementHandler);
        _session = new Fdo11DeviceReuseSession(
            credential, redirect, attestationKey, metadata, cipherSuite, replacementHandler, useFiniteFieldDh);
    }

    private Fdo11DeviceReplacementSession(Fdo11DeviceReuseSession session) => _session = session;

    /// <summary>Creates a replacement session for a host-authorized FDO 1.1 rendezvous bypass.</summary>
    /// <remarks>
    /// The host selects the installed directive and authorizes and opens the Owner
    /// connection according to its network and TLS policies. TO2 still verifies
    /// the Owner and voucher, including proof of the initial Owner for zero entries.
    /// </remarks>
    /// <param name="credential">The installed version-101 Device credential.</param>
    /// <param name="directiveIndex">The installed Device-applicable RVBypass directive's zero-based index.</param>
    /// <param name="attestationKey">The Device's installed ECDSA key.</param>
    /// <param name="metadata">The host-provided devmod metadata.</param>
    /// <param name="replacementHandler">The host's authorization and durable storage callbacks.</param>
    /// <param name="cipherSuite">The single cipher offered in HelloDevice.</param>
    /// <param name="useFiniteFieldDh">Selects DHKEX rather than RSA-OAEP for an RSA voucher Owner (Linux only).</param>
    public static Fdo11DeviceReplacementSession CreateWithRendezvousBypass(
        FdoDeviceInitializeCredential credential, int directiveIndex, ECDsa attestationKey, FdoDeviceMetadata metadata,
        IFdoDeviceReplacementHandler replacementHandler, Fdo11CipherSuite cipherSuite = Fdo11CipherSuite.A128Gcm,
        bool useFiniteFieldDh = false)
    {
        ArgumentNullException.ThrowIfNull(replacementHandler);
        return new Fdo11DeviceReplacementSession(new Fdo11DeviceReuseSession(
            credential, null, attestationKey, metadata, cipherSuite, replacementHandler, useFiniteFieldDh,
            directiveIndex));
    }

    /// <summary>The local identifier for this Device run.</summary>
    public Guid RunId => _session.RunId;

    /// <summary>The replacement whose staging callback returned successfully.</summary>
    public FdoDeviceReplacementCredential? StagedReplacement => _session.StagedReplacement;

    /// <summary>Whether the host's activation callback started.</summary>
    public bool ActivationStarted => _session.ActivationStarted;

    /// <summary>The replacement whose activation callback returned successfully.</summary>
    public FdoDeviceReplacementCredential? ActivatedReplacement => _session.ActivatedReplacement;

    /// <summary>Whether the matching protected Done2 was authenticated.</summary>
    public bool Done2Authenticated => _session.Done2Authenticated;

    internal Fdo11RendezvousTlsPins? BypassTlsPins => _session.BypassTlsPins;

    /// <inheritdoc cref="Fdo11DeviceReuseSession.SetOwnerCertificateTrust"/>
    public void SetOwnerCertificateTrust(Fdo11OwnerCertificateTrust trust) => _session.SetOwnerCertificateTrust(trust);

    /// <inheritdoc cref="Fdo11DeviceReuseSession.AdvertiseServiceInfoMetadata"/>
    public void AdvertiseServiceInfoMetadata(string moduleName, IReadOnlyList<KeyValuePair<string, string>> fields) =>
        _session.AdvertiseServiceInfoMetadata(moduleName, fields);

    /// <inheritdoc cref="Fdo11DeviceReuseSession.ConfigureServiceInfoModules"/>
    public void ConfigureServiceInfoModules(IReadOnlyList<IFdo11DeviceServiceInfoModule> modules) =>
        _session.ConfigureServiceInfoModules(modules);

    /// <summary>
    /// Gets the activated credential for a later transfer after matching Done2.
    /// The host must separately authorize re-enabling onboarding for resale.
    /// </summary>
    /// <param name="credential">The replacement credential if activation and acknowledgment both succeeded.</param>
    public bool TryGetCompletedCredential([NotNullWhen(true)] out FdoDeviceInitializeCredential? credential)
    {
        credential = null;
        if (!Done2Authenticated || ActivatedReplacement is not { } replacement)
        {
            return false;
        }

        FdoDeviceReplacementProposal proposal = replacement.Proposal;
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(proposal.EncodedVoucherHeaderTag, new FdoCborCodec());
        credential = new FdoDeviceInitializeCredential(
            RunId, 101, header.DeviceInfo, header.DeviceGuid, header.RendezvousInfo, header.EncodedTag,
            FdoHashValue.Decode(proposal.EncodedOwnerPublicKeyHash), proposal.VoucherHmacAlgorithm,
            replacement.VoucherHmacSecret);
        return true;
    }

    /// <summary>Runs once, returning only after authenticating the Owner's Done2.</summary>
    /// <param name="transport">A transport bound to the same Owner for the whole run.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    public ValueTask RunAsync(IFdoDeviceTransport transport, CancellationToken cancellationToken = default) =>
        _session.RunAsync(transport, cancellationToken);

    /// <inheritdoc cref="Fdo11DeviceReuseSession.RunWithAuthenticatedBypassPeerAsync"/>
    public ValueTask RunWithAuthenticatedBypassPeerAsync(
        IFdoDeviceTransport transport, X509Certificate2 serverCertificate,
        IReadOnlyList<X509Certificate2> peerAuthorities, CancellationToken cancellationToken = default) =>
        _session.RunWithAuthenticatedBypassPeerAsync(transport, serverCertificate, peerAuthorities, cancellationToken);

    internal ValueTask RunAsync(
        IFdoDeviceTransport transport, Fdo11RendezvousTlsPins? enforcedPins, CancellationToken cancellationToken,
        ushort transportLimit = ushort.MaxValue) =>
        _session.RunAsync(transport, enforcedPins, cancellationToken, transportLimit);
}
