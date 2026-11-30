// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Serialization;
using Fdo.ServiceInfo;

namespace Fdo.Enrollment;

/// <summary>Serves protected, certificate-backed FDO 1.1 replacement.</summary>
/// <remarks>
/// The host authorizes replacement and retains both signing keys. It binds the transport
/// to this session and reconciles failed commits and uncertain delivery before another run.
/// </remarks>
[UnsupportedOSPlatform("browser")]
public sealed class Fdo11OwnerReplacementSession : IDisposable
{
    private readonly Fdo11OwnerReuseSession _session;
    private readonly IFdoOwnerReplacementHandler _handler;
    private int _busy;

    /// <summary>Creates a single-use certificate-backed Owner replacement session.</summary>
    /// <param name="voucher">The extended version-101 voucher.</param>
    /// <param name="signingKey">The private key of the current voucher Owner.</param>
    /// <param name="trustedManufacturerKey">The pinned encoded manufacturer key.</param>
    /// <param name="deviceTrustAnchor">The DER Device certificate trust anchor.</param>
    /// <param name="revocationMode">The host's certificate-chain revocation policy.</param>
    /// <param name="owner2SigningKey">The private key of the replacement Owner.</param>
    /// <param name="replacementRendezvousInfo">The approved replacement rendezvous instructions.</param>
    /// <param name="handler">The host's durable voucher commit callback.</param>
    public Fdo11OwnerReplacementSession(
        ReadOnlyMemory<byte> voucher, ECDsa signingKey, ReadOnlyMemory<byte> trustedManufacturerKey,
        ReadOnlyMemory<byte> deviceTrustAnchor, X509RevocationMode revocationMode,
        ECDsa owner2SigningKey, ReadOnlyMemory<byte> replacementRendezvousInfo, IFdoOwnerReplacementHandler handler)
        : this(voucher, signingKey, trustedManufacturerKey, deviceTrustAnchor, revocationMode,
            owner2SigningKey, replacementRendezvousInfo, handler, false)
    {
    }

    /// <summary>Creates a single-use certificate-backed Owner replacement session.</summary>
    /// <param name="voucher">The extended version-101 voucher.</param>
    /// <param name="signingKey">The ECDSA or RSA private key of the current voucher Owner.</param>
    /// <param name="trustedManufacturerKey">The pinned encoded manufacturer key.</param>
    /// <param name="deviceTrustAnchor">The DER Device certificate trust anchor.</param>
    /// <param name="revocationMode">The host's certificate-chain revocation policy.</param>
    /// <param name="owner2SigningKey">The ECDSA or RSA private key of the replacement Owner.</param>
    /// <param name="replacementRendezvousInfo">The approved replacement rendezvous instructions.</param>
    /// <param name="handler">The host's durable voucher commit callback.</param>
    /// <param name="restrictedReplacementRsa">Whether the replacement key uses RSA2048RESTR.</param>
    /// <exception cref="ArgumentException">The restricted replacement encoding requires an RSA key.</exception>
    public Fdo11OwnerReplacementSession(
        ReadOnlyMemory<byte> voucher, AsymmetricAlgorithm signingKey, ReadOnlyMemory<byte> trustedManufacturerKey,
        ReadOnlyMemory<byte> deviceTrustAnchor, X509RevocationMode revocationMode,
        AsymmetricAlgorithm owner2SigningKey, ReadOnlyMemory<byte> replacementRendezvousInfo,
        IFdoOwnerReplacementHandler handler, bool restrictedReplacementRsa = false)
        : this(voucher, signingKey, trustedManufacturerKey, deviceTrustAnchor, revocationMode, owner2SigningKey,
            replacementRendezvousInfo, handler, restrictedReplacementRsa, null)
    {
    }

    /// <summary>Creates a direct TO2 replacement session for the initial Owner of a zero-entry voucher.</summary>
    /// <param name="voucher">The version-101 voucher with no transfer entries.</param>
    /// <param name="signingKey">The private key matching the voucher manufacturer key.</param>
    /// <param name="trustedManufacturerKey">The pinned encoded manufacturer key.</param>
    /// <param name="deviceTrustAnchor">The DER Device certificate trust anchor.</param>
    /// <param name="revocationMode">The host's certificate-chain revocation policy.</param>
    /// <param name="owner2SigningKey">The private key of the replacement Owner.</param>
    /// <param name="replacementRendezvousInfo">The approved replacement rendezvous instructions.</param>
    /// <param name="handler">The host's durable voucher commit callback.</param>
    /// <param name="bypassDirectiveIndex">The zero-based index of the voucher's Device bypass directive.</param>
    /// <param name="restrictedReplacementRsa">Whether the replacement key uses RSA2048RESTR.</param>
    public static Fdo11OwnerReplacementSession CreateForInitialOwner(
        ReadOnlyMemory<byte> voucher, AsymmetricAlgorithm signingKey, ReadOnlyMemory<byte> trustedManufacturerKey,
        ReadOnlyMemory<byte> deviceTrustAnchor, X509RevocationMode revocationMode,
        AsymmetricAlgorithm owner2SigningKey, ReadOnlyMemory<byte> replacementRendezvousInfo,
        IFdoOwnerReplacementHandler handler, int bypassDirectiveIndex, bool restrictedReplacementRsa = false) =>
        new(voucher, signingKey, trustedManufacturerKey, deviceTrustAnchor, revocationMode, owner2SigningKey,
            replacementRendezvousInfo, handler, restrictedReplacementRsa, bypassDirectiveIndex);

    private Fdo11OwnerReplacementSession(
        ReadOnlyMemory<byte> voucher, AsymmetricAlgorithm signingKey, ReadOnlyMemory<byte> trustedManufacturerKey,
        ReadOnlyMemory<byte> deviceTrustAnchor, X509RevocationMode revocationMode,
        AsymmetricAlgorithm owner2SigningKey, ReadOnlyMemory<byte> replacementRendezvousInfo,
        IFdoOwnerReplacementHandler handler, bool restrictedReplacementRsa, int? bypassDirectiveIndex)
    {
        ArgumentNullException.ThrowIfNull(owner2SigningKey);
        ArgumentNullException.ThrowIfNull(handler);
        if (restrictedReplacementRsa && owner2SigningKey is not RSA)
        {
            throw new ArgumentException("RSA2048RESTR requires an RSA replacement key.", nameof(owner2SigningKey));
        }

        _handler = handler;
        _session = new Fdo11OwnerReuseSession(voucher, signingKey, trustedManufacturerKey,
            deviceTrustAnchor, revocationMode, owner2SigningKey, replacementRendezvousInfo,
            restrictedReplacementRsa ? FdoPublicKeyCodec.Rsa2048Restricted : null, bypassDirectiveIndex);
    }

    /// <summary>The local identifier for this Owner run.</summary>
    public Guid RunId => _session.RunId;

    /// <summary>Whether the Owner entered its durable commit callback.</summary>
    public bool CommitStarted { get; private set; }

    /// <summary>The exact voucher whose commit callback returned successfully.</summary>
    public FdoOwnerReplacementCommit? CommittedReplacement { get; private set; }

    /// <inheritdoc cref="Fdo11OwnerReuseSession.RequestServiceInfoMetadata"/>
    public void RequestServiceInfoMetadata(string moduleName) => _session.RequestServiceInfoMetadata(moduleName);

    /// <inheritdoc cref="Fdo11OwnerReuseSession.RequireServiceInfoMetadata"/>
    public void RequireServiceInfoMetadata(string moduleName) => _session.RequireServiceInfoMetadata(moduleName);

    /// <inheritdoc cref="Fdo11OwnerReuseSession.ConfigureServiceInfoModules"/>
    public void ConfigureServiceInfoModules(IReadOnlyList<IFdo11OwnerServiceInfoModule> modules) =>
        _session.ConfigureServiceInfoModules(modules);

    /// <summary>
    /// Gets the Device-supplied text after authenticating Done and successfully committing replacement.
    /// Null means no metadata was received or the run did not complete.
    /// The fields are application data, not attested facts or instructions.
    /// </summary>
    public IReadOnlyList<KeyValuePair<string, string>>? ReceivedServiceInfoMetadata { get; private set; }

    /// <summary>Processes the next turn. Done2 is released only after the replacement voucher commit.</summary>
    /// <param name="protocolVersion">The numeric version, which must be 101.</param>
    /// <param name="messageType">The request message type.</param>
    /// <param name="body">The exact request body, excluding the transport envelope.</param>
    /// <param name="cancellationToken">A token that cancels the exchange or commit.</param>
    /// <exception cref="InvalidOperationException">The replacement voucher was not prepared.</exception>
    public ValueTask<FdoOwnerResponse> ProcessAsync(
        ushort protocolVersion, FdoTo2MessageType messageType, ReadOnlyMemory<byte> body,
        CancellationToken cancellationToken = default) =>
        ProcessAsync(protocolVersion, messageType, body, ushort.MaxValue, ushort.MaxValue, cancellationToken);

    internal async ValueTask<FdoOwnerResponse> ProcessAsync(
        ushort protocolVersion, FdoTo2MessageType messageType, ReadOnlyMemory<byte> body,
        ushort receiveLimit, ushort sendLimit, CancellationToken cancellationToken, bool retainFinalError = false)
    {
        Enter();
        bool completed = false;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            FdoOwnerResponse response = _session.Process(
                protocolVersion, messageType, body, receiveLimit, sendLimit, retainFinalError);
            if (response.MessageType == FdoTo2MessageType.Done2)
            {
                FdoOwnerReplacementCommit replacement = _session.PendingReplacement
                    ?? throw new InvalidOperationException("The replacement voucher was not prepared.");
                cancellationToken.ThrowIfCancellationRequested();
                CommitStarted = true;
                await _handler.CommitAsync(replacement, cancellationToken).ConfigureAwait(false);
                CommittedReplacement = replacement;
            }

            cancellationToken.ThrowIfCancellationRequested();
            if (response.MessageType == FdoTo2MessageType.Done2)
            {
                ReceivedServiceInfoMetadata = _session.ReceivedServiceInfoMetadata;
            }

            completed = true;
            return response;
        }
        finally
        {
            if (!completed)
            {
                _session.Dispose();
            }

            Volatile.Write(ref _busy, 0);
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        Enter();
        try
        {
            _session.Dispose();
        }
        finally
        {
            Volatile.Write(ref _busy, 0);
        }
    }

    private void Enter()
    {
        if (Interlocked.CompareExchange(ref _busy, 1, 0) != 0)
        {
            throw new InvalidOperationException("The FDO 1.1 Owner is already processing a turn.");
        }
    }
}
