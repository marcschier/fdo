// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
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
using Fdo.Transport;

namespace Fdo.Enrollment;

/// <summary>Runs protected FDO 1.1 TO2 with credential reuse and ECDSA Device attestation.</summary>
/// <remarks>
/// Use only when the host explicitly authorizes reuse. By default this session advertises only devmod.
/// It does not accept replacement credentials or retry an uncertain exchange.
/// The host owns the attestation key and applies network policy before connecting to the Owner.
/// </remarks>
[UnsupportedOSPlatform("browser")]
public sealed class Fdo11DeviceReuseSession
{
    private const ushort Version = 101;
    private const int DefaultServiceInfoSize = 1300;
    private readonly object _sync = new();
    private readonly FdoDeviceInitializeCredential _credential;
    private readonly FdoDeviceRendezvousResult? _redirect;
    private readonly ECDsa _attestationKey;
    private readonly FdoDeviceMetadata _metadata;
    private readonly FdoKeyExchangeSuite _exchangeSuite;
    private readonly FdoCoseAeadAlgorithm _cipher;
    private readonly FdoCoseSignatureAlgorithm _signatureAlgorithm;
    private readonly IFdoDeviceReplacementHandler? _replacementHandler;
    private Fdo11ServiceInfoExchange.MetadataModule? _metadataModule;
    private KeyValuePair<string, IFdo11DeviceServiceInfoModule>[]? _serviceInfoModules;
    private Fdo11OwnerCertificateTrust? _ownerCertificateTrust;
    private ushort _localMessageLimit;
    private bool _started;

    /// <summary>Creates a single-use 1.1 session. The Owner must also select credential reuse.</summary>
    /// <param name="credential">The installed version-101 Device credential.</param>
    /// <param name="redirect">The version-101 TO1 result from the same Device.</param>
    /// <param name="attestationKey">The Device's installed ECDSA key.</param>
    /// <param name="metadata">The host-provided devmod metadata.</param>
    /// <exception cref="ArgumentException">The credential or redirect does not use FDO 1.1.</exception>
    public Fdo11DeviceReuseSession(
        FdoDeviceInitializeCredential credential, FdoDeviceRendezvousResult redirect,
        ECDsa attestationKey, FdoDeviceMetadata metadata)
        : this(credential, redirect, attestationKey, metadata, Fdo11CipherSuite.A128Gcm, null, false)
    {
    }

    /// <summary>Creates a single-use 1.1 reuse session with the selected cipher.</summary>
    /// <param name="credential">The installed version-101 Device credential.</param>
    /// <param name="redirect">The version-101 TO1 result from the same Device.</param>
    /// <param name="attestationKey">The Device's installed ECDSA key.</param>
    /// <param name="metadata">The host-provided devmod metadata.</param>
    /// <param name="cipherSuite">The single cipher offered in HelloDevice.</param>
    /// <param name="useFiniteFieldDh">Selects DHKEX rather than RSA-OAEP for an RSA voucher Owner.</param>
    public Fdo11DeviceReuseSession(
        FdoDeviceInitializeCredential credential, FdoDeviceRendezvousResult redirect,
        ECDsa attestationKey, FdoDeviceMetadata metadata, Fdo11CipherSuite cipherSuite, bool useFiniteFieldDh = false)
        : this(credential, redirect, attestationKey, metadata, cipherSuite, null, useFiniteFieldDh)
    {
    }

    /// <summary>Creates a reuse session for a host-authorized FDO 1.1 rendezvous bypass.</summary>
    /// <remarks>
    /// The host selects the installed directive and authorizes and opens the Owner
    /// connection according to its network and TLS policies. TO2 still verifies
    /// the Owner and voucher, including proof of the initial Owner for zero entries.
    /// When the directive pins the peer leaf, use the HTTPS runner or pass the
    /// authenticated client <see cref="System.Net.Security.SslStream"/> to the stream runner.
    /// Use <see cref="RunWithAuthenticatedBypassPeerAsync"/> when the transport supplies peer-chain evidence.
    /// </remarks>
    /// <param name="credential">The installed version-101 Device credential.</param>
    /// <param name="directiveIndex">The installed Device-applicable RVBypass directive's zero-based index.</param>
    /// <param name="attestationKey">The Device's installed ECDSA key.</param>
    /// <param name="metadata">The host-provided devmod metadata.</param>
    /// <param name="cipherSuite">The single cipher offered in HelloDevice.</param>
    /// <param name="useFiniteFieldDh">Selects DHKEX rather than RSA-OAEP for an RSA voucher Owner.</param>
    public static Fdo11DeviceReuseSession CreateWithRendezvousBypass(
        FdoDeviceInitializeCredential credential, int directiveIndex, ECDsa attestationKey, FdoDeviceMetadata metadata,
        Fdo11CipherSuite cipherSuite = Fdo11CipherSuite.A128Gcm, bool useFiniteFieldDh = false) =>
        new(credential, null, attestationKey, metadata, cipherSuite, null, useFiniteFieldDh, directiveIndex);

    internal Fdo11DeviceReuseSession(
        FdoDeviceInitializeCredential credential, FdoDeviceRendezvousResult? redirect,
        ECDsa attestationKey, FdoDeviceMetadata metadata, Fdo11CipherSuite cipherSuite,
        IFdoDeviceReplacementHandler? replacementHandler, bool useFiniteFieldDh, int? bypassDirectiveIndex = null)
    {
        FdoGuard.ThrowIfNull(credential);
        FdoGuard.ThrowIfNull(attestationKey);
        FdoGuard.ThrowIfNull(metadata);
        Fdo11DeviceModuleInventory.RequireOneSerialNumber(metadata);
        if (bypassDirectiveIndex is null)
        {
            FdoGuard.ThrowIfNull(redirect);
        }

        if (credential.ProtocolVersion != Version || (redirect is not null && redirect.ProtocolVersion != Version))
        {
            throw new ArgumentException("This session requires a version-101 credential and redirect.");
        }

        _cipher = (FdoCoseAeadAlgorithm)cipherSuite;
        if (!Fdo11To2Protection.IsCipher(_cipher))
        {
            throw new ArgumentOutOfRangeException(nameof(cipherSuite), "The cipher is not supported by FDO 1.1 TO2.");
        }

        if (!FdoTo2CipherSuites.IsSupported(_cipher))
        {
            throw new PlatformNotSupportedException("The selected FDO 1.1 cipher is unavailable on this platform.");
        }

        redirect?.RequireGuid(credential.DeviceGuid.Span);
        var keys = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        using FdoPublicKeyCodec.DecodedKey key = keys.Decode(keys.Encode(attestationKey));
        Fdo11VoucherHeader header = Fdo11VoucherHeader.Decode(credential.EncodedVoucherHeaderTag, new FdoCborCodec());
        if (bypassDirectiveIndex is int index)
        {
            _ = FdoRendezvousInfo.ReadFdo11BypassDirective(
                header.RendezvousInfo, index, out Fdo11RendezvousTlsPins? pins);
            BypassTlsPins = pins;
        }

        using FdoPublicKeyCodec.DecodedKey manufacturer = keys.Decode(header.ManufacturerKey);
        _signatureAlgorithm = key.Algorithm;
        // All Owner keys in a 1.1 voucher have the manufacturer's key type.
        _exchangeSuite = FdoKeyExchangeSuites.GetFdo11DefaultForOwner(manufacturer.Algorithm);
        if (useFiniteFieldDh && !FdoKeyExchangeSuites.IsDh(_exchangeSuite))
        {
            _exchangeSuite = FdoKeyExchangeSuites.GetFdo11DhForAsym(_exchangeSuite);
        }

        _credential = credential;
        _redirect = redirect;
        _attestationKey = attestationKey;
        _metadata = metadata.BinarySerialNumber is { } serial
            ? metadata with { BinarySerialNumber = new ReadOnlyMemory<byte>(serial.ToArray()) }
            : metadata;
        _replacementHandler = replacementHandler;
    }

    internal Guid RunId { get; } = Guid.NewGuid();
    internal Fdo11RendezvousTlsPins? BypassTlsPins { get; }
    internal FdoDeviceReplacementCredential? StagedReplacement { get; private set; }
    internal bool ActivationStarted { get; private set; }
    internal FdoDeviceReplacementCredential? ActivatedReplacement { get; private set; }
    internal bool Done2Authenticated { get; private set; }

    /// <summary>Sets independent trust for the current Owner's voucher X5CHAIN.</summary>
    /// <remarks>Call once before running. The policy does not replace voucher or TLS checks.</remarks>
    /// <param name="trust">The host's trust policy for the current Owner certificate path.</param>
    /// <exception cref="InvalidOperationException">The session already started or a policy is already set.</exception>
    public void SetOwnerCertificateTrust(Fdo11OwnerCertificateTrust trust)
    {
        FdoGuard.ThrowIfNull(trust);
        lock (_sync)
        {
            if (_started || _ownerCertificateTrust is not null)
            {
                throw new InvalidOperationException("Set Owner certificate trust once before starting the session.");
            }

            _ownerCertificateTrust = trust;
        }
    }

    /// <summary>Opts in to advertising one read-only text metadata module for this run.</summary>
    /// <remarks>
    /// Call once before running. The module name and fields are host conventions, not standardized FDO keys.
    /// The fields are copied and may be sent to the authenticated Owner. Do not include secrets.
    /// </remarks>
    /// <param name="moduleName">The module name agreed with the Owner. It cannot be devmod or contain a colon.</param>
    /// <param name="fields">The ordered text fields, with distinct names excluding active.</param>
    /// <exception cref="InvalidOperationException">
    /// The session already started or a module is already configured.
    /// </exception>
    public void AdvertiseServiceInfoMetadata(string moduleName, IReadOnlyList<KeyValuePair<string, string>> fields)
    {
        var module = new Fdo11ServiceInfoExchange.MetadataModule(moduleName, fields);
        lock (_sync)
        {
            if (_started || _metadataModule is not null || _serviceInfoModules is not null)
            {
                throw new InvalidOperationException("Set Device ServiceInfo metadata once before starting.");
            }

            _metadataModule = module;
        }
    }

    /// <summary>Advertises the supplied host-owned FDO 1.1 Device modules.</summary>
    /// <remarks>Call once before running, instead of configuring the read-only metadata module.</remarks>
    /// <param name="modules">Handlers in inventory order, with distinct names excluding devmod.</param>
    /// <exception cref="InvalidOperationException">
    /// The session already started or a module is already configured.
    /// </exception>
    public void ConfigureServiceInfoModules(IReadOnlyList<IFdo11DeviceServiceInfoModule> modules)
    {
        KeyValuePair<string, IFdo11DeviceServiceInfoModule>[] snapshot =
            Fdo11ServiceInfoDispatch.Snapshot(modules, static module => module.Name);
        lock (_sync)
        {
            if (_started || _metadataModule is not null || _serviceInfoModules is not null)
            {
                throw new InvalidOperationException("Set Device ServiceInfo modules once before starting.");
            }

            _serviceInfoModules = snapshot;
        }
    }

    /// <summary>Completes the exchange only after verifying the protected Done2 acknowledgment.</summary>
    /// <param name="transport">A transport bound to the same Owner for the whole run.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    /// <exception cref="NotSupportedException">The selected bypass directive requires a TLS-pinning runner.</exception>
    /// <exception cref="InvalidOperationException">The session has already been used.</exception>
    /// <exception cref="CborContentException">Rendezvous returned a voucher with no ownership entries.</exception>
    public ValueTask RunAsync(IFdoDeviceTransport transport, CancellationToken cancellationToken = default) =>
        RunAsync(transport, enforcedPins: null, cancellationToken);

    /// <summary>Runs a pinned bypass on a transport whose TLS peer the host has authenticated.</summary>
    /// <remarks>
    /// First validate normal certificate trust and the server name. Pass only the leaf and the
    /// authorities that the server supplied and the verified chain used. The transport must keep
    /// every request on that authenticated connection; this method checks the pins, not TLS trust.
    /// </remarks>
    /// <param name="transport">The host transport bound to the authenticated TLS connection.</param>
    /// <param name="serverCertificate">The authenticated server leaf.</param>
    /// <param name="peerAuthorities">Server-supplied authorities used in the authenticated path.</param>
    /// <param name="cancellationToken">A token that cancels the exchange.</param>
    /// <exception cref="InvalidOperationException">The selected directive does not pin the TLS peer.</exception>
    /// <exception cref="CryptographicException">The authenticated peer does not satisfy the installed pins.</exception>
    public ValueTask RunWithAuthenticatedBypassPeerAsync(
        IFdoDeviceTransport transport, X509Certificate2 serverCertificate,
        IReadOnlyList<X509Certificate2> peerAuthorities, CancellationToken cancellationToken = default)
    {
        FdoGuard.ThrowIfNull(transport);
        cancellationToken.ThrowIfCancellationRequested();
        Fdo11RendezvousTlsPins pins = BypassTlsPins ??
            throw new InvalidOperationException("The selected FDO 1.1 bypass does not pin the TLS peer.");
        if (!pins.Matches(serverCertificate, peerAuthorities))
        {
            throw new CryptographicException("The authenticated TLS peer does not satisfy the bypass pins.");
        }

        return RunAsync(transport, pins, cancellationToken);
    }

    internal async ValueTask RunAsync(
        IFdoDeviceTransport transport, Fdo11RendezvousTlsPins? enforcedPins, CancellationToken cancellationToken,
        ushort transportLimit = ushort.MaxValue)
    {
        FdoGuard.ThrowIfNull(transport);
        if (BypassTlsPins is not null && !ReferenceEquals(BypassTlsPins, enforcedPins))
        {
            throw new NotSupportedException("The selected FDO 1.1 bypass requires TLS certificate pin validation.");
        }

        lock (_sync)
        {
            if (_started)
            {
                throw new InvalidOperationException("The FDO 1.1 Device session has already started.");
            }

            _started = true;
            _localMessageLimit = transportLimit;
        }

        cancellationToken.ThrowIfCancellationRequested();
#if NETSTANDARD2_1
        if (FdoPlatform.IsWindows() && FdoKeyExchangeSuites.IsDh(_exchangeSuite))
        {
            FdoWindowsSymCrypt.RequireConfigured();
        }
#endif
        ReadOnlyMemory<byte> guid = _credential.DeviceGuid;
        ReadOnlyMemory<byte>? redirect = _redirect?.Claim(guid.Span);
        byte[] nonce = FdoRandom.GetBytes(16);
        var signature = new Fdo11SignatureInfo((int)_signatureAlgorithm, default);
        ReadOnlyMemory<byte> hello = Fdo11To2HelloCodec.Encode(new Fdo11To2HelloCodec.Hello(
            _localMessageLimit, guid, nonce, _exchangeSuite, (int)_cipher, signature));
        ReadOnlyMemory<byte> ownerProof = await ExchangeAsync(transport,
            FdoTo2MessageType.HelloDevice11, hello, FdoTo2MessageType.ProveOVHdr11,
            _localMessageLimit, channel: null, cancellationToken).ConfigureAwait(false);
        Fdo11To2OwnerProofCodec.Candidate candidate;
        try
        {
            candidate = Fdo11To2OwnerProofCodec.DecodeCandidate(ownerProof, hello.Span, nonce);
            if (candidate.EntryCount == 0 && redirect is not null)
            {
                throw new CborContentException("A voucher reached through Rendezvous must contain an ownership entry.");
            }

            RequireAttestationResponse(candidate);
        }
        catch (Exception exception) when (
            exception is CborContentException or CryptographicException or NotSupportedException)
        {
            await ReportClearErrorAsync(
                transport, FdoTo2MessageType.ProveOVHdr11, exception, _localMessageLimit, cancellationToken)
                .ConfigureAwait(false);
            throw;
        }

        int ownerLimit = candidate.MaxOwnerMessageSize == 0
            ? _localMessageLimit : Math.Min(candidate.MaxOwnerMessageSize, _localMessageLimit);
        ReadOnlyMemory<byte>[] entries = await ReadEntriesAsync(
            transport, candidate.EntryCount, ownerLimit, cancellationToken).ConfigureAwait(false);
        FdoHashValue manufacturerHash = FdoHashValue.Decode(_credential.EncodedManufacturerKeyHash);
        FdoHashAlgorithm hmacAlgorithm = FdoInitializationFields.HmacAlgorithm(_credential.VoucherHmacAlgorithm);
        FdoInitializationFields.ValidateHmacSecretHandle(
            _credential.VoucherHmacSecret, _credential.VoucherHmacAlgorithm);
        ReadOnlyMemory<byte> ownerKey;
        try
        {
            ownerKey = await Fdo11To2OwnerProofCodec.AuthenticateCandidateAsync(
                candidate, entries, guid, manufacturerHash, hmacAlgorithm,
                _credential.VoucherHmacSecret.ComputeAsync, redirect, cancellationToken).ConfigureAwait(false);
            if (_ownerCertificateTrust is { } trust)
            {
                using FdoPublicKeyCodec.DecodedKey owner = new FdoPublicKeyCodec(allowFdo11CoseKey: true)
                    .Decode(ownerKey);
                trust.Validate(owner);
            }
        }
        catch (Exception exception) when (
            exception is CborContentException or CryptographicException or NotSupportedException)
        {
            FdoTo2MessageType previous = entries.Length == 0
                ? FdoTo2MessageType.ProveOVHdr11 : FdoTo2MessageType.OVNextEntry11;
            await ReportClearErrorAsync(transport, previous, exception, ownerLimit, cancellationToken)
                .ConfigureAwait(false);
            throw;
        }

        using IFdoPairedKeyExchange exchange = FdoKeyExchangeSuites.IsDh(_exchangeSuite)
            ? FdoKeyExchangeSuites.CreateFdo11Dh(_exchangeSuite)
            : FdoPairedProtocol.CreateDeviceExchange(_exchangeSuite, ownerKey, fdo11: true);
        byte[] setupNonce = FdoRandom.GetBytes(16);
        ReadOnlyMemory<byte> prove = Fdo11To2DeviceProofCodec.Sign(
            guid.Span, candidate.ProveDeviceNonce.Span, setupNonce,
            exchange.ExportParameter(), _attestationKey, _signatureAlgorithm);
        using IFdoTo2PairedChannel channel = Fdo11To2Protection.Create(
            FdoTo2PairedRole.Device, _cipher, exchange, candidate.KeyExchange.Span, _localMessageLimit);
        await RunProtectedAsync(transport, channel, candidate, ownerKey, setupNonce,
            prove, ownerLimit, cancellationToken).ConfigureAwait(false);
    }

    private void RequireAttestationResponse(Fdo11To2OwnerProofCodec.Candidate candidate)
    {
        if (candidate.AttestationResponse.Type != (int)_signatureAlgorithm)
        {
            throw new CryptographicException("The Owner changed the FDO 1.1 Device attestation type.");
        }
    }

    private async ValueTask<ReadOnlyMemory<byte>[]> ReadEntriesAsync(
        IFdoDeviceTransport transport, int count, int ownerLimit, CancellationToken cancellationToken)
    {
        var entries = new ReadOnlyMemory<byte>[count];
        var cbor = new FdoCborCodec();
        for (int i = 0; i < entries.Length; i++)
        {
            ReadOnlyMemory<byte> response = await ExchangeAsync(transport,
                FdoTo2MessageType.GetOVNextEntry11, FdoTo2VoucherEntryCodec.EncodeRequest(i),
                FdoTo2MessageType.OVNextEntry11, ownerLimit, channel: null, cancellationToken).ConfigureAwait(false);
            try
            {
                entries[i] = FdoTo2VoucherEntryCodec.DecodeResponse(cbor, response, i);
            }
            catch (CborContentException exception)
            {
                await ReportClearErrorAsync(
                    transport, FdoTo2MessageType.OVNextEntry11, exception, ownerLimit, cancellationToken)
                    .ConfigureAwait(false);
                throw;
            }
        }

        return entries;
    }

    private static ValueTask ReportClearErrorAsync(
        IFdoDeviceTransport transport, FdoTo2MessageType previous, Exception failure, int ownerLimit,
        CancellationToken cancellationToken)
    {
        if (transport is not IFdo11ClearErrorTransport errorTransport)
        {
            return default;
        }

        ReadOnlyMemory<byte> error = EncodeError(previous, failure);
        return error.Length <= ownerLimit
            ? errorTransport.SendClearErrorAsync(error, cancellationToken) : default;
    }

    private static ReadOnlyMemory<byte> EncodeError(FdoTo2MessageType previous, Exception failure) =>
        new FdoErrorMessageCodec().Encode(
            FdoErrorCodes.Classify(failure), (byte)previous, FdoErrorCodes.NewCorrelationId());

    private async ValueTask RunProtectedAsync(
        IFdoDeviceTransport transport, IFdoTo2PairedChannel channel,
        Fdo11To2OwnerProofCodec.Candidate candidate, ReadOnlyMemory<byte> ownerKey,
        ReadOnlyMemory<byte> setupNonce, ReadOnlyMemory<byte> prove, int ownerLimit,
        CancellationToken cancellationToken)
    {
        ReadOnlyMemory<byte> response = await ExchangeAsync(transport, FdoTo2MessageType.ProveDevice11, prove,
            FdoTo2MessageType.SetupDevice11, ownerLimit, channel, cancellationToken).ConfigureAwait(false);
        byte[] setup = channel.Open(response);
        Fdo11To2SetupCodec.Setup selection;
        try
        {
            selection = Fdo11To2SetupCodec.Verify(
                setup, candidate.Header, ownerKey, setupNonce.Span, allowReuse: true);
            if (selection.Reuse && _replacementHandler is not null)
            {
                throw new FdoCredentialReuseDeniedException();
            }

            if (!selection.Reuse && _replacementHandler is null)
            {
                throw new NotSupportedException("This FDO 1.1 Device session does not allow credential replacement.");
            }
        }
        catch (Exception exception) when (exception is CborContentException or CryptographicException or
            FdoCredentialReuseDeniedException or NotSupportedException)
        {
            await ReportProtectedErrorAsync(
                transport, channel, FdoTo2MessageType.SetupDevice11, exception, ownerLimit, cancellationToken)
                .ConfigureAwait(false);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(setup);
        }

        var codec = new FdoTo2ServiceInfoCodec();
        FdoHashValue? replacementHmac = null;
        if (!selection.Reuse)
        {
            replacementHmac = await StageReplacementAsync(candidate.Header, selection, cancellationToken)
                .ConfigureAwait(false);
        }

        byte[] ready = await ExchangeProtectedAsync(transport, channel,
            FdoTo2MessageType.DeviceServiceInfoReady11,
            codec.EncodeFdo11DeviceReady(replacementHmac, DefaultServiceInfoSize),
            FdoTo2MessageType.OwnerServiceInfoReady11, ownerLimit, cancellationToken).ConfigureAwait(false);
        ushort? deviceLimit;
        try
        {
            deviceLimit = codec.DecodeFdo11OwnerReady(ready);
            if (deviceLimit is < 3)
            {
                throw new CborContentException("The Owner's Device ServiceInfo limit is too small.");
            }
        }
        catch (CborContentException exception)
        {
            await ReportProtectedErrorAsync(
                transport, channel, FdoTo2MessageType.OwnerServiceInfoReady11, exception, ownerLimit, cancellationToken)
                .ConfigureAwait(false);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ready);
        }

        ReadOnlyMemory<byte> sealedDone = await RunServiceInfoAsync(transport, channel, candidate.ProveDeviceNonce,
            deviceLimit ?? DefaultServiceInfoSize, ownerLimit, cancellationToken).ConfigureAwait(false);
        RequireRequestSize(sealedDone, ownerLimit);
        if (StagedReplacement is { } replacement)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ActivationStarted = true;
            await _replacementHandler!.ActivateAsync(replacement, cancellationToken).ConfigureAwait(false);
            ActivatedReplacement = replacement;
        }

        ReadOnlyMemory<byte> doneResponse = await ExchangeAsync(transport, FdoTo2MessageType.Done11, sealedDone,
            FdoTo2MessageType.Done2, ownerLimit, channel, cancellationToken).ConfigureAwait(false);
        byte[] done = channel.Open(doneResponse);
        try
        {
            ReadOnlyMemory<byte> nonce = FdoTo2CompletionCodec.DecodeFdo11Completion(done);
            if (!CryptographicOperations.FixedTimeEquals(nonce.Span, setupNonce.Span))
            {
                throw new CryptographicException("Done2 does not match the Device's SetupDevice challenge.");
            }

            Done2Authenticated = true;
        }
        catch (Exception exception) when (exception is CborContentException or CryptographicException)
        {
            await ReportProtectedErrorAsync(
                transport, channel, FdoTo2MessageType.Done2, exception, ownerLimit, cancellationToken)
                .ConfigureAwait(false);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(done);
        }
    }

    private static async ValueTask ReportProtectedErrorAsync(
        IFdoDeviceTransport transport, IFdoTo2PairedChannel channel, FdoTo2MessageType previous,
        Exception failure, int ownerLimit, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (transport is not IFdoDeviceErrorTransport errorTransport)
        {
            return;
        }

        ReadOnlyMemory<byte> error = EncodeError(previous, failure);
        if (channel.GetSealedLength(error.Length) <= ownerLimit)
        {
            await errorTransport.SendErrorAsync(Version, channel.Seal(error), cancellationToken).ConfigureAwait(false);
        }
    }

    private async ValueTask<FdoHashValue> StageReplacementAsync(
        Fdo11VoucherHeader previous, Fdo11To2SetupCodec.Setup setup, CancellationToken cancellationToken)
    {
        Fdo11VoucherHeader header = Fdo11VoucherHeader.CreateReplacement(previous, setup);
        FdoDeviceHmacAlgorithm algorithm = FdoInitializationFields.SelectHmac(
            FdoInitializationFields.GetKeyType(_attestationKey),
            FdoInitializationFields.GetKeyType(setup.Owner2Key, Version));
        FdoHashValue ownerHash = FdoHashValue.ComputeDigest(
            FdoInitializationFields.DigestAlgorithm(algorithm), setup.Owner2Key.Span);
        var proposal = new FdoDeviceReplacementProposal(
            RunId, previous.DeviceGuid, setup.DeviceGuid, header.EncodedTag, setup.RendezvousInfo,
            setup.Owner2Key, ownerHash.Encode(), algorithm);
        IFdoDeviceReplacementHandler handler = _replacementHandler!;
        cancellationToken.ThrowIfCancellationRequested();
        IFdoDeviceInitializeHmacSecret secret = await handler.ReserveSecretAsync(proposal, cancellationToken)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("The replacement handler returned no secret.");
        if (ReferenceEquals(secret, _credential.VoucherHmacSecret))
        {
            throw new InvalidOperationException("Credential replacement requires a fresh HMAC secret handle.");
        }

        FdoInitializationFields.ValidateHmacSecretHandle(secret, algorithm);
        var replacement = new FdoDeviceReplacementCredential(proposal, secret);
        cancellationToken.ThrowIfCancellationRequested();
        await handler.StageAsync(replacement, cancellationToken).ConfigureAwait(false);
        StagedReplacement = replacement;
        cancellationToken.ThrowIfCancellationRequested();
        ReadOnlyMemory<byte> mac = await secret.ComputeAsync(header.Contents, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        return new FdoHashValue(FdoInitializationFields.HmacAlgorithm(algorithm), mac.Span);
    }

    private async ValueTask<ReadOnlyMemory<byte>> RunServiceInfoAsync(
        IFdoDeviceTransport transport, IFdoTo2PairedChannel channel, ReadOnlyMemory<byte> ownerNonce,
        int deviceLimit, int ownerLimit, CancellationToken cancellationToken)
    {
        var limits = new Fdo11ServiceInfoExchange.Limits(
            deviceLimit, DefaultServiceInfoSize, ownerLimit, _localMessageLimit, channel.GetSealedLength);
        using var exchange = new Fdo11ServiceInfoExchange.Device(
            ownerNonce, limits, _metadata, _metadataModule, _serviceInfoModules);
        while (!exchange.IsDone)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ReadOnlyMemory<byte> sealedRequest = SealOwnedPlaintext(channel, exchange.CreateDeviceMessage());
            ReadOnlyMemory<byte> response = await ExchangeAsync(transport, FdoTo2MessageType.DeviceServiceInfo11,
                sealedRequest, FdoTo2MessageType.OwnerServiceInfo11, ownerLimit, channel, cancellationToken)
                .ConfigureAwait(false);
            byte[] plaintext = channel.Open(response);
            try
            {
                exchange.ReceiveOwner(plaintext);
            }
            catch (Exception exception) when (exception is CborContentException or NotSupportedException)
            {
                await ReportProtectedErrorAsync(
                    transport, channel, FdoTo2MessageType.OwnerServiceInfo11, exception, ownerLimit, cancellationToken)
                    .ConfigureAwait(false);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        ReadOnlyMemory<byte> done = FdoTo2CompletionCodec.EncodeFdo11Completion(ownerNonce);
        try
        {
            exchange.RecordDone(done);
            return channel.Seal(done);
        }
        finally
        {
            FdoSecretBuffer.ClearOwned(done);
        }
    }

    private async ValueTask<byte[]> ExchangeProtectedAsync(
        IFdoDeviceTransport transport, IFdoTo2PairedChannel channel, FdoTo2MessageType requestType,
        ReadOnlyMemory<byte> plaintext, FdoTo2MessageType expectedType, int limit, CancellationToken cancellationToken)
    {
        ReadOnlyMemory<byte> response = await ExchangeAsync(transport, requestType,
            SealOwnedPlaintext(channel, plaintext), expectedType, limit, channel, cancellationToken)
            .ConfigureAwait(false);
        return channel.Open(response);
    }

    private static ReadOnlyMemory<byte> SealOwnedPlaintext(
        IFdoTo2PairedChannel channel, ReadOnlyMemory<byte> plaintext)
    {
        try
        {
            return channel.Seal(plaintext);
        }
        finally
        {
            FdoSecretBuffer.ClearOwned(plaintext);
        }
    }

    private async ValueTask<ReadOnlyMemory<byte>> ExchangeAsync(
        IFdoDeviceTransport transport, FdoTo2MessageType requestType, ReadOnlyMemory<byte> request,
        FdoTo2MessageType expectedType, int limit, IFdoTo2PairedChannel? channel, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        RequireRequestSize(request, limit);

        FdoOwnerResponse response;
        try
        {
            response = await transport.SendAsync(
                Version, requestType, request, cancellationToken).ConfigureAwait(false);
        }
        catch (FdoTransportException ex)
        {
            throw new FdoTransportException(
                ex.Failure, $"FDO 1.1 {requestType}: {ex.Message}", ex.StatusCode, ex);
        }
        cancellationToken.ThrowIfCancellationRequested();
        ReadOnlyMemory<byte> body = response.EncodedBody;
        if (response.ProtocolVersion != Version || body.IsEmpty || body.Length > _localMessageLimit)
        {
            throw new CborContentException(
                "The response version or body is invalid for this FDO 1.1 turn.");
        }

        if (response.MessageType == FdoTo2MessageType.Error)
        {
            throw ReadOwnerError(body, requestType, channel);
        }

        if (response.MessageType != expectedType)
        {
            throw new CborContentException("The response type is invalid for this FDO 1.1 turn.");
        }

        return body;
    }

    private static FdoTransportException ReadOwnerError(
        ReadOnlyMemory<byte> body, FdoTo2MessageType requestType, IFdoTo2PairedChannel? channel)
    {
        // A canonical, untagged five-field Error at ProveDevice is only an untrusted abort.
        // Do not retry decryption or inspect clear bodies on later turns.
        bool preChannelAbort = requestType == FdoTo2MessageType.ProveDevice11 && body.Span[0] == 0x85;
        byte[]? opened = preChannelAbort ? null : channel?.Open(body);
        try
        {
            FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(opened ?? body);
            if (error.PreviousMessageId != (ushort)requestType)
            {
                throw new CborContentException("The FDO 1.1 Owner Error does not name the preceding request.");
            }

            if (preChannelAbort && error.ErrorCode != FdoErrorCodes.InvalidMessageError)
            {
                throw new CborContentException("The clear FDO 1.1 ProveDevice Error has an unexpected code.");
            }

            return new FdoTransportException(error.ErrorCode, error.PreviousMessageId);
        }
        finally
        {
            if (opened is not null)
            {
                CryptographicOperations.ZeroMemory(opened);
            }
        }
    }

    private static void RequireRequestSize(ReadOnlyMemory<byte> request, int limit)
    {
        if (request.IsEmpty || request.Length > limit)
        {
            throw new CborContentException("The FDO 1.1 request exceeds the Owner's message limit or is empty.");
        }
    }
}
