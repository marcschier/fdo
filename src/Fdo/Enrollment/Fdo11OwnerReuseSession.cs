// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Fdo.Cryptography;
using Fdo.Initialization;
using Fdo.Rendezvous;
using Fdo.Serialization;
using Fdo.ServiceInfo;
using Fdo.Transport;

namespace Fdo.Enrollment;

/// <summary>Serves one protected FDO 1.1 TO2 reuse exchange with ECDSA Device attestation.</summary>
/// <remarks>
/// The host explicitly authorizes reuse by creating this session and retains the signing key.
/// The host supplies a dedicated transport context and stops using it after any failure.
/// This role does not issue replacement credentials. Application metadata is opt-in.
/// </remarks>
[UnsupportedOSPlatform("browser")]
public sealed class Fdo11OwnerReuseSession : IDisposable
{
    private const ushort Version = 101;
    private const ushort ServiceInfoLimit = 1300;
    private readonly object _sync = new();
    private readonly Fdo11VoucherCodec.Voucher _voucher;
    private readonly AsymmetricAlgorithm _signingKey;
    private readonly int _ownerKeyType;
    private readonly ECDsa _deviceKey;
    private readonly FdoCoseSignatureAlgorithm _deviceAlgorithm;
    private readonly FdoKeyExchangeSuite _exchangeSuite;
    private readonly bool _restrictsRsaKeyTransport;
    private readonly FdoHashAlgorithm _digestAlgorithm;
    private readonly FdoCborCodec _cbor = new();
    private readonly FdoTo2ServiceInfoCodec _serviceCodec = new(maxEncodedBytes: ServiceInfoLimit);
    private Phase _phase;
    private FdoTo2MessageType? _lastResponseType;
    private int _nextEntry;
    private ushort _deviceMessageLimit = ushort.MaxValue;
    private ushort _localMessageLimit = ushort.MaxValue;
    private ushort _transportSendLimit = ushort.MaxValue;
    private byte[] _ownerNonce = [];
    private ReadOnlyMemory<byte> _setupNonce;
    private IFdoPairedKeyExchange? _exchange;
    private FdoKeyExchangeSuite _selectedExchangeSuite;
    private FdoCoseAeadAlgorithm _cipher;
    private IFdoTo2PairedChannel? _channel;
    private Fdo11ServiceInfoExchange.Owner? _serviceInfo;
    private string? _requestedMetadataModule;
    private bool _requiresMetadataModule;
    private Fdo11ServiceInfoDispatch.Owner? _serviceInfoDispatch;
    private bool _receivingServiceInfo;
    private IReadOnlyList<KeyValuePair<string, string>>? _receivedMetadata;
    private readonly AsymmetricAlgorithm? _replacementKey;
    private readonly int? _replacementKeyType;
    private readonly ReadOnlyMemory<byte> _replacementRoutes;
    private Fdo11VoucherHeader? _replacementHeader;
    private FdoHashValue? _replacementHmac;

    /// <summary>Authorizes the supplied voucher and snapshots the Device certificate key.</summary>
    /// <param name="voucher">The extended certificate-backed FDO 1.1 voucher.</param>
    /// <param name="signingKey">The private key of the voucher Owner.</param>
    /// <param name="trustedManufacturerKey">The pinned encoded manufacturer key.</param>
    /// <param name="deviceTrustAnchor">The DER Device certificate trust anchor.</param>
    /// <param name="revocationMode">The host's certificate-chain revocation policy.</param>
    public Fdo11OwnerReuseSession(
        ReadOnlyMemory<byte> voucher, ECDsa signingKey, ReadOnlyMemory<byte> trustedManufacturerKey,
        ReadOnlyMemory<byte> deviceTrustAnchor, X509RevocationMode revocationMode)
        : this(voucher, signingKey, trustedManufacturerKey, deviceTrustAnchor, revocationMode, null, default)
    {
    }

    /// <summary>Authorizes the supplied RSA-owned voucher and snapshots the Device certificate key.</summary>
    /// <param name="voucher">The extended certificate-backed FDO 1.1 voucher.</param>
    /// <param name="signingKey">The private RSA key of the voucher Owner.</param>
    /// <param name="trustedManufacturerKey">The pinned encoded manufacturer key.</param>
    /// <param name="deviceTrustAnchor">The DER Device certificate trust anchor.</param>
    /// <param name="revocationMode">The host's certificate-chain revocation policy.</param>
    public Fdo11OwnerReuseSession(
        ReadOnlyMemory<byte> voucher, RSA signingKey, ReadOnlyMemory<byte> trustedManufacturerKey,
        ReadOnlyMemory<byte> deviceTrustAnchor, X509RevocationMode revocationMode)
        : this(voucher, signingKey, trustedManufacturerKey, deviceTrustAnchor, revocationMode, null, default)
    {
    }

    /// <summary>Creates a direct TO2 reuse session for the initial Owner of a zero-entry voucher.</summary>
    /// <param name="voucher">The version-101 voucher with no transfer entries.</param>
    /// <param name="signingKey">The private key matching the voucher manufacturer key.</param>
    /// <param name="trustedManufacturerKey">The pinned encoded manufacturer key.</param>
    /// <param name="deviceTrustAnchor">The DER Device certificate trust anchor.</param>
    /// <param name="revocationMode">The host's certificate-chain revocation policy.</param>
    /// <param name="bypassDirectiveIndex">The zero-based index of the voucher's Device bypass directive.</param>
    public static Fdo11OwnerReuseSession CreateForInitialOwner(
        ReadOnlyMemory<byte> voucher, AsymmetricAlgorithm signingKey, ReadOnlyMemory<byte> trustedManufacturerKey,
        ReadOnlyMemory<byte> deviceTrustAnchor, X509RevocationMode revocationMode, int bypassDirectiveIndex) =>
        new(voucher, signingKey, trustedManufacturerKey, deviceTrustAnchor, revocationMode,
            null, default, bypassDirectiveIndex: bypassDirectiveIndex);

    internal Fdo11OwnerReuseSession(
        ReadOnlyMemory<byte> voucher, AsymmetricAlgorithm signingKey, ReadOnlyMemory<byte> trustedManufacturerKey,
        ReadOnlyMemory<byte> deviceTrustAnchor, X509RevocationMode revocationMode,
        AsymmetricAlgorithm? replacementKey, ReadOnlyMemory<byte> replacementRoutes, int? replacementKeyType = null,
        int? bypassDirectiveIndex = null)
    {
        FdoGuard.ThrowIfNull(signingKey);
        if (replacementKey is not null)
        {
            _replacementRoutes = _cbor.ValidateAndCopy(replacementRoutes);
            Fdo11VoucherHeader.ValidateRendezvousInfo(_replacementRoutes);
        }

        _replacementKey = replacementKey;
        bool initialOwner = bypassDirectiveIndex.HasValue;
        _voucher = initialOwner
            ? Fdo11VoucherCodec.Decode(voucher, 0, 0)
            : Fdo11VoucherCodec.Decode(voucher, 1, byte.MaxValue);
        if (bypassDirectiveIndex is int index)
        {
            _ = FdoRendezvousInfo.ReadFdo11BypassDirective(_voucher.Header.RendezvousInfo, index, out _);
        }

        var trustPolicy = new FdoPinnedDeviceTrustPolicy(
            trustedManufacturerKey.ToArray(), deviceTrustAnchor.ToArray(), revocationMode, allowFdo11CoseKey: true);
        var fields = new FdoRendezvousCodec.Voucher(_voucher.Header.EncodedTag, _voucher.EncodedHeaderHmac,
            _voucher.EncodedCertificateChain, _voucher.Entries);
        FdoRendezvousCodec.CheckedVoucher checkedVoucher = new FdoRendezvousCodec().CheckVoucher(
            fields, trustPolicy, signingKey, FdoProtocolVersion.V11, initialFdo11Owner: initialOwner);
        _digestAlgorithm = checkedVoucher.HashAlgorithm;
        using FdoPublicKeyCodec.DecodedKey owner = new FdoPublicKeyCodec(allowFdo11CoseKey: true)
            .Decode(checkedVoucher.OwnerKey);
        _ownerKeyType = owner.KeyType;
        _replacementKeyType = replacementKeyType ??
            (_ownerKeyType == FdoPublicKeyCodec.RsaPss && replacementKey is RSA ? FdoPublicKeyCodec.RsaPss : null);
        _exchangeSuite = FdoKeyExchangeSuites.GetFdo11DefaultForOwner(owner.Algorithm);
        _restrictsRsaKeyTransport = owner.RestrictsRsaKeyTransport;
        var certificates = Fdo11VoucherCodec.ReadDeviceCertificates(_voucher.EncodedCertificateChain);
        using X509Certificate2 certificate = FdoDerEncoding.LoadCertificate(certificates[0]);
        FdoDerEncoding.RequireSigningKeyUsage(certificate);
        _deviceKey = ReadDeviceKey(certificate, out _deviceAlgorithm);
        _signingKey = signingKey;
    }

    internal Guid RunId { get; } = Guid.NewGuid();
    internal FdoOwnerReplacementCommit? PendingReplacement { get; private set; }

    /// <summary>Opts in to requesting one read-only text metadata module if the Device advertises it.</summary>
    /// <remarks>
    /// Call once before processing any message. The module is a host convention, not a standardized FDO module.
    /// </remarks>
    /// <param name="moduleName">The exact module name agreed with the Device.</param>
    /// <exception cref="InvalidOperationException">
    /// The session already started or a module is already selected.
    /// </exception>
    public void RequestServiceInfoMetadata(string moduleName) => SelectServiceInfoMetadata(moduleName, required: false);

    /// <summary>Requires the Device to advertise and activate the named metadata module before completing.</summary>
    /// <param name="moduleName">The exact module name agreed with the Device.</param>
    /// <remarks>Call once before processing any message. The module is a host convention.</remarks>
    public void RequireServiceInfoMetadata(string moduleName) => SelectServiceInfoMetadata(moduleName, required: true);

    private void SelectServiceInfoMetadata(string moduleName, bool required)
    {
        _ = Fdo11ServiceInfoExchange.ValidateModuleName(moduleName);
        lock (_sync)
        {
            if (_phase != Phase.Hello || _requestedMetadataModule is not null || _serviceInfoDispatch is not null)
            {
                throw new InvalidOperationException("Request Device ServiceInfo metadata once before the first turn.");
            }

            _requestedMetadataModule = moduleName;
            _requiresMetadataModule = required;
        }
    }

    /// <summary>Selects host-owned FDO 1.1 modules in order from the authenticated Device inventory.</summary>
    /// <remarks>Call once before the first message instead of configuring the read-only metadata module.</remarks>
    /// <param name="modules">The ordered handlers. Required modules must complete before Done2.</param>
    /// <exception cref="InvalidOperationException">
    /// The session already started or a module is already configured.
    /// </exception>
    public void ConfigureServiceInfoModules(IReadOnlyList<IFdo11OwnerServiceInfoModule> modules)
    {
        var dispatch = new Fdo11ServiceInfoDispatch.Owner(
            Fdo11ServiceInfoDispatch.Snapshot(modules, static module => module.Name));
        lock (_sync)
        {
            if (_phase != Phase.Hello || _requestedMetadataModule is not null || _serviceInfoDispatch is not null)
            {
                throw new InvalidOperationException("Set Owner ServiceInfo modules once before starting.");
            }

            _serviceInfoDispatch = dispatch;
        }
    }

    /// <summary>
    /// Gets the Device-supplied text after authenticating Done and preparing Done2, or null if not available.
    /// The fields are application data, not attested facts or instructions.
    /// </summary>
    public IReadOnlyList<KeyValuePair<string, string>>? ReceivedServiceInfoMetadata
    {
        get
        {
            lock (_sync)
            {
                return _receivedMetadata;
            }
        }
    }

    /// <summary>Processes the next message and returns the exact response or a terminal Error.</summary>
    /// <remarks>An authenticated Error request gets an empty acknowledgment body, not another Error body.</remarks>
    /// <param name="protocolVersion">The numeric version, which must be 101.</param>
    /// <param name="messageType">The request message type.</param>
    /// <param name="body">The exact request body, excluding the transport envelope.</param>
    /// <exception cref="InvalidOperationException">The session already ended.</exception>
    /// <exception cref="CborContentException">The request version, phase, or response size is invalid.</exception>
    public FdoOwnerResponse Process(
        ushort protocolVersion, FdoTo2MessageType messageType, ReadOnlyMemory<byte> body) =>
        Process(protocolVersion, messageType, body, ushort.MaxValue, ushort.MaxValue);

    internal FdoOwnerResponse Process(
        ushort protocolVersion, FdoTo2MessageType messageType, ReadOnlyMemory<byte> body,
        ushort receiveLimit, ushort sendLimit, bool retainFinalError = false)
    {
        lock (_sync)
        {
            RequireOutsideServiceInfoCallback();
            if (_phase is Phase.Complete or Phase.Closed ||
                (_phase == Phase.AwaitFinalError && messageType != FdoTo2MessageType.Error))
            {
                throw new InvalidOperationException("The FDO 1.1 Owner session already ended.");
            }

            bool completed = false;
            try
            {
                if (_phase == Phase.Hello)
                {
                    _localMessageLimit = receiveLimit;
                    _transportSendLimit = sendLimit;
                    _deviceMessageLimit = sendLimit;
                }
                else if (receiveLimit != _localMessageLimit || sendLimit != _transportSendLimit)
                {
                    throw new InvalidOperationException("The transport limit changed during the FDO 1.1 exchange.");
                }

                if (protocolVersion != Version)
                {
                    throw new CborContentException("The request does not match the FDO 1.1 Owner turn.");
                }

                if (body.Length > _localMessageLimit)
                {
                    throw new CborContentException("The Device request exceeds the Owner's message limit.");
                }

                if (messageType == FdoTo2MessageType.Error)
                {
                    FdoOwnerResponse acknowledgment = AcceptDeviceError(body);
                    Close();
                    completed = true;
                    return acknowledgment;
                }

                bool keepalive = _phase == Phase.Done && messageType == FdoTo2MessageType.DeviceServiceInfo11;
                if (messageType != ExpectedRequest() && !keepalive)
                {
                    throw new CborContentException("The request does not match the FDO 1.1 Owner turn.");
                }

                FdoOwnerResponse response = _phase switch
                {
                    Phase.Hello or Phase.Entries => ProcessClearRequest(messageType, body),
                    Phase.Proof => ProcessProof(body),
                    _ => ProcessProtectedRequest(messageType, body, retainFinalError),
                };
                ushort responseLimit = messageType == FdoTo2MessageType.HelloDevice11
                    ? _transportSendLimit : _deviceMessageLimit;
                if (response.EncodedBody.Length > responseLimit)
                {
                    throw new CborContentException("The Owner response exceeds the Device's message limit.");
                }

                if (response.MessageType == FdoTo2MessageType.Error)
                {
                    return response; // The finally block closes the role before handing the response to the host.
                }

                if (response.MessageType == FdoTo2MessageType.Done2)
                {
                    Fdo11ServiceInfoExchange.Owner serviceInfo = _serviceInfo!;
                    _receivedMetadata = serviceInfo.Metadata;
                    serviceInfo.Dispose();
                    _serviceInfo = null;
                }

                _lastResponseType = response.MessageType;
                completed = true;
                return response;
            }
            finally
            {
                if (!completed)
                {
                    Close();
                }
            }
        }
    }

    private FdoOwnerResponse ProcessClearRequest(FdoTo2MessageType type, ReadOnlyMemory<byte> body)
    {
        try
        {
            return type == FdoTo2MessageType.HelloDevice11 ? ProcessHello(body) : ProcessEntry(body);
        }
        catch (Exception exception) when (IsProtocolRejection(exception))
        {
            ReadOnlyMemory<byte> error = EncodeError(type, exception);
            ushort errorLimit = type == FdoTo2MessageType.HelloDevice11 ? _transportSendLimit : _deviceMessageLimit;
            if (error.Length > errorLimit)
            {
                throw;
            }

            return Respond(FdoTo2MessageType.Error, error);
        }
    }

    private static bool IsProtocolRejection(Exception exception) =>
        exception is CborContentException or CryptographicException or NotSupportedException;

    private static ReadOnlyMemory<byte> EncodeError(FdoTo2MessageType previous, Exception exception) =>
        EncodeError(previous, FdoErrorCodes.Classify(exception));

    private static ReadOnlyMemory<byte> EncodeError(FdoTo2MessageType previous, ushort code) =>
        new FdoErrorMessageCodec().Encode(code, (byte)previous, FdoErrorCodes.NewCorrelationId());

    private FdoOwnerResponse AcceptDeviceError(ReadOnlyMemory<byte> body)
    {
        if (_lastResponseType is not { } previous || body.IsEmpty || body.Length > ushort.MaxValue)
        {
            throw new CborContentException("The FDO 1.1 Device Error has no preceding response or valid body.");
        }

        byte[]? opened = _channel?.Open(body);
        try
        {
            FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(opened ?? body);
            if (error.PreviousMessageId != (ushort)previous)
            {
                throw new CborContentException("The FDO 1.1 Device Error does not name the preceding response.");
            }

            return Respond(FdoTo2MessageType.Error, ReadOnlyMemory<byte>.Empty);
        }
        finally
        {
            if (opened is not null)
            {
                CryptographicOperations.ZeroMemory(opened);
            }
        }
    }

    private FdoOwnerResponse ProcessHello(ReadOnlyMemory<byte> body)
    {
        Fdo11To2HelloCodec.Hello hello = Fdo11To2HelloCodec.Decode(body);
        if (!CryptographicOperations.FixedTimeEquals(hello.DeviceGuid.Span, _voucher.Header.DeviceGuid.Span))
        {
            return Respond(FdoTo2MessageType.Error,
                EncodeError(FdoTo2MessageType.HelloDevice11, FdoErrorCodes.ResourceNotFound));
        }

        _deviceMessageLimit = hello.MaxDeviceMessageSize == 0
            ? _transportSendLimit : Math.Min(hello.MaxDeviceMessageSize, _transportSendLimit);
        bool dh = FdoKeyExchangeSuites.IsDh(hello.KeyExchangeSuite);
        bool matches = hello.KeyExchangeSuite == _exchangeSuite ||
            (dh && FdoKeyExchangeSuites.IsAsym(_exchangeSuite) &&
                hello.KeyExchangeSuite == FdoKeyExchangeSuites.GetFdo11DhForAsym(_exchangeSuite));
        if (!matches || (!dh && _restrictsRsaKeyTransport) || hello.SignatureInfo.Type != (int)_deviceAlgorithm)
        {
            throw new NotSupportedException("The FDO 1.1 key exchange or Device attestation type is incompatible.");
        }

        _cipher = (FdoCoseAeadAlgorithm)hello.CipherSuite;
        if (!Fdo11To2Protection.IsCipher(_cipher))
        {
            throw new NotSupportedException("The selected FDO 1.1 cipher is not implemented.");
        }

        if (!FdoTo2CipherSuites.IsSupported(_cipher))
        {
            throw new PlatformNotSupportedException("The selected FDO 1.1 cipher is unavailable on this platform.");
        }

        _ownerNonce = FdoRandom.GetBytes(16);
        _selectedExchangeSuite = hello.KeyExchangeSuite;
        _exchange = dh
            ? FdoKeyExchangeSuites.CreateFdo11Dh(hello.KeyExchangeSuite)
            : FdoPairedProtocol.CreateOwnerExchange(_exchangeSuite, _signingKey);
        ReadOnlyMemory<byte> proof = Fdo11To2OwnerProofCodec.Encode(_voucher, body, _ownerNonce,
            hello.SignatureInfo, _exchange.ExportParameter(), _localMessageLimit, _digestAlgorithm, _signingKey);
        _phase = _voucher.Entries.Count == 0 ? Phase.Proof : Phase.Entries;
        return Respond(FdoTo2MessageType.ProveOVHdr11, proof);
    }

    private FdoOwnerResponse ProcessEntry(ReadOnlyMemory<byte> body)
    {
        int index = FdoTo2VoucherEntryCodec.DecodeRequest(_cbor, body);
        if (index != _nextEntry)
        {
            return Respond(FdoTo2MessageType.Error,
                EncodeError(FdoTo2MessageType.GetOVNextEntry11, FdoErrorCodes.InvalidMessageError));
        }

        ReadOnlyMemory<byte> response = FdoTo2VoucherEntryCodec.EncodeResponse(index, _voucher.Entries[index]);
        if (++_nextEntry == _voucher.Entries.Count)
        {
            _phase = Phase.Proof;
        }

        return Respond(FdoTo2MessageType.OVNextEntry11, response);
    }

    private FdoOwnerResponse ProcessProof(ReadOnlyMemory<byte> body)
    {
        Fdo11To2DeviceProofCodec.VerifiedProof? proof = Fdo11To2DeviceProofCodec.Verify(
            body, _voucher.Header.DeviceGuid.Span, _ownerNonce, _deviceKey, _deviceAlgorithm, _selectedExchangeSuite);
        if (proof is null)
        {
            return Respond(FdoTo2MessageType.Error,
                EncodeError(FdoTo2MessageType.ProveDevice11, FdoErrorCodes.InvalidMessageError));
        }

        _setupNonce = proof.SetupNonce;
        using IFdoPairedKeyExchange exchange = _exchange!;
        _exchange = null;
        _channel = Fdo11To2Protection.Create(
            FdoTo2PairedRole.Owner, _cipher, exchange, proof.KeyExchange.Span,
            Math.Max(_localMessageLimit, _deviceMessageLimit));

        ReadOnlyMemory<byte> setup;
        if (_replacementKey is { } replacementKey)
        {
            byte[] guid = FdoRandom.GetBytes(16);
            var selection = new Fdo11To2SetupCodec.Setup(
                _replacementRoutes, guid, new FdoPublicKeyCodec().EncodeOwnerKey(replacementKey, _replacementKeyType),
                Reuse: false);
            _replacementHeader = Fdo11VoucherHeader.CreateReplacement(_voucher.Header, selection);
            setup = Fdo11To2SetupCodec.Sign(
                _replacementRoutes, guid, _setupNonce.Span, replacementKey, _replacementKeyType);
        }
        else
        {
            setup = Fdo11To2SetupCodec.Sign(
                _voucher.Header.RendezvousInfo, _voucher.Header.DeviceGuid.Span, _setupNonce.Span, _signingKey,
                _ownerKeyType);
        }

        _phase = Phase.Ready;
        return SealResponse(FdoTo2MessageType.SetupDevice11, setup);
    }

    private FdoOwnerResponse ProcessProtectedRequest(
        FdoTo2MessageType type, ReadOnlyMemory<byte> body, bool retainFinalError)
    {
        if (body.IsEmpty)
        {
            throw new CborContentException("The protected Device request is empty.");
        }

        IFdoTo2PairedChannel channel = _channel!;
        byte[] plaintext = channel.Open(body);
        FdoTo2MessageType responseType;
        ReadOnlyMemory<byte> response;
        try
        {
            (responseType, response) = type switch
            {
                FdoTo2MessageType.DeviceServiceInfoReady11 =>
                    (FdoTo2MessageType.OwnerServiceInfoReady11, ProcessReady(plaintext, channel)),
                FdoTo2MessageType.DeviceServiceInfo11 =>
                    (FdoTo2MessageType.OwnerServiceInfo11, ProcessServiceInfo(plaintext)),
                _ => (FdoTo2MessageType.Done2, ProcessDone(plaintext)),
            };
        }
        catch (Exception exception) when (IsProtocolRejection(exception))
        {
            responseType = FdoTo2MessageType.Error;
            response = EncodeError(type, exception);
            if (channel.GetSealedLength(response.Length) > _deviceMessageLimit)
            {
                FdoSecretBuffer.ClearOwned(response);
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }

        // Seal only once per authenticated request. A channel failure cannot produce an Error.
        FdoOwnerResponse sealedResponse = SealResponse(responseType, response);
        if (responseType == FdoTo2MessageType.Done2)
        {
            if (retainFinalError)
            {
                _phase = Phase.AwaitFinalError;
            }
            else
            {
                channel.Dispose();
                _channel = null;
                _phase = Phase.Complete;
            }
        }

        return sealedResponse;
    }

    private ReadOnlyMemory<byte> ProcessReady(ReadOnlyMemory<byte> plaintext, IFdoTo2PairedChannel channel)
    {
        FdoTo2ServiceInfoCodec.Fdo11DeviceReady ready = _serviceCodec.DecodeFdo11DeviceReady(plaintext);
        if (ready.MaxOwnerServiceInfoSize is < 4)
        {
            throw new CborContentException("The Device ServiceInfo limit is too small.");
        }

        CheckReadyDisposition(ready.ReplacementHmac);
        var limits = new Fdo11ServiceInfoExchange.Limits(ServiceInfoLimit,
            ready.MaxOwnerServiceInfoSize ?? ServiceInfoLimit, _localMessageLimit, _deviceMessageLimit,
            channel.GetSealedLength);
        _serviceInfo = new Fdo11ServiceInfoExchange.Owner(
            _ownerNonce, limits, _requestedMetadataModule, _requiresMetadataModule, _serviceInfoDispatch);
        _phase = Phase.ServiceInfo;
        return _serviceCodec.EncodeFdo11OwnerReady(ServiceInfoLimit);
    }

    private void CheckReadyDisposition(FdoHashValue? hmac)
    {
        if (_replacementHeader is { } header)
        {
            FdoHashAlgorithm expected = FdoInitializationFields.HmacAlgorithm(FdoInitializationFields.SelectHmac(
                FdoInitializationFields.GetKeyType(_deviceKey),
                FdoInitializationFields.GetKeyType(header.ManufacturerKey, Version)));
            if (hmac?.Algorithm != expected)
            {
                throw new CborContentException("Device Ready does not contain the expected replacement HMAC.");
            }

            _replacementHmac = hmac;
        }
        else if (hmac is not null)
        {
            throw new CborContentException("The Device did not accept credential reuse.");
        }
    }

    private ReadOnlyMemory<byte> ProcessServiceInfo(ReadOnlyMemory<byte> plaintext)
    {
        Fdo11ServiceInfoExchange.Owner serviceInfo = _serviceInfo!;
        _receivingServiceInfo = true;
        try
        {
            ReadOnlyMemory<byte> reply = serviceInfo.ReceiveDevice(plaintext);
            if (serviceInfo.IsDone)
            {
                _phase = Phase.Done;
            }

            return reply;
        }
        finally
        {
            _receivingServiceInfo = false;
        }
    }

    private ReadOnlyMemory<byte> ProcessDone(ReadOnlyMemory<byte> plaintext)
    {
        _serviceInfo!.RecordDone(plaintext);
        if (_replacementHeader is { } header)
        {
            FdoHashValue hmac = _replacementHmac!;
            ReadOnlyMemory<byte> voucher = Fdo11VoucherCodec.EncodeNew(
                header.EncodedTag, hmac, _voucher.EncodedCertificateChain);
            PendingReplacement = new FdoOwnerReplacementCommit(
                RunId, _voucher.Header.DeviceGuid, header.DeviceGuid, header.EncodedTag, hmac.Encode(), voucher);
        }

        return FdoTo2CompletionCodec.EncodeFdo11Completion(_setupNonce);
    }

    private FdoTo2MessageType ExpectedRequest() => _phase switch
    {
        Phase.Hello => FdoTo2MessageType.HelloDevice11,
        Phase.Entries => FdoTo2MessageType.GetOVNextEntry11,
        Phase.Proof => FdoTo2MessageType.ProveDevice11,
        Phase.Ready => FdoTo2MessageType.DeviceServiceInfoReady11,
        Phase.ServiceInfo => FdoTo2MessageType.DeviceServiceInfo11,
        _ => FdoTo2MessageType.Done11,
    };

    private static FdoOwnerResponse Respond(FdoTo2MessageType type, ReadOnlyMemory<byte> body) =>
        new(Version, type, body);

    private FdoOwnerResponse SealResponse(FdoTo2MessageType type, ReadOnlyMemory<byte> plaintext)
    {
        try
        {
            IFdoTo2PairedChannel channel = _channel!;
            if (channel.GetSealedLength(plaintext.Length) > _deviceMessageLimit)
            {
                throw new CborContentException("The protected Owner response exceeds the Device's message limit.");
            }

            return Respond(type, channel.Seal(plaintext));
        }
        finally
        {
            FdoSecretBuffer.ClearOwned(plaintext);
        }
    }

    private static ECDsa ReadDeviceKey(X509Certificate2 certificate, out FdoCoseSignatureAlgorithm algorithm)
    {
        ECDsa key = certificate.GetECDsaPublicKey()
            ?? throw new CryptographicException("The Device certificate does not carry an ECDSA key.");
        try
        {
            var keys = new FdoPublicKeyCodec();
            using FdoPublicKeyCodec.DecodedKey decoded = keys.Decode(keys.Encode(key));
            algorithm = decoded.Algorithm;
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private void Close()
    {
        _exchange?.Dispose();
        _channel?.Dispose();
        _serviceInfo?.Dispose();
        _serviceInfo = null;
        _deviceKey.Dispose();
        _phase = Phase.Closed;
    }

    private void RequireOutsideServiceInfoCallback()
    {
        if (_receivingServiceInfo)
        {
            throw new InvalidOperationException("An Owner ServiceInfo callback cannot reenter the session.");
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        lock (_sync)
        {
            RequireOutsideServiceInfoCallback();
            if (_phase != Phase.Closed)
            {
                Close();
            }
        }
    }

    private enum Phase
    {
        Hello = 0,
        Entries = 1,
        Proof = 2,
        Ready = 3,
        ServiceInfo = 4,
        Done = 5,
        AwaitFinalError = 6,
        Complete = 7,
        Closed = 8,
    }
}
