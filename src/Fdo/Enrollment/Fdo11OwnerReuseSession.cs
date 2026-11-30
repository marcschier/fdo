// Copyright (c) marcschier. Licensed under the MIT License.

using System;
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
/// This role does not issue replacement credentials or exchange application modules.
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
    private readonly FdoHashAlgorithm _digestAlgorithm;
    private readonly FdoCborCodec _cbor = new();
    private readonly FdoTo2ServiceInfoCodec _serviceCodec = new(maxEncodedBytes: ServiceInfoLimit);
    private readonly FdoServiceInfoBatches.Assembler _inventory = new();
    private Phase _phase;
    private FdoTo2MessageType? _lastResponseType;
    private int _nextEntry;
    private ushort _deviceMessageLimit = ushort.MaxValue;
    private byte[] _ownerNonce = [];
    private ReadOnlyMemory<byte> _setupNonce;
    private IFdoPairedKeyExchange? _exchange;
    private FdoCoseAeadAlgorithm _cipher;
    private IFdoTo2PairedChannel? _channel;
    private FdoTo2ServiceInfoState? _serviceState;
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
        ArgumentNullException.ThrowIfNull(signingKey);
        if (replacementKey is not null)
        {
            _replacementRoutes = _cbor.ValidateAndCopy(replacementRoutes);
            Fdo11VoucherHeader.ValidateRendezvousInfo(_replacementRoutes);
        }

        _replacementKey = replacementKey;
        _replacementKeyType = replacementKeyType;
        bool initialOwner = bypassDirectiveIndex.HasValue;
        _voucher = initialOwner
            ? Fdo11VoucherCodec.Decode(voucher, 0, 0)
            : Fdo11VoucherCodec.Decode(voucher, 1, byte.MaxValue);
        if (bypassDirectiveIndex is int index)
        {
            _ = FdoRendezvousInfo.ReadFdo11BypassDirective(_voucher.Header.RendezvousInfo, index);
        }

        var trustPolicy = new FdoPinnedDeviceTrustPolicy(
            trustedManufacturerKey.ToArray(), deviceTrustAnchor.ToArray(), revocationMode);
        var fields = new FdoRendezvousCodec.Voucher(_voucher.Header.EncodedTag, _voucher.EncodedHeaderHmac,
            _voucher.EncodedCertificateChain, _voucher.Entries);
        FdoRendezvousCodec.CheckedVoucher checkedVoucher = new FdoRendezvousCodec().CheckVoucher(
            fields, trustPolicy, signingKey, FdoProtocolVersion.V11, initialFdo11Owner: initialOwner);
        _digestAlgorithm = checkedVoucher.HashAlgorithm;
        using FdoPublicKeyCodec.DecodedKey owner = new FdoPublicKeyCodec().Decode(checkedVoucher.OwnerKey);
        _ownerKeyType = owner.KeyType;
        _exchangeSuite = FdoKeyExchangeSuites.GetFdo11DefaultForOwner(owner.Algorithm);
        var certificates = Fdo11VoucherCodec.ReadDeviceCertificates(_voucher.EncodedCertificateChain);
        using X509Certificate2 certificate = FdoDerEncoding.LoadCertificate(certificates[0]);
        FdoDerEncoding.RequireSigningKeyUsage(certificate);
        _deviceKey = ReadDeviceKey(certificate, out _deviceAlgorithm);
        _signingKey = signingKey;
    }

    internal Guid RunId { get; } = Guid.NewGuid();
    internal FdoOwnerReplacementCommit? PendingReplacement { get; private set; }

    /// <summary>Processes the next message and returns the exact response for this turn.</summary>
    /// <param name="protocolVersion">The numeric version, which must be 101.</param>
    /// <param name="messageType">The request message type.</param>
    /// <param name="body">The exact request body, excluding the transport envelope.</param>
    /// <exception cref="InvalidOperationException">The session already ended.</exception>
    /// <exception cref="CborContentException">The request version, phase, or response size is invalid.</exception>
    public FdoOwnerResponse Process(ushort protocolVersion, FdoTo2MessageType messageType, ReadOnlyMemory<byte> body)
    {
        lock (_sync)
        {
            if (_phase is Phase.Complete or Phase.Closed)
            {
                throw new InvalidOperationException("The FDO 1.1 Owner session already ended.");
            }

            bool completed = false;
            try
            {
                if (protocolVersion != Version)
                {
                    throw new CborContentException("The request does not match the FDO 1.1 Owner turn.");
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

                ushort responseLimit = _deviceMessageLimit;
                FdoOwnerResponse response = keepalive ? ProcessServiceInfo(body) : _phase switch
                {
                    Phase.Hello => ProcessHello(body),
                    Phase.Entries => ProcessEntry(body),
                    Phase.Proof => ProcessProof(body),
                    Phase.Ready => ProcessReady(body),
                    Phase.ServiceInfo => ProcessServiceInfo(body),
                    _ => ProcessDone(body),
                };
                if (response.EncodedBody.Length > responseLimit)
                {
                    throw new CborContentException("The Owner response exceeds the Device's message limit.");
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

    private FdoOwnerResponse AcceptDeviceError(ReadOnlyMemory<byte> body)
    {
        if (_lastResponseType is not { } previous || body.IsEmpty || body.Length > ushort.MaxValue)
        {
            throw new CborContentException("The FDO 1.1 Device Error has no preceding response or valid body.");
        }

        byte[]? opened = _channel?.Open(body);
        try
        {
            FdoErrorMessageCodec.ErrorMessage error = new FdoErrorMessageCodec().DecodeFdo11(
                opened is null ? body : opened);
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
        bool dh = FdoKeyExchangeSuites.IsDh(hello.KeyExchangeSuite);
        bool matches = dh
            ? FdoKeyExchangeSuites.IsAsym(_exchangeSuite) &&
                hello.KeyExchangeSuite == FdoKeyExchangeSuites.GetFdo11DhForAsym(_exchangeSuite)
            : hello.KeyExchangeSuite == _exchangeSuite;
        if (!matches || hello.SignatureInfo.Type != (int)_deviceAlgorithm)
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
        _exchange = dh
            ? FdoKeyExchangeSuites.CreateFdo11Dh(hello.KeyExchangeSuite)
            : FdoPairedProtocol.CreateOwnerExchange(_exchangeSuite, _signingKey);
        ReadOnlyMemory<byte> proof = Fdo11To2OwnerProofCodec.Encode(_voucher, body, _ownerNonce,
            hello.SignatureInfo, _exchange.ExportParameter(), ushort.MaxValue, _digestAlgorithm, _signingKey);
        _deviceMessageLimit = hello.MaxDeviceMessageSize == 0 ? ushort.MaxValue : hello.MaxDeviceMessageSize;
        _phase = _voucher.Entries.Count == 0 ? Phase.Proof : Phase.Entries;
        return Respond(FdoTo2MessageType.ProveOVHdr11, proof);
    }

    private FdoOwnerResponse ProcessEntry(ReadOnlyMemory<byte> body)
    {
        int index = FdoTo2VoucherEntryCodec.DecodeRequest(_cbor, body);
        if (index != _nextEntry)
        {
            throw new CborContentException("The Device did not request the next voucher entry in order.");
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
        Fdo11To2DeviceProofCodec.VerifiedProof proof = Fdo11To2DeviceProofCodec.Verify(
            body, _voucher.Header.DeviceGuid.Span, _ownerNonce, _deviceKey, _deviceAlgorithm);
        _setupNonce = proof.SetupNonce;
        using IFdoPairedKeyExchange exchange = _exchange!;
        _exchange = null;
        _channel = Fdo11To2Protection.Create(
            FdoTo2PairedRole.Owner, _cipher, exchange, proof.KeyExchange.Span, _deviceMessageLimit);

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
        return Respond(FdoTo2MessageType.SetupDevice11, _channel.Seal(setup));
    }

    private FdoOwnerResponse ProcessReady(ReadOnlyMemory<byte> body)
    {
        byte[] plaintext = _channel!.Open(body);
        try
        {
            FdoTo2ServiceInfoCodec.Fdo11DeviceReady ready = _serviceCodec.DecodeFdo11DeviceReady(plaintext);
            if (ready.MaxOwnerServiceInfoSize is < 4)
            {
                throw new CborContentException("The Device ServiceInfo limit is too small.");
            }

            CheckReadyDisposition(ready.ReplacementHmac);
            _serviceState = new FdoTo2ServiceInfoState(_ownerNonce, ServiceInfoLimit,
                ready.MaxOwnerServiceInfoSize ?? ServiceInfoLimit, protocolVersion: FdoProtocolVersion.V11);
            _phase = Phase.ServiceInfo;
            return Respond(FdoTo2MessageType.OwnerServiceInfoReady11,
                _channel.Seal(_serviceCodec.EncodeFdo11OwnerReady(ServiceInfoLimit)));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private void CheckReadyDisposition(FdoHashValue? hmac)
    {
        if (_replacementHeader is { } header)
        {
            FdoHashAlgorithm expected = FdoInitializationFields.HmacAlgorithm(FdoInitializationFields.SelectHmac(
                FdoInitializationFields.GetKeyType(_deviceKey),
                FdoInitializationFields.GetKeyType(header.ManufacturerKey)));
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

    private FdoOwnerResponse ProcessServiceInfo(ReadOnlyMemory<byte> body)
    {
        byte[] plaintext = _channel!.Open(body);
        try
        {
            bool keepalive = _phase == Phase.Done;
            FdoTo2ServiceInfoCodec.DeviceServiceInfo inventory = _serviceState!.RecordDevice(plaintext);
            if (!keepalive)
            {
                _inventory.Append(inventory.ServiceInfo);
                if (!inventory.IsMoreServiceInfo)
                {
                    ValidateInventory();
                }
            }

            bool done = !inventory.IsMoreServiceInfo;
            ReadOnlyMemory<byte> reply = _serviceCodec.EncodeOwner(false, done, []);
            _serviceState.RecordOwner(reply);
            if (done)
            {
                _phase = Phase.Done;
            }

            return Respond(FdoTo2MessageType.OwnerServiceInfo11, _channel.Seal(reply));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private void ValidateInventory()
    {
        var entries = _inventory.Take();
        try
        {
            _ = Fdo11DeviceModuleInventory.Read(entries, maxModules: 256);
        }
        finally
        {
            foreach (FdoServiceInfoCodec.Entry entry in entries)
            {
                FdoSecretBuffer.ClearOwned(entry.EncodedValue);
            }
        }
    }

    private FdoOwnerResponse ProcessDone(ReadOnlyMemory<byte> body)
    {
        byte[] plaintext = _channel!.Open(body);
        try
        {
            _serviceState!.RecordDone(plaintext);
            if (_replacementHeader is { } header)
            {
                FdoHashValue hmac = _replacementHmac!;
                ReadOnlyMemory<byte> voucher = Fdo11VoucherCodec.EncodeNew(
                    header.EncodedTag, hmac, _voucher.EncodedCertificateChain);
                PendingReplacement = new FdoOwnerReplacementCommit(
                    RunId, _voucher.Header.DeviceGuid, header.DeviceGuid, header.EncodedTag, hmac.Encode(), voucher);
            }

            ReadOnlyMemory<byte> done = _channel.Seal(FdoTo2CompletionCodec.EncodeFdo11Completion(_setupNonce));
            _channel.Dispose();
            _phase = Phase.Complete;
            return Respond(FdoTo2MessageType.Done2, done);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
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
        _inventory.Clear();
        _deviceKey.Dispose();
        _phase = Phase.Closed;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        lock (_sync)
        {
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
        Complete = 6,
        Closed = 7,
    }
}
