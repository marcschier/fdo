// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Serialization;
using Fdo.Transport;

namespace Fdo.Cryptography;

/// <summary>
/// Checks a version-selected voucher header and its ordered ownership entries.
/// Internal consistency does not establish supply-chain trust or verify the
/// Owner's separate proof. Only the supported X.509-encoded EC and RSA keys are accepted.
/// </summary>
[UnsupportedOSPlatform("browser")]
internal sealed class FdoOwnershipVoucherChainVerifier : IDisposable
{
    private const int GuidLength = 16;
    private readonly FdoCborCodec _cbor;
    private readonly FdoPublicKeyCodec _keys;
    private readonly FdoCoseSign1Codec _signatures;
    private readonly FdoCertificateChainHash _certificateChains;
    private readonly int _entryCount;
    private readonly int _keyType;
    private readonly int _keyEncoding;
    private readonly FdoCoseSignatureAlgorithm _keyAlgorithm;
    private readonly ReadOnlyMemory<byte> _header;
    private readonly ReadOnlyMemory<byte> _guid;
    private readonly ReadOnlyMemory<byte> _manufacturerKey;
    private readonly byte[] _headerInfo;
    private readonly FdoHashValue _headerHmac;
    private readonly FdoHashValue? _deviceCertificateChainHash;
    private readonly FdoProtocolVersion _version;
    private ReadOnlyMemory<byte> _previousHashInput;
    private FdoPublicKeyCodec.DecodedKey? _currentKey;
    private FdoHashAlgorithm? _previousHashAlgorithm;
    private int _nextEntry;
    private bool _deviceCredentialsChecked;
    private bool _closed;

    /// <summary>
    /// Starts an untrusted chain. The header tag includes its byte-string
    /// wrapper; the HMAC is the exact encoded FDO HMac value.
    /// </summary>
    /// <param name="encodedHeaderTag">The exact voucher header, including its CBOR byte-string wrapper.</param>
    /// <param name="encodedHeaderHmac">The encoded voucher header HMAC.</param>
    /// <param name="entryCount">The number of voucher entries.</param>
    /// <param name="maxEncodedBytes">The maximum size of the encoded value, in bytes.</param>
    /// <param name="maxDepth">The maximum permitted CBOR nesting depth.</param>
    /// <param name="maxItems">The maximum number of CBOR items to process.</param>
    /// <param name="version">The expected voucher version. Defaults to FDO 2.0.</param>
    public FdoOwnershipVoucherChainVerifier(
        ReadOnlyMemory<byte> encodedHeaderTag,
        ReadOnlyMemory<byte> encodedHeaderHmac,
        int entryCount,
        int maxEncodedBytes = ushort.MaxValue,
        int maxDepth = 32,
        int maxItems = ushort.MaxValue,
        FdoProtocolVersion? version = null)
    {
        if (entryCount is < 0 or > byte.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(entryCount));
        }

        _cbor = new FdoCborCodec(maxEncodedBytes, maxDepth, maxItems);
        _version = version ?? FdoProtocolVersion.V20;
        _keys = new FdoPublicKeyCodec(maxEncodedBytes, maxDepth, maxItems, _version == FdoProtocolVersion.V11);
        _signatures = new FdoCoseSign1Codec(maxEncodedBytes, maxDepth, maxItems);
        _certificateChains = new FdoCertificateChainHash(maxEncodedBytes, maxItems);
        _entryCount = entryCount;
        if (_version == FdoProtocolVersion.V11)
        {
            Fdo11VoucherHeader parsed = Fdo11VoucherHeader.Decode(encodedHeaderTag, _cbor);
            _header = parsed.Contents;
            _guid = parsed.DeviceGuid;
            _manufacturerKey = parsed.ManufacturerKey;
            _deviceCertificateChainHash = parsed.CertificateChainHash;
            _headerInfo = FdoOwnershipVoucherHeader.CreateHeaderInfo(_guid.Span, parsed.DeviceInfo);
        }
        else if (_version == FdoProtocolVersion.V20)
        {
            FdoOwnershipVoucherHeader parsed = FdoOwnershipVoucherHeader.Decode(encodedHeaderTag, _cbor);
            _header = parsed.Contents;
            _guid = parsed.Guid;
            _manufacturerKey = parsed.ManufacturerKey;
            _deviceCertificateChainHash = parsed.CertificateChainHash;
            _headerInfo = parsed.CreateHeaderInfo();
        }
        else
        {
            throw new ArgumentOutOfRangeException(nameof(version), "The Ownership Voucher version is not supported.");
        }

        ReadOnlyMemory<byte> encodedHmac = _cbor.ValidateAndCopy(encodedHeaderHmac);
        _headerHmac = FdoHashValue.Decode(encodedHmac);
        if (!_headerHmac.IsHmac)
        {
            throw new CborContentException("An ownership voucher header requires an HMAC.");
        }

        _previousHashInput = FdoOwnershipVoucherHeader.CreateInitialEntryHashInput(_header.Span, encodedHmac.Span);
        FdoPublicKeyCodec.DecodedKey manufacturer = _keys.Decode(_manufacturerKey);
        _manufacturerKey = manufacturer.Encoded;
        _keyType = manufacturer.KeyType;
        _keyEncoding = manufacturer.KeyEncoding;
        _keyAlgorithm = manufacturer.Algorithm;
        _currentKey = manufacturer;
    }

    /// <summary>
    /// Checks the ordered certificate contents against this voucher header and
    /// returns an owned encoding. The header may still be untrusted. A match
    /// does not validate certificates, establish Device trust, or verify proof
    /// of possession; the role must bind those checks to this same run.
    /// </summary>
    /// <param name="encodedChain">The encoded certificate chain.</param>
    /// <exception cref="CryptographicException">
    /// The Device certificate chain does not match the voucher header.
    /// </exception>
    public ReadOnlyMemory<byte> CheckDeviceCertificateChain(ReadOnlyMemory<byte> encodedChain)
    {
        ThrowIfClosed();
        bool completed = false;
        try
        {
            ReadOnlyMemory<byte> owned = _cbor.ValidateAndCopy(encodedChain);
            FdoHashValue expected = _deviceCertificateChainHash ??
                throw new CryptographicException("The Ownership Voucher has no Device certificate-chain digest.");
            if (_version == FdoProtocolVersion.V11)
            {
                Fdo11VoucherCodec.VerifyCertificateChainHash(owned, expected);
            }
            else if (!_certificateChains.Verify(expected.Algorithm, owned, expected))
            {
                throw new CryptographicException("The Device certificate chain does not match the voucher header.");
            }

            completed = true;
            return owned;
        }
        finally
        {
            if (!completed)
            {
                Dispose();
            }
        }
    }

    /// <summary>
    /// Checks the received header against the Device's provisioned GUID,
    /// manufacturer-key hash, and HMAC secret. It does not verify the Owner's
    /// proof or, when rendezvous was used, the signed redirect.
    /// </summary>
    /// <param name="expectedGuid">The independently known Device GUID.</param>
    /// <param name="expectedManufacturerKeyHash">The provisioned hash of the manufacturer key.</param>
    /// <param name="expectedHmacAlgorithm">The HMAC algorithm required by the provisioned credential.</param>
    /// <param name="deviceHmacSecret">The Device's voucher HMAC key.</param>
    /// <exception cref="CryptographicException">The ownership voucher header HMAC did not verify.</exception>
    public void CheckDeviceCredentials(
        ReadOnlySpan<byte> expectedGuid,
        FdoHashValue expectedManufacturerKeyHash,
        FdoHashAlgorithm expectedHmacAlgorithm,
        ReadOnlySpan<byte> deviceHmacSecret)
    {
        ThrowIfClosed();
        bool completed = false;
        try
        {
            FdoDeviceHmacSecretPolicy.ValidateLength(expectedHmacAlgorithm, deviceHmacSecret.Length);
            CheckDeviceAnchors(expectedGuid, expectedManufacturerKeyHash);

            if (!_headerHmac.MatchesHmac(expectedHmacAlgorithm, deviceHmacSecret, _header.Span))
            {
                throw new CryptographicException("The ownership voucher header HMAC did not verify.");
            }

            _deviceCredentialsChecked = true;
            completed = true;
        }
        finally
        {
            if (!completed)
            {
                Dispose();
            }
        }
    }

    /// <summary>
    /// Checks the Device anchors and compares the header HMAC computed by
    /// the host without requesting the secret bytes.
    /// </summary>
    /// <param name="expectedGuid">The independently known Device GUID.</param>
    /// <param name="expectedManufacturerKeyHash">The provisioned hash of the manufacturer key.</param>
    /// <param name="expectedHmacAlgorithm">The HMAC algorithm required by the provisioned credential.</param>
    /// <param name="computeHmac">The host callback that computes the voucher HMAC without exporting its key.</param>
    /// <param name="cancellationToken">A token that cancels the operation.</param>
    /// <exception cref="CryptographicException">The ownership voucher header HMAC did not verify.</exception>
    public async ValueTask CheckDeviceCredentialsAsync(
        ReadOnlyMemory<byte> expectedGuid,
        FdoHashValue expectedManufacturerKeyHash,
        FdoHashAlgorithm expectedHmacAlgorithm,
        Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<ReadOnlyMemory<byte>>> computeHmac,
        CancellationToken cancellationToken)
    {
        ThrowIfClosed();
        bool completed = false;
        try
        {
            ArgumentNullException.ThrowIfNull(computeHmac);
            _ = FdoDeviceHmacSecretPolicy.GetRequiredLength(expectedHmacAlgorithm);
            CheckDeviceAnchors(expectedGuid.Span, expectedManufacturerKeyHash);
            if (_headerHmac.Algorithm != expectedHmacAlgorithm)
            {
                throw new CryptographicException("The ownership voucher header HMAC did not verify.");
            }

            cancellationToken.ThrowIfCancellationRequested();
            ReadOnlyMemory<byte> result = await computeHmac(
                _header.ToArray(), cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            int expectedLength = expectedHmacAlgorithm == FdoHashAlgorithm.HmacSha256
                ? FdoHashValue.Sha256SizeInBytes : FdoHashValue.Sha384SizeInBytes;
            if (result.Length != expectedLength)
            {
                throw new CryptographicException("The ownership voucher header HMAC did not verify.");
            }

            byte[] computed = result.ToArray();
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!_headerHmac.MatchesComputedHmac(expectedHmacAlgorithm, computed))
                {
                    throw new CryptographicException("The ownership voucher header HMAC did not verify.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(computed);
            }

            _deviceCredentialsChecked = true;
            completed = true;
        }
        finally
        {
            if (!completed)
            {
                Dispose();
            }
        }
    }

    /// <summary>
    /// Verifies the next complete tagged COSE_Sign1 entry and advances to its
    /// signed next-owner key. A failed check closes the verifier.
    /// </summary>
    /// <param name="index">The zero-based index of the entry or page.</param>
    /// <param name="encodedEntry">The exact encoded voucher entry.</param>
    /// <exception cref="InvalidOperationException">The ownership voucher entry is out of order.</exception>
    /// <exception cref="CryptographicException">
    /// The ownership voucher header-info hash did not verify. The ownership voucher previous-entry hash did not verify.
    /// The ownership voucher public-key type or algorithm changed within the chain.
    /// </exception>
    public void AppendEntry(int index, ReadOnlyMemory<byte> encodedEntry)
    {
        ThrowIfClosed();
        FdoPublicKeyCodec.DecodedKey? nextKey = null;
        bool completed = false;
        try
        {
            if (index != _nextEntry || _nextEntry >= _entryCount)
            {
                throw new InvalidOperationException("The ownership voucher entry is out of order.");
            }

            ReadOnlyMemory<byte> entry = _cbor.ValidateAndCopy(encodedEntry);
            ReadOnlyMemory<byte> payload = _currentKey!.VerifySignature(
                _signatures, FdoSignatureOperation.OVEntry, entry, _version);
            var reader = new CborReader(payload, CborConformanceMode.Strict);
            RequireArray(reader, 4);
            FdoHashValue previousHash = FdoHashValue.Decode(reader.ReadEncodedValue());
            FdoHashValue headerInfoHash = FdoHashValue.Decode(reader.ReadEncodedValue());
            ReadExtra(reader);
            ReadOnlyMemory<byte> encodedNextKey = reader.ReadEncodedValue();
            reader.ReadEndArray();

            if (previousHash.IsHmac ||
                (_previousHashAlgorithm is FdoHashAlgorithm selected && previousHash.Algorithm != selected) ||
                !previousHash.MatchesDigest(previousHash.Algorithm, _previousHashInput.Span))
            {
                throw new CryptographicException("The ownership voucher previous-entry hash did not verify.");
            }

            if (headerInfoHash.IsHmac ||
                !headerInfoHash.MatchesDigest(headerInfoHash.Algorithm, _headerInfo))
            {
                throw new CryptographicException("The ownership voucher header-info hash did not verify.");
            }

            nextKey = _keys.Decode(encodedNextKey);
            if (nextKey.KeyType != _keyType || nextKey.Algorithm != _keyAlgorithm)
            {
                throw new CryptographicException("The ownership voucher public-key type or algorithm changed within the chain.");
            }

            if (_version == FdoProtocolVersion.V11 && nextKey.KeyEncoding != _keyEncoding)
            {
                throw new CryptographicException("The FDO 1.1 public-key encoding changed within the voucher chain.");
            }

            _currentKey.Dispose();
            _currentKey = nextKey;
            nextKey = null;
            _previousHashAlgorithm = previousHash.Algorithm;
            _previousHashInput = entry;
            _nextEntry++;
            completed = true;
        }
        finally
        {
            nextKey?.Dispose();
            if (!completed)
            {
                Dispose();
            }
        }
    }

    /// <summary>
    /// Completes internal chain checks and compares the final key with the
    /// advertised Owner key. This alone does not establish trust.
    /// </summary>
    /// <param name="advertisedOwnerKey">The encoded public key advertised by the Owner.</param>
    /// <returns>The verified previous-entry hash algorithm, or null for a zero-entry voucher.</returns>
    public FdoHashAlgorithm? CompleteInternalConsistency(ReadOnlyMemory<byte> advertisedOwnerKey)
    {
        Complete(advertisedOwnerKey, requireDeviceCredentials: false);
        return _previousHashAlgorithm;
    }

    internal bool CurrentOwnerMatches(FdoPublicKeyCodec.DecodedKey owner)
    {
        ThrowIfClosed();
        return _currentKey!.HasSamePublicKey(owner);
    }

    /// <summary>
    /// Completes the non-remanufacturing Owner checks and binds the supplied
    /// certificate chain to this header. Manufacturer and Device trust remain
    /// the caller's responsibility.
    /// </summary>
    /// <param name="ownerKey">The Owner public key that anchors verification.</param>
    /// <param name="encodedDeviceCertificateChain">The exact encoded Device attestation chain from the voucher.</param>
    /// <exception cref="InvalidOperationException">Paired onboarding requires at least one voucher entry.</exception>
    public CheckedOwnerVoucher CompleteOwnerChecks(
        ReadOnlyMemory<byte> ownerKey,
        ReadOnlyMemory<byte> encodedDeviceCertificateChain)
    {
        ThrowIfClosed();
        try
        {
            if (_entryCount == 0)
            {
                throw new InvalidOperationException("Paired onboarding requires at least one voucher entry.");
            }

            return CompleteOwnerCore(ownerKey, encodedDeviceCertificateChain);
        }
        finally
        {
            Dispose();
        }
    }

    internal CheckedOwnerVoucher CompleteInitialFdo11OwnerChecks(ReadOnlyMemory<byte> encodedDeviceCertificateChain)
    {
        ThrowIfClosed();
        try
        {
            if (_version != FdoProtocolVersion.V11 || _entryCount != 0)
            {
                throw new InvalidOperationException("An initial FDO 1.1 Owner must have a zero-entry voucher.");
            }

            return CompleteOwnerCore(_manufacturerKey, encodedDeviceCertificateChain);
        }
        finally
        {
            Dispose();
        }
    }

    private CheckedOwnerVoucher CompleteOwnerCore(
        ReadOnlyMemory<byte> ownerKey, ReadOnlyMemory<byte> encodedDeviceCertificateChain)
    {
        ReadOnlyMemory<byte> checkedChain = CheckDeviceCertificateChain(encodedDeviceCertificateChain);
        ReadOnlyMemory<byte> exactOwnerKey = Complete(ownerKey, requireDeviceCredentials: false);
        return new CheckedOwnerVoucher(_guid, _manufacturerKey, checkedChain, exactOwnerKey);
    }

    /// <summary>
    /// Completes the ordered voucher checks and returns its final Owner key.
    /// The caller must still establish manufacturer and Device trust and
    /// verify the Owner's separate signature.
    /// </summary>
    /// <param name="encodedDeviceCertificateChain">The exact encoded Device attestation chain from the voucher.</param>
    /// <exception cref="InvalidOperationException">
    /// Rendezvous requires a complete voucher with at least one entry.
    /// </exception>
    public CheckedRendezvousVoucher CompleteRendezvousChecks(
        ReadOnlyMemory<byte> encodedDeviceCertificateChain)
    {
        ThrowIfClosed();
        try
        {
            if (_entryCount == 0 || _nextEntry != _entryCount)
            {
                throw new InvalidOperationException("Rendezvous requires a complete voucher with at least one entry.");
            }

            ReadOnlyMemory<byte> ownerKey = _currentKey!.Encoded.ToArray();
            CheckedOwnerVoucher voucher = CompleteOwnerChecks(ownerKey, encodedDeviceCertificateChain);
            return new CheckedRendezvousVoucher(voucher, ownerKey);
        }
        finally
        {
            Dispose();
        }
    }

    /// <summary>
    /// Requires the Device credential checks as well as internal chain checks.
    /// The caller must still verify the Owner proof using this same key.
    /// </summary>
    /// <param name="advertisedOwnerKey">The encoded public key advertised by the Owner.</param>
    public ReadOnlyMemory<byte> CompleteDeviceChecks(ReadOnlyMemory<byte> advertisedOwnerKey) =>
        Complete(advertisedOwnerKey, requireDeviceCredentials: true);

    public void Dispose()
    {
        _currentKey?.Dispose();
        _currentKey = null;
        _closed = true;
    }

    public sealed record CheckedOwnerVoucher(
        ReadOnlyMemory<byte> Guid,
        ReadOnlyMemory<byte> ManufacturerKey,
        ReadOnlyMemory<byte> DeviceCertificateChain,
        ReadOnlyMemory<byte> OwnerKey);

    public sealed record CheckedRendezvousVoucher(
        CheckedOwnerVoucher Voucher,
        ReadOnlyMemory<byte> OwnerKey);

    private void CheckDeviceAnchors(ReadOnlySpan<byte> expectedGuid, FdoHashValue expectedManufacturerKeyHash)
    {
        ArgumentNullException.ThrowIfNull(expectedManufacturerKeyHash);
        if (expectedGuid.Length != GuidLength)
        {
            throw new ArgumentException("The provisioned Device GUID must contain 16 bytes.", nameof(expectedGuid));
        }

        if (!CryptographicOperations.FixedTimeEquals(_guid.Span, expectedGuid))
        {
            throw new CryptographicException("The ownership voucher GUID does not match the Device credential.");
        }

        if (expectedManufacturerKeyHash.IsHmac ||
            !expectedManufacturerKeyHash.MatchesDigest(
                expectedManufacturerKeyHash.Algorithm, _manufacturerKey.Span))
        {
            throw new CryptographicException("The ownership voucher manufacturer key does not match the Device credential.");
        }
    }

    private ReadOnlyMemory<byte> Complete(ReadOnlyMemory<byte> advertisedOwnerKey, bool requireDeviceCredentials)
    {
        ThrowIfClosed();
        try
        {
            if (_nextEntry != _entryCount)
            {
                throw new InvalidOperationException("The ownership voucher chain is incomplete.");
            }

            if (requireDeviceCredentials && !_deviceCredentialsChecked)
            {
                throw new InvalidOperationException("The Device credential checks have not completed.");
            }

            using FdoPublicKeyCodec.DecodedKey owner = _keys.Decode(advertisedOwnerKey);
            if (!CurrentOwnerMatches(owner))
            {
                throw new CryptographicException("The advertised Owner key does not match the voucher chain.");
            }

            return _currentKey!.Encoded;
        }
        finally
        {
            Dispose();
        }
    }

    private void ReadExtra(CborReader reader)
    {
        if (reader.PeekState() == CborReaderState.Null)
        {
            reader.ReadNull();
            return;
        }

        ReadOnlyMemory<byte> encoded = _cbor.ValidateEmbeddedValueAndCopy(ReadByteString(reader));
        var extra = new CborReader(encoded, CborConformanceMode.Strict);
        if (extra.PeekState() != CborReaderState.StartMap)
        {
            throw new CborContentException("An ownership voucher extra field must contain a CBOR map.");
        }

        int count = extra.ReadStartMap()
            ?? throw new CborContentException("The ownership voucher extra map must have a definite length.");
        for (int i = 0; i < count; i++)
        {
            if (extra.PeekState() == CborReaderState.NegativeInteger)
            {
                extra.ReadCborNegativeIntegerRepresentation();
            }
            else
            {
                ReadUnsigned(extra);
            }

            ReadByteString(extra);
        }

        extra.ReadEndMap();
    }

    private static void RequireArray(CborReader reader, int count)
    {
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != count)
        {
            throw new CborContentException("The ownership voucher array has the wrong number of fields.");
        }
    }

    private static ulong ReadUnsigned(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.UnsignedInteger)
        {
            throw new CborContentException("An ownership voucher integer must be unsigned.");
        }

        return reader.ReadUInt64();
    }

    private static ReadOnlyMemory<byte> ReadByteString(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.ByteString)
        {
            throw new CborContentException("The ownership voucher field must be a byte string.");
        }

        return reader.ReadDefiniteLengthByteString();
    }

    private void ThrowIfClosed() => ObjectDisposedException.ThrowIf(_closed, this);
}
