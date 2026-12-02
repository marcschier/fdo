// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Formats.Cbor;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Fdo.Cryptography;
using Fdo.Transport;

namespace Fdo.Serialization;

/// <summary>
/// Encodes FDO public keys using SubjectPublicKeyInfo, an ECDSA X5CHAIN, or FDO 1.1 COSE_Key.
/// </summary>
[UnsupportedOSPlatform("browser")]
public sealed class FdoPublicKeyCodec
{
    private const int X509Encoding = 1;
    private const int X5ChainEncoding = 2;
    private const int CoseKeyEncoding = 3;
    internal const int Rsa2048Restricted = 1;
    internal const int RsaPkcs = 5;
    internal const int RsaPss = 6;
    private const int Secp256R1 = 10;
    private const int Secp384R1 = 11;
    private const string EcPublicKeyOid = "1.2.840.10045.2.1";
    private const string RsaEncryptionOid = "1.2.840.113549.1.1.1";
    private const string P256Oid = "1.2.840.10045.3.1.7";
    private const string P384Oid = "1.3.132.0.34";
    private readonly FdoCborCodec _cbor;
    private readonly bool _allowFdo11CoseKey;

    /// <summary>Creates a codec for the supported EC and RSA key formats.</summary>
    public FdoPublicKeyCodec()
        : this(ushort.MaxValue, 32, ushort.MaxValue)
    {
    }

    internal FdoPublicKeyCodec(bool allowFdo11CoseKey)
        : this(ushort.MaxValue, 32, ushort.MaxValue, allowFdo11CoseKey)
    {
    }

    internal FdoPublicKeyCodec(int maxEncodedBytes, int maxDepth, int maxItems, bool allowFdo11CoseKey = false)
    {
        _cbor = new FdoCborCodec(maxEncodedBytes, maxDepth, maxItems);
        _allowFdo11CoseKey = allowFdo11CoseKey;
    }

    /// <summary>
    /// Returns an owned public key and the exact encoded FDO PublicKey bytes.
    /// The caller must dispose the returned key and establish its provenance.
    /// </summary>
    /// <param name="encoded">The encoded CBOR value to read or verify.</param>
    /// <exception cref="CborContentException">
    /// An FDO PublicKey must contain three fields. An X.509 FDO public key body must be a byte string.
    /// </exception>
    /// <exception cref="NotSupportedException">
    /// The FDO public key encoding is not supported for this key type. The FDO public key type is not supported.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// The FDO public key has trailing SubjectPublicKeyInfo data. The FDO public key type does not match its named
    /// curve.
    /// </exception>
    internal DecodedKey Decode(ReadOnlyMemory<byte> encoded)
    {
        ReadOnlyMemory<byte> copy = _cbor.ValidateAndCopy(encoded);
        var reader = new CborReader(copy, CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != 3)
        {
            throw new CborContentException("An FDO PublicKey must contain three fields.");
        }

        ulong keyType = ReadUnsigned(reader);
        if (keyType is not (Rsa2048Restricted or RsaPkcs or Secp256R1 or Secp384R1) &&
            !(keyType == RsaPss && _allowFdo11CoseKey))
        {
            throw new NotSupportedException("The FDO public key type is not supported.");
        }
        ulong encoding = ReadUnsigned(reader);
        if (_allowFdo11CoseKey && encoding == CoseKeyEncoding)
        {
            ReadOnlyMemory<byte> body = reader.ReadEncodedValue();
            reader.ReadEndArray();
            return keyType is Rsa2048Restricted or RsaPkcs or RsaPss
                ? DecodeFdo11CoseRsa((int)keyType, copy, body)
                : DecodeFdo11CoseKey((int)keyType, copy, body);
        }

        ReadOnlyMemory<byte> subjectPublicKeyInfo;
        IReadOnlyList<ReadOnlyMemory<byte>>? certificates = null;
        bool rsa = keyType is Rsa2048Restricted or RsaPkcs or RsaPss;
        bool restrictRsaKeyTransport = false;
        if (encoding == X509Encoding)
        {
            if (reader.PeekState() != CborReaderState.ByteString)
            {
                throw new CborContentException("An X.509 FDO public key body must be a byte string.");
            }

            subjectPublicKeyInfo = reader.ReadDefiniteLengthByteString();
        }
        else if (encoding == X5ChainEncoding && (!rsa || _allowFdo11CoseKey))
        {
            certificates = new FdoX5ChainCodec().Decode(reader.ReadEncodedValue());
            using X509Certificate2 leaf = FdoDerEncoding.LoadCertificate(certificates[0]);
            RequireEndEntity(leaf);
            if (rsa)
            {
                restrictRsaKeyTransport = RestrictsRsaCertificateUsage(leaf, pss: keyType == RsaPss);
            }

            subjectPublicKeyInfo = FdoDerEncoding.ExportSubjectPublicKeyInfo(leaf.PublicKey);
            for (int i = 1; i < certificates.Count; i++)
            {
                using X509Certificate2 attached = FdoDerEncoding.LoadCertificate(certificates[i]);
            }
        }
        else
        {
            throw new NotSupportedException("The FDO public key encoding is not supported for this key type.");
        }

        reader.ReadEndArray();
        if (rsa)
        {
            return DecodeRsa((int)keyType, copy, subjectPublicKeyInfo, certificates, restrictRsaKeyTransport);
        }

        string curveOid = keyType == Secp256R1 ? P256Oid : P384Oid;
        FdoCoseSignatureAlgorithm algorithm = keyType == Secp256R1
            ? FdoCoseSignatureAlgorithm.ES256 : FdoCoseSignatureAlgorithm.ES384;
        RequireDerEcSubjectPublicKeyInfo(subjectPublicKeyInfo, curveOid);
        ECDsa key = ECDsa.Create();
        bool completed = false;
        try
        {
            key.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo.Span, out int bytesRead);
            if (bytesRead != subjectPublicKeyInfo.Length)
            {
                throw new CryptographicException("The FDO public key has trailing SubjectPublicKeyInfo data.");
            }

            ECCurve curve = key.ExportParameters(false).Curve;
            if (!curve.IsNamed || !string.Equals(curve.Oid.Value, curveOid, StringComparison.Ordinal))
            {
                throw new CryptographicException("The FDO public key type does not match its named curve.");
            }

            var result = new DecodedKey((int)keyType, algorithm, copy, key, (int)encoding, certificates);
            completed = true;
            return result;
        }
        finally
        {
            if (!completed)
            {
                key.Dispose();
            }
        }
    }

    /// <summary>Encodes the public portion of a P-256 or P-384 key as an FDO PublicKey.</summary>
    /// <remarks>
    /// This conversion does not establish trust. The host must authenticate
    /// the configured key independently of any received voucher.
    /// </remarks>
    /// <param name="key">The independently configured public or private ECDSA key.</param>
    /// <returns>The CBOR-encoded FDO PublicKey containing X.509 SubjectPublicKeyInfo.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="NotSupportedException">The key does not use a supported named curve.</exception>
    public ReadOnlyMemory<byte> Encode(ECDsa key)
    {
        FdoGuard.ThrowIfNull(key);
        return EncodeKey(GetEcKeyType(key), key.ExportSubjectPublicKeyInfo());
    }

    /// <summary>Encodes a P-256 or P-384 public key as an FDO 1.1 COSE EC2 key with both coordinates.</summary>
    /// <param name="key">The independently configured ECDSA key.</param>
    /// <exception cref="CryptographicException">The EC public key does not supply both coordinates.</exception>
    public ReadOnlyMemory<byte> EncodeFdo11CoseKey(ECDsa key)
    {
        FdoGuard.ThrowIfNull(key);
        int keyType = GetEcKeyType(key);
        ECPoint point = key.ExportParameters(false).Q;
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(3);
        writer.WriteInt32(keyType);
        writer.WriteInt32(CoseKeyEncoding);
        writer.WriteStartMap(4);
        writer.WriteInt32(1);
        writer.WriteInt32(2);
        writer.WriteInt32(-1);
        writer.WriteInt32(keyType == Secp256R1 ? 1 : 2);
        writer.WriteInt32(-2);
        writer.WriteByteString(point.X ?? throw new CryptographicException("The EC public key has no X coordinate."));
        writer.WriteInt32(-3);
        writer.WriteByteString(point.Y ?? throw new CryptographicException("The EC public key has no Y coordinate."));
        writer.WriteEndMap();
        writer.WriteEndArray();
        return _cbor.ValidateAndCopy(writer.Encode());
    }

    private static DecodedKey DecodeFdo11CoseKey(int keyType, ReadOnlyMemory<byte> encoded, ReadOnlyMemory<byte> body)
    {
        bool p256 = keyType == Secp256R1;
        FdoCoseSignatureAlgorithm algorithm = p256 ? FdoCoseSignatureAlgorithm.ES256 : FdoCoseSignatureAlgorithm.ES384;
        var reader = new CborReader(body, CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.StartMap || reader.ReadStartMap() is not (>= 4 and <= 7) ||
            !ReadCoseInteger(reader, 1) || !ReadCoseInteger(reader, 2))
        {
            throw new CborContentException("An FDO COSE public key must use the supported EC2 field set.");
        }

        var (advertisedAlgorithm, _) = ReadCosePublicFields(reader, allowKeyTransport: false);
        if (advertisedAlgorithm is int selected && selected != (int)algorithm)
        {
            throw new CborContentException("The COSE key algorithm must match the FDO key type.");
        }

        if (!ReadCoseInteger(reader, -1) || !ReadCoseInteger(reader, p256 ? 1 : 2) ||
            !ReadCoseInteger(reader, -2))
        {
            throw new CborContentException("The COSE key curve must match the FDO key type.");
        }

        int size = p256 ? 32 : 48;
        byte[] x = ReadCoordinate(reader, size);
        if (!ReadCoseInteger(reader, -3))
        {
            throw new CborContentException("The COSE key must contain the Y coordinate or its parity.");
        }

        bool compressed = reader.PeekState() == CborReaderState.Boolean;
        bool odd = compressed && reader.ReadBoolean();
        byte[]? y = compressed ? null : ReadCoordinate(reader, size);

        if (reader.PeekState() != CborReaderState.EndMap)
        {
            throw new CborContentException("The COSE public key contains extra fields.");
        }

        reader.ReadEndMap();
        ECDsa key = ECDsa.Create(new ECParameters
        {
            Curve = p256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384,
            Q = new ECPoint { X = x, Y = y ?? FdoEc2PublicPoint.ExpandY(x, odd) },
        });
        return new DecodedKey(keyType, algorithm, encoded, key, CoseKeyEncoding);
    }

    private static bool ReadCoseInteger(CborReader reader, int value) =>
        value >= 0
            ? reader.PeekState() == CborReaderState.UnsignedInteger && reader.ReadUInt64() == (ulong)value
            : reader.PeekState() == CborReaderState.NegativeInteger &&
                reader.ReadCborNegativeIntegerRepresentation() == (ulong)(-1 - value);

    private static (int? Algorithm, bool AllowsEncryption) ReadCosePublicFields(
        CborReader reader, bool allowKeyTransport)
    {
        ulong? label = ReadCoseLabel(reader);
        if (label == 2)
        {
            if (reader.PeekState() != CborReaderState.ByteString)
            {
                throw new CborContentException("A COSE key identifier must be a byte string.");
            }

            _ = reader.ReadDefiniteLengthByteString();
            label = ReadCoseLabel(reader);
        }

        int? algorithm = null;
        if (label == 3)
        {
            if (reader.PeekState() != CborReaderState.NegativeInteger)
            {
                throw new CborContentException("A voucher COSE key must identify a supported signature algorithm.");
            }

            ulong encodedAlgorithm = reader.ReadCborNegativeIntegerRepresentation();
            if (encodedAlgorithm > int.MaxValue)
            {
                throw new CborContentException("A voucher COSE key must identify a supported signature algorithm.");
            }

            algorithm = -1 - (int)encodedAlgorithm;
            label = ReadCoseLabel(reader);
        }

        bool allowsEncryption = allowKeyTransport && algorithm is null;
        if (label == 4)
        {
            allowsEncryption = ReadCoseKeyOperations(reader, allowsEncryption);
            label = ReadCoseLabel(reader);
        }

        if (label is not null)
        {
            throw new CborContentException("The voucher COSE key contains an unsupported common label.");
        }

        return (algorithm, allowsEncryption);
    }

    private static ulong? ReadCoseLabel(CborReader reader) =>
        reader.PeekState() == CborReaderState.UnsignedInteger ? reader.ReadUInt64() : null;

    private static bool ReadCoseKeyOperations(CborReader reader, bool allowEncrypt)
    {
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() is not (1 or 2))
        {
            throw new CborContentException("A voucher COSE key must identify its permitted public operations.");
        }

        bool verify = false;
        bool encrypt = false;
        while (reader.PeekState() != CborReaderState.EndArray)
        {
            int operation = reader.PeekState() switch
            {
                CborReaderState.UnsignedInteger => reader.ReadUInt64() switch { 2 => 2, 3 => 3, _ => 0 },
                CborReaderState.TextString => reader.ReadTextString() switch { "verify" => 2, "encrypt" => 3, _ => 0 },
                _ => 0,
            };
            if (operation == 2 && !verify)
            {
                verify = true;
            }
            else if (operation == 3 && allowEncrypt && !encrypt)
            {
                encrypt = true;
            }
            else
            {
                throw new CborContentException("An unsupported or duplicate COSE public operation was specified.");
            }
        }

        reader.ReadEndArray();
        if (!verify)
        {
            throw new CborContentException("The COSE key must allow signature verification.");
        }

        return encrypt;
    }

    private static byte[] ReadCoordinate(CborReader reader, int size)
    {
        if (reader.PeekState() != CborReaderState.ByteString)
        {
            throw new CborContentException("The COSE EC2 coordinate must be a fixed-width byte string.");
        }

        ReadOnlyMemory<byte> coordinate = reader.ReadDefiniteLengthByteString();
        if (coordinate.Length != size)
        {
            throw new CborContentException("The COSE EC2 coordinate has the wrong width for the selected curve.");
        }

        return coordinate.ToArray();
    }

    /// <summary>Encodes a leaf-first DER certificate chain as an ECDSA FDO PublicKey.</summary>
    /// <param name="certificates">The ordered certificates to process.</param>
    /// <remarks>
    /// The first certificate must contain a P-256 or P-384 end-entity key.
    /// The caller authorizes this key and any use of attached certificates.
    /// This conversion does not establish certificate trust or support a CA Owner.
    /// </remarks>
    /// <exception cref="CryptographicException">An FDO X5CHAIN leaf must contain an ECDSA public key.</exception>
    public ReadOnlyMemory<byte> EncodeCertificateChain(IReadOnlyList<ReadOnlyMemory<byte>> certificates)
    {
        var chains = new FdoX5ChainCodec();
        ReadOnlyMemory<byte> body = chains.Encode(certificates);
        using X509Certificate2 leaf = FdoDerEncoding.LoadCertificate(chains.Decode(body)[0]);
        using ECDsa key = leaf.GetECDsaPublicKey()
            ?? throw new CryptographicException("An FDO X5CHAIN leaf must contain an ECDSA public key.");
        ReadOnlyMemory<byte> encoded = EncodeCertificateKey(GetEcKeyType(key), body);
        using DecodedKey verified = Decode(encoded);
        return encoded;
    }

    /// <summary>Encodes a leaf-first DER certificate chain as a version-101 RSA Owner key.</summary>
    /// <param name="certificates">The ordered chain, beginning with an end-entity RSA certificate.</param>
    /// <param name="restricted">Whether a PKCS#1 key must use the RSA2048RESTR parameters.</param>
    /// <remarks>The leaf determines whether the key uses PKCS#1 or PSS. Encoding does not establish trust.</remarks>
    /// <exception cref="CryptographicException">The leaf does not contain the requested RSA key.</exception>
    public ReadOnlyMemory<byte> EncodeFdo11RsaCertificateChain(
        IReadOnlyList<ReadOnlyMemory<byte>> certificates, bool restricted = false)
    {
        var chains = new FdoX5ChainCodec();
        ReadOnlyMemory<byte> body = chains.Encode(certificates);
        using X509Certificate2 leaf = FdoDerEncoding.LoadCertificate(chains.Decode(body)[0]);
        int keyType = leaf.PublicKey.Oid.Value switch
        {
            RsaEncryptionOid => restricted ? Rsa2048Restricted : RsaPkcs,
            FdoRsaPssPublicKey.PssOid when !restricted => RsaPss,
            _ => throw new CryptographicException("The FDO 1.1 X5CHAIN leaf does not contain the requested RSA key."),
        };
        ReadOnlyMemory<byte> encoded = EncodeCertificateKey(keyType, body);
        using DecodedKey verified = new FdoPublicKeyCodec(allowFdo11CoseKey: true).Decode(encoded);
        return encoded;
    }

    private ReadOnlyMemory<byte> EncodeCertificateKey(int keyType, ReadOnlyMemory<byte> body)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(3);
        writer.WriteInt32(keyType);
        writer.WriteInt32(X5ChainEncoding);
        writer.WriteEncodedValue(body.Span);
        writer.WriteEndArray();
        return _cbor.ValidateAndCopy(writer.Encode());
    }

    private static bool RestrictsRsaCertificateUsage(X509Certificate2 leaf, bool pss)
    {
        X509Extension? extension = leaf.Extensions["2.5.29.15"];
        if (extension is null)
        {
            return false;
        }

        var usage = new X509KeyUsageExtension();
        usage.CopyFrom(extension);
        X509KeyUsageFlags flags = usage.KeyUsages;
        if ((flags & X509KeyUsageFlags.DigitalSignature) == 0)
        {
            throw new CryptographicException("The RSA Owner certificate does not permit digital signatures.");
        }

        const X509KeyUsageFlags pssUsage = X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation;
        if (pss && (flags & ~pssUsage) != 0)
        {
            throw new CryptographicException("An RSA-PSS Owner certificate cannot permit non-signature key usages.");
        }

        return (flags & X509KeyUsageFlags.KeyEncipherment) == 0;
    }

    private static void RequireEndEntity(X509Certificate2 leaf)
    {
        foreach (X509Extension extension in leaf.Extensions)
        {
            if (extension.Oid?.Value != "2.5.29.19")
            {
                continue;
            }

            var constraints = new X509BasicConstraintsExtension();
            constraints.CopyFrom(extension);
            if (constraints.CertificateAuthority)
            {
                throw new NotSupportedException("An FDO X5CHAIN CA Owner key is not supported.");
            }
        }
    }

    private static int GetEcKeyType(ECDsa key)
    {
        ECCurve curve = key.ExportParameters(false).Curve;
        return curve.IsNamed ? curve.Oid.Value switch
        {
            P256Oid => Secp256R1,
            P384Oid => Secp384R1,
            _ => throw new NotSupportedException("Only FDO ECDSA P-256 and P-384 public keys are supported."),
        } : throw new NotSupportedException("The FDO public key must use a supported named curve.");

    }

    /// <summary>Encodes an RSA public key as an FDO X.509 SubjectPublicKeyInfo.</summary>
    /// <param name="key">The independently configured public or private RSA key.</param>
    /// <param name="restricted">
    /// Selects RSA2048RESTR instead of RSAPKCS. The restricted form requires a
    /// 2048-bit modulus and public exponent 65537.
    /// </param>
    /// <returns>The CBOR-encoded FDO PublicKey.</returns>
    /// <remarks>This conversion does not establish trust in the key.</remarks>
    public ReadOnlyMemory<byte> EncodeRsa(RSA key, bool restricted = false)
    {
        FdoGuard.ThrowIfNull(key);
        _ = RequireRsaParameters(key, restricted);
        return EncodeKey(restricted ? Rsa2048Restricted : RsaPkcs, key.ExportSubjectPublicKeyInfo());
    }

    /// <summary>Encodes an RSA public key as an FDO 1.1 COSE_Key, without private parameters.</summary>
    /// <param name="key">The independently configured RSA key.</param>
    /// <param name="restricted">Selects RSA2048RESTR instead of RSAPKCS.</param>
    public ReadOnlyMemory<byte> EncodeFdo11CoseKey(RSA key, bool restricted = false) =>
        EncodeCoseRsa(key, restricted ? Rsa2048Restricted : RsaPkcs);

    /// <summary>Encodes a signing-only RSA-PSS public key as a version-101 COSE_Key.</summary>
    /// <param name="key">The independently configured 2048- or 3072-bit RSA key.</param>
    public ReadOnlyMemory<byte> EncodeFdo11RsaPssCoseKey(RSA key) => EncodeCoseRsa(key, RsaPss);

    private ReadOnlyMemory<byte> EncodeCoseRsa(RSA key, int keyType)
    {
        FdoGuard.ThrowIfNull(key);
        var (_, modulus, exponent) = GetValidatedRsaParameters(
            key.KeySize, key.ExportParameters(false), keyType == Rsa2048Restricted);
        bool pss = keyType == RsaPss;
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(3);
        writer.WriteInt32(keyType);
        writer.WriteInt32(CoseKeyEncoding);
        writer.WriteStartMap(pss ? 5 : 3);
        writer.WriteInt32(1);
        writer.WriteInt32(3);
        if (pss)
        {
            writer.WriteInt32(3);
            writer.WriteInt32((int)GetPssAlgorithm(key.KeySize));
            writer.WriteInt32(4);
            writer.WriteStartArray(1);
            writer.WriteInt32(2);
            writer.WriteEndArray();
        }

        writer.WriteInt32(-1);
        writer.WriteByteString(modulus);
        writer.WriteInt32(-2);
        writer.WriteByteString(exponent);
        writer.WriteEndMap();
        writer.WriteEndArray();
        return _cbor.ValidateAndCopy(writer.Encode());
    }

    internal ReadOnlyMemory<byte> EncodeOwnerKey(AsymmetricAlgorithm key, int? expectedKeyType = null) => key switch
    {
        ECDsa ecdsa => Encode(ecdsa),
        RSA rsa when expectedKeyType == RsaPss => EncodeFdo11RsaPss(rsa),
        RSA rsa => EncodeRsa(rsa, expectedKeyType == Rsa2048Restricted),
        _ => throw new NotSupportedException("The Owner key must be a supported ECDSA or RSA key."),
    };

    /// <summary>Encodes the public portion of a signing-only FDO 1.1 RSA-PSS key.</summary>
    /// <param name="key">The independently configured 2048- or 3072-bit RSA key.</param>
    public ReadOnlyMemory<byte> EncodeFdo11RsaPss(RSA key)
    {
        FdoGuard.ThrowIfNull(key);
        _ = RequireRsaParameters(key, restricted: false);
        return EncodeKey(RsaPss, FdoRsaPssPublicKey.Encode(key));
    }

    private ReadOnlyMemory<byte> EncodeKey(int keyType, ReadOnlySpan<byte> subjectPublicKeyInfo)
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(3);
        writer.WriteInt32(keyType);
        writer.WriteInt32(X509Encoding);
        writer.WriteByteString(subjectPublicKeyInfo);
        writer.WriteEndArray();
        return _cbor.ValidateAndCopy(writer.Encode());
    }

    private static DecodedKey DecodeRsa(
        int keyType, ReadOnlyMemory<byte> encoded, ReadOnlyMemory<byte> subjectPublicKeyInfo,
        IReadOnlyList<ReadOnlyMemory<byte>>? certificates, bool restrictRsaKeyTransport)
    {
        RSA key = RSA.Create();
        bool completed = false;
        try
        {
            bool pss = keyType == RsaPss;
            if (pss)
            {
                FdoRsaPssPublicKey.Import(key, subjectPublicKeyInfo);
            }
            else
            {
                RequireDerRsaSubjectPublicKeyInfo(subjectPublicKeyInfo);
                key.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo.Span, out int bytesRead);
                if (bytesRead != subjectPublicKeyInfo.Length)
                {
                    throw new CryptographicException("The FDO public key has trailing SubjectPublicKeyInfo data.");
                }
            }

            FdoCoseSignatureAlgorithm algorithm = RequireRsaParameters(key, keyType == Rsa2048Restricted);
            if (pss)
            {
                algorithm = GetPssAlgorithm(key.KeySize);
            }

            var result = new DecodedKey(keyType, algorithm, encoded, key,
                certificates is null ? X509Encoding : X5ChainEncoding, certificates, pss || restrictRsaKeyTransport);
            completed = true;
            return result;
        }
        finally
        {
            if (!completed)
            {
                key.Dispose();
            }
        }
    }

    private static DecodedKey DecodeFdo11CoseRsa(
        int keyType, ReadOnlyMemory<byte> encoded, ReadOnlyMemory<byte> body)
    {
        var reader = new CborReader(body, CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.StartMap || reader.ReadStartMap() is not (>= 3 and <= 6) ||
            !ReadCoseInteger(reader, 1) || !ReadCoseInteger(reader, 3))
        {
            throw new CborContentException("An FDO RSA COSE public key must use the RSA public field set.");
        }

        bool pss = keyType == RsaPss;
        (int? advertisedAlgorithm, bool allowsEncryption) = ReadCosePublicFields(reader, allowKeyTransport: !pss);
        byte[] modulus = ReadCoseRsaInteger(reader, -1, 384);
        byte[] exponent = ReadCoseRsaInteger(reader, -2, modulus.Length);
        if (reader.PeekState() != CborReaderState.EndMap)
        {
            throw new CborContentException("An RSA COSE public key must not contain extra or private fields.");
        }

        reader.ReadEndMap();
        if (modulus.Length is not (256 or 384) || (modulus[0] & 0x80) == 0 || (modulus[^1] & 1) == 0 ||
            (exponent.Length == modulus.Length && exponent.AsSpan().SequenceCompareTo(modulus) >= 0))
        {
            throw new CryptographicException("The RSA COSE public parameters are invalid.");
        }

        RSA key = RSA.Create();
        bool completed = false;
        try
        {
            key.ImportParameters(new RSAParameters { Modulus = modulus, Exponent = exponent });
            FdoCoseSignatureAlgorithm algorithm = RequireRsaParameters(key, keyType == Rsa2048Restricted);
            if (pss)
            {
                algorithm = GetPssAlgorithm(key.KeySize);
            }

            if (advertisedAlgorithm is int selected && selected != (int)algorithm)
            {
                throw new CborContentException("The RSA COSE key algorithm does not match the FDO key.");
            }

            var result = new DecodedKey(keyType, algorithm, encoded, key, CoseKeyEncoding,
                restrictRsaKeyTransport: !allowsEncryption);
            completed = true;
            return result;
        }
        finally
        {
            if (!completed)
            {
                key.Dispose();
            }
        }
    }

    private static byte[] ReadCoseRsaInteger(CborReader reader, int label, int limit)
    {
        if (!ReadCoseInteger(reader, label) || reader.PeekState() != CborReaderState.ByteString)
        {
            throw new CborContentException("An RSA COSE public parameter must be a byte string.");
        }

        ReadOnlyMemory<byte> bytes = reader.ReadDefiniteLengthByteString();
        if (bytes.IsEmpty || bytes.Length > limit || bytes.Span[0] == 0)
        {
            throw new CborContentException("An RSA COSE public parameter must be minimal and bounded.");
        }

        return bytes.ToArray();
    }

    private static FdoCoseSignatureAlgorithm RequireRsaParameters(RSA key, bool restricted) =>
        GetValidatedRsaParameters(key.KeySize, key.ExportParameters(false), restricted).Algorithm;

    private static FdoCoseSignatureAlgorithm GetPssAlgorithm(int keySize) =>
        keySize == 2048 ? FdoCoseSignatureAlgorithm.PS256 : FdoCoseSignatureAlgorithm.PS384;

    private static (FdoCoseSignatureAlgorithm Algorithm, byte[] Modulus, byte[] Exponent) GetValidatedRsaParameters(
        int keySize, RSAParameters parameters, bool restricted)
    {
        byte[] modulus = parameters.Modulus
            ?? throw new CryptographicException("The FDO RSA key has no modulus.");
        byte[] exponent = parameters.Exponent
            ?? throw new CryptographicException("The FDO RSA key has no public exponent.");
        if (keySize is not (2048 or 3072) ||
            modulus.Length != keySize / 8 || (modulus[0] & 0x80) == 0 ||
            exponent.Length == 0 || (exponent[^1] & 1) == 0 ||
            (exponent.Length == 1 && exponent[0] < 3))
        {
            throw new CryptographicException("The FDO RSA key must have a 2048- or 3072-bit modulus and a valid public exponent.");
        }

        if (restricted && (keySize != 2048 || !exponent.AsSpan().SequenceEqual(new byte[] { 1, 0, 1 })))
        {
            throw new CryptographicException("RSA2048RESTR requires a 2048-bit modulus and public exponent 65537.");
        }

        return (keySize == 2048 ? FdoCoseSignatureAlgorithm.RS256 : FdoCoseSignatureAlgorithm.RS384, modulus, exponent);
    }

    private static ulong ReadUnsigned(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.UnsignedInteger)
        {
            throw new CborContentException("An FDO public key type and encoding must be unsigned integers.");
        }

        return reader.ReadUInt64();
    }

    private static void RequireDerEcSubjectPublicKeyInfo(ReadOnlyMemory<byte> encoded, string curveOid)
    {
        try
        {
            var reader = new AsnReader(encoded, AsnEncodingRules.DER);
            AsnReader sequence = reader.ReadSequence();
            AsnReader algorithm = sequence.ReadSequence();
            string algorithmOid = algorithm.ReadObjectIdentifier();
            string namedCurveOid = algorithm.ReadObjectIdentifier();
            algorithm.ThrowIfNotEmpty();
            sequence.ReadBitString(out int unusedBits);
            sequence.ThrowIfNotEmpty();
            reader.ThrowIfNotEmpty();
            if (algorithmOid != EcPublicKeyOid || namedCurveOid != curveOid || unusedBits != 0)
            {
                throw new CryptographicException("The FDO public key does not identify the required named EC curve.");
            }
        }
        catch (AsnContentException exception)
        {
            throw new CryptographicException("The FDO public key is not a DER SubjectPublicKeyInfo.", exception);
        }
    }

    private static void RequireDerRsaSubjectPublicKeyInfo(ReadOnlyMemory<byte> encoded)
    {
        try
        {
            var reader = new AsnReader(encoded, AsnEncodingRules.DER);
            AsnReader sequence = reader.ReadSequence();
            AsnReader algorithm = sequence.ReadSequence();
            string algorithmOid = algorithm.ReadObjectIdentifier();
            algorithm.ReadNull();
            algorithm.ThrowIfNotEmpty();
            byte[] keyBits = sequence.ReadBitString(out int unusedBits);
            sequence.ThrowIfNotEmpty();
            reader.ThrowIfNotEmpty();
            if (algorithmOid != RsaEncryptionOid || unusedBits != 0)
            {
                throw new CryptographicException("The FDO RSA key must identify rsaEncryption.");
            }

            var keyReader = new AsnReader(keyBits, AsnEncodingRules.DER);
            AsnReader rsaPublicKey = keyReader.ReadSequence();
            ReadOnlyMemory<byte> modulus = rsaPublicKey.ReadIntegerBytes();
            ReadOnlyMemory<byte> exponent = rsaPublicKey.ReadIntegerBytes();
            rsaPublicKey.ThrowIfNotEmpty();
            keyReader.ThrowIfNotEmpty();
            if ((modulus.Span[0] & 0x80) != 0 || (exponent.Span[0] & 0x80) != 0)
            {
                throw new CryptographicException("The FDO RSA modulus and exponent must be positive.");
            }
        }
        catch (AsnContentException exception)
        {
            throw new CryptographicException("The FDO public key is not a DER RSA SubjectPublicKeyInfo.", exception);
        }
    }

    internal sealed class DecodedKey : IDisposable
    {
        private readonly AsymmetricAlgorithm _key;

        internal DecodedKey(
            int keyType,
            FdoCoseSignatureAlgorithm algorithm,
            ReadOnlyMemory<byte> encoded,
            AsymmetricAlgorithm key, int keyEncoding = X509Encoding,
            IReadOnlyList<ReadOnlyMemory<byte>>? certificateChain = null, bool restrictRsaKeyTransport = false)
        {
            KeyType = keyType;
            Algorithm = algorithm;
            Encoded = encoded;
            _key = key;
            KeyEncoding = keyEncoding;
            CertificateChain = certificateChain;
            RestrictsRsaKeyTransport = restrictRsaKeyTransport;
        }

        public int KeyType { get; }
        internal int KeyEncoding { get; }

        public FdoCoseSignatureAlgorithm Algorithm { get; }

        public ReadOnlyMemory<byte> Encoded { get; }
        internal IReadOnlyList<ReadOnlyMemory<byte>>? CertificateChain { get; }
        internal bool RestrictsRsaKeyTransport { get; }

        internal RSA RsaKeyTransportPublicKey => !RestrictsRsaKeyTransport && _key is RSA rsa
            ? rsa : throw new CryptographicException("The FDO public key does not permit RSA-OAEP key transport.");

        public ReadOnlyMemory<byte> VerifySignature(
            FdoCoseSign1Codec codec,
            FdoSignatureOperation operation,
            ReadOnlyMemory<byte> encodedSignature,
            FdoProtocolVersion? protocolVersion = null)
        {
            FdoGuard.ThrowIfNull(codec);
            return codec.Verify(operation, Algorithm, _key, encodedSignature, protocolVersion);
        }

        internal ReadOnlyMemory<byte> VerifyFdo11OwnerProof(
            FdoCoseSignature signature,
            ReadOnlyMemory<byte> protectedHeader,
            ReadOnlyMemory<byte> payload,
            ReadOnlyMemory<byte> encodedSignature)
        {
            if (!signature.TryVerify(
                FdoSignatureOperation.TO2ProveOVHdr, Algorithm, _key, protectedHeader, payload,
                encodedSignature, out ReadOnlyMemory<byte> verifiedPayload, FdoProtocolVersion.V11))
            {
                throw new CryptographicException("The FDO 1.1 Owner proof signature did not verify.");
            }

            return verifiedPayload;
        }

        /// <summary>
        /// Verifies an X.509 signature made directly by this key. The signature
        /// algorithm must use the hash that FDO binds to the key type.
        /// </summary>
        /// <param name="signedData">The exact message bytes covered by the signature.</param>
        /// <param name="signature">The signature to verify.</param>
        /// <param name="signatureAlgorithmOid">The object identifier of the signature algorithm.</param>
        internal bool VerifyCertificateSignature(
            ReadOnlySpan<byte> signedData, ReadOnlySpan<byte> signature, string signatureAlgorithmOid)
        {
            string expected = Algorithm switch
            {
                FdoCoseSignatureAlgorithm.ES256 => "1.2.840.10045.4.3.2",
                FdoCoseSignatureAlgorithm.ES384 => "1.2.840.10045.4.3.3",
                FdoCoseSignatureAlgorithm.RS256 => "1.2.840.113549.1.1.11",
                FdoCoseSignatureAlgorithm.RS384 => "1.2.840.113549.1.1.12",
                _ => string.Empty,
            };
            if (expected.Length == 0 || !string.Equals(expected, signatureAlgorithmOid, StringComparison.Ordinal))
            {
                return false;
            }

            HashAlgorithmName hash = Algorithm is FdoCoseSignatureAlgorithm.ES256 or FdoCoseSignatureAlgorithm.RS256
                ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384;
            return _key switch
            {
                ECDsa ecdsa => FdoEcdsaSignature.VerifyDer(ecdsa, signedData, signature, hash),
                RSA rsa => rsa.VerifyData(signedData, signature, hash, RSASignaturePadding.Pkcs1),
                _ => false,
            };
        }

        /// <summary>Compares public key material, not encoded certificate or key bytes.</summary>
        /// <param name="other">The value to compare with this one.</param>
        /// <exception cref="CryptographicException">
        /// The FDO RSA public key is incomplete. The FDO public key does not contain a complete EC point.
        /// </exception>
        public bool HasSamePublicKey(DecodedKey other)
        {
            FdoGuard.ThrowIfNull(other);
            if (KeyType != other.KeyType || Algorithm != other.Algorithm)
            {
                return false;
            }

            if (_key is RSA firstRsa && other._key is RSA secondRsa)
            {
                RSAParameters firstParameters = firstRsa.ExportParameters(false);
                RSAParameters secondParameters = secondRsa.ExportParameters(false);
                if (firstParameters.Modulus is null || firstParameters.Exponent is null ||
                    secondParameters.Modulus is null || secondParameters.Exponent is null)
                {
                    throw new CryptographicException("The FDO RSA public key is incomplete.");
                }

                return CryptographicOperations.FixedTimeEquals(firstParameters.Modulus, secondParameters.Modulus)
                    && CryptographicOperations.FixedTimeEquals(firstParameters.Exponent, secondParameters.Exponent);
            }

            if (_key is not ECDsa firstEc || other._key is not ECDsa secondEc)
            {
                return false;
            }

            ECPoint first = firstEc.ExportParameters(false).Q;
            ECPoint second = secondEc.ExportParameters(false).Q;
            if (first.X is null || first.Y is null || second.X is null || second.Y is null)
            {
                throw new CryptographicException("The FDO public key does not contain a complete EC point.");
            }

            return CryptographicOperations.FixedTimeEquals(first.X, second.X)
                && CryptographicOperations.FixedTimeEquals(first.Y, second.Y);
        }

        internal ReadOnlyMemory<byte> EncodeSubjectPublicKeyInfo() =>
            new FdoPublicKeyCodec().EncodeOwnerKey(_key, KeyType);

        public void Dispose() => _key.Dispose();
    }
}
