// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Security.Cryptography;
using Fdo.Serialization;

namespace Fdo.Cryptography;

internal enum FdoHashAlgorithm
{
    Sha384 = -43,
    Sha256 = -16,
    HmacSha256 = 5,
    HmacSha384 = 6,
}

/// <summary>
/// Represents the FDO Hash or HMac value. The caller selects the expected
/// algorithm and supplies the exact bytes for each protocol operation.
/// </summary>
internal sealed class FdoHashValue
{
    private const int MaxEncodedBytes = 53;
    internal const int Sha256SizeInBytes = 32;
    internal const int Sha384SizeInBytes = 48;
    private static readonly FdoCborCodec Cbor = new(MaxEncodedBytes, maxDepth: 2, maxItems: 3);
    private readonly byte[] _value;

    public FdoHashValue(FdoHashAlgorithm algorithm, ReadOnlySpan<byte> value)
    {
        int length = GetValueLength(algorithm);
        if (value.Length != length)
        {
            throw new ArgumentException("The hash value has the wrong length for its algorithm.", nameof(value));
        }

        Algorithm = algorithm;
        _value = value.ToArray();
    }

    public FdoHashAlgorithm Algorithm { get; }

    public bool IsHmac => Algorithm is FdoHashAlgorithm.HmacSha256 or FdoHashAlgorithm.HmacSha384;

    public byte[] Value => _value.AsSpan().ToArray();

    public ReadOnlyMemory<byte> Encode()
    {
        var writer = new CborWriter(CborConformanceMode.Canonical, initialCapacity: MaxEncodedBytes);
        writer.WriteStartArray(2);
        writer.WriteInt32((int)Algorithm);
        writer.WriteByteString(_value);
        writer.WriteEndArray();
        return Cbor.ValidateAndCopy(writer.Encode());
    }

    public static FdoHashValue Decode(ReadOnlyMemory<byte> encoded)
    {
        ReadOnlyMemory<byte> copy = Cbor.ValidateAndCopy(encoded);
        var reader = new CborReader(copy, CborConformanceMode.Canonical);
        if (reader.PeekState() != CborReaderState.StartArray || reader.ReadStartArray() != 2)
        {
            throw new CborContentException("An FDO Hash must be an array of two fields.");
        }

        FdoHashAlgorithm algorithm = ReadAlgorithm(reader);
        if (reader.PeekState() != CborReaderState.ByteString)
        {
            throw new CborContentException("An FDO Hash value must be a byte string.");
        }

        ReadOnlyMemory<byte> value = reader.ReadDefiniteLengthByteString();
        if (value.Length != GetValueLength(algorithm))
        {
            throw new CborContentException("The FDO Hash value has the wrong length for its algorithm.");
        }

        reader.ReadEndArray();
        return new FdoHashValue(algorithm, value.Span);
    }

    public static FdoHashValue ComputeDigest(FdoHashAlgorithm algorithm, ReadOnlySpan<byte> data)
    {
        Span<byte> value = stackalloc byte[Sha384SizeInBytes];
        int length = ComputeDigestBytes(algorithm, data, value);
        return new FdoHashValue(algorithm, value[..length]);
    }

    public static FdoHashValue ComputeHmac(
        FdoHashAlgorithm algorithm,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> data)
    {
        Span<byte> value = stackalloc byte[Sha384SizeInBytes];
        int length = ComputeHmacBytes(algorithm, key, data, value);
        return new FdoHashValue(algorithm, value[..length]);
    }

    public bool MatchesDigest(FdoHashAlgorithm expectedAlgorithm, ReadOnlySpan<byte> data)
    {
        RequireDigestAlgorithm(expectedAlgorithm);
        if (Algorithm != expectedAlgorithm)
        {
            return false;
        }

        Span<byte> actual = stackalloc byte[Sha384SizeInBytes];
        int length = ComputeDigestBytes(expectedAlgorithm, data, actual);
        return CryptographicOperations.FixedTimeEquals(_value, actual[..length]);
    }

    public bool MatchesHmac(
        FdoHashAlgorithm expectedAlgorithm,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> data)
    {
        RequireHmacAlgorithm(expectedAlgorithm);
        RequireKey(key);
        if (Algorithm != expectedAlgorithm)
        {
            return false;
        }

        Span<byte> actual = stackalloc byte[Sha384SizeInBytes];
        int length = ComputeHmacBytes(expectedAlgorithm, key, data, actual);
        return CryptographicOperations.FixedTimeEquals(_value, actual[..length]);
    }

    public bool MatchesComputedHmac(FdoHashAlgorithm expectedAlgorithm, ReadOnlySpan<byte> computedHmac)
    {
        RequireHmacAlgorithm(expectedAlgorithm);
        return Algorithm == expectedAlgorithm && CryptographicOperations.FixedTimeEquals(_value, computedHmac);
    }

    private static FdoHashAlgorithm ReadAlgorithm(CborReader reader) => reader.PeekState() switch
    {
        CborReaderState.NegativeInteger => reader.ReadCborNegativeIntegerRepresentation() switch
        {
            15 => FdoHashAlgorithm.Sha256,
            42 => FdoHashAlgorithm.Sha384,
            _ => throw new CborContentException("The FDO Hash algorithm is not supported."),
        },
        CborReaderState.UnsignedInteger => reader.ReadUInt64() switch
        {
            5 => FdoHashAlgorithm.HmacSha256,
            6 => FdoHashAlgorithm.HmacSha384,
            _ => throw new CborContentException("The FDO Hash algorithm is not supported."),
        },
        _ => throw new CborContentException("The FDO Hash algorithm must be an integer."),
    };

    private static int GetValueLength(FdoHashAlgorithm algorithm) => algorithm switch
    {
        FdoHashAlgorithm.Sha256 or FdoHashAlgorithm.HmacSha256 => Sha256SizeInBytes,
        FdoHashAlgorithm.Sha384 or FdoHashAlgorithm.HmacSha384 => Sha384SizeInBytes,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "The FDO Hash algorithm is not supported."),
    };

    private static int ComputeDigestBytes(
        FdoHashAlgorithm algorithm,
        ReadOnlySpan<byte> data,
        Span<byte> destination)
    {
        RequireDigestAlgorithm(algorithm);
#if NETSTANDARD2_1
        using IncrementalHash hash = IncrementalHash.CreateHash(
            algorithm == FdoHashAlgorithm.Sha256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384);
        hash.AppendData(data);
        return FdoIncrementalHash.Finish(hash, destination);
#else
        return algorithm == FdoHashAlgorithm.Sha256
            ? SHA256.HashData(data, destination)
            : SHA384.HashData(data, destination);
#endif
    }

    internal static int ComputeHmacBytes(
        FdoHashAlgorithm algorithm,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> data,
        Span<byte> destination)
    {
        RequireHmacAlgorithm(algorithm);
        RequireKey(key);
#if NETSTANDARD2_1
        using IncrementalHash hmac = FdoIncrementalHash.CreateHmac(
            algorithm == FdoHashAlgorithm.HmacSha256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384, key);
        hmac.AppendData(data);
        return FdoIncrementalHash.Finish(hmac, destination);
#else
        return algorithm == FdoHashAlgorithm.HmacSha256
            ? HMACSHA256.HashData(key, data, destination)
            : HMACSHA384.HashData(key, data, destination);
#endif
    }

    internal static string ComputeSha256Hex(ReadOnlySpan<byte> data)
    {
#if NETSTANDARD2_1
        Span<byte> digest = stackalloc byte[Sha256SizeInBytes];
        _ = ComputeDigestBytes(FdoHashAlgorithm.Sha256, data, digest);
        Span<char> hex = stackalloc char[2 * Sha256SizeInBytes];
        const string digits = "0123456789ABCDEF";
        for (int i = 0; i < digest.Length; i++)
        {
            hex[2 * i] = digits[digest[i] >> 4];
            hex[(2 * i) + 1] = digits[digest[i] & 15];
        }

        return new string(hex);
#else
        return Convert.ToHexString(SHA256.HashData(data));
#endif
    }

    private static void RequireDigestAlgorithm(FdoHashAlgorithm algorithm)
    {
        if (algorithm is not (FdoHashAlgorithm.Sha256 or FdoHashAlgorithm.Sha384))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "A SHA-256 or SHA-384 algorithm is required.");
        }
    }

    private static void RequireHmacAlgorithm(FdoHashAlgorithm algorithm)
    {
        if (algorithm is not (FdoHashAlgorithm.HmacSha256 or FdoHashAlgorithm.HmacSha384))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "An HMAC-SHA-256 or HMAC-SHA-384 algorithm is required.");
        }
    }

    private static void RequireKey(ReadOnlySpan<byte> key)
    {
        if (key.IsEmpty)
        {
            throw new ArgumentException("The HMAC key must not be empty.", nameof(key));
        }
    }
}
