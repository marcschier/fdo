// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;

namespace Fdo.Serialization;

/// <summary>Expands public EC2 coordinates using the RFC 5903 P-256 and P-384 parameters.</summary>
internal static class FdoEc2PublicPoint
{
    private static readonly (BigInteger Prime, BigInteger B) s_p256 = (
        Hex("0FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"),
        Hex("05AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B"));
    private static readonly (BigInteger Prime, BigInteger B) s_p384 = (
        Hex("0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF"),
        Hex("0B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF"));

    public static byte[] ExpandY(ReadOnlySpan<byte> encodedX, bool odd)
    {
        (BigInteger p, BigInteger b) = encodedX.Length switch
        {
            32 => s_p256,
            48 => s_p384,
            _ => throw new ArgumentOutOfRangeException(nameof(encodedX)),
        };
        var x = new BigInteger(encodedX, isUnsigned: true, isBigEndian: true);
        if (x >= p)
        {
            throw new CryptographicException("The compressed EC2 X coordinate is outside the curve field.");
        }

        BigInteger square = ((x * x * x) - (3 * x) + b) % p;
        if (square.Sign < 0)
        {
            square += p;
        }

        // Both primes are 3 mod 4, so SEC 1 recovers the square root with this exponent.
        BigInteger y = BigInteger.ModPow(square, (p + 1) >> 2, p);
        if (y * y % p != square || (y.IsZero && odd))
        {
            throw new CryptographicException("The compressed EC2 point is not on the selected curve.");
        }

        if (y.IsEven == odd)
        {
            y = p - y;
        }

        byte[] minimal = y.ToByteArray(isUnsigned: true, isBigEndian: true);
        var fixedWidth = new byte[encodedX.Length];
        minimal.CopyTo(fixedWidth.AsSpan(fixedWidth.Length - minimal.Length));
        return fixedWidth;
    }

    private static BigInteger Hex(string encoded) =>
        BigInteger.Parse(encoded, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
}
