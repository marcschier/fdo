// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Fdo.Cryptography;

internal static class FdoEcdsaSignature
{
    public static byte[] SignFixedField(ECDsa key, byte[] data, HashAlgorithmName hash)
    {
#if NETSTANDARD2_1
        return key.SignData(data, hash);
#else
        return key.SignData(data, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
#endif
    }

    public static bool VerifyFixedField(
        ECDsa key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, HashAlgorithmName hash)
    {
#if NETSTANDARD2_1
        return key.VerifyData(data, signature, hash);
#else
        return key.VerifyData(data, signature, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
#endif
    }

    public static bool VerifyDer(
        ECDsa key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, HashAlgorithmName hash)
    {
#if NETSTANDARD2_1
        return VerifyPortableDer(key, data, signature, hash);
#else
        return key.VerifyData(data, signature, hash, DSASignatureFormat.Rfc3279DerSequence);
#endif
    }

    internal static bool VerifyPortableDer(
        ECDsa key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, HashAlgorithmName hash)
    {
        int width = (key.KeySize + 7) / 8;
        if (signature.Length > (2 * width) + 12)
        {
            return false;
        }

        var fixedField = new byte[2 * width];
        try
        {
            var reader = new AsnReader(signature.ToArray(), AsnEncodingRules.DER);
            AsnReader values = reader.ReadSequence();
            if (!ReadField(values, fixedField.AsSpan(0, width)) ||
                !ReadField(values, fixedField.AsSpan(width)))
            {
                return false;
            }

            values.ThrowIfNotEmpty();
            reader.ThrowIfNotEmpty();
        }
        catch (AsnContentException)
        {
            return false;
        }

        return key.VerifyData(data, fixedField, hash);
    }

    private static bool ReadField(AsnReader reader, Span<byte> destination)
    {
        ReadOnlySpan<byte> value = reader.ReadIntegerBytes().Span;
        if ((value[0] & 0x80) != 0)
        {
            return false;
        }

        if (value[0] == 0)
        {
            value = value[1..];
        }

        if (value.IsEmpty || value.Length > destination.Length)
        {
            return false;
        }

        value.CopyTo(destination[^value.Length..]);
        return true;
    }
}
