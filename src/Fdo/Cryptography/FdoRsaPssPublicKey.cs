// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Asn1;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Fdo.Cryptography;

/// <summary>Reads or writes the signing restrictions on an FDO 1.1 RSA-PSS public key.</summary>
[UnsupportedOSPlatform("browser")]
internal static class FdoRsaPssPublicKey
{
    internal const string PssOid = "1.2.840.113549.1.1.10";
    private const string Mgf1Oid = "1.2.840.113549.1.1.8";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    private const string Sha384Oid = "2.16.840.1.101.3.4.2.2";

    public static byte[] Encode(RSA key)
    {
        int digestLength = DigestLength(key.KeySize);
        string hash = digestLength == 32 ? Sha256Oid : Sha384Oid;
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(PssOid);
                using (writer.PushSequence())
                {
                    using (writer.PushSequence(Context(0)))
                    {
                        WriteHash(writer, hash);
                    }

                    using (writer.PushSequence(Context(1)))
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(Mgf1Oid);
                        WriteHash(writer, hash);
                    }

                    using (writer.PushSequence(Context(2)))
                    {
                        writer.WriteInteger(digestLength);
                    }
                }
            }

            writer.WriteBitString(key.ExportRSAPublicKey());
        }

        return writer.Encode();
    }

    public static void Import(RSA key, ReadOnlyMemory<byte> encoded)
    {
        try
        {
            var reader = new AsnReader(encoded, AsnEncodingRules.DER);
            AsnReader spki = reader.ReadSequence();
            AsnReader algorithm = spki.ReadSequence();
            if (algorithm.ReadObjectIdentifier() != PssOid)
            {
                throw new CryptographicException("An FDO RSAPSS key must identify id-RSASSA-PSS.");
            }

            byte[] pkcs1 = spki.ReadBitString(out int unusedBits);
            spki.ThrowIfNotEmpty();
            reader.ThrowIfNotEmpty();
            if (unusedBits != 0)
            {
                throw new CryptographicException("An RSA public key must have zero unused bits.");
            }

            var keyReader = new AsnReader(pkcs1, AsnEncodingRules.DER);
            AsnReader integers = keyReader.ReadSequence();
            if (integers.ReadIntegerBytes().Span[0] >= 0x80 || integers.ReadIntegerBytes().Span[0] >= 0x80)
            {
                throw new CryptographicException("The RSA modulus and exponent must be positive.");
            }

            integers.ThrowIfNotEmpty();
            keyReader.ThrowIfNotEmpty();
            key.ImportRSAPublicKey(pkcs1, out int consumed);
            if (consumed != pkcs1.Length)
            {
                throw new CryptographicException("An RSA public key contains trailing data.");
            }

            int digestLength = DigestLength(key.KeySize);
            if (algorithm.HasData)
            {
                ReadParameters(algorithm.ReadSequence(), digestLength);
            }

            algorithm.ThrowIfNotEmpty();
        }
        catch (AsnContentException exception)
        {
            throw new CryptographicException("The RSAPSS key is not valid DER SubjectPublicKeyInfo.", exception);
        }
    }

    private static void ReadParameters(AsnReader parameters, int digestLength)
    {
        string requiredHash = digestLength == 32 ? Sha256Oid : Sha384Oid;
        AsnReader hash = parameters.ReadSequence(Context(0));
        RequireHash(hash.ReadSequence(), requiredHash);
        hash.ThrowIfNotEmpty();

        AsnReader mask = parameters.ReadSequence(Context(1));
        AsnReader maskAlgorithm = mask.ReadSequence();
        if (maskAlgorithm.ReadObjectIdentifier() != Mgf1Oid)
        {
            throw new CryptographicException("An FDO RSA-PSS key must use MGF1.");
        }

        RequireHash(maskAlgorithm.ReadSequence(), requiredHash);
        maskAlgorithm.ThrowIfNotEmpty();
        mask.ThrowIfNotEmpty();

        if (parameters.HasData && parameters.PeekTag() == Context(2))
        {
            AsnReader salt = parameters.ReadSequence(Context(2));
            if (!salt.TryReadInt32(out int minimum) || minimum < 0 || minimum > digestLength)
            {
                throw new CryptographicException("The RSA-PSS key salt restriction excludes the COSE signature.");
            }

            salt.ThrowIfNotEmpty();
        }

        // The only permitted trailer is the DER default (1), which is omitted.
        parameters.ThrowIfNotEmpty();
    }

    private static void WriteHash(AsnWriter writer, string oid)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            writer.WriteNull();
        }
    }

    private static void RequireHash(AsnReader algorithm, string required)
    {
        if (algorithm.ReadObjectIdentifier() != required)
        {
            throw new CryptographicException("The RSA-PSS hash must match the key size.");
        }

        if (algorithm.HasData)
        {
            algorithm.ReadNull();
        }

        algorithm.ThrowIfNotEmpty();
    }

    private static int DigestLength(int keySize) => keySize switch
    {
        2048 => 32,
        3072 => 48,
        _ => throw new CryptographicException("FDO RSA-PSS requires a 2048- or 3072-bit public key."),
    };

    private static Asn1Tag Context(int value) => new(TagClass.ContextSpecific, value, isConstructed: true);
}
