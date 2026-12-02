// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Fdo.Cryptography;

internal static class FdoPortableCrl
{
    private static readonly Asn1Tag s_extensionsTag = new(TagClass.ContextSpecific, 0);

    public static void Validate(ReadOnlyMemory<byte> encoded)
    {
        try
        {
            var input = new AsnReader(encoded, AsnEncodingRules.DER);
            AsnReader list = input.ReadSequence();
            input.ThrowIfNotEmpty();
            AsnReader signed = list.ReadSequence();
            ReadAlgorithm(list);
            if (!list.TryReadPrimitiveBitString(out _, out _))
            {
                throw new CryptographicException("A CRL must contain a primitive DER signature bit string.");
            }

            list.ThrowIfNotEmpty();
            bool version2 = HasTag(signed, Asn1Tag.Integer);
            if (version2 && (!signed.TryReadInt32(out int version) || version != 1))
            {
                throw new CryptographicException("A CRL with an explicit version must use version 2.");
            }

            ReadAlgorithm(signed);
            _ = signed.ReadSequence(); // Issuer trust and interpretation belong to the host.
            ReadTime(signed);
            if (HasTag(signed, Asn1Tag.UtcTime) || HasTag(signed, Asn1Tag.GeneralizedTime))
            {
                ReadTime(signed);
            }

            if (HasTag(signed, Asn1Tag.Sequence))
            {
                AsnReader entries = signed.ReadSequence();
                while (entries.HasData)
                {
                    AsnReader entry = entries.ReadSequence();
                    _ = entry.ReadIntegerBytes();
                    ReadTime(entry);
                    if (version2 && entry.HasData)
                    {
                        ReadExtensions(entry.ReadSequence(), checkCrlNumber: false);
                    }

                    entry.ThrowIfNotEmpty();
                }
            }

            if (version2 && signed.HasData)
            {
                AsnReader extensions = signed.ReadSequence(s_extensionsTag);
                ReadExtensions(extensions.ReadSequence(), checkCrlNumber: true);
                extensions.ThrowIfNotEmpty();
            }

            signed.ThrowIfNotEmpty();
        }
        catch (AsnContentException exception)
        {
            throw new CryptographicException("A CRL must contain exactly one DER CertificateList.", exception);
        }
    }

    private static void ReadAlgorithm(AsnReader parent)
    {
        AsnReader algorithm = parent.ReadSequence();
        _ = algorithm.ReadObjectIdentifier();
        if (algorithm.HasData)
        {
            _ = algorithm.ReadEncodedValue();
        }

        algorithm.ThrowIfNotEmpty();
    }

    private static void ReadTime(AsnReader reader)
    {
        _ = HasTag(reader, Asn1Tag.UtcTime) ? reader.ReadUtcTime() : reader.ReadGeneralizedTime();
    }

    private static void ReadExtensions(AsnReader extensions, bool checkCrlNumber)
    {
        while (extensions.HasData)
        {
            AsnReader extension = extensions.ReadSequence();
            string oid = extension.ReadObjectIdentifier();
            if (HasTag(extension, Asn1Tag.Boolean))
            {
                _ = extension.ReadBoolean();
            }

            if (!extension.TryReadPrimitiveOctetString(out ReadOnlyMemory<byte> value))
            {
                throw new CryptographicException("A CRL extension must contain a primitive DER octet string.");
            }

            extension.ThrowIfNotEmpty();
            if (checkCrlNumber && oid == "2.5.29.20")
            {
                var number = new AsnReader(value, AsnEncodingRules.DER);
                _ = number.ReadIntegerBytes();
                number.ThrowIfNotEmpty();
            }
        }
    }

    private static bool HasTag(AsnReader reader, Asn1Tag tag) =>
        reader.HasData && reader.PeekTag().HasSameClassAndValue(tag);
}
