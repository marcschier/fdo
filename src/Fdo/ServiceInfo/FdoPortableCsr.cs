// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Fdo.Cryptography;

namespace Fdo.ServiceInfo;

/// <summary>Reads the RSA and EC PKCS#10 requests used by the portable enrollment path.</summary>
[UnsupportedOSPlatform("browser")]
internal static class FdoPortableCsr
{
    private const string ExtensionRequest = "1.2.840.113549.1.9.14";
    private const string RsaPss = "1.2.840.113549.1.1.10";
    private const string Mgf1 = "1.2.840.113549.1.1.8";
    private const string Sha1 = "1.3.14.3.2.26";

    public static FdoCsrRequest Read(ReadOnlyMemory<byte> encoded, bool includeExtensions)
    {
        if (encoded.IsEmpty || encoded.Length > ushort.MaxValue)
        {
            throw new CryptographicException("A PKCS#10 request is empty or exceeds the FDO message limit.");
        }

        try
        {
            var outer = new AsnReader(encoded.ToArray(), AsnEncodingRules.DER);
            AsnReader request = outer.ReadSequence();
            outer.ThrowIfNotEmpty();
            ReadOnlyMemory<byte> signed = request.ReadEncodedValue();
            AsnReader signatureAlgorithm = request.ReadSequence();
            byte[] signature = request.ReadBitString(out int unusedBits);
            request.ThrowIfNotEmpty();
            if (unusedBits != 0)
            {
                throw new CryptographicException("A PKCS#10 signature must contain whole bytes.");
            }

            var reader = new AsnReader(signed, AsnEncodingRules.DER);
            AsnReader info = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            if (!info.TryReadInt32(out int version) || version != 0)
            {
                throw new CryptographicException("Only PKCS#10 version zero is supported.");
            }

            ReadOnlyMemory<byte> subject = info.ReadEncodedValue();
            var name = new AsnReader(subject, AsnEncodingRules.DER);
            FdoDerEncoding.ValidateSubject(name.ReadSequence());
            name.ThrowIfNotEmpty();
            ReadOnlyMemory<byte> spki = info.ReadEncodedValue();
            VerifySignature(signed.Span, spki.Span, signatureAlgorithm, signature);

            var extensions = new List<X509Extension>();
            var attributes = new List<AsnEncodedData>();
            if (info.HasData)
            {
                ReadAttributes(info.ReadSetOf(expectedTag: Context(0)), includeExtensions, extensions, attributes);
            }

            info.ThrowIfNotEmpty();
            return new FdoCsrRequest(subject.ToArray(), spki.ToArray(), extensions, attributes);
        }
        catch (AsnContentException exception)
        {
            throw new CryptographicException("The request is not a single DER PKCS#10 value.", exception);
        }
    }

    private static void VerifySignature(
        ReadOnlySpan<byte> signed, ReadOnlySpan<byte> spki, AsnReader algorithm, ReadOnlySpan<byte> signature)
    {
        string oid = algorithm.ReadObjectIdentifier();
        (HashAlgorithmName hash, bool rsa) = oid switch
        {
            "1.2.840.113549.1.1.5" => (HashAlgorithmName.SHA1, true),
            "1.2.840.113549.1.1.11" => (HashAlgorithmName.SHA256, true),
            "1.2.840.113549.1.1.12" => (HashAlgorithmName.SHA384, true),
            "1.2.840.113549.1.1.13" => (HashAlgorithmName.SHA512, true),
            "1.2.840.10045.4.1" => (HashAlgorithmName.SHA1, false),
            "1.2.840.10045.4.3.2" => (HashAlgorithmName.SHA256, false),
            "1.2.840.10045.4.3.3" => (HashAlgorithmName.SHA384, false),
            "1.2.840.10045.4.3.4" => (HashAlgorithmName.SHA512, false),
            RsaPss => (ReadPssHash(algorithm.ReadSequence()), true),
            _ => throw new NotSupportedException("The portable PKCS#10 signature algorithm is unsupported."),
        };
        if (oid != RsaPss && algorithm.HasData)
        {
            algorithm.ReadNull();
        }

        algorithm.ThrowIfNotEmpty();
        bool valid;
        if (rsa)
        {
            using RSA key = RSA.Create();
            key.ImportSubjectPublicKeyInfo(spki, out int consumed);
            RSASignaturePadding padding = oid == RsaPss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
            valid = consumed == spki.Length &&
                key.VerifyData(signed, signature, hash, padding);
        }
        else
        {
            using ECDsa key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(spki, out int consumed);
            valid = consumed == spki.Length && FdoEcdsaSignature.VerifyPortableDer(key, signed, signature, hash);
        }

        if (!valid)
        {
            throw new CryptographicException("The PKCS#10 request signature did not verify.");
        }
    }

    private static HashAlgorithmName ReadPssHash(AsnReader parameters)
    {
        string hash = HasTag(parameters, 0) ? ReadHashIdentifier(parameters.ReadSequence(Context(0))) : Sha1;
        string mgfHash = Sha1;
        if (HasTag(parameters, 1))
        {
            AsnReader wrapper = parameters.ReadSequence(Context(1));
            AsnReader mask = wrapper.ReadSequence();
            if (mask.ReadObjectIdentifier() != Mgf1)
            {
                throw new CryptographicException("The PKCS#10 RSA-PSS signature must use MGF1.");
            }

            mgfHash = ReadHashAlgorithm(mask.ReadSequence());
            mask.ThrowIfNotEmpty();
            wrapper.ThrowIfNotEmpty();
        }

        int saltLength = 20;
        if (HasTag(parameters, 2))
        {
            AsnReader salt = parameters.ReadSequence(Context(2));
            if (!salt.TryReadInt32(out saltLength))
            {
                throw new CryptographicException("The PKCS#10 RSA-PSS salt length is invalid.");
            }

            salt.ThrowIfNotEmpty();
        }

        parameters.ThrowIfNotEmpty(); // DER omits the default trailer field.
        (HashAlgorithmName algorithm, int digestSize) = hash switch
        {
            Sha1 => (HashAlgorithmName.SHA1, 20),
            "2.16.840.1.101.3.4.2.1" => (HashAlgorithmName.SHA256, 32),
            "2.16.840.1.101.3.4.2.2" => (HashAlgorithmName.SHA384, 48),
            "2.16.840.1.101.3.4.2.3" => (HashAlgorithmName.SHA512, 64),
            _ => throw new NotSupportedException("The PKCS#10 RSA-PSS hash is unsupported."),
        };
        if (hash != mgfHash || saltLength != digestSize)
        {
            throw new CryptographicException("The PKCS#10 RSA-PSS parameters do not match the platform profile.");
        }

        return algorithm;
    }

    private static string ReadHashIdentifier(AsnReader wrapper)
    {
        string hash = ReadHashAlgorithm(wrapper.ReadSequence());
        wrapper.ThrowIfNotEmpty();
        return hash;
    }

    private static string ReadHashAlgorithm(AsnReader algorithm)
    {
        string oid = algorithm.ReadObjectIdentifier();
        if (algorithm.HasData)
        {
            algorithm.ReadNull();
        }

        algorithm.ThrowIfNotEmpty();
        return oid;
    }

    private static void ReadAttributes(
        AsnReader set, bool includeExtensions, List<X509Extension> extensions, List<AsnEncodedData> attributes)
    {
        bool hasExtensionRequest = false;
        while (set.HasData)
        {
            AsnReader attribute = set.ReadSequence();
            string oid = attribute.ReadObjectIdentifier();
            AsnReader values = attribute.ReadSetOf();
            attribute.ThrowIfNotEmpty();
            if (!values.HasData)
            {
                throw new CryptographicException("A PKCS#10 request attribute has no values.");
            }

            if (oid == ExtensionRequest)
            {
                if (hasExtensionRequest)
                {
                    throw new CryptographicException("The PKCS#10 request has duplicate extension requests.");
                }

                hasExtensionRequest = true;
                ReadExtensions(values.ReadSequence(), includeExtensions, extensions);
                values.ThrowIfNotEmpty();
            }
            else
            {
                while (values.HasData)
                {
                    attributes.Add(new AsnEncodedData(oid, values.ReadEncodedValue().ToArray()));
                }
            }
        }
    }

    private static void ReadExtensions(AsnReader extensions, bool include, List<X509Extension> result)
    {
        do
        {
            AsnReader extension = extensions.ReadSequence();
            string oid = extension.ReadObjectIdentifier();
            bool critical = extension.PeekTag() == Asn1Tag.Boolean && extension.ReadBoolean();
            byte[] value = extension.ReadOctetString();
            extension.ThrowIfNotEmpty();
            if (include)
            {
                result.Add(new X509Extension(oid, value, critical));
            }
        }
        while (extensions.HasData);
    }

    private static bool HasTag(AsnReader reader, int tag) => reader.HasData && reader.PeekTag() == Context(tag);

    private static Asn1Tag Context(int tag) => new(TagClass.ContextSpecific, tag, isConstructed: true);
}
