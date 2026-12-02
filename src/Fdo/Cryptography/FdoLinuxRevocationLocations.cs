// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.Formats.Asn1;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;

namespace Fdo.Cryptography;

[UnsupportedOSPlatform("browser")]
internal static class FdoLinuxRevocationLocations
{
    private const string CrlDistributionPoints = "2.5.29.31";
    private const string AuthorityInformationAccess = "1.3.6.1.5.5.7.1.1";
    private const string OcspAccessMethod = "1.3.6.1.5.5.7.48.1";
    private static readonly Asn1Tag s_distributionPoint = new(TagClass.ContextSpecific, 0, isConstructed: true);
    private static readonly Asn1Tag s_uri = new(TagClass.ContextSpecific, 6);

    public static Uri? FindCrl(X509Certificate2 certificate)
    {
        X509Extension? extension = certificate.Extensions[CrlDistributionPoints];
        if (extension is null)
        {
            return null;
        }

        var input = new AsnReader(extension.RawData, AsnEncodingRules.DER);
        AsnReader points = input.ReadSequence();
        input.ThrowIfNotEmpty();
        Uri? selected = null;
        while (points.HasData)
        {
            AsnReader point = points.ReadSequence();
            if (point.HasData && point.PeekTag() == s_distributionPoint)
            {
                AsnReader name = point.ReadSequence(s_distributionPoint);
                if (name.HasData && name.PeekTag() == s_distributionPoint)
                {
                    AsnReader names = name.ReadSequence(s_distributionPoint);
                    while (names.HasData)
                    {
                        Uri? candidate = ReadLocation(names);
                        selected ??= candidate;
                    }
                }
                else
                {
                    _ = name.ReadSetOf(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true));
                }

                name.ThrowIfNotEmpty();
            }

            var reasons = new Asn1Tag(TagClass.ContextSpecific, 1);
            if (point.HasData && point.PeekTag() == reasons)
            {
                _ = point.ReadBitString(out _, reasons);
            }

            var issuer = new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: true);
            if (point.HasData && point.PeekTag() == issuer)
            {
                AsnReader names = point.ReadSequence(issuer);
                while (names.HasData)
                {
                    _ = names.ReadEncodedValue();
                }
            }

            point.ThrowIfNotEmpty();
        }

        return selected;
    }

    public static Uri? FindOcsp(X509Certificate2 certificate)
    {
        X509Extension? extension = certificate.Extensions[AuthorityInformationAccess];
        if (extension is null)
        {
            return null;
        }

        var input = new AsnReader(extension.RawData, AsnEncodingRules.DER);
        AsnReader descriptions = input.ReadSequence();
        input.ThrowIfNotEmpty();
        Uri? selected = null;
        while (descriptions.HasData)
        {
            AsnReader description = descriptions.ReadSequence();
            string method = description.ReadObjectIdentifier();
            if (method == OcspAccessMethod)
            {
                Uri? candidate = ReadLocation(description);
                selected ??= candidate;
            }
            else
            {
                _ = description.ReadEncodedValue();
            }

            description.ThrowIfNotEmpty();
        }

        return selected;
    }

    public static Uri CreateOcspGetUri(Uri responder, ReadOnlySpan<byte> requestDer)
    {
        if (!IsHttpResource(responder))
        {
            throw new ArgumentException("Expected an HTTP responder without credentials or a fragment.",
                nameof(responder));
        }

        string encoded = Uri.EscapeDataString(Convert.ToBase64String(requestDer));
        string path = responder.AbsolutePath;
        string separator = path.EndsWith("/", StringComparison.Ordinal) ? string.Empty : "/";
        var builder = new UriBuilder(responder) { Path = path + separator + encoded };
        return builder.Uri;
    }

    private static Uri? ReadLocation(AsnReader names)
    {
        if (names.PeekTag() != s_uri)
        {
            _ = names.ReadEncodedValue();
            return null;
        }

        string value = names.ReadCharacterString(UniversalTagNumber.IA5String, s_uri);
        return Uri.TryCreate(value, UriKind.Absolute, out Uri? uri) && IsHttpResource(uri) ? uri : null;
    }

    internal static bool IsHttpResource(Uri uri) =>
        uri.IsAbsoluteUri && uri.Scheme == Uri.UriSchemeHttp && uri.Host.Length != 0 &&
        uri.UserInfo.Length == 0 && uri.Fragment.Length == 0;
}
#endif
