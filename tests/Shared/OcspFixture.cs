// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Fdo.TestFixtures;

internal static class OcspFixture
{
    public static X509Extension CreateOcspAccess(Uri responder)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1");
            writer.WriteCharacterString(UniversalTagNumber.IA5String, responder.AbsoluteUri, Context(6));
        }

        return new X509Extension("1.3.6.1.5.5.7.1.1", writer.Encode(), false);
    }

    public static byte[] WriteResponse(
        X509Certificate2 leaf, X509Certificate2 issuer, X509Certificate2 signer,
        DateTimeOffset now, string scenario, bool includeSigner)
    {
        var status = new AsnWriter(AsnEncodingRules.DER);
        using (status.PushSequence())
        {
            using (status.PushSequence())
            {
                WriteAlgorithm(status, "1.3.14.3.2.26");
                status.WriteOctetString(SHA1.HashData(issuer.SubjectName.RawData));
                status.WriteOctetString(SHA1.HashData(issuer.GetPublicKey()));
                byte[] serial = scenario == "wrong-serial" ? [9] : leaf.SerialNumberBytes.ToArray();
                status.WriteIntegerUnsigned(serial);
            }

            if (scenario == "revoked")
            {
                using (status.PushSequence(Context(1, constructed: true)))
                {
                    status.WriteGeneralizedTime(now.AddMinutes(-20), omitFractionalSeconds: true);
                }
            }
            else
            {
                status.WriteNull(Context(scenario == "unknown" ? 2 : 0));
            }

            DateTimeOffset thisUpdate = scenario switch
            {
                "future" => now.AddMinutes(10),
                "old-good" => now.AddDays(-5),
                _ => now.AddMinutes(-10),
            };
            status.WriteGeneralizedTime(thisUpdate, omitFractionalSeconds: true);
            if (scenario != "no-next-update")
            {
                using (status.PushSequence(Context(0, constructed: true)))
                {
                    status.WriteGeneralizedTime(scenario == "expired" ? now.AddMinutes(-1) : now.AddHours(1),
                        omitFractionalSeconds: true);
                }
            }
        }

        byte[] singleResponse = status.Encode();
        var data = new AsnWriter(AsnEncodingRules.DER);
        using (data.PushSequence())
        {
            using (data.PushSequence(Context(1, constructed: true)))
            {
                data.WriteEncodedValue(signer.SubjectName.RawData);
            }

            data.WriteGeneralizedTime(now.AddMinutes(-1), omitFractionalSeconds: true);
            using (data.PushSequence())
            {
                data.WriteEncodedValue(singleResponse);
                if (scenario == "duplicate-id")
                {
                    data.WriteEncodedValue(singleResponse);
                }
            }
        }

        byte[] signed = data.Encode();
        using RSA key = signer.GetRSAPrivateKey()
            ?? throw new InvalidOperationException("The fixture responder must have its signing key.");
        byte[] signature = key.SignData(signed, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (scenario == "damaged-signature")
        {
            signature[^1] ^= 1;
        }

        var basic = new AsnWriter(AsnEncodingRules.DER);
        using (basic.PushSequence())
        {
            basic.WriteEncodedValue(signed);
            WriteAlgorithm(basic, "1.2.840.113549.1.1.11");
            basic.WriteBitString(signature);
            if (includeSigner)
            {
                using (basic.PushSequence(Context(0, constructed: true)))
                using (basic.PushSequence())
                {
                    basic.WriteEncodedValue(signer.RawData);
                }
            }
        }

        var response = new AsnWriter(AsnEncodingRules.DER);
        using (response.PushSequence())
        {
            response.WriteEnumeratedValue(ResponseStatus.Successful);
            using (response.PushSequence(Context(0, constructed: true)))
            using (response.PushSequence())
            {
                response.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1.1");
                response.WriteOctetString(basic.Encode());
            }
        }

        return response.Encode();
    }

    private static Asn1Tag Context(int number, bool constructed = false) =>
        new(TagClass.ContextSpecific, number, constructed);

    private static void WriteAlgorithm(AsnWriter writer, string oid)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            writer.WriteNull();
        }
    }

    private enum ResponseStatus
    {
        Successful = 0,
    }
}
