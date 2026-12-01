// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Fdo.Cryptography;
using Fdo.Serialization;
using Fdo.Transport;

namespace Fdo.Tests.Serialization;

public sealed class Fdo11RsaPssVectorTests
{
    [Test]
    [Arguments(Spki2048, Signature2048, -37)]
    [Arguments(Cose2048, Signature2048, -37)]
    [Arguments(Spki3072, Signature3072, -38)]
    [Arguments(Cose3072, Signature3072, -38)]
    public async Task VerifiesIndependentSign1VectorAndRejectsChangedPayloadOrSignature(
        string encodedKey, string encodedSign1, int algorithm)
    {
        var keys = new FdoPublicKeyCodec(allowFdo11CoseKey: true);
        using FdoPublicKeyCodec.DecodedKey key = keys.Decode(Convert.FromBase64String(encodedKey));
        var sign1 = new FdoCoseSign1Codec();
        byte[] envelope = Convert.FromBase64String(encodedSign1);
        ReadOnlyMemory<byte> Verify() =>
            key.VerifySignature(sign1, FdoSignatureOperation.OVEntry, envelope, FdoProtocolVersion.V11);

        await Assert.That((int)key.Algorithm).IsEqualTo(algorithm);
        ReadOnlyMemory<byte> payload = Verify();
        await Assert.That(payload.Span.SequenceEqual(new byte[] { 0x81, 0x01 })).IsTrue();

        const int payloadValueOffset = 10;
        envelope[payloadValueOffset] = 0x02;
        await Assert.That(Rejects()).IsTrue();
        envelope[payloadValueOffset] = 0x01;
        envelope[^1] ^= 0x01;
        await Assert.That(Rejects()).IsTrue();

        bool Rejects()
        {
            try
            {
                Verify();
                return false;
            }
            catch (CryptographicException)
            {
                return true;
            }
        }
    }

    // OpenSSL 3.5.9 RSA-PSS signatures over RFC 8152 Sig_structure with no external AAD.
    // Payload is 8101; RFC 8230 PS256 and PS384 use matching MGF1 hashes and 32/48-byte salts.
    // The FDO PubKey and COSE_Sign1 envelopes were encoded independently of Fdo.
    private const string Spki2048 = """
        gwYBWQFaMIIBVjBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAQUAoRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUA
        ogMCASADggEPADCCAQoCggEBAIy0UqCMbaYWOtYamDNTU7eB5N8wvQKenDUDBBKxv1svBrmNpzlqcMHAq23YBjjR1H0IpQwE
        naBWRrbMGIguYLtrgXEWtLiAg4b2hhKFLtl/1qraQREDXoT+8M6ZrPHCFE8DXhUOjS14+4mxJ41IHj+CnqGtbhuc/UXXisnt
        B5Lh1TuB4NQ+Qw+ZP1S7Hqq6wCxPE5M9m2tO48/oapBfscPaZ30eV/4lv6LTicG1L0+61qRsY5kt18PW5ZMyRJtvasOcdt+4
        rNsgajhpr/JS4Gw+12qxPKPvubNE/yOuOmNFe41lAZeM29bODQNuygXrLvTDmHYFM7rn7pHiMQHU7s0CAwEAAQ==
        """;

    private const string Cose2048 = """
        gwYDpAEDAzgkIFkBAIy0UqCMbaYWOtYamDNTU7eB5N8wvQKenDUDBBKxv1svBrmNpzlqcMHAq23YBjjR1H0IpQwEnaBWRrbM
        GIguYLtrgXEWtLiAg4b2hhKFLtl/1qraQREDXoT+8M6ZrPHCFE8DXhUOjS14+4mxJ41IHj+CnqGtbhuc/UXXisntB5Lh1TuB
        4NQ+Qw+ZP1S7Hqq6wCxPE5M9m2tO48/oapBfscPaZ30eV/4lv6LTicG1L0+61qRsY5kt18PW5ZMyRJtvasOcdt+4rNsgajhp
        r/JS4Gw+12qxPKPvubNE/yOuOmNFe41lAZeM29bODQNuygXrLvTDmHYFM7rn7pHiMQHU7s0hQwEAAQ==
        """;

    private const string Signature2048 = """
        0oREoQE4JKBCgQFZAQA78k49pbUoDA7OO3fhC7ONGmP0foRaPElsilNlaP1AaRUyc8IPGrivfZ6KjuFkj8rirerR4yECRIvc
        73EQRbyyDsANP9tf3g++CGOx5DFGNtmcN9Ll/vgk4QoA0jwJatlVv/TEIyt2UDImo0yFYCCtN0xjcjVa1hOfH7ewoOI4abeI
        V/Cl0lT24nTX53oI6ebGuF09iCpHJf8IQ+iBZ9tKAePhKlKJQIkDOruuuoDEiMpDJqhI1UroMh3cEEzSqGItRWUakgkr8bKI
        Ae7TM5fOVSvNEPq8fBz3bOK6D/1CN7DmaPrLrDUtSPNsbpfaFq1tPxU+nBgJdwz40XNNpKzW
        """;

    private const string Spki3072 = """
        gwYBWQHaMIIB1jBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAgUAoRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAgUA
        ogMCATADggGPADCCAYoCggGBAK/HziYwGuDFlkfy8JMLG/ey1zrUmJagREOza/HUMWkx534gIBCsYc4N38gnTWLwr9OgbvK0
        XoW3wk6fNCyFsubGwTQeWMVwo5MR+iDrEFWO72E0rcY8Q399rNy5mHCNGDv0u8Om8k6gl0I9oRjmTcyn1Bwxzi3dzhhL1xuX
        U9NDX/lZQzzaWKldLvhIQfyKwlA7whi3ohGu2RFuSgFKKAZOEWg7fXE0Cl/R3tbgxBS8nNwjzirh0jS15Fq9OcuueKLv7vC0
        YEvR4ttyo5rPDN7vtcZ0xl5wpVKdzPTnbxfb3Apys8LiuSOtu8ES2Ng9VLSk9UHkMtEc//39YjlUYfegz3baq4RoopHDNnmv
        MmuCZZiVRpJswUIz8yaoxGENEANH6OIe6fILkOQ6UMebGKOl7Ze3OQSrNba+9d0MXCL/Cm+WECofov6LOAozlqns6sFUlQBg
        4m2ofJl/+glAn42qWtw/aI9afFvueugVnCuupaU2WAbcqiM27ENqRwh+awIDAQAB
        """;

    private const string Cose3072 = """
        gwYDpAEDAzglIFkBgK/HziYwGuDFlkfy8JMLG/ey1zrUmJagREOza/HUMWkx534gIBCsYc4N38gnTWLwr9OgbvK0XoW3wk6f
        NCyFsubGwTQeWMVwo5MR+iDrEFWO72E0rcY8Q399rNy5mHCNGDv0u8Om8k6gl0I9oRjmTcyn1Bwxzi3dzhhL1xuXU9NDX/lZ
        QzzaWKldLvhIQfyKwlA7whi3ohGu2RFuSgFKKAZOEWg7fXE0Cl/R3tbgxBS8nNwjzirh0jS15Fq9OcuueKLv7vC0YEvR4tty
        o5rPDN7vtcZ0xl5wpVKdzPTnbxfb3Apys8LiuSOtu8ES2Ng9VLSk9UHkMtEc//39YjlUYfegz3baq4RoopHDNnmvMmuCZZiV
        RpJswUIz8yaoxGENEANH6OIe6fILkOQ6UMebGKOl7Ze3OQSrNba+9d0MXCL/Cm+WECofov6LOAozlqns6sFUlQBg4m2ofJl/
        +glAn42qWtw/aI9afFvueugVnCuupaU2WAbcqiM27ENqRwh+ayFDAQAB
        """;

    private const string Signature3072 = """
        0oREoQE4JaBCgQFZAYBFkOT546fLgn8O3SFBl7UFodJjRc5SnAD3mea9VNJ3cLWj4Ye/Ic42NZcBGhqYlcdpZ4OhlVUnQXHl
        CsOM0Y+yxdy9lWrYeGBvK0qOJFIZqC7uNCpHksDbBYVcKwRJzgf9229fk+3DH25uLuI4fDCSyWsPaMRjuNWW7vQpe90AGauG
        RLkE4DIvdLjpLfX9OXH7FX80evvO+FoPs8Yy8K5nmvABIg9Zp4S6hOURVnEpFNMcOXb6GAdANu3Fnk0M8SxbQQg4KYC9WIv+
        M8PWhsvdmtZ7CkquxuxdoryxkEsZjjDpBIKYCozvq6wZFH91CYTzyDr9iV4Eur35cmkvAGg0uWn0oqkKq0eWOHHKmTr+PI81
        ZWKeKNcDpP/j4K6O5Xus8Eh7IRmOLJXAu7rtgxDgGd9YFlvNli3vSsbYbXPH2TDc6mEdISKZex48kxKVznmJW2M0SX50HkeS
        4jr9laP9AiuoFPsC5w77nB8Ir/Qt/NrLzWAD3HejzY4Tkk1WVBo=
        """;
}
