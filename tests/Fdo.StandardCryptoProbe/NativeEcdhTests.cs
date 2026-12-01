// Copyright (c) marcschier. Licensed under the MIT License.

extern alias PortablePrimitives;

using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Threading.Tasks;
using PortablePrimitives::Fdo.StandardCryptoProbe;

namespace Fdo.StandardCryptoProbe;

[UnsupportedOSPlatform("browser")]
public sealed class NativeEcdhTests
{
    [Test]
    [Arguments(32)]
    [Arguments(48)]
    public async Task NativeAgreementMatchesPublishedRfc5903SecretsInBothDirections(int width)
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux())
        {
            return;
        }

        // RFC 5903 sections 8.1 and 8.2. These private scalars are public test data.
        var (initiator, responder, expected) = width == 32
            ? (
                new VectorKey(
                    "DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180",
                    "5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3",
                    "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433"),
                new VectorKey(
                    "D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63",
                    "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB",
                    "C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53"),
                "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE")
            : (
                new VectorKey(
                    "667842D7D180AC2CDE6F74F37551F55755C7645C20EF73E31634FE72B4C55EE6DE3AC808ACB4BDB4C88732AEE95F41AA",
                    "9482ED1FC0EEB9CAFC4984625CCFC23F65032149E0E144ADA024181535A0F38EEB9FCFF3C2C947DAE69B4C634573A81C",
                    "099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655E35B538041E649EE3FAEF896783AB194"),
                new VectorKey(
                    "E558DBEF53EECDE3D3FCCFC1AEA08A89A987475D12FD950D83CFA41732BC509D0D1AC43A0336DEF96FDA41D0774A3571",
                    "DCFBEC7AACF3196472169E838430367F66EEBE3C6E70C416DD5F0C68759DD1FFF83FA40142209DFF5EAAD96DB9E6386C",
                    "41CB0779B4BDB85D47846725FBEC3C9430FAB46CC8DC5060855CC9BDA0AA2942E0308312916B8ED2960E4BD55A7448FC"),
                "11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4D603135569B9E9D09CF5D4A270F59746");

        await CheckVectorAsync(width, initiator, responder, expected);
        await CheckVectorAsync(width, responder, initiator, expected);
    }

    [Test]
    [Arguments(32)]
    [Arguments(48)]
    public async Task NativeAgreementPreservesLeadingZeroInFixedWidthSecret(int width)
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux())
        {
            return;
        }

        // RFC 5903 generator with scalar one and a peer point chosen to have a zero first X byte.
        string one = "1".PadLeft(2 * width, '0');
        var (generator, peer) = width == 32
            ? (
                new VectorKey(
                    "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296",
                    "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5", one),
                new VectorKey(
                    "005543894AF3D00ED7D740ABDBD75C96B06877B787DB5F70EEA78B90A8D7C00A",
                    "BB4C85A3D8EA29EFAAFA24406912DD84D5B14DC32BF656EF6C6BD58A5D943F92"))
            : (
                new VectorKey(
                    "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7",
                    "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F",
                    one),
                new VectorKey(
                    "004D104B26EE5671F72C10C986841D3E65D285E2516161B7BAA341B12631B9E32B6F0D5896D8431C51D5D93A37CBC90E",
                    "F11A1E3F8B7B90538EE42CC00EE934A6E2EE25541607D8FB65C7A8B11E2F8868" +
                    "53886EEF3865EC933200B9F25599F29F"));

        await CheckVectorAsync(width, generator, peer, peer.X);
    }

    private static async Task CheckVectorAsync(int width, VectorKey local, VectorKey peer, string expected)
    {
        ECCurve curve = width == 32 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384;
        ECParameters localParameters = local.Decode(curve);
        using ECDiffieHellman localKey = ECDiffieHellman.Create(localParameters);
        using ECDiffieHellman peerKey = ECDiffieHellman.Create(peer.Decode(curve, includePrivate: false));
        byte[] pkcs8 = localKey.ExportPkcs8PrivateKey();
        ECPoint point = peerKey.ExportParameters(false).Q;
        byte[] localPoint = [.. localParameters.Q.X!, .. localParameters.Q.Y!];
        try
        {
            (byte[] exported, byte[] actual) = NativeKeyAgreementProbe.Derive(
                width, [.. point.X!, .. point.Y!], peerKey.ExportSubjectPublicKeyInfo(),
                (localPoint, localParameters.D!, pkcs8));
            try
            {
                await Assert.That(exported.AsSpan().SequenceEqual(localPoint)).IsTrue();
                await Assert.That(Convert.ToHexString(actual)).IsEqualTo(expected);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(actual);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
            CryptographicOperations.ZeroMemory(localParameters.D!);
        }
    }

    private sealed record VectorKey(string X, string Y, string? Scalar = null)
    {
        public ECParameters Decode(ECCurve curve, bool includePrivate = true) => new()
        {
            Curve = curve,
            Q = new ECPoint { X = Convert.FromHexString(X), Y = Convert.FromHexString(Y) },
            D = includePrivate ? Convert.FromHexString(Scalar!) : null,
        };
    }

    [Test]
    [Arguments(32)]
    [Arguments(48)]
    public async Task NativeEphemeralAgreementMatchesDotNetWithoutExportingThePrivateKey(int width)
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux())
        {
            return;
        }

        ECCurve curve = width == 32 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384;
        using ECDiffieHellman peer = ECDiffieHellman.Create(curve);
        ECPoint point = peer.ExportParameters(false).Q;
        byte[] coordinates = [.. point.X!, .. point.Y!];
        byte[] spki = peer.ExportSubjectPublicKeyInfo();

        (byte[] publicPoint, byte[] actual) = NativeKeyAgreementProbe.Derive(width, coordinates, spki);
        try
        {
            await Assert.That(publicPoint.Length).IsEqualTo(2 * width);
            using ECDiffieHellman local = ECDiffieHellman.Create(new ECParameters
            {
                Curve = curve,
                Q = new ECPoint { X = publicPoint[..width], Y = publicPoint[width..] },
            });
            using ECDiffieHellmanPublicKey publicKey = local.PublicKey;
            byte[] expected = peer.DeriveRawSecretAgreement(publicKey);
            try
            {
                await Assert.That(actual.Length).IsEqualTo(width);
                await Assert.That(actual.AsSpan().SequenceEqual(expected)).IsTrue();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(expected);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(actual);
        }

        if (width == 32 && Environment.GetEnvironmentVariable("FDO_STANDARD_CRYPTO_REPORT") is { } report)
        {
            await RecordLoadedProviderAsync(report + ".ecdh");
        }
    }

    [Test]
    [Arguments(32)]
    [Arguments(48)]
    public async Task NativeAgreementRejectsTheOffCurveZeroPoint(int width)
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux())
        {
            return;
        }

        using ECDiffieHellman peer = ECDiffieHellman.Create(
            width == 32 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384);
        byte[] spki = peer.ExportSubjectPublicKeyInfo();
        ECPoint point = peer.ExportParameters(false).Q;
        byte[] validPoint = [.. point.X!, .. point.Y!];
        Span<byte> encodedPoint = spki.AsSpan(spki.Length - validPoint.Length);
        if (!encodedPoint.SequenceEqual(validPoint))
        {
            throw new InvalidOperationException("The generated SPKI must end in the uncompressed coordinates.");
        }

        encodedPoint.Clear();
        bool rejected = false;
        try
        {
            (_, byte[] secret) = NativeKeyAgreementProbe.Derive(width, new byte[2 * width], spki);
            CryptographicOperations.ZeroMemory(secret);
        }
        catch (CryptographicException)
        {
            rejected = true;
        }

        await Assert.That(rejected).IsTrue();
    }

    private static async Task RecordLoadedProviderAsync(string report)
    {
        bool windows = OperatingSystem.IsWindows();
        using Process process = Process.GetCurrentProcess();
        string moduleName = windows ? "bcrypt.dll" : "libcrypto.so.3";
        string path = process.Modules.Cast<ProcessModule>()
            .Select(module => module.FileName)
            .Distinct()
            .Single(candidate => string.Equals(Path.GetFileName(candidate), moduleName,
                windows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal));
        if (!Path.IsPathFullyQualified(path) ||
            (windows && !string.Equals(
                Path.GetDirectoryName(path), Environment.SystemDirectory, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException("The native ECDH probe loaded a provider from an unexpected path.");
        }

        await using var library = File.OpenRead(path);
        string hash = Convert.ToHexString(await SHA256.HashDataAsync(library));
        await File.WriteAllTextAsync(report, $"Native ECDH provider: {path} (SHA-256 {hash})");
    }
}
