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

        (byte[] publicPoint, byte[] actual) = NativeEcdhProbe.Derive(width, coordinates, spki);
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
            (_, byte[] secret) = NativeEcdhProbe.Derive(width, new byte[2 * width], spki);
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
