// Copyright (c) marcschier. Licensed under the MIT License.

extern alias PortablePrimitives;

using System;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Fdo.Tests.Cryptography;
using PortablePrimitives::Fdo.Cryptography;

namespace Fdo.StandardCryptoProbe;

public sealed class CngDhCandidateTests
{
    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Windows)]
    [Arguments(256, FdoDhTestGroups.Prime14)]
    [Arguments(768, FdoDhTestGroups.Prime15)]
    public async Task CngAgreesWithImportedExactWidthDhFixture(int exponentBits, string primeHex)
    {
        byte[] modulus = Convert.FromHexString(primeHex);
        var prime = new BigInteger(modulus, isUnsigned: true, isBigEndian: true);
        // Fixed public test vectors; neither these exponents nor managed ModPow are used to make live keys.
        BigInteger a = (BigInteger.One << (exponentBits - 1)) + 421;
        BigInteger b = (BigInteger.One << (exponentBits - 1)) + 1709;
        BigInteger publicA = BigInteger.ModPow(2, a, prime);
        BigInteger publicB = BigInteger.ModPow(2, b, prime);
        byte[] expected = Pad(BigInteger.ModPow(publicB, a, prime));
        byte[] agreementA = FdoStandardEcdh.AgreeCngDhFixture(modulus, Pad(a), Pad(publicA), Pad(publicB));
        byte[] agreementB = FdoStandardEcdh.AgreeCngDhFixture(modulus, Pad(b), Pad(publicB), Pad(publicA));
        try
        {
            await Assert.That(agreementA.AsSpan().SequenceEqual(expected)).IsTrue();
            await Assert.That(agreementB.AsSpan().SequenceEqual(expected)).IsTrue();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(agreementA);
            CryptographicOperations.ZeroMemory(agreementB);
        }

        byte[] Pad(BigInteger value)
        {
            byte[] bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
            byte[] result = new byte[modulus.Length];
            bytes.CopyTo(result.AsSpan(result.Length - bytes.Length));
            return result;
        }
    }

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Windows)]
    [Arguments(14, 256, FdoDhTestGroups.Prime14)]
    [Arguments(15, 768, FdoDhTestGroups.Prime15)]
    public async Task RecordsCngGeneratedDhExponentWidths(int group, int requiredBits, string primeHex)
    {
        byte[] modulus = Convert.FromHexString(primeHex);
        int[] widths = new int[8];
        for (int i = 0; i < widths.Length; i++)
        {
            widths[i] = FdoStandardEcdh.MeasureCngDhExponentBits(modulus);
            await Assert.That(widths[i] > 0 && widths[i] <= 8 * modulus.Length).IsTrue();
        }

        // This records what CNG generates; an observation is not a guarantee of exact-width generation.
        if (Environment.GetEnvironmentVariable("FDO_STANDARD_CRYPTO_REPORT") is { } report)
        {
            int matching = widths.Count(bits => bits == requiredBits);
            string result = $"CNG DH{group}: {widths.Min()}..{widths.Max()} bits, " +
                $"{matching}/{widths.Length} at {requiredBits} bits";
            await File.WriteAllTextAsync(report + ".dh" + group, result);
        }
    }
}
