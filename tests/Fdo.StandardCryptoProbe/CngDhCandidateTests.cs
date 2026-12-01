// Copyright (c) marcschier. Licensed under the MIT License.

extern alias PortablePrimitives;

using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Fdo.Tests.Cryptography;
using PortablePrimitives::Fdo.StandardCryptoProbe;

namespace Fdo.StandardCryptoProbe;

public sealed class CngDhCandidateTests
{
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
            widths[i] = NativeKeyAgreementProbe.MeasureCngDhExponentBits(modulus);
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
