// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using HardwareAes = System.Runtime.Intrinsics.X86.Aes;

namespace Fdo.StandardCryptoProbe;

[UnsupportedOSPlatform("browser")]
public sealed class BouncyCastleCandidateTests
{
    [Test]
    public async Task CandidateUsesTheNet6AssemblyAndRefusesTableAes()
    {
        Assembly provider = typeof(AesUtilities).Assembly;
        await Assert.That(provider.GetCustomAttribute<TargetFrameworkAttribute>()?.FrameworkName)
            .IsEqualTo(".NETCoreApp,Version=v6.0");
        IBlockCipher selected = AesUtilities.CreateEngine();
        bool accelerated = AesUtilities.IsHardwareAccelerated;
        await Assert.That(accelerated).IsEqualTo(HardwareAes.IsSupported);
        await Assert.That(selected is AesEngine_X86).IsEqualTo(accelerated);
        await Assert.That(TryCreateHardwareEngine() is AesEngine_X86).IsEqualTo(accelerated);

        if (Environment.GetEnvironmentVariable("FDO_STANDARD_CRYPTO_REPORT") is { } reportPath)
        {
            string capability = $"{RuntimeInformation.RuntimeIdentifier}: Bouncy Castle AES={selected.GetType().Name}";
            await File.WriteAllTextAsync(reportPath + ".bc", capability).ConfigureAwait(false);
        }
    }

    [Test]
    [Arguments(16, 7)]
    [Arguments(16, 13)]
    [Arguments(32, 7)]
    [Arguments(32, 13)]
    public async Task HardwareCcmMatchesBclAndRejectsChangedTag(int keyLength, int nonceLength)
    {
        if (TryCreateHardwareEngine() is not { } engine)
        {
            return;
        }

        byte[] key = Convert.FromHexString("35D0F28D2C560D07CC5CDC0B32B7CDD3E7C02307BE76E34F9DC955C62EC3CC45")
            [..keyLength];
        byte[] nonce = Convert.FromHexString("996A0414F8684E266494B32325")[..nonceLength];
        byte[] plaintext = Convert.FromHexString("3B8D8DD2A2582E95D9DDE28F05DCD72064063513D17EFD846B67F1999AEED64B");
        byte[] aad = [0xC5];
        var parameters = new AeadParameters(new KeyParameter(key), 128, nonce, aad);
        var candidate = new CcmBlockCipher(engine);
        candidate.Init(true, parameters);
        byte[] encrypted = candidate.ProcessPacket(plaintext, 0, plaintext.Length);

        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        using var platform = new AesCcm(key);
        platform.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        await Assert.That(encrypted.AsSpan(0, ciphertext.Length).SequenceEqual(ciphertext)).IsTrue();
        await Assert.That(encrypted.AsSpan(ciphertext.Length).SequenceEqual(tag)).IsTrue();

        candidate.Init(false, parameters);
        byte[] decrypted = candidate.ProcessPacket(encrypted, 0, encrypted.Length);
        await Assert.That(decrypted.AsSpan().SequenceEqual(plaintext)).IsTrue();
        encrypted[^1] ^= 1;
        candidate.Init(false, parameters);
        bool rejected = false;
        try
        {
            _ = candidate.ProcessPacket(encrypted, 0, encrypted.Length);
        }
        catch (InvalidCipherTextException)
        {
            rejected = true;
        }

        await Assert.That(rejected).IsTrue();
    }

    [Test]
    [Arguments("2B7E151628AED2A6ABF7158809CF4F3C", "874D6191B620E3261BEF6864990DB6CE9806F66B7970FD")]
    [Arguments("603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFF4",
        "601EC313775789A5B7A7F504BBF3D228F443E3CA4D62B5")]
    public async Task HardwareCtrMatchesNistThroughAPartialBlock(string keyHex, string ciphertextHex)
    {
        if (TryCreateHardwareEngine() is not { } engine)
        {
            return;
        }

        byte[] plaintext = Convert.FromHexString("6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC");
        byte[] iv = Convert.FromHexString("F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF");
        var parameters = new ParametersWithIV(new KeyParameter(Convert.FromHexString(keyHex)), iv);
        var candidate = new BufferedBlockCipher(new SicBlockCipher(engine));
        candidate.Init(true, parameters);
        byte[] encrypted = candidate.DoFinal(plaintext, 0, plaintext.Length);
        await Assert.That(Convert.ToHexString(encrypted)).IsEqualTo(ciphertextHex);

        candidate.Init(false, parameters);
        byte[] decrypted = candidate.DoFinal(encrypted, 0, encrypted.Length);
        await Assert.That(decrypted.AsSpan().SequenceEqual(plaintext)).IsTrue();
    }

    private static IBlockCipher? TryCreateHardwareEngine() =>
        AesUtilities.IsHardwareAccelerated ? AesUtilities.CreateEngine() : null;
}
