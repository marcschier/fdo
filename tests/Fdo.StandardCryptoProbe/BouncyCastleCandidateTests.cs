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

    // NIST ACVP AES-CCM internalProjection groups 2, 70, 206, and 220.
    [Test]
    [Arguments(
        "35D0F28D2C560D07CC5CDC0B32B7CDD3", "996A0414F8684E266494B32325",
        "3B8D8DD2A2582E95D9DDE28F05DCD72064063513D17EFD846B67F1999AEED64B", "C5",
        "72DF9F388CF13BD258A69C2A351E354AAEC4E86D41829A95F8FAF16F1F544AEC", "8FCB2B314077B525E407F66D5DCE0DCE")]
    [Arguments(
        "E7C02307BE76E34F9DC955C62EC3CC4548B34DD032065638EE572E48109FA1BF", "31AD82AB4F0106FCAFD31327A4",
        "1D3597552258A41D4E563803BA99A7304F0D4F75D244DA7F154660639332A5D6", "23",
        "1257307F4616CD8061C2A17777AE62E9AA92011D4B04EB77BFAFC71EC6997D28", "6050910895F8083E3CC55E0D7B15D784")]
    [Arguments(
        "0D549953BB66A668B572D37418D0C4EB", "F20AD602F75D40",
        "C1453070BCFD5E64003BEE427F3673BEF254B488730974EF383019EDD7159E33",
        "EA4339137BF009CBAD7F879C168000EB7E3CE3C387472FBEC7741B8F72156345",
        "48653A97A2802923E490C9D248E3618236C6A3E59B3E916C9A879212A7C41A4B", "2E1724F7A952FF13C0011768D773E28E")]
    [Arguments(
        "EA8C2AC93F38EA059A8FF17182ACD4810C9352175CA0757EC704ACCB2BEC89D7", "388389CDECAC25",
        "5F4BC0F8D2B65273574D29D1184EDCE803AE7557C30B71AA85FD7F91AC4153C3",
        "83C5666A36B6E954FDC573E12552F9E5EDC9132451A9BF213FF0885C9986D73C",
        "5D6BEE85D6BBF6369E62C3497A2F0E165277AA8124C22479D783014D0704DF1B", "07961BCE4BF99B36C6C6AC09A690A37B")]
    public async Task PlatformAesCcmMatchesNistAndDoesNotReleasePlaintextForBadTags(
        string keyHex, string nonceHex, string plaintextHex, string aadHex, string ciphertextHex, string tagHex)
    {
        using var engine = new PlatformAesProbeEngine();
        byte[] plaintext = Convert.FromHexString(plaintextHex);
        var parameters = new AeadParameters(new KeyParameter(Convert.FromHexString(keyHex)), 128,
            Convert.FromHexString(nonceHex), Convert.FromHexString(aadHex));
        var candidate = new CcmBlockCipher(engine);
        candidate.Init(true, parameters);
        byte[] encrypted = candidate.ProcessPacket(plaintext, 0, plaintext.Length);
        await Assert.That(Convert.ToHexString(encrypted)).IsEqualTo(ciphertextHex + tagHex);

        candidate.Init(false, parameters);
        byte[] decrypted = candidate.ProcessPacket(encrypted, 0, encrypted.Length);
        await Assert.That(decrypted.AsSpan().SequenceEqual(plaintext)).IsTrue();
        encrypted[^1] ^= 1;
        candidate.Init(false, parameters);
        var output = new byte[plaintext.Length];
        Array.Fill(output, (byte)0xA5);
        byte[] untouched = (byte[])output.Clone();
        bool rejected = false;
        try
        {
            _ = candidate.ProcessPacket(encrypted.AsSpan(), output);
        }
        catch (InvalidCipherTextException)
        {
            rejected = true;
        }

        await Assert.That(rejected).IsTrue();
        await Assert.That(output.AsSpan().SequenceEqual(untouched)).IsTrue();
    }

    [Test]
    [Arguments("2B7E151628AED2A6ABF7158809CF4F3C", "874D6191B620E3261BEF6864990DB6CE9806F66B7970FD", false)]
    [Arguments("2B7E151628AED2A6ABF7158809CF4F3C", "874D6191B620E3261BEF6864990DB6CE9806F66B7970FD", true)]
    [Arguments("603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFF4",
        "601EC313775789A5B7A7F504BBF3D228F443E3CA4D62B5", false)]
    [Arguments("603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFF4",
        "601EC313775789A5B7A7F504BBF3D228F443E3CA4D62B5", true)]
    public async Task CtrMatchesNistThroughAPartialBlock(string keyHex, string ciphertextHex, bool usePlatformAes)
    {
        using var platform = usePlatformAes ? new PlatformAesProbeEngine() : null;
        if ((platform ?? TryCreateHardwareEngine()) is not { } engine)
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

    /// <summary>Delegates every block to platform AES; Bouncy Castle still implements the modes.</summary>
    private sealed class PlatformAesProbeEngine : IBlockCipher, IDisposable
    {
        private readonly Aes _aes = Aes.Create();
        private readonly byte[] _input = new byte[16];
        private readonly byte[] _output = new byte[16];
        private ICryptoTransform? _transform;

        public string AlgorithmName => "AES";

        public int GetBlockSize() => _input.Length;

        public void Init(bool forEncryption, ICipherParameters parameters)
        {
            if (parameters is not KeyParameter secret)
            {
                throw new ArgumentException("The AES probe requires a key parameter.", nameof(parameters));
            }

            byte[] key = secret.GetKey();
            try
            {
                _aes.Mode = CipherMode.ECB;
                _aes.Padding = PaddingMode.None;
                ICryptoTransform transform = forEncryption
                    ? _aes.CreateEncryptor(key, null) : _aes.CreateDecryptor(key, null);
                _transform?.Dispose();
                _transform = transform;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        public int ProcessBlock(byte[] inBuf, int inOff, byte[] outBuf, int outOff) =>
            ProcessBlock(inBuf.AsSpan(inOff), outBuf.AsSpan(outOff));

        public int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            ICryptoTransform transform = _transform ?? throw new InvalidOperationException("AES is not initialized.");
            int width = GetBlockSize();
            input[..width].CopyTo(_input);
            try
            {
                int written = transform.TransformBlock(_input, 0, width, _output, 0);
                if (written != width)
                {
                    throw new CryptographicException("The platform AES transform returned an incomplete block.");
                }

                _output.AsSpan().CopyTo(output);
                return written;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(_input);
                CryptographicOperations.ZeroMemory(_output);
            }
        }

        public void Dispose()
        {
            _transform?.Dispose();
            _aes.Dispose();
        }
    }
}
