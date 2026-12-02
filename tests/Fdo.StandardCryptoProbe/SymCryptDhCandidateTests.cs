// Copyright (c) marcschier. Licensed under the MIT License.

#if FDO_WINDOWS_SYMCRYPT_PROBE
extern alias PortablePrimitives;

using System;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Fdo.Tests.Cryptography;
using PortablePrimitives::Fdo.Cryptography;
using PortablePrimitives::Fdo.StandardCryptoProbe;

namespace Fdo.StandardCryptoProbe;

public sealed class SymCryptDhCandidateTests
{
    private const int IkeSafePrimeGroup = 1;
    private const int MsbFirst = 2;
    private const uint DhKey = 0x2000;

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Windows)]
    [Arguments(14, 256, FdoDhTestGroups.Prime14)]
    [Arguments(15, 768, FdoDhTestGroups.Prime15)]
    public async Task SymCryptDerivesPublicValuesAndAgreementFromExactWidthPrivateInputs(
        int group, int exponentBits, string primeHex)
    {
        using var module = LoadModule();
        int width = primeHex.Length / 2;
        var prime = new BigInteger(Convert.FromHexString(primeHex), isUnsigned: true, isBigEndian: true);
        // Only fixed non-secret fixture inputs are used with managed modular exponentiation.
        BigInteger a = (BigInteger.One << (exponentBits - 1)) + 421;
        BigInteger b = (BigInteger.One << (exponentBits - 1)) + 1709;
        BigInteger ya = BigInteger.ModPow(2, a, prime);
        BigInteger yb = BigInteger.ModPow(2, b, prime);

        var freeGroup = module.Resolve<Free>("SymCryptDlgroupFree");
        var freeKey = module.Resolve<Free>("SymCryptDlkeyFree");
        nint nativeGroup = module.Resolve<AllocateGroup>("SymCryptDlgroupAllocate")((uint)(8 * width), 0);
        nint keyA = 0;
        nint keyB = 0;
        nint peer = 0;
        try
        {
            EnsureAllocated(nativeGroup);
            Check(module.Resolve<SelectGroup>("SymCryptDlgroupSetValueSafePrime")(IkeSafePrimeGroup, nativeGroup),
                "select the RFC 3526 group");
            var allocate = module.Resolve<AllocateKey>("SymCryptDlkeyAllocate");
            keyA = allocate(nativeGroup);
            keyB = allocate(nativeGroup);
            peer = allocate(nativeGroup);
            EnsureAllocated(keyA);
            EnsureAllocated(keyB);
            EnsureAllocated(peer);
            var import = module.Resolve<Import>("SymCryptDlkeySetValue");
            byte[] publicA = DerivePublic(keyA, a);
            byte[] publicB = DerivePublic(keyB, b);
            await Assert.That(publicA.AsSpan().SequenceEqual(Pad(ya))).IsTrue();
            await Assert.That(publicB.AsSpan().SequenceEqual(Pad(yb))).IsTrue();

            Check(import(null, 0, publicB, (nuint)width, MsbFirst, DhKey, peer), "import the peer public value");
            var agree = module.Resolve<Agree>("SymCryptDhSecretAgreement");
            var secret = new byte[width];
            try
            {
                Check(agree(keyA, peer, MsbFirst, 0, secret, (nuint)width), "derive the DH agreement");
                await Assert.That(secret.AsSpan().SequenceEqual(Pad(BigInteger.ModPow(yb, a, prime)))).IsTrue();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secret);
            }

            Console.WriteLine($"SymCrypt DH{group}: {exponentBits}-bit private-only import and agreement matched.");

            byte[] DerivePublic(nint key, BigInteger exponent)
            {
                byte[] privateBytes = exponent.ToByteArray(isUnsigned: true, isBigEndian: true);
                return ImportPrivateAndDerivePublic(module, key, width, privateBytes);
            }
        }
        finally
        {
            FreeIfAllocated(freeKey, peer);
            FreeIfAllocated(freeKey, keyB);
            FreeIfAllocated(freeKey, keyA);
            FreeIfAllocated(freeGroup, nativeGroup);
        }

        byte[] Pad(BigInteger value)
        {
            byte[] bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
            var output = new byte[width];
            bytes.CopyTo(output.AsSpan(width - bytes.Length));
            return output;
        }
    }

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Windows)]
    [Arguments(14, 256, 256)]
    [Arguments(15, 768, 384)]
    public async Task FreshExactWidthSymCryptKeysAgreeWithIndependentOpenSslPeer(
        int group, int exponentBits, int width)
    {
        FdoDhGroup peerGroup = group == 14 ? FdoDhGroup.DhkexId14 : FdoDhGroup.DhkexId15;
        using var module = LoadModule();
        var freeGroup = module.Resolve<Free>("SymCryptDlgroupFree");
        var freeKey = module.Resolve<Free>("SymCryptDlkeyFree");
        nint nativeGroup = module.Resolve<AllocateGroup>("SymCryptDlgroupAllocate")((uint)(8 * width), 0);
        try
        {
            EnsureAllocated(nativeGroup);
            Check(module.Resolve<SelectGroup>("SymCryptDlgroupSetValueSafePrime")(IkeSafePrimeGroup, nativeGroup),
                "select the RFC 3526 group");
            var allocate = module.Resolve<AllocateKey>("SymCryptDlkeyAllocate");
            var import = module.Resolve<Import>("SymCryptDlkeySetValue");
            var agree = module.Resolve<Agree>("SymCryptDhSecretAgreement");
            byte[]? previous = null;
            for (int attempt = 0; attempt < 2; attempt++)
            {
                nint local = 0;
                nint peer = 0;
                byte[]? independentSecret = null;
                var nativeSecret = new byte[width];
                try
                {
                    local = allocate(nativeGroup);
                    peer = allocate(nativeGroup);
                    EnsureAllocated(local);
                    EnsureAllocated(peer);
                    byte[] exponent = RandomNumberGenerator.GetBytes(exponentBits / 8);
                    exponent[0] |= 0x80;
                    byte[] localPublic = ImportPrivateAndDerivePublic(module, local, width, exponent);
                    await Assert.That(previous is null || !localPublic.AsSpan().SequenceEqual(previous)).IsTrue();
                    previous = localPublic;

                    using var independent = FdoDhKeyExchange.Create(peerGroup, fdo11: true);
                    byte[] peerPublic = independent.ExportParameter();
                    Check(import(null, 0, peerPublic, (nuint)peerPublic.Length, MsbFirst, DhKey, peer),
                        "import the independently generated OpenSSL public value");
                    independentSecret = independent.DeriveSharedSecret(AsFdo11Share(localPublic));
                    Check(agree(local, peer, MsbFirst, 0, nativeSecret, (nuint)width), "derive the live DH agreement");
                    bool agrees = CryptographicOperations.FixedTimeEquals(nativeSecret, independentSecret);
                    await Assert.That(agrees).IsTrue();
                }
                finally
                {
                    FreeIfAllocated(freeKey, peer);
                    FreeIfAllocated(freeKey, local);
                    CryptographicOperations.ZeroMemory(nativeSecret);
                    if (independentSecret is not null)
                    {
                        CryptographicOperations.ZeroMemory(independentSecret);
                    }
                }
            }
        }
        finally
        {
            FreeIfAllocated(freeGroup, nativeGroup);
        }
    }

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Windows)]
    [Arguments(256, FdoDhTestGroups.Prime14)]
    [Arguments(768, FdoDhTestGroups.Prime15)]
    public async Task SymCryptRejectsOutOfGroupPeerSharesAndAcceptsShortFdo11Share(int exponentBits, string primeHex)
    {
        byte[] modulus = Convert.FromHexString(primeHex);
        var prime = new BigInteger(modulus, isUnsigned: true, isBigEndian: true);
        int width = modulus.Length;
        using var module = LoadModule();
        var freeGroup = module.Resolve<Free>("SymCryptDlgroupFree");
        var freeKey = module.Resolve<Free>("SymCryptDlkeyFree");
        nint group = module.Resolve<AllocateGroup>("SymCryptDlgroupAllocate")((uint)(8 * width), 0);
        nint local = 0;
        nint peer = 0;
        try
        {
            EnsureAllocated(group);
            Check(module.Resolve<SelectGroup>("SymCryptDlgroupSetValueSafePrime")(IkeSafePrimeGroup, group),
                "select the RFC 3526 group");
            var allocate = module.Resolve<AllocateKey>("SymCryptDlkeyAllocate");
            var import = module.Resolve<Import>("SymCryptDlkeySetValue");
            foreach (BigInteger rejected in new[] { BigInteger.Zero, BigInteger.One, prime - 1, prime - 2, prime })
            {
                nint rejectedKey = allocate(group);
                try
                {
                    EnsureAllocated(rejectedKey);
                    byte[] encoded = rejected.ToByteArray(isUnsigned: true, isBigEndian: true);
                    int result = import(null, 0, encoded, (nuint)encoded.Length, MsbFirst, DhKey, rejectedKey);
                    await Assert.That(result).IsNotEqualTo(0);
                }
                finally
                {
                    FreeIfAllocated(freeKey, rejectedKey);
                }
            }

            local = allocate(group);
            peer = allocate(group);
            EnsureAllocated(local);
            EnsureAllocated(peer);
            byte[] privateBytes = RandomNumberGenerator.GetBytes(exponentBits / 8);
            privateBytes[0] |= 0x80;
            byte[] localPublic = ImportPrivateAndDerivePublic(module, local, width, privateBytes);
            // The unsigned minimal encoding of the group generator is one byte.
            byte[] generator = [2];
            Check(import(null, 0, generator, (nuint)generator.Length, MsbFirst, DhKey, peer),
                "import the short FDO 1.1 peer share");
            var secret = new byte[width];
            try
            {
                Check(module.Resolve<Agree>("SymCryptDhSecretAgreement")(local, peer, MsbFirst, 0, secret,
                    (nuint)secret.Length), "derive the agreement with the short share");
                await Assert.That(secret.AsSpan().SequenceEqual(localPublic)).IsTrue();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secret);
            }
        }
        finally
        {
            FreeIfAllocated(freeKey, peer);
            FreeIfAllocated(freeKey, local);
            FreeIfAllocated(freeGroup, group);
        }
    }

    private static ReadOnlySpan<byte> AsFdo11Share(ReadOnlySpan<byte> value)
    {
        int first = 0;
        while (first < value.Length - 1 && value[first] == 0)
        {
            first++;
        }

        return value[first..];
    }

    private static WindowsNativeLoadProbe.ModuleHandle LoadModule()
    {
        string path = Environment.GetEnvironmentVariable("FDO_STANDARD_SYMCRYPT_PROVIDER")
            ?? throw new InvalidOperationException("The SymCrypt probe needs the pinned hosted module path.");
        var module = WindowsNativeLoadProbe.OpenWithExport(path, "SymCryptModuleInitEx");
        try
        {
            Check(module.Resolve<Initialize>("SymCryptModuleInitEx")(103, 13), "initialize the pinned module");
            return module;
        }
        catch
        {
            module.Dispose();
            throw;
        }
    }

    private static byte[] ImportPrivateAndDerivePublic(
        WindowsNativeLoadProbe.ModuleHandle module, nint key, int width, byte[] privateBytes)
    {
        try
        {
            Check(module.Resolve<SetLength>("SymCryptDlkeySetPrivateKeyLength")(key,
                (uint)(privateBytes.Length * 8), 0), "set the exact-width input bound");
            Check(module.Resolve<Import>("SymCryptDlkeySetValue")(privateBytes, (nuint)privateBytes.Length,
                null, 0, MsbFirst, DhKey, key), "derive the public value from only the private exponent");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateBytes);
        }

        var result = new byte[width];
        Check(module.Resolve<Export>("SymCryptDlkeyGetValue")(key, null, 0, result, (nuint)width, MsbFirst, 0),
            "export only the public key");
        return result;
    }

    private static void Check(int result, string operation)
    {
        if (result != 0)
        {
            throw new CryptographicException($"SymCrypt could not {operation}: 0x{result:X8}.");
        }
    }

    private static void EnsureAllocated(nint handle)
    {
        if (handle == 0)
        {
            throw new CryptographicException("SymCrypt could not allocate a DH object.");
        }
    }

    private static void FreeIfAllocated(Free free, nint handle)
    {
        if (handle != 0)
        {
            free(handle);
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Initialize(uint api, uint minor);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate nint AllocateGroup(uint primeBits, uint orderBits);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int SelectGroup(int type, nint group);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate nint AllocateKey(nint group);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void Free(nint handle);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int SetLength(nint key, uint bits, uint flags);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Import(byte[]? privateValue, nuint privateLength, byte[]? publicValue, nuint publicLength,
        int format, uint flags, nint key);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Export(nint key, [Out] byte[]? privateValue, nuint privateLength,
        [Out] byte[] publicValue, nuint publicLength, int format, uint flags);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Agree(nint local, nint peer, int format, uint flags, [Out] byte[] output, nuint outputLength);
}
#endif
