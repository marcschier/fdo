// Copyright (c) marcschier. Licensed under the MIT License.

#if FDO_STANDARD_CRYPTO_PROBE
extern alias PortablePrimitives;
#endif

using System;
#if FDO_STANDARD_CRYPTO_PROBE
using System.Diagnostics;
using System.Linq;
#endif
using System.Numerics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Threading.Tasks;
#if FDO_STANDARD_CRYPTO_PROBE
using PortablePrimitives::Fdo.Cryptography;
#else
using Fdo.Cryptography;
#endif

namespace Fdo.Tests.Cryptography;

[UnsupportedOSPlatform("browser")]
public sealed class FdoDhKeyExchangeTests
{
    [Test]
    [Arguments(0, 256)]
    [Arguments(1, 384)]
    public async Task BothPartiesAgreeOnFixedWidthSecretsAndConsumeTheirKeys(int groupValue, int width)
    {
        var group = (FdoDhGroup)groupValue;
        if (!IsSupportedPlatform())
        {
            await Assert.That(Throws<PlatformNotSupportedException>(() => FdoDhKeyExchange.Create(group))).IsTrue();
            return;
        }

        using var device = FdoDhKeyExchange.Create(group);
        using var owner = FdoDhKeyExchange.Create(group);
        byte[] deviceParameter = device.ExportParameter();
        byte[] ownerParameter = owner.ExportParameter();
        byte[] copy = device.ExportParameter();
        Array.Fill(copy, (byte)0);
        await Assert.That(device.ExportParameter().AsSpan().SequenceEqual(deviceParameter)).IsTrue();
        await Assert.That(deviceParameter.Length).IsEqualTo(width);
        await Assert.That(ownerParameter.Length).IsEqualTo(width);

        byte[] deviceSecret = device.DeriveSharedSecret(ownerParameter);
        byte[] ownerSecret = owner.DeriveSharedSecret(deviceParameter);
        try
        {
            await Assert.That(deviceSecret.Length).IsEqualTo(width);
            await Assert.That(ownerSecret.Length).IsEqualTo(width);
            await Assert.That(deviceSecret.AsSpan().SequenceEqual(ownerSecret)).IsTrue();
            await Assert.That(Throws<InvalidOperationException>(() => device.ExportParameter())).IsTrue();
            await Assert.That(Throws<InvalidOperationException>(() => DeriveAndClear(device, ownerParameter))).IsTrue();
            await Assert.That(Throws<InvalidOperationException>(() => owner.ExportParameter())).IsTrue();
#if FDO_STANDARD_CRYPTO_PROBE
            if (OperatingSystem.IsWindows())
            {
                await VerifyWindowsProviderAsync();
            }
#endif
        }
        finally
        {
            CryptographicOperations.ZeroMemory(deviceSecret);
            CryptographicOperations.ZeroMemory(ownerSecret);
        }
    }

    [Test]
    [Arguments(0, 256, false)]
    [Arguments(1, 384, false)]
    [Arguments(0, 256, true)]
    [Arguments(1, 384, true)]
    public async Task GeneratorPeerProducesTheLocalPublicValueAtEitherWireWidth(int groupValue, int width, bool fdo11)
    {
        var group = (FdoDhGroup)groupValue;
        if (!IsSupportedPlatform())
        {
            await Assert.That(Throws<PlatformNotSupportedException>(() => FdoDhKeyExchange.Create(group))).IsTrue();
            return;
        }

        using var local = FdoDhKeyExchange.Create(group, fdo11);
        byte[] expected = local.ExportParameter();
        byte[] generator = new byte[fdo11 ? 1 : width];
        generator[^1] = 2;
        byte[] actual = local.DeriveSharedSecret(generator);
        try
        {
            await Assert.That(actual.Length).IsEqualTo(width);
            await Assert.That(actual.AsSpan(width - expected.Length).SequenceEqual(expected)).IsTrue();
            if (fdo11)
            {
                await Assert.That(expected[0]).IsNotEqualTo((byte)0);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(actual);
        }
    }

    [Test]
    [Arguments(0, 0)]
    [Arguments(0, 1)]
    [Arguments(0, 2)]
    [Arguments(0, 3)]
    [Arguments(0, 4)]
    [Arguments(0, 5)]
    [Arguments(0, 6)]
    [Arguments(0, 7)]
    [Arguments(0, 8)]
    [Arguments(1, 0)]
    [Arguments(1, 1)]
    [Arguments(1, 2)]
    [Arguments(1, 3)]
    [Arguments(1, 4)]
    [Arguments(1, 5)]
    [Arguments(1, 6)]
    [Arguments(1, 7)]
    [Arguments(1, 8)]
    public async Task RejectsInvalidPeerValuesAndConsumesTheKey(int groupValue, int mutation)
    {
        var group = (FdoDhGroup)groupValue;
        if (!IsSupportedPlatform())
        {
            await Assert.That(Throws<PlatformNotSupportedException>(() => FdoDhKeyExchange.Create(group))).IsTrue();
            return;
        }

        using var local = FdoDhKeyExchange.Create(group);
        byte[] ownParameter = local.ExportParameter();
        byte[] primeBytes = Convert.FromHexString(
            group == FdoDhGroup.DhkexId14 ? FdoDhTestGroups.Prime14 : FdoDhTestGroups.Prime15);
        var prime = new BigInteger(primeBytes, isUnsigned: true, isBigEndian: true);
        byte[] invalid = mutation switch
        {
            0 => new byte[primeBytes.Length - 1],
            1 => new byte[primeBytes.Length + 1],
            2 => new byte[primeBytes.Length],
            3 => Number(1, primeBytes.Length),
            4 => Number(prime - 1, primeBytes.Length),
            5 => Number(prime, primeBytes.Length),
            6 => Number(prime + 1, primeBytes.Length),
            7 => Number(prime - 2, primeBytes.Length),
            8 => ownParameter,
            _ => throw new ArgumentOutOfRangeException(nameof(mutation)),
        };
        byte[] retry = Number(2, primeBytes.Length);

        await Assert.That(Throws<CryptographicException>(() => DeriveAndClear(local, invalid))).IsTrue();
        await Assert.That(Throws<InvalidOperationException>(() => DeriveAndClear(local, retry))).IsTrue();
        await Assert.That(Throws<InvalidOperationException>(() => local.ExportParameter())).IsTrue();
    }

    [Test]
    public async Task RejectsUnknownGroupsAndDisposedKeys()
    {
        await Assert.That(Throws<ArgumentOutOfRangeException>(() =>
            FdoDhKeyExchange.Create((FdoDhGroup)99))).IsTrue();
        if (!IsSupportedPlatform())
        {
            await Assert.That(Throws<PlatformNotSupportedException>(() =>
                FdoDhKeyExchange.Create(FdoDhGroup.DhkexId14))).IsTrue();
            return;
        }

        var local = FdoDhKeyExchange.Create(FdoDhGroup.DhkexId14);
        byte[] parameter = local.ExportParameter();
        local.Dispose();
        local.Dispose();
        await Assert.That(Throws<ObjectDisposedException>(() => local.ExportParameter())).IsTrue();
        await Assert.That(Throws<ObjectDisposedException>(() => DeriveAndClear(local, parameter))).IsTrue();
    }

    private static byte[] Number(BigInteger value, int width)
    {
        byte[] number = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        byte[] result = new byte[width];
        number.CopyTo(result.AsSpan(width - number.Length));
        return result;
    }

    private static bool IsSupportedPlatform() =>
#if FDO_STANDARD_CRYPTO_PROBE
        OperatingSystem.IsLinux() || OperatingSystem.IsWindows();
#else
        OperatingSystem.IsLinux();
#endif

#if FDO_STANDARD_CRYPTO_PROBE
    private static async Task VerifyWindowsProviderAsync()
    {
        string expected = Environment.GetEnvironmentVariable("FDO_STANDARD_DH_PROVIDER")
            ?? throw new InvalidOperationException("The Windows DH probe requires an expected provider path.");
        using Process process = Process.GetCurrentProcess();
        await Assert.That(process.Modules.Cast<ProcessModule>()
            .Any(module => string.Equals(module.FileName, expected, StringComparison.OrdinalIgnoreCase))).IsTrue();
    }
#endif

    private static void DeriveAndClear(FdoDhKeyExchange exchange, byte[] peer)
    {
        byte[] secret = exchange.DeriveSharedSecret(peer);
        CryptographicOperations.ZeroMemory(secret);
    }

    private static bool Throws<TException>(Action action)
        where TException : Exception
    {
        try
        {
            action();
            return false;
        }
        catch (TException)
        {
            return true;
        }
    }
}
