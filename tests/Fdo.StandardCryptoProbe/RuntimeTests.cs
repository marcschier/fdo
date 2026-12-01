// Copyright (c) marcschier. Licensed under the MIT License.

extern alias PortablePrimitives;

using System;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Threading.Tasks;
using PortablePrimitives::Fdo.Cryptography;

namespace Fdo.StandardCryptoProbe;

[UnsupportedOSPlatform("browser")]
public sealed class RuntimeTests
{
    [Test]
    public async Task LoadsStandardPrimitivesOnDotNet8AndReportsPlatformSupport()
    {
        Assembly primitives = typeof(FdoAesCbc).Assembly;
        await Assert.That(primitives.GetCustomAttribute<TargetFrameworkAttribute>()?.FrameworkName)
            .IsEqualTo(".NETStandard,Version=v2.1");
        await Assert.That(ReferenceEquals(primitives, typeof(FdoCoseAead).Assembly)).IsTrue();
        await Assert.That(Environment.Version.Major).IsEqualTo(8);

        bool ccm = FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.AesCcm16_128_128);
        Console.WriteLine($"{RuntimeInformation.RuntimeIdentifier}: .NET {Environment.Version}, AES-CCM={ccm}");
        await Assert.That(FdoAesCbc.IsSupported).IsTrue();
        await Assert.That(FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A128Gcm)).IsTrue();
        await Assert.That(FdoCoseAead.IsSupported(FdoCoseAeadAlgorithm.A256Gcm)).IsTrue();
        await Assert.That(ccm).IsEqualTo(AesCcm.IsSupported);
        if (OperatingSystem.IsLinux() || OperatingSystem.IsWindows())
        {
            await Assert.That(ccm).IsTrue();
        }
    }
}
