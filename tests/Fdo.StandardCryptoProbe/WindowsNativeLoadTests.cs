// Copyright (c) marcschier. Licensed under the MIT License.

extern alias PortablePrimitives;

using System;
using System.ComponentModel;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using PortablePrimitives::Fdo.StandardCryptoProbe;

namespace Fdo.StandardCryptoProbe;

public sealed class WindowsNativeLoadTests
{
    private const string RequiredDhExport = "BN_new";

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Windows)]
    public async Task MissingAbsolutePathDoesNotReuseLoadedOpenSslByBasename()
    {
        string configured = Environment.GetEnvironmentVariable("FDO_STANDARD_DH_PROVIDER")
            ?? throw new InvalidOperationException("The Windows DH probe requires an expected provider path.");
        using IDisposable loaded = WindowsNativeLoadProbe.OpenWithExport(configured, RequiredDhExport);

        string missing = Path.Combine(Path.GetDirectoryName(configured)!, Guid.NewGuid().ToString("N"),
            Path.GetFileName(configured));
        await CheckFailureAsync(missing, 126); // ERROR_MOD_NOT_FOUND
    }

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Windows)]
    public async Task RejectsWrongArchitectureAndMissingExport()
    {
        await CheckFailureAsync(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.SystemX86),
            "bcrypt.dll"), 193); // ERROR_BAD_EXE_FORMAT
        await CheckFailureAsync(Path.Combine(Environment.SystemDirectory, "bcrypt.dll"), 127); // ERROR_PROC_NOT_FOUND
    }

    [Test]
    [TUnit.Core.RunOn(TUnit.Core.Enums.OS.Windows)]
    public async Task RejectsUnpinnedBytesBeforeNativeLoading()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("fdo-native-pin-");
        string path = Path.Combine(directory.FullName, "fixture.dll");
        try
        {
            File.WriteAllBytes(path, [1]);
            try
            {
                using IDisposable unexpected = WindowsNativeLoadProbe.OpenWithExport(
                    path, "SymCryptModuleInitEx", new string('0', 64));
            }
            catch (CryptographicException exception)
            {
                await Assert.That(exception.Message).IsEqualTo("The native module does not match the pinned SHA-256.");
                return;
            }

            throw new InvalidOperationException("The loader accepted unpinned test bytes.");
        }
        finally
        {
            File.Delete(path);
            directory.Delete();
        }
    }

    private static async Task CheckFailureAsync(string path, int expectedError)
    {
        try
        {
            using IDisposable unexpected = WindowsNativeLoadProbe.OpenWithExport(path, RequiredDhExport);
        }
        catch (Win32Exception ex)
        {
            await Assert.That(ex.NativeErrorCode).IsEqualTo(expectedError);
            return;
        }

        throw new InvalidOperationException($"Unexpectedly resolved '{RequiredDhExport}' in '{path}'.");
    }
}
