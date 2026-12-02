// Copyright (c) marcschier. Licensed under the MIT License.

using System;

namespace Fdo.Cryptography;

/// <summary>Enables host-provisioned finite-field DH for FDO 1.1 on Windows.</summary>
public static class FdoWindowsFiniteFieldDh
{
    /// <summary>Loads the host's approved Microsoft SymCrypt DLL once for this process.</summary>
    /// <param name="modulePath">An absolute drive-letter path to the host-installed symcrypt.dll.</param>
    /// <param name="sha256">The 64 hexadecimal digits of the host-approved DLL's SHA-256 digest.</param>
    /// <remarks>
    /// Only the .NET Standard asset on Windows x64 and ARM64 supports this operation. Call before starting
    /// FDO 1.1 DH exchanges. The deploying operator must validate the Microsoft signature, control writes to
    /// the DLL and its parent directories, and service the installed copy. Restart to use a different module.
    /// Fdo does not download the DLL or switch providers if the configured DLL cannot be used.
    /// </remarks>
    /// <exception cref="PlatformNotSupportedException">This asset, OS, or architecture is unsupported.</exception>
    /// <exception cref="ArgumentException">The path or digest has an invalid form.</exception>
    /// <exception cref="InvalidOperationException">The module has already been configured.</exception>
    public static void Configure(string modulePath, string sha256)
    {
#if NETSTANDARD2_1
        FdoWindowsSymCrypt.Configure(modulePath, sha256);
#else
        throw new PlatformNotSupportedException("Windows FDO 1.1 DH configuration requires the .NET Standard asset.");
#endif
    }
}
