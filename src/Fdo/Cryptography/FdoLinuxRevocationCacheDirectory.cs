// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Fdo.Cryptography;

[UnsupportedOSPlatform("browser")]
internal static class FdoLinuxRevocationCacheDirectory
{
    private const string DirectoryName = "fdo-revocation-v1";
    private const int AtCurrentDirectory = -100;
    private const int AtNoFollow = 0x100;
    private const int NoEntry = 2;
    private const int AlreadyExists = 17;
    private const uint TypeAndModeAndUid = 0x0B;
    private const int TypeMask = 0xF000;
    private const int DirectoryType = 0x4000;
    private const int PermissionMask = 0x0FFF;

    /// <summary>Unix mode 0700.</summary>
    private const int OwnerOnly = 0x1C0;

    /// <summary>Unix mode mask 0022.</summary>
    private const int GroupOrOtherWrite = 0x12;

    public static string? OpenUserDirectory(bool create)
    {
        string? configured = Environment.GetEnvironmentVariable("XDG_CACHE_HOME");
        if (configured is not null && Path.IsPathRooted(configured))
        {
            return Open(configured, create);
        }

        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile,
            Environment.SpecialFolderOption.DoNotVerify);
        if (!Path.IsPathRooted(home))
        {
            throw new IOException("Could not locate an absolute Linux user profile for revocation caching.");
        }

        return Open(Path.Combine(home, ".cache"), create);
    }

    private static string? Open(string baseDirectory, bool create)
    {
        if (!FdoPlatform.IsLinux())
        {
            throw new PlatformNotSupportedException("The private revocation cache requires Linux.");
        }

        string destination = Path.Combine(Path.GetFullPath(baseDirectory), DirectoryName);
        string current = Path.GetPathRoot(destination)
            ?? throw new IOException("The Linux revocation cache path has no root.");
        uint currentUser = GetEffectiveUserId();
        if (!CheckDirectory(current, currentUser, ownerOnly: false, create: false))
        {
            throw new IOException("Could not locate the root of the Linux revocation cache path.");
        }

        foreach (string part in destination.Substring(current.Length).Split(Path.DirectorySeparatorChar))
        {
            current = Path.Combine(current, part);
            if (!CheckDirectory(current, currentUser, ownerOnly: current == destination, create))
            {
                return null;
            }
        }

        return destination;
    }

    private static bool CheckDirectory(string path, uint currentUser, bool ownerOnly, bool create)
    {
        int result = GetStatus(AtCurrentDirectory, path, AtNoFollow, TypeAndModeAndUid, out Statx status);
        if (result != 0 && Marshal.GetLastWin32Error() == NoEntry)
        {
            if (!create)
            {
                return false;
            }

            if (CreateDirectory(path, OwnerOnly) != 0)
            {
                int error = Marshal.GetLastWin32Error();
                if (error != AlreadyExists)
                {
                    throw new IOException($"Could not create the private revocation cache directory (errno {error}).");
                }
            }

            result = GetStatus(AtCurrentDirectory, path, AtNoFollow, TypeAndModeAndUid, out status);
        }

        if (result != 0)
        {
            int error = Marshal.GetLastWin32Error();
            throw new IOException($"Could not inspect the private revocation cache directory (errno {error}).");
        }

        if ((status.Mask & TypeAndModeAndUid) != TypeAndModeAndUid ||
            (status.Mode & TypeMask) != DirectoryType ||
            (ownerOnly
                ? status.Uid != currentUser || (status.Mode & PermissionMask) != OwnerOnly
                : (status.Uid != 0 && status.Uid != currentUser) || (status.Mode & GroupOrOtherWrite) != 0))
        {
            throw new IOException(
                "The revocation cache path must use trusted directories and a private owner-only leaf.");
        }

        return true;
    }

    /// <summary>Linux UAPI statx layout, identical on x64 and ARM64.</summary>
    [StructLayout(LayoutKind.Explicit, Size = 256)]
    private struct Statx
    {
        [FieldOffset(0)]
        public uint Mask;
        [FieldOffset(20)]
        public uint Uid;
        [FieldOffset(28)]
        public ushort Mode;
    }

    [DllImport("libc", EntryPoint = "statx", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    [SuppressMessage("Globalization", "CA2101", Justification = "The Linux path is explicitly marshalled as UTF-8.")]
    private static extern int GetStatus(int directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string path,
        int flags, uint mask, out Statx status);

    [DllImport("libc", EntryPoint = "mkdir", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    [SuppressMessage("Globalization", "CA2101", Justification = "The Linux path is explicitly marshalled as UTF-8.")]
    private static extern int CreateDirectory([MarshalAs(UnmanagedType.LPUTF8Str)] string path, uint mode);

    [DllImport("libc", EntryPoint = "geteuid", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern uint GetEffectiveUserId();
}
#endif
