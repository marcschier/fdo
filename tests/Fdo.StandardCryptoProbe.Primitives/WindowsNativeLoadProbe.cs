// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace Fdo.StandardCryptoProbe;

internal static class WindowsNativeLoadProbe
{
    private const uint SearchDllLoadDirectory = 0x00000100;
    private const uint SearchSystem32 = 0x00000800;

    public static ModuleHandle OpenWithExport(string path, string export, string? expectedSha256 = null)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            throw new PlatformNotSupportedException("The native loader probe requires Windows.");
        }

        if (!Path.IsPathFullyQualified(path))
        {
            throw new ArgumentException("Expected an absolute native library path.", nameof(path));
        }

        path = Path.GetFullPath(path);
        using FileStream? pinned = expectedSha256 is null
            ? null : File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (pinned is not null)
        {
            using SHA256 sha256 = SHA256.Create();
            string actual = BitConverter.ToString(sha256.ComputeHash(pinned)).Replace("-", "");
            if (!string.Equals(actual, expectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new CryptographicException("The native module does not match the pinned SHA-256.");
            }
        }

        uint flags = pinned is not null ? SearchSystem32 : SearchDllLoadDirectory | SearchSystem32;
        ModuleHandle module = LoadLibraryEx(path, IntPtr.Zero, flags);
        if (module.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            module.Dispose();
            throw new Win32Exception(error, $"Could not load '{path}'.");
        }

        try
        {
            if (pinned is not null && !string.Equals(
                path, module.GetMappedPath(), StringComparison.OrdinalIgnoreCase))
            {
                throw new CryptographicException("The native loader did not map the requested module path.");
            }

            if (GetProcAddress(module, export) == IntPtr.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"'{path}' does not export '{export}'.");
            }

            return module;
        }
        catch
        {
            module.Dispose();
            throw;
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "LoadLibraryExW", ExactSpelling = true,
        CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern ModuleHandle LoadLibraryEx(string path, IntPtr reserved, uint flags);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Ansi,
        BestFitMapping = false, ThrowOnUnmappableChar = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr GetProcAddress(ModuleHandle module, [MarshalAs(UnmanagedType.LPStr)] string export);

    [DllImport("kernel32.dll", EntryPoint = "GetModuleFileNameW", ExactSpelling = true,
        CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetModuleFileName(ModuleHandle module, [Out] char[] path, uint pathSize);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FreeLibrary(IntPtr module);

    internal sealed class ModuleHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public ModuleHandle() : base(ownsHandle: true)
        {
        }

        public T Resolve<T>(string export) where T : Delegate
        {
            nint address = GetProcAddress(this, export);
            if (address == 0)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"The module does not export '{export}'.");
            }

            return Marshal.GetDelegateForFunctionPointer<T>(address);
        }

        internal string GetMappedPath()
        {
            var path = new char[32768];
            uint size = GetModuleFileName(this, path, (uint)path.Length);
            if (size == 0 || size >= path.Length)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not read the mapped module path.");
            }

            return Path.GetFullPath(new string(path, 0, (int)size));
        }

        protected override bool ReleaseHandle() => FreeLibrary(handle);
    }
}
