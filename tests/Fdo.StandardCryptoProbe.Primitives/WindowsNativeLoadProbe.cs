// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Fdo.StandardCryptoProbe;

internal static class WindowsNativeLoadProbe
{
    private const uint SearchDllLoadDirectory = 0x00000100;
    private const uint SearchSystem32 = 0x00000800;

    public static ModuleHandle OpenWithExport(string path, string export)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            throw new PlatformNotSupportedException("The native loader probe requires Windows.");
        }

        if (!Path.IsPathFullyQualified(path))
        {
            throw new ArgumentException("Expected an absolute native library path.", nameof(path));
        }

        ModuleHandle module = LoadLibraryEx(path, IntPtr.Zero, SearchDllLoadDirectory | SearchSystem32);
        if (module.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            module.Dispose();
            throw new Win32Exception(error, $"Could not load '{path}'.");
        }

        if (GetProcAddress(module, export) == IntPtr.Zero)
        {
            int error = Marshal.GetLastWin32Error();
            module.Dispose();
            throw new Win32Exception(error, $"'{path}' does not export '{export}'.");
        }

        return module;
    }

    [DllImport("kernel32.dll", EntryPoint = "LoadLibraryExW", ExactSpelling = true,
        CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern ModuleHandle LoadLibraryEx(string path, IntPtr reserved, uint flags);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Ansi,
        BestFitMapping = false, ThrowOnUnmappableChar = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr GetProcAddress(ModuleHandle module, [MarshalAs(UnmanagedType.LPStr)] string export);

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

        protected override bool ReleaseHandle() => FreeLibrary(handle);
    }
}
