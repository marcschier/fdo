// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System.Runtime.InteropServices;
#else
using System;
#endif

namespace Fdo;

internal static class FdoPlatform
{
    public static bool IsLinux()
    {
#if NETSTANDARD2_1
        return RuntimeInformation.IsOSPlatform(OSPlatform.Linux);
#else
        return OperatingSystem.IsLinux();
#endif
    }

    public static bool IsMacOS()
    {
#if NETSTANDARD2_1
        return RuntimeInformation.IsOSPlatform(OSPlatform.OSX);
#else
        return OperatingSystem.IsMacOS();
#endif
    }

    public static bool IsWindows()
    {
#if NETSTANDARD2_1
        return RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
#else
        return OperatingSystem.IsWindows();
#endif
    }
}
