// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Fdo.Initialization;
using Fdo.PackageConsumer;

namespace Fdo.WindowsDhWireProbe;

internal static class Program
{
    private static async Task Main()
    {
        string? assembly = typeof(FdoDeviceInitializeSession).Assembly.GetName().Name;
        if (!OperatingSystem.IsWindows() || Environment.Version.Major != 8 || assembly != "Fdo.WindowsDhPrototype")
        {
            throw new InvalidOperationException("The wire probe requires the separate Windows .NET 8 DH prototype.");
        }

        string architecture = RuntimeInformation.ProcessArchitecture.ToString();
        await HttpReplacementProbe.RunFiniteFieldDhAsync($"Test-only Windows {architecture} SymCrypt")
            .ConfigureAwait(false);
    }
}
