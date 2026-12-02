// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;

namespace Fdo.StandardCryptoProbe;

internal static class StandardRuntimeProbeProcess
{
    public static Process Start(params string[] args) => Start(args, configure: null);

    public static Process Start(string[] args, Action<ProcessStartInfo>? configure)
    {
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
        var startInfo = new ProcessStartInfo(host) { UseShellExecute = false, RedirectStandardOutput = true };
        string assembly = typeof(StandardRuntimeProbeProcess).Assembly.Location;
        startInfo.ArgumentList.Add("exec");
        startInfo.ArgumentList.Add("--runtimeconfig");
        startInfo.ArgumentList.Add(Path.ChangeExtension(assembly, ".runtimeconfig.json"));
        startInfo.ArgumentList.Add("--depsfile");
        startInfo.ArgumentList.Add(Path.ChangeExtension(assembly, ".deps.json"));
        startInfo.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "Fdo.StandardRuntimeProbe.dll"));
        foreach (string arg in args)
        {
            startInfo.ArgumentList.Add(arg);
        }

        configure?.Invoke(startInfo);
        return Process.Start(startInfo) ?? throw new InvalidOperationException("Could not start the runtime probe.");
    }

    public static async Task StopAsync(Process process)
    {
        if (!process.HasExited)
        {
            process.Kill();
        }

        await process.WaitForExitAsync();
    }
}
