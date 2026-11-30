// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.Versioning;
using System.Threading;
using System.Threading.Tasks;

namespace Fdo.RecoveryProbe;

[UnsupportedOSPlatform("browser")]
internal static partial class Program
{
    private static readonly string[] Boundaries = ["stage", "activate", "commit", "handoff", "done2"];

    public static async Task<int> Main(string[] args)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        if (args is [string command, string directory, string selected] && Array.IndexOf(Boundaries, selected) >= 0)
        {
            var journal = new RecoveryJournal(directory);
            if (command == "--contend")
            {
                FileStream lease;
                try
                {
                    lease = journal.AcquireLease();
                }
                catch (IOException)
                {
                    Console.WriteLine("writer:excluded");
                    return 0;
                }

                lease.Dispose();
                throw new InvalidOperationException("A second writer acquired the live writer's lease.");
            }

            if (command == "--write")
            {
                FileStream held = journal.AcquireLease();
                await using (held.ConfigureAwait(false))
                {
                    await WriteRunAsync(journal, selected, timeout.Token).ConfigureAwait(false);
                }

                throw new InvalidOperationException("The writer did not reach the selected interruption boundary.");
            }

            if (command == "--recover")
            {
                FileStream held = journal.AcquireLease();
                await using (held.ConfigureAwait(false))
                {
                    await RecoverAsync(journal, selected, timeout.Token).ConfigureAwait(false);
                }

                return 0;
            }
        }

        if (args.Length != 0)
        {
            return 2;
        }

        foreach (string boundary in Boundaries)
        {
            await CheckBoundaryAsync(boundary, timeout.Token).ConfigureAwait(false);
            Console.WriteLine($"FDO 1.1 process recovery passed: {boundary}");
        }

        return 0;
    }

    private static async Task CheckBoundaryAsync(string boundary, CancellationToken cancellationToken)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("fdo-recovery-");
        try
        {
            using (Process writer = StartChild("--write", directory.FullName, boundary))
            {
                try
                {
                    string? marker = await writer.StandardOutput.ReadLineAsync(cancellationToken).ConfigureAwait(false);
                    if (marker != $"ready:{boundary}" || writer.HasExited)
                    {
                        throw new InvalidOperationException($"The writer did not stop at {boundary}.");
                    }

                    await CheckChildAsync("--contend", directory.FullName, boundary, "writer:excluded",
                        cancellationToken).ConfigureAwait(false);
                    if (writer.HasExited)
                    {
                        throw new InvalidOperationException($"The writer exited before interruption at {boundary}.");
                    }
                }
                finally
                {
                    await StopChildAsync(writer).ConfigureAwait(false);
                }
            }

            // Read the same records twice in independent processes. Recovery must not consume them.
            string expected = boundary == "done2" ? "resale:complete" : "recovery:incomplete";
            for (int attempt = 0; attempt < 2; attempt++)
            {
                await CheckChildAsync("--recover", directory.FullName, boundary, expected, cancellationToken)
                    .ConfigureAwait(false);
            }
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static async Task CheckChildAsync(
        string command, string directory, string boundary, string expected, CancellationToken cancellationToken)
    {
        using Process child = StartChild(command, directory, boundary);
        try
        {
            string? result = await child.StandardOutput.ReadLineAsync(cancellationToken).ConfigureAwait(false);
            await child.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            if (child.ExitCode != 0 || result != expected)
            {
                throw new InvalidOperationException($"Unexpected {command} outcome after {boundary}.");
            }
        }
        finally
        {
            await StopChildAsync(child).ConfigureAwait(false);
        }
    }

    private static Process StartChild(string command, string directory, string boundary)
    {
        string host = Environment.ProcessPath ?? throw new InvalidOperationException("The process host is unknown.");
        var startInfo = new ProcessStartInfo(host) { UseShellExecute = false, RedirectStandardOutput = true };
        if (string.Equals(Path.GetFileNameWithoutExtension(host), "dotnet", StringComparison.OrdinalIgnoreCase))
        {
            startInfo.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
        }

        startInfo.ArgumentList.Add(command);
        startInfo.ArgumentList.Add(directory);
        startInfo.ArgumentList.Add(boundary);
        return Process.Start(startInfo) ?? throw new InvalidOperationException("Could not start the recovery probe.");
    }

    private static async Task StopChildAsync(Process process)
    {
        if (!process.HasExited)
        {
            process.Kill();
        }

        await process.WaitForExitAsync().ConfigureAwait(false);
    }
}
