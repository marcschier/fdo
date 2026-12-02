// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Cryptography;

namespace Fdo.StandardRevocationProbe;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        if (!OperatingSystem.IsLinux())
        {
            return 2;
        }

        if (args is ["offline", string directory, string leaf, string anchor])
        {
            using var checker = new FdoLinuxRevocationStatus(directory);
            var verdict = await checker.CheckPathAsync(
                [Convert.FromBase64String(leaf)], Convert.FromBase64String(anchor),
                X509RevocationMode.Offline, TimeSpan.FromSeconds(8), CancellationToken.None).ConfigureAwait(false);
            Console.WriteLine(((int)verdict).ToString(CultureInfo.InvariantCulture));
            return 0;
        }

        if (args is ["hold-writer", string cacheDirectory])
        {
            var cache = new FdoLinuxRevocationCache(cacheDirectory);
            _ = cache.KeepOrWrite("fixture", [11], FdoLinuxRevocationCache.MaximumBytes, _ =>
            {
                File.WriteAllBytes(Path.Combine(cacheDirectory, "write.pending"), [22]);
                Console.WriteLine("locked");
                Console.Out.Flush();
                Thread.Sleep(Timeout.Infinite);
                throw new InvalidOperationException("The writer was not stopped.");
            });
        }

        if (args is ["user-directory", "online" or "offline"])
        {
            try
            {
                string? directoryPath = FdoLinuxRevocationCacheDirectory.OpenUserDirectory(create: args[1] == "online");
                Console.WriteLine(directoryPath ?? "missing");
                return 0;
            }
            catch (IOException exception)
            {
                Console.Error.WriteLine(exception.Message);
                return 1;
            }
        }

        if (args is ["voucher-policy", string modeName, string device, string root] &&
            Enum.TryParse(modeName, out X509RevocationMode mode))
        {
            try
            {
                var policy = new FdoPinnedCertificatePath(Convert.FromBase64String(root), mode);
                policy.Validate([Convert.FromBase64String(device)], "Device");
                return 0;
            }
            catch (CryptographicException exception)
            {
                Console.Error.WriteLine(exception.Message);
                return 3;
            }
        }

        return 2;
    }
}
