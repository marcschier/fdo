// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Fdo.Cryptography;
using Fdo.Initialization;
using Fdo.Rendezvous;

namespace Fdo.PackageConsumer;

[UnsupportedOSPlatform("browser")]
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        if (Environment.Version.Major != 8)
        {
            throw new InvalidOperationException("The package consumer must be running on .NET 8.");
        }

        if (args is not [string expectedHash])
        {
            return await RecoveryProbe.Program.Main(args).ConfigureAwait(false);
        }

        string? expectedArchitecture = Environment.GetEnvironmentVariable("FDO_PACKAGE_CONSUMER_ARCHITECTURE");
        Architecture architecture = RuntimeInformation.ProcessArchitecture;
        if (expectedArchitecture is not null &&
            !string.Equals(architecture.ToString(), expectedArchitecture, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"The package consumer is running as {architecture}, not the requested {expectedArchitecture}.");
        }

        string runtime = RuntimeInformation.FrameworkDescription;
        Console.WriteLine($"Packed Standard consumer runtime: {runtime}, {architecture}.");
        string assemblyPath = typeof(FdoDeviceInitializeSession).Assembly.Location;
        using (FileStream assembly = File.OpenRead(assemblyPath))
        {
            string actual = Convert.ToHexString(SHA256.HashData(assembly));
            if (!string.Equals(actual, expectedHash, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("The loaded Fdo assembly differs from the packed Standard asset.");
            }

            Console.WriteLine($"Loaded packed netstandard2.1/Fdo.dll: {actual}");
        }

        var clock = new ConsumerClock();
        var options = new FdoRendezvousAttemptPlanOptions
        {
            MaxAttempts = 1,
            Deadline = clock.GetUtcNow().AddMinutes(1),
            TimeProvider = clock,
        };
        if (!ReferenceEquals(clock, options.TimeProvider))
        {
            throw new InvalidOperationException("The package did not preserve the consumer's TimeProvider.");
        }

        await HttpLoopback.Program.RunAsync().ConfigureAwait(false);
        Console.WriteLine("FDO 2.0 default DI over HTTP and voucher transfer passed.");
        await Fdo.Tests.Initialization.InitialCredentialImportSmoke.RunAsync().ConfigureAwait(false);
        string enrollment = await Fdo.Tests.Transport.Program.RunStandardPackageScenarioAsync().ConfigureAwait(false);
        Console.WriteLine($"Packed Standard FDO 2.0 CSR enrollment: {enrollment}.");
        await HttpReplacementProbe.RunClearHttpAsync().ConfigureAwait(false);
        await StreamReplacementProbe.RunAsync().ConfigureAwait(false);
        await VoucherRevocationProbe.RunAsync().ConfigureAwait(false);
        if (OperatingSystem.IsLinux())
        {
            await HttpReplacementProbe.RunFiniteFieldDhAsync().ConfigureAwait(false);
        }
        else if (OperatingSystem.IsWindows())
        {
            await RunWindowsDhAsync().ConfigureAwait(false);
        }

        if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
        {
            await PrivateHttpsProbe.RunAsync().ConfigureAwait(false);
        }

        return await RecoveryProbe.Program.Main([]).ConfigureAwait(false);
    }

    private static async Task RunWindowsDhAsync()
    {
        bool rejected = false;
        try
        {
            await HttpReplacementProbe.RunFiniteFieldDhAsync().ConfigureAwait(false);
        }
        catch (PlatformNotSupportedException exception) when (
            exception.Message == "The host has not configured Windows FDO 1.1 finite-field DH.")
        {
            rejected = true;
        }

        if (!rejected)
        {
            throw new InvalidOperationException("Windows DH ran without explicit provider configuration.");
        }

        string? path = Environment.GetEnvironmentVariable("FDO_STANDARD_SYMCRYPT_PROVIDER");
        string? digest = Environment.GetEnvironmentVariable("FDO_STANDARD_SYMCRYPT_SHA256");
        if (path is null && digest is null)
        {
            return;
        }

        if (path is null || digest is null)
        {
            throw new InvalidOperationException("The Windows DH fixture requires a module path and digest together.");
        }

        RequireRejection<ArgumentException>(() => FdoWindowsFiniteFieldDh.Configure("symcrypt.dll", digest));
        RequireRejection<CryptographicException>(() => FdoWindowsFiniteFieldDh.Configure(path, new string('0', 64)));
        FdoWindowsFiniteFieldDh.Configure(path, digest);
        RequireRejection<InvalidOperationException>(() => FdoWindowsFiniteFieldDh.Configure(path, digest));
        await HttpReplacementProbe.RunFiniteFieldDhAsync().ConfigureAwait(false);

        static void RequireRejection<T>(Action configure) where T : Exception
        {
            try
            {
                configure();
            }
            catch (T)
            {
                return;
            }

            throw new InvalidOperationException($"Expected Windows DH configuration to reject with {typeof(T).Name}.");
        }
    }

    private sealed class ConsumerClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch;
    }
}
