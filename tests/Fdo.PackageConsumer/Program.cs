// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Initialization;
using Fdo.Rendezvous;
using Fdo.Samples;

namespace Fdo.PackageConsumer;

[UnsupportedOSPlatform("browser")]
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        if (args is not [string expectedHash])
        {
            return await RecoveryProbe.Program.Main(args).ConfigureAwait(false);
        }

        if (Environment.Version.Major != 8)
        {
            throw new InvalidOperationException("The package consumer must be running on .NET 8.");
        }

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

        using var fixture = new ManufacturingFixture();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using FdoManufacturerInitializeSession manufacturer = fixture.CreateManufacturer();
        FdoDeviceInitializeCredential credential =
            await fixture.InitializeAsync(new Station(manufacturer), timeout.Token).ConfigureAwait(false);
        if (credential.ProtocolVersion != 200 || !manufacturer.DoneHandoffConfirmed)
        {
            throw new InvalidOperationException("The default Device Initialize exchange did not complete as FDO 2.0.");
        }

        private sealed class ConsumerClock : TimeProvider
        {
            public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch;
        }

        fixture.Transfer(credential);
        Console.WriteLine("FDO 2.0 default DI and voucher transfer passed.");
        return await RecoveryProbe.Program.Main([]).ConfigureAwait(false);
    }

    private sealed class Station(FdoManufacturerInitializeSession manufacturer) : IFdoDeviceInitializeTransport
    {
        public async ValueTask<FdoDeviceInitializeResponse> SendAsync(
            ushort protocolVersion, FdoDeviceInitializeMessageType messageType,
            ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            FdoDeviceInitializeResponse response = await manufacturer.ProcessAsync(
                protocolVersion, messageType, encodedBody, cancellationToken).ConfigureAwait(false);
            manufacturer.ConfirmResponseSent();
            return response;
        }
    }
}
