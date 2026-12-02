// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Enrollment;
using Fdo.Initialization;

namespace Fdo.RecoveryProbe;

/// <summary>Disposable fixture storage, not a production journal or a power-loss model.</summary>
/// <param name="directory">The fixture directory shared by the child processes.</param>
internal sealed class RecoveryJournal(string directory)
{
    public FileStream AcquireLease() =>
        new(Path.Combine(directory, "lease"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

    public byte[] Read(string name) => File.ReadAllBytes(Path.Combine(directory, name));

    public bool Exists(string name) => File.Exists(Path.Combine(directory, name));

    public void Write(string name, ReadOnlySpan<byte> data, bool replace = false)
    {
        string target = Path.Combine(directory, name);
        string pending = target + ".next";
        using (var stream = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            stream.Write(data);
            stream.Flush(flushToDisk: true);
        }

        File.Move(pending, target, overwrite: replace);
    }

    public void Record(string name, Guid runId, ReadOnlySpan<byte> payload, bool replace = false)
    {
        var record = new byte[16 + payload.Length];
        runId.ToByteArray().CopyTo(record, 0);
        payload.CopyTo(record.AsSpan(16));
        Write(name, record, replace);
    }

    public (Guid RunId, ReadOnlyMemory<byte> Payload) ReadRecord(string name)
    {
        if (!Exists(name))
        {
            return default;
        }

        byte[] record = Read(name);
        return (new Guid(record.AsSpan(0, 16)), record.AsMemory(16));
    }

    public void WriteSecret(string name, byte[] bytes)
    {
        try
        {
            Write(name, bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public void ReadKey(string name, ECDsa key)
    {
        byte[] bytes = Read(name);
        try
        {
            key.ImportPkcs8PrivateKey(bytes, out int consumed);
            if (consumed != bytes.Length)
            {
                throw new InvalidDataException("A recovery fixture key had trailing bytes.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    internal sealed class SecretHandle(RecoveryJournal journal, string referenceName) : IFdoDeviceInitializeHmacSecret
    {
        public FdoDeviceHmacAlgorithm Algorithm => FdoDeviceHmacAlgorithm.HmacSha256;
        public int KeySizeInBytes => 32;

        public ValueTask<ReadOnlyMemory<byte>> ComputeAsync(
            ReadOnlyMemory<byte> encodedHeaderContents, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            byte[] secret = journal.Read(referenceName);
            try
            {
                if (secret.Length != KeySizeInBytes)
                {
                    throw new InvalidDataException("A recovery fixture secret has the wrong length.");
                }

                return ValueTask.FromResult<ReadOnlyMemory<byte>>(
                    HMACSHA256.HashData(secret, encodedHeaderContents.Span));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secret);
            }
        }
    }
}
