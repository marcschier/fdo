// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.IO;
using System.Linq;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Fdo.Cryptography;

[UnsupportedOSPlatform("browser")]
internal sealed class FdoLinuxRevocationCache
{
    internal const int MaximumEntries = 128;
    internal const int MaximumBytes = 8 * 1024 * 1024;
    private readonly string _directory;

    public FdoLinuxRevocationCache(string directory)
    {
        if (!Path.IsPathRooted(directory))
        {
            throw new ArgumentException("Expected an absolute path to a private revocation cache directory.",
                nameof(directory));
        }

        _directory = Path.GetFullPath(directory);
    }

    public byte[]? Read(string key, int limit)
    {
        try
        {
            using var stream = new FileStream(EntryPath(key), FileMode.Open, FileAccess.Read,
                FileShare.Read | FileShare.Delete);
            long length = stream.Length;
            if (length <= 0 || length > Math.Min(limit, MaximumBytes))
            {
                return null;
            }

            var evidence = new byte[(int)length];
            int offset = 0;
            while (offset != evidence.Length)
            {
                int read = stream.Read(evidence, offset, evidence.Length - offset);
                if (read == 0)
                {
                    return null;
                }

                offset += read;
            }

            return stream.ReadByte() == -1 ? evidence : null;
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new CryptographicException("Could not read the revocation evidence cache.", exception);
        }
    }

    public bool KeepOrWrite(string key, byte[] evidence, int limit, Func<byte[], bool> keep)
    {
        if (evidence.Length > Math.Min(limit, MaximumBytes))
        {
            return false;
        }

        try
        {
            var directory = new DirectoryInfo(_directory);
            using var writer = new FileStream(Path.Combine(_directory, "writer.lock"), FileMode.OpenOrCreate,
                FileAccess.ReadWrite, FileShare.None);
            byte[]? current = Read(key, limit);
            if (current is not null && keep(current))
            {
                return true;
            }

            string path = EntryPath(key);
            string pending = Path.Combine(_directory, "write.pending");
            try
            {
                using (var stream = new FileStream(pending, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    stream.Write(evidence, 0, evidence.Length);
                    stream.Flush(flushToDisk: true);
                }

                EvictOtherEntries(directory, path, evidence.Length);
                if (File.Exists(path))
                {
                    File.Replace(pending, path, destinationBackupFileName: null);
                }
                else
                {
                    File.Move(pending, path);
                }
            }
            finally
            {
                File.Delete(pending);
            }

            return false;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new CryptographicException("Could not update the revocation evidence cache.", exception);
        }
    }

    private static void EvictOtherEntries(DirectoryInfo directory, string path, int replacementBytes)
    {
        FileInfo[] entries = directory.EnumerateFiles("*.evidence")
            .Where(file => file.FullName != path)
            .OrderBy(file => file.LastWriteTimeUtc).ThenBy(file => file.Name, StringComparer.Ordinal).ToArray();
        long total = replacementBytes + entries.Sum(file => file.Length);
        int remaining = entries.Length;
        foreach (FileInfo entry in entries)
        {
            if (remaining < MaximumEntries && total <= MaximumBytes)
            {
                break;
            }

            total -= entry.Length;
            entry.Delete();
            remaining--;
        }
    }

    private string EntryPath(string key) => Path.Combine(_directory, key + ".evidence");
}
#endif
