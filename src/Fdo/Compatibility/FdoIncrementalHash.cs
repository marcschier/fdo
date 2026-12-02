// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Security.Cryptography;

namespace Fdo.Cryptography;

internal static class FdoIncrementalHash
{
    public static IncrementalHash CreateHmac(HashAlgorithmName name, ReadOnlySpan<byte> key)
    {
#if NETSTANDARD2_1
        byte[] keyCopy = key.ToArray();
        try
        {
            return IncrementalHash.CreateHMAC(name, keyCopy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }
#else
        return IncrementalHash.CreateHMAC(name, key);
#endif
    }

    public static int Finish(IncrementalHash hash, Span<byte> destination)
    {
#if NETSTANDARD2_1
        if (!hash.TryGetHashAndReset(destination, out int written))
        {
            throw new ArgumentException("The hash destination is too short.", nameof(destination));
        }

        return written;
#else
        return hash.GetHashAndReset(destination);
#endif
    }
}
