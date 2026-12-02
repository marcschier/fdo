// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Security.Cryptography;

namespace Fdo;

internal static class FdoRandom
{
    public static Random GetJitterSource()
    {
#if NETSTANDARD2_1
        return new Random();
#else
        return Random.Shared;
#endif
    }

    public static byte[] GetBytes(int length)
    {
#if NETSTANDARD2_1
        var result = new byte[length];
        RandomNumberGenerator.Fill(result);
        return result;
#else
        return RandomNumberGenerator.GetBytes(length);
#endif
    }
}
