// Copyright (c) marcschier. Licensed under the MIT License.

using System;
#if NETSTANDARD2_1
using System.Buffers.Binary;
#endif

namespace Fdo.Rendezvous;

/// <summary>Converts a Device GUID from FDO wire order to a storage key.</summary>
internal static class FdoDeviceGuid
{
    public static Guid Read(ReadOnlySpan<byte> bytes)
    {
#if NETSTANDARD2_1
        if (bytes.Length != 16)
        {
            throw new ArgumentException("The FDO Device GUID must contain 16 bytes.", nameof(bytes));
        }

        return new Guid(
            BinaryPrimitives.ReadInt32BigEndian(bytes),
            BinaryPrimitives.ReadInt16BigEndian(bytes[4..]),
            BinaryPrimitives.ReadInt16BigEndian(bytes[6..]),
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);
#else
        return new Guid(bytes, bigEndian: true);
#endif
    }
}
