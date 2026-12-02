// Copyright (c) marcschier. Licensed under the MIT License.

using System;

namespace Fdo.Cryptography;

internal enum FdoKeyExchangeSuite
{
    Ecdh256 = 0,
    Ecdh384 = 1,
    DhkexId14 = 2,
    DhkexId15 = 3,
    Asymkex2048 = 4,
    Asymkex3072 = 5,
}

internal interface IFdoPairedKeyExchange : IDisposable
{
    byte[] ExportParameter();
    byte[] DeriveSharedSecret(ReadOnlySpan<byte> peerParameter, out byte[] contextRand);
}
