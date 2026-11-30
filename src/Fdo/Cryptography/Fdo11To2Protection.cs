// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Fdo.Cryptography;

[UnsupportedOSPlatform("browser")]
internal static class Fdo11To2Protection
{
    public static bool IsCipher(FdoCoseAeadAlgorithm suite) =>
        FdoTo2CipherSuites.IsEncryptThenMac(suite) ||
        suite is FdoCoseAeadAlgorithm.A128Gcm or FdoCoseAeadAlgorithm.A256Gcm or
            FdoCoseAeadAlgorithm.AesCcm16_128_128 or FdoCoseAeadAlgorithm.AesCcm16_128_256 or
            FdoCoseAeadAlgorithm.AesCcm64_128_128 or FdoCoseAeadAlgorithm.AesCcm64_128_256;

    public static IFdoTo2PairedChannel Create(
        FdoTo2PairedRole role, FdoCoseAeadAlgorithm cipher, IFdoPairedKeyExchange exchange,
        ReadOnlySpan<byte> peerParameter, int maxEncodedBytes = ushort.MaxValue)
    {
        byte[] secret = exchange.DeriveSharedSecret(peerParameter, out byte[] context);
        byte[]? key = null;
        try
        {
            key = FdoKeyDerivation.DeriveFdo11((int)cipher, secret, context);
            if (FdoTo2CipherSuites.IsAesCbc(cipher))
            {
                return new FdoTo2PairedCbcEtmChannel(role, cipher, key, maxEncodedBytes, ownerSendsFirst: true);
            }

            return FdoTo2CipherSuites.IsAesCtr(cipher)
                ? new FdoTo2PairedEtmChannel(role, cipher, key, maxEncodedBytes, ownerSendsFirst: true)
                : new Fdo11To2AeadChannel(role, cipher, key, maxEncodedBytes);
        }
        finally
        {
            if (key is not null)
            {
                CryptographicOperations.ZeroMemory(key);
            }

            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(context);
        }
    }
}
