// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Fdo.Serialization;

namespace Fdo.Cryptography;

/// <summary>Protects ordered FDO 1.1 messages with fresh COSE AEAD nonces.</summary>
[UnsupportedOSPlatform("browser")]
internal sealed class Fdo11To2AeadChannel : IFdoTo2PairedChannel
{
    private const int MessageLimit = 1024;
    private readonly object _sync = new();
    private readonly HashSet<string> _nonces = [];
    private readonly FdoCoseAeadAlgorithm _algorithm;
    private readonly FdoCoseEncrypt0Codec _codec;
    private readonly byte[] _key;
    private readonly int _nonceLength;
    private bool _expectSend;
    private bool _closed;

    public Fdo11To2AeadChannel(
        FdoTo2PairedRole role, FdoCoseAeadAlgorithm algorithm, ReadOnlySpan<byte> key,
        int maxEncodedBytes = ushort.MaxValue)
    {
        _expectSend = role switch
        {
            FdoTo2PairedRole.Owner => true,
            FdoTo2PairedRole.Device => false,
            _ => throw new ArgumentOutOfRangeException(nameof(role)),
        };
        (int keySize, int nonceLength, _) = FdoCoseAead.GetParameters(algorithm);
        if (key.Length != keySize)
        {
            throw new ArgumentException("The session key does not match the selected cipher suite.", nameof(key));
        }

        if (!FdoCoseAead.IsSupported(algorithm))
        {
            throw new PlatformNotSupportedException("The selected AEAD algorithm is unavailable.");
        }

        _algorithm = algorithm;
        _nonceLength = nonceLength;
        _codec = new FdoCoseEncrypt0Codec(maxEncodedBytes);
        _key = key.ToArray();
    }

    internal static bool IsCipher(FdoCoseAeadAlgorithm suite) =>
        suite is FdoCoseAeadAlgorithm.A128Gcm or FdoCoseAeadAlgorithm.A256Gcm or
            FdoCoseAeadAlgorithm.AesCcm16_128_128 or FdoCoseAeadAlgorithm.AesCcm16_128_256 or
            FdoCoseAeadAlgorithm.AesCcm64_128_128 or FdoCoseAeadAlgorithm.AesCcm64_128_256;

    internal static Fdo11To2AeadChannel CreateForEcdh(
        FdoTo2PairedRole role, FdoCoseAeadAlgorithm cipher, FdoEcdhKeyExchange exchange,
        ReadOnlySpan<byte> peerParameter, int maxEncodedBytes = ushort.MaxValue)
    {
        byte[] secret = exchange.DeriveSharedSecret(peerParameter);
        byte[]? key = null;
        try
        {
            key = FdoKeyDerivation.DeriveFdo11((int)cipher, secret, ReadOnlySpan<byte>.Empty);
            return new Fdo11To2AeadChannel(role, cipher, key, maxEncodedBytes);
        }
        finally
        {
            if (key is not null)
            {
                CryptographicOperations.ZeroMemory(key);
            }

            CryptographicOperations.ZeroMemory(secret);
        }
    }

    /// <inheritdoc/>
    public long GetSealedLength(int plaintextLength) =>
        FdoCoseEncrypt0Codec.GetEncodedLength(_algorithm, plaintextLength);

    /// <inheritdoc/>
    public ReadOnlyMemory<byte> Seal(ReadOnlyMemory<byte> encodedPlaintext)
    {
        lock (_sync)
        {
            bool completed = false;
            try
            {
                RequireTurn(send: true);
                byte[] nonce = FdoRandom.GetBytes(_nonceLength);
                ReserveNonce(nonce);
                ReadOnlyMemory<byte> result = _codec.Encrypt(_algorithm, _key, nonce, encodedPlaintext);
                _expectSend = false;
                completed = true;
                return result;
            }
            finally
            {
                if (!completed)
                {
                    Close();
                }
            }
        }
    }

    /// <inheritdoc/>
    public byte[] Open(ReadOnlyMemory<byte> encoded)
    {
        lock (_sync)
        {
            byte[]? plaintext = null;
            bool completed = false;
            try
            {
                RequireTurn(send: false);
                FdoCoseEncrypt0Codec.DecryptedMessage message = _codec.Decrypt(_algorithm, _key, encoded);
                plaintext = message.Plaintext;
                ReserveNonce(message.Nonce);
                _expectSend = true;
                completed = true;
                return plaintext;
            }
            finally
            {
                if (!completed)
                {
                    if (plaintext is not null)
                    {
                        CryptographicOperations.ZeroMemory(plaintext);
                    }

                    Close();
                }
            }
        }
    }

    private void RequireTurn(bool send)
    {
        ObjectDisposedException.ThrowIf(_closed, this);
        if (_expectSend != send || _nonces.Count >= MessageLimit)
        {
            throw new InvalidOperationException(
                "The protected TO2 message is out of turn or exceeds the session limit.");
        }
    }

    private void ReserveNonce(byte[] nonce)
    {
        if (!_nonces.Add(Convert.ToBase64String(nonce)))
        {
            throw new CryptographicException("An FDO 1.1 protected message repeated a session nonce.");
        }
    }

    private void Close()
    {
        CryptographicOperations.ZeroMemory(_key);
        _nonces.Clear();
        _closed = true;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        lock (_sync)
        {
            Close();
        }
    }
}
