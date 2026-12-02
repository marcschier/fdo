// Copyright (c) marcschier. Licensed under the MIT License.

namespace Fdo.Enrollment;

/// <summary>Cipher suites the Device can select for FDO 1.1 TO2.</summary>
public enum Fdo11CipherSuite
{
    /// <summary>AES-256-CTR with HMAC-SHA-384.</summary>
    AesCtr256HmacSha384 = -17760706,

    /// <summary>AES-256-CBC with HMAC-SHA-384.</summary>
    AesCbc256HmacSha384 = -17760705,

    /// <summary>AES-128-CTR with HMAC-SHA-256.</summary>
    AesCtr128HmacSha256 = -17760704,

    /// <summary>AES-128-CBC with HMAC-SHA-256.</summary>
    AesCbc128HmacSha256 = -17760703,

    /// <summary>AES-128-GCM.</summary>
    A128Gcm = 1,

    /// <summary>AES-256-GCM.</summary>
    A256Gcm = 3,

    /// <summary>AES-128-CCM with a 13-byte nonce and 16-byte tag.</summary>
    AesCcm16_128_128 = 30,

    /// <summary>AES-256-CCM with a 13-byte nonce and 16-byte tag.</summary>
    AesCcm16_128_256 = 31,

    /// <summary>AES-128-CCM with a 7-byte nonce and 16-byte tag.</summary>
    AesCcm64_128_128 = 32,

    /// <summary>AES-256-CCM with a 7-byte nonce and 16-byte tag.</summary>
    AesCcm64_128_256 = 33,
}
