// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace Fdo.Cryptography;

[UnsupportedOSPlatform("browser")]
internal static class FdoStandardEcdh
{
#if FDO_STANDARD_ECDH_FIXTURES
    public static (byte[] LocalPoint, byte[] Secret) Derive(
        int width, byte[] peerPoint, byte[] peerSpki,
        (byte[] Point, byte[] Scalar, byte[] Pkcs8)? testVector = null)
    {
        using EcdhKey local = OpenEcdh(width, testVector);
        return (local.ExportCoordinates(), local.Derive(peerPoint, peerSpki));
    }
#endif

    public static EcdhKey OpenEcdh(
        int width
#if FDO_STANDARD_ECDH_FIXTURES
        , (byte[] Point, byte[] Scalar, byte[] Pkcs8)? testVector = null
#endif
        )
    {
        if (width is not (32 or 48))
        {
            throw new ArgumentOutOfRangeException(nameof(width));
        }

        if (FdoPlatform.IsWindows())
        {
#if FDO_STANDARD_ECDH_FIXTURES
            return Cng.OpenEcdh(width, testVector);
#else
            return Cng.OpenEcdh(width);
#endif
        }

        if (FdoPlatform.IsLinux())
        {
#if FDO_STANDARD_ECDH_FIXTURES
            return OpenSsl.OpenEcdh(width, testVector?.Pkcs8);
#else
            return OpenSsl.OpenEcdh(width);
#endif
        }

        throw new PlatformNotSupportedException("Standard raw ECDH requires Windows CNG or Linux OpenSSL 3.");
    }

    public sealed class EcdhKey(
        byte[] coordinates, Func<byte[], byte[], byte[]> agree, Action release) : IDisposable
    {
#if FDO_STANDARD_ECDH_FIXTURES
        public byte[] ExportCoordinates() => (byte[])coordinates.Clone();
#endif

        public ECPoint ExportPoint()
        {
            int width = coordinates.Length / 2;
            return new ECPoint { X = coordinates.AsSpan(0, width).ToArray(), Y = coordinates.AsSpan(width).ToArray() };
        }

        public byte[] Derive(byte[] peerPoint, byte[] peerSpki)
        {
            if (peerPoint.Length != coordinates.Length)
            {
                throw new ArgumentException("Expected a complete affine point.", nameof(peerPoint));
            }

            return agree(peerPoint, peerSpki);
        }

        public void Dispose() => release();
    }

#if FDO_STANDARD_ECDH_FIXTURES
    public static int MeasureCngDhExponentBits(byte[] modulus)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            throw new PlatformNotSupportedException("The CNG DH probe requires Windows.");
        }

        return Cng.MeasureDhExponentBits(modulus);
    }

    public static byte[] AgreeCngDhFixture(byte[] modulus, byte[] exponent, byte[] publicValue, byte[] peerPublicValue)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            throw new PlatformNotSupportedException("The CNG DH probe requires Windows.");
        }

        return Cng.AgreeDhFixture(modulus, exponent, publicValue, peerPublicValue);
    }
#endif

    private static class Cng
    {
        private const string Library = "bcrypt.dll";

#if FDO_STANDARD_ECDH_FIXTURES
        public static byte[] AgreeDhFixture(
            byte[] modulus, byte[] exponent, byte[] publicValue, byte[] peerPublicValue)
        {
            int width = modulus.Length;
            if (width is not (256 or 384) || exponent.Length != width ||
                publicValue.Length != width || peerPublicValue.Length != width)
            {
                throw new ArgumentException("Expected full-width group 14 or 15 fixture values.", nameof(modulus));
            }

            var localBlob = new byte[8 + 4 * width];
            var peerBlob = new byte[8 + 3 * width];
            BinaryPrimitives.WriteUInt32LittleEndian(localBlob, 0x56504844U);
            BinaryPrimitives.WriteUInt32LittleEndian(localBlob.AsSpan(4), (uint)width);
            modulus.CopyTo(localBlob.AsSpan(8, width));
            localBlob[8 + 2 * width - 1] = 2;
            localBlob.AsSpan(0, 8 + 2 * width).CopyTo(peerBlob);
            BinaryPrimitives.WriteUInt32LittleEndian(peerBlob, 0x42504844U);
            publicValue.CopyTo(localBlob.AsSpan(8 + 2 * width, width));
            peerPublicValue.CopyTo(peerBlob.AsSpan(8 + 2 * width, width));
            exponent.CopyTo(localBlob.AsSpan(8 + 3 * width, width));
            try
            {
                Check(BCryptOpenAlgorithmProvider(out Algorithm provider, "DH", null, 0), "open the DH provider");
                using (provider)
                {
                    Check(BCryptImportKeyPair(provider, IntPtr.Zero, "DHPRIVATEBLOB", out Key local, localBlob,
                        localBlob.Length, 0), "import the fixture DH key");
                    using (local)
                    {
                        Check(BCryptImportKeyPair(provider, IntPtr.Zero, "DHPUBLICBLOB", out Key peer, peerBlob,
                            peerBlob.Length, 0), "import the fixture peer DH key");
                        using (peer)
                        {
                            return DeriveAgreement(local, peer, width);
                        }
                    }
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(localBlob);
            }
        }

        public static int MeasureDhExponentBits(byte[] modulus)
        {
            int width = modulus.Length;
            if (width is not (256 or 384))
            {
                throw new ArgumentException("Expected the RFC 3526 group 14 or 15 modulus.", nameof(modulus));
            }

            var parameters = new byte[12 + (2 * width)];
            BinaryPrimitives.WriteUInt32LittleEndian(parameters, (uint)parameters.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(parameters.AsSpan(4), 0x4D504844U);
            BinaryPrimitives.WriteUInt32LittleEndian(parameters.AsSpan(8), (uint)width);
            modulus.CopyTo(parameters.AsSpan(12, width));
            parameters[^1] = 2;

            Check(BCryptOpenAlgorithmProvider(out Algorithm provider, "DH", null, 0), "open the DH provider");
            using (provider)
            {
                Check(BCryptGenerateKeyPair(provider, out Key key, width * 8, 0), "generate a DH key");
                using (key)
                {
                    Check(BCryptSetProperty(key, "DHParameters", parameters, parameters.Length, 0),
                        "set the RFC 3526 parameters");
                    Check(BCryptFinalizeKeyPair(key, 0), "finalize the DH key");
                    return ReadDhExponentBits(key, modulus, parameters.AsSpan(12 + width));
                }
            }
        }

        private static int ReadDhExponentBits(Key key, ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> generator)
        {
            int width = modulus.Length;
            var blob = new byte[8 + (4 * width)];
            try
            {
                // This disposable key is exported only to measure its width. No private bytes leave this method.
                Check(BCryptExportKey(key, IntPtr.Zero, "DHPRIVATEBLOB", blob, blob.Length, out int written, 0),
                    "measure the generated DH exponent");
                if (written != blob.Length || BinaryPrimitives.ReadUInt32LittleEndian(blob) != 0x56504844U ||
                    BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(4)) != (uint)width ||
                    !blob.AsSpan(8, width).SequenceEqual(modulus) ||
                    !blob.AsSpan(8 + width, width).SequenceEqual(generator))
                {
                    throw new CryptographicException("CNG returned an unexpected DH key blob.");
                }

                ReadOnlySpan<byte> exponent = blob.AsSpan(8 + (3 * width), width);
                for (int i = 0; i < exponent.Length; i++)
                {
                    byte octet = exponent[i];
                    if (octet != 0)
                    {
                        int bits = 1;
                        while ((octet >>= 1) != 0)
                        {
                            bits++;
                        }

                        return ((exponent.Length - i - 1) * 8) + bits;
                    }
                }

                throw new CryptographicException("CNG returned a zero DH exponent.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(blob);
            }
        }

#endif

        public static EcdhKey OpenEcdh(
            int width
#if FDO_STANDARD_ECDH_FIXTURES
            , (byte[] Point, byte[] Scalar, byte[] Pkcs8)? testVector
#endif
            )
        {
            Check(BCryptOpenAlgorithmProvider(out Algorithm provider, width == 32 ? "ECDH_P256" : "ECDH_P384",
                null, 0), "open the ECDH provider");
            try
            {
#if FDO_STANDARD_ECDH_FIXTURES
                Key local = CreateLocalKey(provider, width, testVector);
#else
                Key local = CreateLocalKey(provider, width);
#endif
                try
                {
                    var localBlob = new byte[8 + (2 * width)];
                    Check(BCryptExportKey(local, IntPtr.Zero, "ECCPUBLICBLOB", localBlob, localBlob.Length,
                        out int blobLength, 0), "export only the public point");
                    uint magic = width == 32 ? 0x314B4345U : 0x334B4345U;
                    if (blobLength != localBlob.Length || BinaryPrimitives.ReadUInt32LittleEndian(localBlob) != magic ||
                        BinaryPrimitives.ReadUInt32LittleEndian(localBlob.AsSpan(4)) != (uint)width)
                    {
                        throw new CryptographicException("CNG returned an unexpected public point.");
                    }

                    return new EcdhKey(localBlob.AsSpan(8).ToArray(),
                        (peerPoint, _) => Agree(provider, local, width, localBlob, peerPoint),
                        () =>
                        {
                            local.Dispose();
                            provider.Dispose();
                        });
                }
                catch
                {
                    local.Dispose();
                    throw;
                }
            }
            catch
            {
                provider.Dispose();
                throw;
            }
        }

        private static byte[] Agree(Algorithm provider, Key local, int width, byte[] localBlob, byte[] peerPoint)
        {
            var peerBlob = new byte[localBlob.Length];
            localBlob.AsSpan(0, 8).CopyTo(peerBlob);
            peerPoint.CopyTo(peerBlob.AsSpan(8));
            Check(BCryptImportKeyPair(provider, IntPtr.Zero, "ECCPUBLICBLOB", out Key peer, peerBlob,
                peerBlob.Length, 0), "import the peer public point");
            using (peer)
            {
                return DeriveAgreement(local, peer, width);
            }
        }

        private static byte[] DeriveAgreement(Key local, Key peer, int width)
        {
            Check(BCryptSecretAgreement(local, peer, out Agreement agreement, 0), "agree a secret");
            using (agreement)
            {
                var secret = new byte[width];
                try
                {
                    Check(BCryptDeriveKey(agreement, "TRUNCATE", IntPtr.Zero, secret, secret.Length,
                        out int written, 0), "derive the raw secret");
                    if (written != width)
                    {
                        throw new CryptographicException("CNG returned an unexpected raw secret width.");
                    }
                }
                catch
                {
                    CryptographicOperations.ZeroMemory(secret);
                    throw;
                }

                Array.Reverse(secret); // BCrypt returns the raw secret in little-endian order.
                return secret;
            }
        }

        private static Key CreateLocalKey(
            Algorithm provider, int width
#if FDO_STANDARD_ECDH_FIXTURES
            , (byte[] Point, byte[] Scalar, byte[] Pkcs8)? testVector
#endif
            )
        {
#if FDO_STANDARD_ECDH_FIXTURES
            if (testVector is { } vector)
            {
                var blob = new byte[8 + (3 * width)];
                BinaryPrimitives.WriteUInt32LittleEndian(blob, width == 32 ? 0x324B4345U : 0x344B4345U);
                BinaryPrimitives.WriteUInt32LittleEndian(blob.AsSpan(4), (uint)width);
                vector.Point.CopyTo(blob.AsSpan(8, 2 * width));
                vector.Scalar.CopyTo(blob.AsSpan(8 + (2 * width)));
                try
                {
                    int status = BCryptImportKeyPair(
                        provider, IntPtr.Zero, "ECCPRIVATEBLOB", out Key key, blob, blob.Length, 0);
                    Check(status, "import the fixture key");
                    return key;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(blob);
                }
            }
#endif

            Check(BCryptGenerateKeyPair(provider, out Key local, width * 8, 0), "generate the ephemeral key");
            try
            {
                Check(BCryptFinalizeKeyPair(local, 0), "finalize the ephemeral key");
                return local;
            }
            catch
            {
                local.Dispose();
                throw;
            }
        }

        private static void Check(int status, string operation)
        {
            if (status != 0)
            {
                throw new CryptographicException($"CNG could not {operation}: 0x{status:X8}.");
            }
        }

        private sealed class Algorithm() : SafeHandleZeroOrMinusOneIsInvalid(true)
        {
            protected override bool ReleaseHandle() => BCryptCloseAlgorithmProvider(handle, 0) == 0;
        }

        private sealed class Key() : SafeHandleZeroOrMinusOneIsInvalid(true)
        {
            protected override bool ReleaseHandle() => BCryptDestroyKey(handle) == 0;
        }

        private sealed class Agreement() : SafeHandleZeroOrMinusOneIsInvalid(true)
        {
            protected override bool ReleaseHandle() => BCryptDestroySecret(handle) == 0;
        }

        [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int BCryptOpenAlgorithmProvider(
            out Algorithm provider, string algorithm, string? implementation, uint flags);

        [DllImport(Library, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int BCryptCloseAlgorithmProvider(IntPtr provider, uint flags);

        [DllImport(Library, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int BCryptGenerateKeyPair(Algorithm provider, out Key key, int bits, uint flags);

        [DllImport(Library, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int BCryptFinalizeKeyPair(Key key, uint flags);

#if FDO_STANDARD_ECDH_FIXTURES
        [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int BCryptSetProperty(Key key, string property, byte[] input, int length, uint flags);
#endif

        [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int BCryptExportKey(
            Key key, IntPtr wrappingKey, string type, [Out] byte[] output, int capacity, out int written, uint flags);

        [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int BCryptImportKeyPair(
            Algorithm provider, IntPtr wrappingKey, string type, out Key key, byte[] input, int length, uint flags);

        [DllImport(Library, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int BCryptSecretAgreement(Key local, Key peer, out Agreement secret, uint flags);

        [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int BCryptDeriveKey(
            Agreement secret, string kdf, IntPtr parameters, [Out] byte[] output, int capacity, out int written,
            uint flags);

        [DllImport(Library, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int BCryptDestroyKey(IntPtr key);

        [DllImport(Library, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int BCryptDestroySecret(IntPtr secret);
    }

    private static class OpenSsl
    {
        private const string Library = "libcrypto.so.3";

        public static EcdhKey OpenEcdh(
            int width
#if FDO_STANDARD_ECDH_FIXTURES
            , byte[]? testPkcs8
#endif
            )
        {
#if FDO_STANDARD_ECDH_FIXTURES
            Key local = CreateLocalKey(width, testPkcs8);
#else
            Key local = CreateLocalKey(width);
#endif
            try
            {
                byte[] point = new byte[1 + (2 * width)];
                Check(EVP_PKEY_get_octet_string_param(local, "pub", point, (nuint)point.Length, out nuint pointLength),
                    "export only the public point");
                if (pointLength != (nuint)point.Length || point[0] != 4)
                {
                    throw new CryptographicException("OpenSSL returned an unexpected public point.");
                }

                return new EcdhKey(point.AsSpan(1).ToArray(), (_, peerSpki) => Agree(local, width, peerSpki),
                    local.Dispose);
            }
            catch
            {
                local.Dispose();
                throw;
            }
        }

        private static unsafe byte[] Agree(Key local, int width, byte[] peerSpki)
        {
            fixed (byte* encoded = peerSpki)
            {
                byte* cursor = encoded;
                using Key peer = d2i_PUBKEY(IntPtr.Zero, ref cursor, peerSpki.Length);
                if (peer.IsInvalid || cursor - encoded != peerSpki.Length)
                {
                    throw new CryptographicException("OpenSSL could not import the complete peer key.");
                }

                using Context agreement = EVP_PKEY_CTX_new_from_pkey(IntPtr.Zero, local, IntPtr.Zero);
                Check(agreement.IsInvalid ? 0 : 1, "create the agreement context");
                Check(EVP_PKEY_derive_init(agreement), "initialize agreement");
                Check(EVP_PKEY_derive_set_peer(agreement, peer), "validate the peer key");
                var secret = new byte[width];
                try
                {
                    nuint length = (nuint)secret.Length;
                    Check(EVP_PKEY_derive(agreement, secret, ref length), "derive the raw secret");
                    if (length != (nuint)secret.Length)
                    {
                        throw new CryptographicException("OpenSSL returned an unexpected raw secret width.");
                    }

                    return secret;
                }
                catch
                {
                    CryptographicOperations.ZeroMemory(secret);
                    throw;
                }
            }
        }

        private static Key CreateLocalKey(
            int width
#if FDO_STANDARD_ECDH_FIXTURES
            , byte[]? testPkcs8
#endif
            )
        {
#if FDO_STANDARD_ECDH_FIXTURES
            if (testPkcs8 is not null)
            {
                return ImportFixtureKey(testPkcs8);
            }
#endif

            using Context generator = EVP_PKEY_CTX_new_from_name(IntPtr.Zero, "EC", IntPtr.Zero);
            Check(generator.IsInvalid ? 0 : 1, "open the EC provider");
            Check(EVP_PKEY_keygen_init(generator), "initialize key generation");
            string curve = width == 32 ? "prime256v1" : "secp384r1";
            Check(EVP_PKEY_CTX_set_group_name(generator, curve), "select the group");
            Check(EVP_PKEY_generate(generator, out Key local), "generate the ephemeral key");
            return local;
        }

#if FDO_STANDARD_ECDH_FIXTURES
        private static unsafe Key ImportFixtureKey(byte[] pkcs8)
        {
            fixed (byte* encoded = pkcs8)
            {
                byte* cursor = encoded;
                Key key = d2i_AutoPrivateKey(IntPtr.Zero, ref cursor, pkcs8.Length);
                if (key.IsInvalid || cursor - encoded != pkcs8.Length)
                {
                    key.Dispose();
                    throw new CryptographicException("OpenSSL could not import the test key in full.");
                }

                return key;
            }
        }
#endif

        private static void Check(int status, string operation)
        {
            if (status != 1)
            {
                throw new CryptographicException($"OpenSSL could not {operation}.");
            }
        }

        private sealed class Context() : SafeHandleZeroOrMinusOneIsInvalid(true)
        {
            protected override bool ReleaseHandle()
            {
                EVP_PKEY_CTX_free(handle);
                return true;
            }
        }

        private sealed class Key() : SafeHandleZeroOrMinusOneIsInvalid(true)
        {
            protected override bool ReleaseHandle()
            {
                EVP_PKEY_free(handle);
                return true;
            }
        }

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        [SuppressMessage("Globalization", "CA2101", Justification = "The OpenSSL ABI requires UTF-8.")]
        private static extern Context EVP_PKEY_CTX_new_from_name(IntPtr context,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string name, IntPtr properties);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        private static extern Context EVP_PKEY_CTX_new_from_pkey(IntPtr context, Key key, IntPtr properties);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        private static extern int EVP_PKEY_keygen_init(Context context);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        [SuppressMessage("Globalization", "CA2101", Justification = "The OpenSSL ABI requires UTF-8.")]
        private static extern int EVP_PKEY_CTX_set_group_name(Context context,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string name);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        private static extern int EVP_PKEY_generate(Context context, out Key key);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        [SuppressMessage("Globalization", "CA2101", Justification = "The OpenSSL ABI requires UTF-8.")]
        private static extern int EVP_PKEY_get_octet_string_param(Key key,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string name, [Out] byte[] output, nuint capacity, out nuint length);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        private static extern unsafe Key d2i_PUBKEY(IntPtr key, ref byte* input, nint length);

#if FDO_STANDARD_ECDH_FIXTURES
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        private static extern unsafe Key d2i_AutoPrivateKey(IntPtr key, ref byte* input, nint length);
#endif

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        private static extern int EVP_PKEY_derive_init(Context context);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        private static extern int EVP_PKEY_derive_set_peer(Context context, Key peer);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        private static extern int EVP_PKEY_derive(Context context, [Out] byte[] secret, ref nuint length);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        private static extern void EVP_PKEY_CTX_free(IntPtr context);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        private static extern void EVP_PKEY_free(IntPtr key);
    }
}
#endif
