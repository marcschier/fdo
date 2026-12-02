// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Security.Cryptography;
using Fdo.Cryptography;
using static Fdo.StandardCryptoProbe.SymCryptDhNative;

namespace Fdo.StandardCryptoProbe;

internal sealed class WindowsSymCryptFdo11Probe(
    WindowsNativeLoadProbe.ModuleHandle module, Free freeGroup, Free freeKey, nint group, nint local,
    byte[] publicShare, int width) : IFdoPairedKeyExchange
{
    private bool _disposed;

    internal static IFdoPairedKeyExchange Create(FdoKeyExchangeSuite suite)
    {
        (int width, int privateWidth) = suite switch
        {
            FdoKeyExchangeSuite.DhkexId14 => (256, 32),
            FdoKeyExchangeSuite.DhkexId15 => (384, 96),
            _ => throw new ArgumentOutOfRangeException(nameof(suite)),
        };
        var module = LoadModule();
        try
        {
            var freeGroup = module.Resolve<Free>("SymCryptDlgroupFree");
            var freeKey = module.Resolve<Free>("SymCryptDlkeyFree");
            nint group = module.Resolve<AllocateGroup>("SymCryptDlgroupAllocate")((uint)(8 * width), 0);
            nint local = 0;
            try
            {
                EnsureAllocated(group);
                Check(module.Resolve<SelectGroup>("SymCryptDlgroupSetValueSafePrime")(IkeSafePrimeGroup, group),
                    "select the RFC 3526 group");
                local = module.Resolve<AllocateKey>("SymCryptDlkeyAllocate")(group);
                EnsureAllocated(local);
                byte[] exponent = FdoRandom.GetBytes(privateWidth);
                exponent[0] |= 0x80;
                byte[] publicValue = ImportPrivateAndDerivePublic(module, local, width, exponent);
                return new WindowsSymCryptFdo11Probe(module, freeGroup, freeKey, group, local,
                    MinimalShare(publicValue).ToArray(), width);
            }
            catch
            {
                FreeIfAllocated(freeKey, local);
                FreeIfAllocated(freeGroup, group);
                throw;
            }
        }
        catch
        {
            module.Dispose();
            throw;
        }
    }

    public byte[] ExportParameter()
    {
        RequireOpen();
        return (byte[])publicShare.Clone();
    }

    public byte[] DeriveSharedSecret(ReadOnlySpan<byte> peerParameter, out byte[] contextRand)
    {
        RequireOpen();
        contextRand = [];
        nint peer = 0;
        var secret = new byte[width];
        try
        {
            if (peerParameter.IsEmpty || peerParameter.Length > width ||
                MinimalShare(peerParameter).SequenceEqual(publicShare))
            {
                throw new CryptographicException("The DH public value has an invalid length or matches the local key.");
            }

            byte[] encoded = peerParameter.ToArray();
            peer = module.Resolve<AllocateKey>("SymCryptDlkeyAllocate")(group);
            EnsureAllocated(peer);
            Check(module.Resolve<Import>("SymCryptDlkeySetValue")(null, 0, encoded, (nuint)encoded.Length,
                MsbFirst, DhKey, peer), "validate the peer DH share's group membership");
            Check(module.Resolve<Agree>("SymCryptDhSecretAgreement")(local, peer, MsbFirst, 0, secret,
                (nuint)secret.Length), "derive the DH agreement");
            return secret;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(secret);
            throw;
        }
        finally
        {
            FreeIfAllocated(freeKey, peer);
            Dispose();
        }
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            freeKey(local);
            freeGroup(group);
            module.Dispose();
        }
    }

    private void RequireOpen()
    {
        if (_disposed)
        {
            throw new ObjectDisposedException(nameof(WindowsSymCryptFdo11Probe));
        }
    }

    private static ReadOnlySpan<byte> MinimalShare(ReadOnlySpan<byte> value)
    {
        int first = 0;
        while (first < value.Length - 1 && value[first] == 0)
        {
            first++;
        }

        return value.Slice(first);
    }
}
