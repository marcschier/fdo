// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Fdo.Cryptography;

[UnsupportedOSPlatform("browser")]
internal static class FdoWindowsCertificatePath
{
    private const string Library = "crypt32.dll";
    private const int MemoryStoreProvider = 2;
    private const int X509AsnEncoding = 1;
    private const int UseExisting = 2;
    private const int BaseChainPolicy = 1;
#if FDO_STANDARD_CHAIN_FIXTURES
    private const int SslChainPolicy = 4;
    private const int ServerAuth = 2;
#endif
    private const uint CacheOnlyUrlRetrieval = 0x00000004;
    private const uint DisableAutomaticRootUpdate = 0x00000100;
    private const uint DisableAia = 0x00002000;
    private const uint RevocationExcludeRoot = 0x40000000;
    private const uint RevocationCacheOnly = 0x80000000;

    public static uint Verify(
        IReadOnlyList<ReadOnlyMemory<byte>> certificates, ReadOnlyMemory<byte> root,
        X509RevocationMode revocationMode) =>
        VerifyCore(certificates, root, revocationMode
#if FDO_STANDARD_CHAIN_FIXTURES
            , null
#endif
        );

#if FDO_STANDARD_CHAIN_FIXTURES
    internal static uint VerifyServer(byte[] leaf, byte[] root, byte[]? issuer, string dnsName) =>
        VerifyCore(issuer is null ? [leaf] : [leaf, issuer], root, X509RevocationMode.NoCheck, dnsName);
#endif

    private static unsafe uint VerifyCore(
        IReadOnlyList<ReadOnlyMemory<byte>> certificates, ReadOnlyMemory<byte> root, X509RevocationMode revocationMode
#if FDO_STANDARD_CHAIN_FIXTURES
        , string? dnsName
#endif
        )
    {
        if (!FdoPlatform.IsWindows())
        {
            throw new PlatformNotSupportedException("The Crypt32 private certificate path requires Windows.");
        }

        if (certificates.Count == 0)
        {
            throw new CryptographicException("A certificate path must contain a leaf.");
        }

        uint flags = CacheOnlyUrlRetrieval | DisableAia | DisableAutomaticRootUpdate;
        flags |= revocationMode switch
        {
            X509RevocationMode.NoCheck => 0U,
            X509RevocationMode.Offline => RevocationExcludeRoot | RevocationCacheOnly,
            X509RevocationMode.Online => RevocationExcludeRoot,
            _ => throw new ArgumentOutOfRangeException(nameof(revocationMode)),
        };
        nint roots = 0;
        nint issuers = 0;
        nint engine = 0;
        nint leaf = 0;
        nint chain = 0;
        try
        {
            roots = OpenStore();
            AddCertificate(roots, root.Span);
            issuers = OpenStore();
            for (int i = 1; i < certificates.Count; i++)
            {
                AddCertificate(issuers, certificates[i].Span);
            }

            var configuration = new ChainEngineConfiguration
            {
                Size = (uint)sizeof(ChainEngineConfiguration),
                ExclusiveRoot = roots,
            };
            Require(CertCreateCertificateChainEngine(in configuration, out engine),
                nameof(CertCreateCertificateChainEngine));
            ReadOnlyMemory<byte> leafDer = certificates[0];
            fixed (byte* encoded = leafDer.Span)
            {
                leaf = CertCreateCertificateContext(X509AsnEncoding, encoded, leafDer.Length);
                Require(leaf != 0, nameof(CertCreateCertificateContext));
            }

            var parameters = new ChainParameters { Size = (uint)sizeof(ChainParameters) };
            uint result;
#if FDO_STANDARD_CHAIN_FIXTURES
            if (dnsName is null)
            {
                result = BuildAndVerify(engine, leaf, issuers, flags, in parameters, BaseChainPolicy, 0, out chain);
            }
            else
            {
                fixed (byte* serverUsage = "1.3.6.1.5.5.7.3.1\0"u8)
                fixed (char* serverName = dnsName)
                {
                    var ssl = new SslPolicy
                    {
                        Size = (uint)sizeof(SslPolicy), AuthType = ServerAuth, Name = serverName,
                    };
                    byte* oid = serverUsage;
                    parameters.RequestedUsage = new UsageMatch { Usage = new OidList { Count = 1, Items = &oid } };
                    result = BuildAndVerify(engine, leaf, issuers, flags, in parameters, SslChainPolicy,
                        (nint)(&ssl), out chain);
                }
            }
#else
            result = BuildAndVerify(engine, leaf, issuers, flags, in parameters, BaseChainPolicy, 0, out chain);
#endif

            if (result == 0)
            {
                RequireExactPath((ChainPath*)chain, certificates, root.Span);
            }

            return result;
        }
        finally
        {
            if (chain != 0)
            {
                CertFreeCertificateChain(chain);
            }

            private static unsafe uint BuildAndVerify(nint engine, nint leaf, nint issuers, uint flags,
                in ChainParameters parameters, nint policyId, nint extra, out nint chain)
            {
                var policy = new PolicyParameters { Size = (uint)sizeof(PolicyParameters), Extra = extra };
                var status = new PolicyStatus { Size = (uint)sizeof(PolicyStatus) };
                Require(CertGetCertificateChain(engine, leaf, 0, issuers, in parameters, flags, 0, out chain),
                    nameof(CertGetCertificateChain));
                Require(CertVerifyCertificateChainPolicy(policyId, chain, in policy, ref status),
                    nameof(CertVerifyCertificateChainPolicy));
                return status.Error;
            }

            if (leaf != 0)
            {
                CertFreeCertificateContext(leaf);
            }

            if (engine != 0)
            {
                CertFreeCertificateChainEngine(engine);
            }

            if (issuers != 0)
            {
                CertCloseStore(issuers, 0);
            }

            if (roots != 0)
            {
                CertCloseStore(roots, 0);
            }
        }
    }

    private static nint OpenStore()
    {
        nint store = CertOpenStore(MemoryStoreProvider, 0, 0, 0, 0);
        Require(store != 0, nameof(CertOpenStore));
        return store;
    }

    private static unsafe void AddCertificate(nint store, ReadOnlySpan<byte> certificate)
    {
        fixed (byte* encoded = certificate)
        {
            Require(CertAddEncodedCertificateToStore(
                store, X509AsnEncoding, encoded, certificate.Length, UseExisting, 0),
                nameof(CertAddEncodedCertificateToStore));
        }
    }

    private static unsafe void RequireExactPath(
        ChainPath* path, IReadOnlyList<ReadOnlyMemory<byte>> supplied, ReadOnlySpan<byte> root)
    {
        if (path == null || path->Count != 1)
        {
            throw new CryptographicException("Windows did not select a single certificate path.");
        }

        SimpleChain* selected = path->Items[0];
        int count = checked((int)selected->Count);
        if (count != supplied.Count && count != supplied.Count + 1)
        {
            throw new CryptographicException("Windows selected a certificate path with an unexpected length.");
        }

        ChainElement** elements = selected->Items;
        if (!Matches(elements[count - 1], root))
        {
            throw new CryptographicException("Windows selected a different certificate trust anchor.");
        }

        for (int i = 0; i < supplied.Count; i++)
        {
            if (!Matches(elements[i], supplied[i].Span))
            {
                throw new CryptographicException("Windows did not preserve the supplied certificate leaf order.");
            }
        }
    }

    private static unsafe bool Matches(ChainElement* element, ReadOnlySpan<byte> expected)
    {
        CertificateContext* certificate = element->Certificate;
        return certificate->EncodedSize == expected.Length &&
            new ReadOnlySpan<byte>(certificate->Encoded, expected.Length).SequenceEqual(expected);
    }

    private static void Require(bool succeeded, string operation)
    {
        if (!succeeded)
        {
            int error = Marshal.GetLastWin32Error();
            throw new Win32Exception(error, $"{operation} failed with 0x{error:X8}.");
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ChainEngineConfiguration
    {
        public uint Size;
        public nint RestrictedRoot;
        public nint RestrictedTrust;
        public nint RestrictedOther;
        public uint AdditionalStoreCount;
        public nint AdditionalStores;
        public uint Flags;
        public uint UrlTimeout;
        public uint MaximumCachedCertificates;
        public uint CycleDetectionModulus;
        public nint ExclusiveRoot;
        public nint ExclusiveTrustedPeople;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct OidList
    {
        public uint Count;
        public byte** Items;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UsageMatch
    {
        public uint MatchType;
        public OidList Usage;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ChainParameters
    {
        public uint Size;
        public UsageMatch RequestedUsage;
    }

#if FDO_STANDARD_CHAIN_FIXTURES
    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct SslPolicy
    {
        public uint Size;
        public uint AuthType;
        public uint Checks;
        public char* Name;
    }
#endif

    [StructLayout(LayoutKind.Sequential)]
    private struct PolicyParameters
    {
        public uint Size;
        public uint Flags;
        public nint Extra;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PolicyStatus
    {
        public uint Size;
        public uint Error;
        public int ChainIndex;
        public int ElementIndex;
        public nint Extra;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct ChainPath
    {
        public uint Size;
        public uint Error;
        public uint Info;
        public uint Count;
        public SimpleChain** Items;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct SimpleChain
    {
        public uint Size;
        public uint Error;
        public uint Info;
        public uint Count;
        public ChainElement** Items;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct ChainElement
    {
        public uint Size;
        public CertificateContext* Certificate;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct CertificateContext
    {
        public uint Encoding;
        public byte* Encoded;
        public uint EncodedSize;
    }

    [DllImport(Library, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint CertOpenStore(nint provider, uint encoding, nint cryptProvider, uint flags, nint data);

    [DllImport(Library, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CertCloseStore(nint store, uint flags);

    [DllImport(Library, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe extern bool CertAddEncodedCertificateToStore(
        nint store, uint encoding, byte* der, int length, uint disposition, nint context);

    [DllImport(Library, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe extern nint CertCreateCertificateContext(uint encoding, byte* der, int length);

    [DllImport(Library, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CertFreeCertificateContext(nint certificate);

    [DllImport(Library, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CertCreateCertificateChainEngine(
        in ChainEngineConfiguration configuration, out nint engine);

    [DllImport(Library, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern void CertFreeCertificateChainEngine(nint engine);

    [DllImport(Library, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CertGetCertificateChain(
        nint engine, nint certificate, nint time, nint store, in ChainParameters parameters,
        uint flags, nint reserved, out nint chain);

    [DllImport(Library, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern void CertFreeCertificateChain(nint chain);

    [DllImport(Library, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CertVerifyCertificateChainPolicy(
        nint policy, nint chain, in PolicyParameters parameters, ref PolicyStatus status);
}
#endif
