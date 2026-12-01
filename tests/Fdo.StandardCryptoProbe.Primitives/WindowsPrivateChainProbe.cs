// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Fdo.StandardCryptoProbe;

internal static class WindowsPrivateChainProbe
{
    private const string Library = "crypt32.dll";
    private const int MemoryStoreProvider = 2;
    private const int X509AsnEncoding = 1;
    private const int AddNew = 1;
    private const int SslChainPolicy = 4;
    private const int ServerAuth = 2;
    private const uint CacheOnlyUrlRetrieval = 0x00000004;
    private const uint DisableAutomaticRootUpdate = 0x00000100;
    private const uint DisableAia = 0x00002000;

    public static unsafe uint VerifyServer(byte[] leafDer, byte[] rootDer, byte[]? issuerDer, string dnsName)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            throw new PlatformNotSupportedException("The private chain probe requires Windows.");
        }

        nint roots = 0;
        nint issuers = 0;
        nint engine = 0;
        nint leaf = 0;
        nint chain = 0;
        try
        {
            roots = OpenStore(rootDer);
            issuers = OpenStore(issuerDer);
            var configuration = new ChainEngineConfiguration
            {
                Size = (uint)sizeof(ChainEngineConfiguration),
                ExclusiveRoot = roots,
                RestrictedTrust = issuers,
                RestrictedOther = issuers,
                Flags = CacheOnlyUrlRetrieval | DisableAia,
            };
            Require(CertCreateCertificateChainEngine(in configuration, out engine),
                nameof(CertCreateCertificateChainEngine));
            leaf = CertCreateCertificateContext(X509AsnEncoding, leafDer, leafDer.Length);
            Require(leaf != 0, nameof(CertCreateCertificateContext));

            fixed (byte* serverUsage = "1.3.6.1.5.5.7.3.1\0"u8)
            fixed (char* serverName = dnsName)
            {
                byte* oid = serverUsage;
                var parameters = new ChainParameters
                {
                    Size = (uint)sizeof(ChainParameters),
                    RequestedUsage = new UsageMatch { Usage = new OidList { Count = 1, Items = &oid } },
                };
                const uint flags = CacheOnlyUrlRetrieval | DisableAia | DisableAutomaticRootUpdate;
                Require(CertGetCertificateChain(engine, leaf, 0, issuers, in parameters, flags, 0, out chain),
                    nameof(CertGetCertificateChain));
                var ssl = new SslPolicy { Size = (uint)sizeof(SslPolicy), AuthType = ServerAuth, Name = serverName };
                var policy = new PolicyParameters { Size = (uint)sizeof(PolicyParameters), Ssl = &ssl };
                var status = new PolicyStatus { Size = (uint)sizeof(PolicyStatus) };
                Require(CertVerifyCertificateChainPolicy(SslChainPolicy, chain, in policy, ref status),
                    nameof(CertVerifyCertificateChainPolicy));
                if (status.Error == 0)
                {
                    RequireExactPath((ChainPath*)chain, leafDer, issuerDer, rootDer);
                }

                return status.Error;
            }
        }
        finally
        {
            if (chain != 0)
            {
                CertFreeCertificateChain(chain);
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

    private static nint OpenStore(byte[]? certificate)
    {
        nint store = CertOpenStore(MemoryStoreProvider, 0, 0, 0, 0);
        Require(store != 0, nameof(CertOpenStore));
        if (certificate is not null &&
            !CertAddEncodedCertificateToStore(store, X509AsnEncoding, certificate, certificate.Length, AddNew, 0))
        {
            int error = Marshal.GetLastWin32Error();
            CertCloseStore(store, 0);
            throw new Win32Exception(error, "Could not populate the private certificate store.");
        }

        return store;
    }

    private static unsafe void RequireExactPath(ChainPath* path, byte[] leaf, byte[]? issuer, byte[] root)
    {
        int count = issuer is null ? 2 : 3;
        if (path->Count != 1 || path->Items[0]->Count != count)
        {
            throw new CryptographicException("Windows selected a certificate path with an unexpected length.");
        }

        ChainElement** elements = path->Items[0]->Items;
        if (!Matches(elements[0], leaf) || (issuer is not null && !Matches(elements[1], issuer)) ||
            !Matches(elements[count - 1], root))
        {
            throw new CryptographicException("Windows selected a different certificate path from the explicit input.");
        }
    }

    private static unsafe bool Matches(ChainElement* element, byte[] expected)
    {
        CertificateContext* certificate = element->Certificate;
        return certificate->EncodedSize == expected.Length &&
            new ReadOnlySpan<byte>(certificate->Encoded, expected.Length).SequenceEqual(expected);
    }

    private static void Require(bool succeeded, string operation)
    {
        if (!succeeded)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"{operation} failed.");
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
        public uint ExclusiveFlags;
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

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct SslPolicy
    {
        public uint Size;
        public uint AuthType;
        public uint Checks;
        public char* Name;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct PolicyParameters
    {
        public uint Size;
        public uint Flags;
        public SslPolicy* Ssl;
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
    private static extern bool CertAddEncodedCertificateToStore(
        nint store, uint encoding, byte[] der, int length, uint disposition, nint context);

    [DllImport(Library, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint CertCreateCertificateContext(uint encoding, byte[] der, int length);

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
