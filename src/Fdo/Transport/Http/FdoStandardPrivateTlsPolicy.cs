// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.Net.Security;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Fdo.Transport.Http;

[UnsupportedOSPlatform("browser")]
internal static class FdoStandardPrivateTlsPolicy
{
    public static void Apply(SslClientAuthenticationOptions options, X509Certificate2 anchor)
    {
        // These public members exist on modern .NET runtimes, not in the Standard reference assembly.
        PropertyInfo? chainPolicy = typeof(SslClientAuthenticationOptions).GetProperty("CertificateChainPolicy");
        PropertyInfo? trustMode = typeof(X509ChainPolicy).GetProperty("TrustMode");
        PropertyInfo? customTrustStore = typeof(X509ChainPolicy).GetProperty("CustomTrustStore");
        PropertyInfo? disableDownloads = typeof(X509ChainPolicy).GetProperty("DisableCertificateDownloads");
        if (chainPolicy is not { CanWrite: true } || chainPolicy.PropertyType != typeof(X509ChainPolicy) ||
            trustMode is not { CanWrite: true } || !trustMode.PropertyType.IsEnum ||
            !Enum.IsDefined(trustMode.PropertyType, "CustomRootTrust") ||
            customTrustStore is not { CanRead: true } ||
            customTrustStore.PropertyType != typeof(X509Certificate2Collection) ||
            disableDownloads is not { CanWrite: true } || disableDownloads.PropertyType != typeof(bool))
        {
            throw new PlatformNotSupportedException("The runtime does not expose the private HTTPS chain policy.");
        }

        var policy = new X509ChainPolicy { RevocationMode = X509RevocationMode.NoCheck };
        if (customTrustStore.GetValue(policy) is not X509Certificate2Collection roots)
        {
            throw new PlatformNotSupportedException("The runtime did not provide a private HTTPS trust store.");
        }

        roots.Add(anchor);
        policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        trustMode.SetValue(policy, Enum.Parse(trustMode.PropertyType, "CustomRootTrust"));
        disableDownloads.SetValue(policy, true);
        chainPolicy.SetValue(options, policy);
    }
}
#endif
