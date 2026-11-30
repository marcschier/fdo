// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using Fdo.Cryptography;

namespace Fdo.Rendezvous;

/// <summary>Additional certificate checks from a Device's FDO 1.1 RendezvousInfo directive.</summary>
/// <remarks>These checks supplement platform certificate trust and server-name authentication.</remarks>
[UnsupportedOSPlatform("browser")]
public sealed class Fdo11RendezvousTlsPins
{
    private readonly FdoHashValue? _leaf;
    private readonly FdoHashValue? _authority;

    internal Fdo11RendezvousTlsPins(FdoHashValue? leaf, FdoHashValue? authority)
    {
        _leaf = leaf;
        _authority = authority;
    }

    /// <summary>Whether the directive pins an authority other than the leaf.</summary>
    public bool RequiresPeerAuthority => _authority is not null;

    /// <summary>Checks the supplied server leaf and peer authorities against the configured hashes.</summary>
    /// <param name="serverCertificate">The server leaf certificate already authenticated by the transport.</param>
    /// <param name="peerAuthorities">Authorities sent by the server and used in its validated chain.</param>
    public bool Matches(
        X509Certificate2 serverCertificate, IReadOnlyList<X509Certificate2> peerAuthorities)
    {
        ArgumentNullException.ThrowIfNull(serverCertificate);
        ArgumentNullException.ThrowIfNull(peerAuthorities);
        ReadOnlySpan<byte> leaf = serverCertificate.RawData;
        if (!MatchesServerLeaf(leaf))
        {
            return false;
        }

        if (_authority is null)
        {
            return true;
        }

        foreach (X509Certificate2 authority in peerAuthorities)
        {
            ReadOnlySpan<byte> der = authority.RawData;
            if (!der.SequenceEqual(leaf) && _authority.MatchesDigest(FdoHashAlgorithm.Sha256, der))
            {
                return true;
            }
        }

        return false;
    }

    internal bool MatchesServerLeaf(ReadOnlySpan<byte> der) =>
        _leaf is null || _leaf.MatchesDigest(FdoHashAlgorithm.Sha256, der);
}
