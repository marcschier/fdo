// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Verdict = Fdo.Cryptography.FdoLinuxCertificatePath.OcspVerdict;

namespace Fdo.Cryptography;

[UnsupportedOSPlatform("browser")]
internal sealed class FdoLinuxOcspStatus : IDisposable
{
    private const int ResponseLimit = 64 * 1024;
    private const int MaximumEntries = 128;
    private readonly FdoLinuxRevocationDownloader _downloader = new(ResponseLimit);
    private readonly object _sync = new();
    private readonly List<Entry> _cache = [];

    public async Task<Verdict> CheckAsync(
        IReadOnlyList<ReadOnlyMemory<byte>> path, ReadOnlyMemory<byte> root, int depth,
        X509RevocationMode mode, TimeSpan budget, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (mode is not (X509RevocationMode.Offline or X509RevocationMode.Online))
        {
            throw new ArgumentOutOfRangeException(nameof(mode));
        }

        if (depth < 0 || depth >= path.Count || path[depth].Span.SequenceEqual(root.Span))
        {
            throw new ArgumentOutOfRangeException(nameof(depth));
        }

        if (FdoLinuxCertificatePath.Verify(path, root, revocationLists: null) != 0)
        {
            return Verdict.Invalid;
        }

        ReadOnlyMemory<byte> target = path[depth];
        ReadOnlyMemory<byte> issuer = depth + 1 == path.Count ? root : path[depth + 1];
        string key = CacheKey(target, issuer, root);
        Entry? cached = ReadCache(key);
        if (cached is not null)
        {
            var result = FdoLinuxCertificatePath.VerifyOcsp(path, root, depth, cached.Response);
            if (result.Cacheable)
            {
                return result.Verdict;
            }

            RemoveCache(key, cached);
        }

        if (mode == X509RevocationMode.Offline)
        {
            return Verdict.Invalid;
        }

        using var certificate = new X509Certificate2(target.ToArray());
        Uri? responder = FdoLinuxRevocationLocations.FindOcsp(certificate);
        if (responder is null)
        {
            return Verdict.Invalid;
        }

        byte[] request = FdoLinuxCertificatePath.EncodeOcspRequest(target.Span, issuer.Span);
        Uri get = FdoLinuxRevocationLocations.CreateOcspGetUri(responder, request);
        byte[] response = await _downloader.DownloadOcspAsync(get, budget, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var verified = FdoLinuxCertificatePath.VerifyOcsp(path, root, depth, response);
        if (!verified.Cacheable)
        {
            return verified.Verdict;
        }

        Entry selected = Remember(key, new Entry(key, response, verified.Verdict));
        if (!ReferenceEquals(selected.Response, response))
        {
            var retained = FdoLinuxCertificatePath.VerifyOcsp(path, root, depth, selected.Response);
            if (retained.Cacheable)
            {
                return retained.Verdict;
            }

            RemoveCache(key, selected);
        }

        return verified.Verdict;
    }

    public void Dispose() => _downloader.Dispose();

    private Entry? ReadCache(string key)
    {
        lock (_sync)
        {
            int index = _cache.FindIndex(entry => entry.Key == key);
            if (index < 0)
            {
                return null;
            }

            Entry entry = _cache[index];
            _cache.RemoveAt(index);
            _cache.Add(entry);
            return entry;
        }
    }

    private void RemoveCache(string key, Entry expected)
    {
        lock (_sync)
        {
            int index = _cache.FindIndex(entry => entry.Key == key && ReferenceEquals(entry, expected));
            if (index >= 0)
            {
                _cache.RemoveAt(index);
            }
        }
    }

    private Entry Remember(string key, Entry candidate)
    {
        lock (_sync)
        {
            int index = _cache.FindIndex(entry => entry.Key == key);
            if (index >= 0)
            {
                Entry prior = _cache[index];
                _cache.RemoveAt(index);
                if (prior.Status == Verdict.Revoked && candidate.Status == Verdict.Good)
                {
                    candidate = prior;
                }
            }
            else if (_cache.Count == MaximumEntries)
            {
                _cache.RemoveAt(0);
            }

            _cache.Add(candidate);
            return candidate;
        }
    }

    private static string CacheKey(
        ReadOnlyMemory<byte> certificate, ReadOnlyMemory<byte> issuer, ReadOnlyMemory<byte> root)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> length = stackalloc byte[4];
        foreach (ReadOnlyMemory<byte> part in new[] { certificate, issuer, root })
        {
            BinaryPrimitives.WriteInt32BigEndian(length, part.Length);
            hash.AppendData(length);
            hash.AppendData(part.Span);
        }

        return Convert.ToBase64String(hash.GetHashAndReset());
    }

    private sealed record Entry(string Key, byte[] Response, Verdict Status);
}
#endif
