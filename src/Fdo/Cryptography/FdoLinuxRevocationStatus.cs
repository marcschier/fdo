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
using Verdict = Fdo.Cryptography.FdoLinuxCertificatePath.RevocationVerdict;

namespace Fdo.Cryptography;

[UnsupportedOSPlatform("browser")]
internal sealed class FdoLinuxRevocationStatus : IDisposable
{
    private const int OcspResponseLimit = 64 * 1024;
    private const int MaximumEntries = 128;
    private const int MaximumCacheBytes = MaximumEntries * OcspResponseLimit;
    private readonly FdoLinuxRevocationDownloader _ocspDownloader = new(OcspResponseLimit);
    private readonly FdoLinuxRevocationDownloader _crlDownloader = new();
    private readonly object _sync = new();
    private readonly List<Entry> _cache = [];
    private int _cacheBytes;

    public Task<Verdict> CheckOcspAsync(
        IReadOnlyList<ReadOnlyMemory<byte>> path, ReadOnlyMemory<byte> root, int depth,
        X509RevocationMode mode, TimeSpan budget, CancellationToken cancellationToken) =>
        CheckAsync(path, root, depth, mode, budget, cancellationToken, Source.Ocsp);

    public Task<Verdict> CheckCrlAsync(
        IReadOnlyList<ReadOnlyMemory<byte>> path, ReadOnlyMemory<byte> root, int depth,
        X509RevocationMode mode, TimeSpan budget, CancellationToken cancellationToken) =>
        CheckAsync(path, root, depth, mode, budget, cancellationToken, Source.Crl);

    private async Task<Verdict> CheckAsync(
        IReadOnlyList<ReadOnlyMemory<byte>> path, ReadOnlyMemory<byte> root, int depth,
        X509RevocationMode mode, TimeSpan budget, CancellationToken cancellationToken, Source source)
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
        var key = (source, CacheKey(target, issuer, root));
        Entry? cached = ReadCache(key);
        if (cached is not null)
        {
            var result = Verify(cached.Response);
            cancellationToken.ThrowIfCancellationRequested();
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
        Uri? location = source == Source.Crl
            ? FdoLinuxRevocationLocations.FindCrl(certificate)
            : FdoLinuxRevocationLocations.FindOcsp(certificate);
        if (location is null)
        {
            return Verdict.Invalid;
        }

        byte[] response;
        if (source == Source.Crl)
        {
            response = await _crlDownloader.DownloadCrlAsync(location, budget, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            byte[] request = FdoLinuxCertificatePath.EncodeOcspRequest(target.Span, issuer.Span);
            Uri get = FdoLinuxRevocationLocations.CreateOcspGetUri(location, request);
            response = await _ocspDownloader.DownloadOcspAsync(get, budget, cancellationToken).ConfigureAwait(false);
        }

        cancellationToken.ThrowIfCancellationRequested();
        var verified = Verify(response);
        cancellationToken.ThrowIfCancellationRequested();
        if (!verified.Cacheable)
        {
            return verified.Verdict;
        }

        return Remember(new Entry(key, response, verified.Verdict), Verify, cancellationToken);

        (Verdict Verdict, bool Cacheable) Verify(byte[] evidence) => source == Source.Crl
            ? FdoLinuxCertificatePath.VerifyCrlForValidatedPath(path, root, depth, evidence)
            : FdoLinuxCertificatePath.VerifyOcsp(path, root, depth, evidence);
    }

    public void Dispose()
    {
        _ocspDownloader.Dispose();
        _crlDownloader.Dispose();
    }

    private Entry? ReadCache((Source, string) key)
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

    private void RemoveCache((Source, string) key, Entry expected)
    {
        lock (_sync)
        {
            int index = _cache.FindIndex(entry => entry.Key == key && ReferenceEquals(entry, expected));
            if (index >= 0)
            {
                EvictAt(index);
            }
        }
    }

    private Verdict Remember(Entry candidate,
        Func<byte[], (Verdict Verdict, bool Cacheable)> verify, CancellationToken cancellationToken)
    {
        lock (_sync)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int index = _cache.FindIndex(entry => entry.Key == candidate.Key);
            if (index >= 0)
            {
                Entry prior = _cache[index];
                if (prior.Status == Verdict.Revoked && candidate.Status == Verdict.Good)
                {
                    var existing = verify(prior.Response);
                    cancellationToken.ThrowIfCancellationRequested();
                    if (existing is { Cacheable: true, Verdict: Verdict.Revoked })
                    {
                        return existing.Verdict;
                    }
                }
            }

            if (candidate.Response.Length > MaximumCacheBytes)
            {
                return candidate.Status;
            }

            if (index >= 0)
            {
                EvictAt(index);
            }

            while (_cache.Count == MaximumEntries || _cacheBytes > MaximumCacheBytes - candidate.Response.Length)
            {
                EvictAt(0);
            }

            _cacheBytes += candidate.Response.Length;
            _cache.Add(candidate);
            return candidate.Status;
        }
    }

    private void EvictAt(int index)
    {
        _cacheBytes -= _cache[index].Response.Length;
        _cache.RemoveAt(index);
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

    private enum Source
    {
        Ocsp,
        Crl,
    }

    private sealed record Entry((Source, string) Key, byte[] Response, Verdict Status);
}
#endif
