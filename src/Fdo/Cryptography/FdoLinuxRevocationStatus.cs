// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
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
    private const int MaximumEntries = FdoLinuxRevocationCache.MaximumEntries;
    private const int MaximumCacheBytes = FdoLinuxRevocationCache.MaximumBytes;
    private readonly FdoLinuxRevocationDownloader _ocspDownloader = new(OcspResponseLimit);
    private readonly FdoLinuxRevocationDownloader _crlDownloader = new();
    private readonly object _sync = new();
    private readonly List<Entry> _cache = [];
    private readonly FdoLinuxRevocationCache? _disk;
    private int _cacheBytes;

    public FdoLinuxRevocationStatus(string? cacheDirectory = null)
    {
        if (cacheDirectory is not null)
        {
            _disk = new FdoLinuxRevocationCache(cacheDirectory);
        }
    }

    public Task<Verdict> CheckOcspAsync(
        IReadOnlyList<ReadOnlyMemory<byte>> path, ReadOnlyMemory<byte> root, int depth,
        X509RevocationMode mode, TimeSpan budget, CancellationToken cancellationToken) =>
        CheckAsync(path, root, depth, mode, budget, Source.Ocsp, cancellationToken);

    public Task<Verdict> CheckCrlAsync(
        IReadOnlyList<ReadOnlyMemory<byte>> path, ReadOnlyMemory<byte> root, int depth,
        X509RevocationMode mode, TimeSpan budget, CancellationToken cancellationToken) =>
        CheckAsync(path, root, depth, mode, budget, Source.Crl, cancellationToken);

    public async Task<Verdict> CheckPathAsync(
        IReadOnlyList<ReadOnlyMemory<byte>> path, ReadOnlyMemory<byte> root,
        X509RevocationMode mode, TimeSpan budget, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (mode is not (X509RevocationMode.NoCheck or X509RevocationMode.Offline or X509RevocationMode.Online))
        {
            throw new ArgumentOutOfRangeException(nameof(mode));
        }

        if (FdoLinuxCertificatePath.Verify(path, root, revocationLists: null) != 0)
        {
            return Verdict.Invalid;
        }

        if (mode == X509RevocationMode.NoCheck)
        {
            return Verdict.Good;
        }

        return await CheckValidatedPathAsync(path, root, mode, budget, cancellationToken).ConfigureAwait(false);
    }

    internal async Task<Verdict> CheckValidatedPathAsync(
        IReadOnlyList<ReadOnlyMemory<byte>> path, ReadOnlyMemory<byte> root,
        X509RevocationMode mode, TimeSpan budget, CancellationToken cancellationToken)
    {
        if (budget <= TimeSpan.Zero || budget.TotalMilliseconds > int.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(budget));
        }

        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(budget);
        int last = path.Count - (path[path.Count - 1].Span.SequenceEqual(root.Span) ? 2 : 1);
        Verdict pathVerdict = Verdict.Good;
        for (int depth = last; depth >= 0; depth--)
        {
            Verdict verdict;
            Exception? crlFailure = null;
            try
            {
                verdict = await CheckSourceAsync(path, root, depth, mode, budget, Source.Crl, deadline.Token)
                    .ConfigureAwait(false);
            }
            catch (Exception exception) when (IsDownloadFailure(exception) && !deadline.IsCancellationRequested)
            {
                crlFailure = exception;
                verdict = Verdict.Unknown;
            }

            if (verdict == Verdict.Unknown)
            {
                verdict = await CheckSourceAsync(path, root, depth, mode, budget, Source.Ocsp, deadline.Token)
                    .ConfigureAwait(false);
                if (crlFailure is not null && verdict is not (Verdict.Good or Verdict.Revoked))
                {
                    throw new CryptographicException("CRL retrieval failed and OCSP did not determine status.",
                        crlFailure);
                }
            }

            if (verdict == Verdict.Revoked)
            {
                return verdict;
            }

            if (verdict != Verdict.Good && pathVerdict == Verdict.Good)
            {
                pathVerdict = verdict;
            }
        }

        deadline.Token.ThrowIfCancellationRequested();
        return pathVerdict;
    }

    private async Task<Verdict> CheckAsync(
        IReadOnlyList<ReadOnlyMemory<byte>> path, ReadOnlyMemory<byte> root, int depth,
        X509RevocationMode mode, TimeSpan budget, Source source, CancellationToken cancellationToken)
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

        return await CheckSourceAsync(path, root, depth, mode, budget, source, cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task<Verdict> CheckSourceAsync(
        IReadOnlyList<ReadOnlyMemory<byte>> path, ReadOnlyMemory<byte> root, int depth,
        X509RevocationMode mode, TimeSpan budget, Source source, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Verdict missing = source == Source.Crl ? Verdict.Unknown : Verdict.Invalid;
        ReadOnlyMemory<byte> target = path[depth];
        ReadOnlyMemory<byte> issuer = depth + 1 == path.Count ? root : path[depth + 1];
        var key = (source, CacheKey(target, issuer, root));
        string diskKey = $"{(source == Source.Crl ? "crl" : "ocsp")}-{key.Item2}";
        int diskLimit = source == Source.Crl ? MaximumCacheBytes : OcspResponseLimit;
        Entry? cached = _disk is null ? ReadCache(key) : null;
        byte[]? cachedResponse = _disk is null ? cached?.Response : _disk.Read(diskKey, diskLimit);
        bool retainedRevocation = false;
        if (cachedResponse is not null)
        {
            var result = Verify(cachedResponse);
            cancellationToken.ThrowIfCancellationRequested();
            if (result.Cacheable)
            {
                return result.Verdict;
            }

            retainedRevocation = source == Source.Crl && result.Verdict == Verdict.Revoked;
            if (!retainedRevocation && cached is not null)
            {
                RemoveCache(key, cached);
            }
        }

        if (mode == X509RevocationMode.Offline)
        {
            return retainedRevocation ? Verdict.Revoked : missing;
        }

        using var certificate = new X509Certificate2(target.ToArray());
        Uri? location = source == Source.Crl
            ? FdoLinuxRevocationLocations.FindCrl(certificate)
            : FdoLinuxRevocationLocations.FindOcsp(certificate);
        if (location is null)
        {
            return retainedRevocation ? Verdict.Revoked : missing;
        }

        byte[] response;
        if (source == Source.Crl)
        {
            byte[] encoded;
            try
            {
                encoded = await _crlDownloader.DownloadCrlAsync(location, budget, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception exception) when (retainedRevocation && IsDownloadFailure(exception))
            {
                cancellationToken.ThrowIfCancellationRequested();
                return Verdict.Revoked;
            }

            if (!TryDecodeCrl(encoded, out response))
            {
                cancellationToken.ThrowIfCancellationRequested();
                return retainedRevocation ? Verdict.Revoked : missing;
            }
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
        if (!verified.Cacheable && !(source == Source.Crl && verified.Verdict == Verdict.Revoked))
        {
            return retainedRevocation ? Verdict.Revoked : verified.Verdict;
        }

        if (_disk is null)
        {
            return Remember(new Entry(key, response, verified.Verdict), verified.Cacheable, Verify,
                cancellationToken);
        }

        bool keptRevoked = _disk.KeepOrWrite(diskKey, response, diskLimit, existing =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            bool keep = (verified.Verdict == Verdict.Good || !verified.Cacheable) &&
                Verify(existing) is { Cacheable: true, Verdict: Verdict.Revoked };
            cancellationToken.ThrowIfCancellationRequested();
            return keep;
        });
        cancellationToken.ThrowIfCancellationRequested();
        return keptRevoked ? Verdict.Revoked : verified.Verdict;

        (Verdict Verdict, bool Cacheable) Verify(byte[] evidence) => source == Source.Crl
            ? FdoLinuxCertificatePath.VerifyCrlForValidatedPath(path, root, depth, evidence)
            : FdoLinuxCertificatePath.VerifyOcsp(path, root, depth, evidence);
    }

    private static bool IsDownloadFailure(Exception exception) =>
        exception is HttpRequestException or IOException or InvalidDataException;

    public void Dispose()
    {
        _ocspDownloader.Dispose();
        _crlDownloader.Dispose();
    }

    private static bool TryDecodeCrl(byte[] response, out byte[] der)
    {
        if (response.Length > 0 && response[0] == 0x30)
        {
            der = response;
            return true;
        }

        der = [];
        ReadOnlySpan<byte> begin = "-----BEGIN X509 CRL-----"u8;
        ReadOnlySpan<byte> end = "-----END X509 CRL-----"u8;
        int first = 0;
        int last = response.Length;
        while (first < last && IsPemSpace(response[first]))
        {
            first++;
        }

        while (last > first && IsPemSpace(response[last - 1]))
        {
            last--;
        }

        ReadOnlySpan<byte> pem = response.AsSpan(first, last - first);
        if (pem.Length <= begin.Length + end.Length + 2 || !pem.StartsWith(begin) || !pem.EndsWith(end))
        {
            return false;
        }

        ReadOnlySpan<byte> body = pem.Slice(begin.Length, pem.Length - begin.Length - end.Length);
        if ((!body.StartsWith("\n"u8) && !body.StartsWith("\r\n"u8)) || body[body.Length - 1] != (byte)'\n')
        {
            return false;
        }

        // The download owns this buffer. Compact into the space before unread bytes.
        int length = 0;
        foreach (byte value in body)
        {
            if (!IsPemSpace(value))
            {
                response[length++] = value;
            }
        }

        Span<byte> compact = response.AsSpan(0, length);
        if (length == 0 || Base64.DecodeFromUtf8InPlace(compact, out int decoded) != OperationStatus.Done)
        {
            return false;
        }

        der = compact.Slice(0, decoded).ToArray();
        return true;
    }

    private static bool IsPemSpace(byte value) => value is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n';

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

    private Verdict Remember(Entry candidate, bool fresh,
        Func<byte[], (Verdict Verdict, bool Cacheable)> verify, CancellationToken cancellationToken)
    {
        lock (_sync)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int index = _cache.FindIndex(entry => entry.Key == candidate.Key);
            if (index >= 0)
            {
                Entry prior = _cache[index];
                if (prior.Status == Verdict.Revoked && (candidate.Status == Verdict.Good || !fresh))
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

        return Convert.ToBase64String(hash.GetHashAndReset()).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private enum Source
    {
        Ocsp = 0,
        Crl = 1,
    }

    private sealed record Entry((Source, string) Key, byte[] Response, Verdict Status);
}
#endif
