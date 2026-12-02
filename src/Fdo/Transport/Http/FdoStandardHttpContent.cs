// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace Fdo.Transport.Http;

internal static class FdoStandardHttpContent
{
    public static async Task<Stream> OpenStreamAsync(HttpContent content, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Task<Stream> opening = content.ReadAsStreamAsync();
        if (opening.IsCompleted || !cancellationToken.CanBeCanceled)
        {
            return await opening.ConfigureAwait(false);
        }

        var canceled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var registration = cancellationToken.Register(
            static state => ((TaskCompletionSource<bool>)state!).TrySetResult(true), canceled).ConfigureAwait(false);
        if (await Task.WhenAny(opening, canceled.Task).ConfigureAwait(false) == opening)
        {
            return await opening.ConfigureAwait(false);
        }

        // Standard cannot cancel stream creation. Dispose a stream that arrives after the caller has left.
        _ = DisposeAbandonedStreamAsync(opening).ContinueWith(static cleanup =>
            {
                string? failure = cleanup.Exception?.GetBaseException().GetType().Name;
                Trace.TraceWarning($"An abandoned HTTP response stream could not be opened or disposed: {failure}.");
            },
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
        throw new OperationCanceledException(cancellationToken);
    }

    private static async Task DisposeAbandonedStreamAsync(Task<Stream> opening)
    {
        Stream stream = await opening.ConfigureAwait(false);
        await stream.DisposeAsync().ConfigureAwait(false);
    }
}
#endif
