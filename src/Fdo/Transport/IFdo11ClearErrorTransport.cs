// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Threading;
using System.Threading.Tasks;

namespace Fdo.Transport;

internal interface IFdo11ClearErrorTransport
{
    ValueTask SendClearErrorAsync(ReadOnlyMemory<byte> body, CancellationToken cancellationToken);
}
