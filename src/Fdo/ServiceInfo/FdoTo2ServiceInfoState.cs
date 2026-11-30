// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Security.Cryptography;
using Fdo.Cryptography;
using Fdo.Serialization;
using Fdo.Transport;

namespace Fdo.ServiceInfo;

/// <summary>
/// Checks ServiceInfo turns and the Device completion body for one
/// TO2 run. The role must authenticate and decrypt received messages
/// before passing them here, and must close the channel after any failure.
/// </summary>
internal sealed class FdoTo2ServiceInfoState
{
    /// <summary>
    /// The most ServiceInfo request/response rounds one TO2 session accepts,
    /// including empty polls and keepalives after the Owner finishes.
    /// </summary>
    public const int MaxRounds = 256;
    private const int NonceLength = 16;
    private readonly object _sync = new();
    private readonly FdoTo2ServiceInfoCodec _deviceCodec;
    private readonly FdoTo2ServiceInfoCodec _ownerCodec;
    private readonly byte[] _doneNonce;
    private readonly bool _fdo11;
    private Turn _turn;
    private int _rounds;
    private bool _deviceHasMore;
    private bool _ownerHasMore;
    private bool _ownerIsDone;

    public FdoTo2ServiceInfoState(
        ReadOnlyMemory<byte> doneNonce,
        int maxDevicePlaintextBytes = ushort.MaxValue,
        int maxOwnerPlaintextBytes = ushort.MaxValue,
        FdoProtocolVersion? protocolVersion = null)
    {
        if (doneNonce.Length != NonceLength)
        {
            throw new ArgumentException("The completion challenge must contain exactly 16 bytes.", nameof(doneNonce));
        }

        if (protocolVersion is not null &&
            protocolVersion != FdoProtocolVersion.V11 && protocolVersion != FdoProtocolVersion.V20)
        {
            throw new ArgumentOutOfRangeException(nameof(protocolVersion));
        }

        _fdo11 = protocolVersion == FdoProtocolVersion.V11;
        _doneNonce = doneNonce.ToArray();
        _deviceCodec = new FdoTo2ServiceInfoCodec(maxEncodedBytes: maxDevicePlaintextBytes);
        _ownerCodec = new FdoTo2ServiceInfoCodec(maxEncodedBytes: maxOwnerPlaintextBytes);
    }

    /// <summary>
    /// Records the Device half of the next round. The round limit is checked
    /// before decoding, so the caller neither sends nor processes a message
    /// beyond it.
    /// </summary>
    /// <param name="plaintext">The buffer containing or receiving the unprotected payload.</param>
    /// <exception cref="CborContentException">
    /// The Device must send an empty ServiceInfo message in this turn. The ServiceInfo exchange exceeds the round
    /// limit.
    /// </exception>
    public FdoTo2ServiceInfoCodec.DeviceServiceInfo RecordDevice(ReadOnlyMemory<byte> plaintext)
    {
        lock (_sync)
        {
            bool completed = false;
            try
            {
                RequireTurn(Turn.Device);
                if (_rounds >= MaxRounds)
                {
                    throw new CborContentException("The ServiceInfo exchange exceeds the round limit.");
                }

                FdoTo2ServiceInfoCodec.DeviceServiceInfo message = _fdo11
                    ? _deviceCodec.DecodeFdo11Device(plaintext)
                    : _deviceCodec.DecodeDevice(plaintext);
                if ((_ownerHasMore || _ownerIsDone) &&
                    (message.IsMoreServiceInfo || message.ServiceInfo.Count != 0))
                {
                    throw new CborContentException("The Device must send an empty ServiceInfo message in this turn.");
                }

                _rounds++;
                _deviceHasMore = message.IsMoreServiceInfo;
                _turn = Turn.Owner;
                completed = true;
                return message;
            }
            finally
            {
                if (!completed)
                {
                    _turn = Turn.Failed;
                }
            }
        }
    }

    public FdoTo2ServiceInfoCodec.OwnerServiceInfo RecordOwner(ReadOnlyMemory<byte> plaintext)
    {
        lock (_sync)
        {
            bool completed = false;
            try
            {
                RequireTurn(Turn.Owner);
                FdoTo2ServiceInfoCodec.OwnerServiceInfo message = _ownerCodec.DecodeOwner(plaintext);
                if (_deviceHasMore &&
                    (message.IsMoreServiceInfo || message.IsDone || message.ServiceInfo.Count != 0))
                {
                    throw new CborContentException("The Owner must send an empty ServiceInfo message in this turn.");
                }

                if (_ownerIsDone &&
                    (message.IsMoreServiceInfo || !message.IsDone || message.ServiceInfo.Count != 0))
                {
                    throw new CborContentException("The Owner must continue sending empty completed ServiceInfo messages.");
                }

                if (message.IsMoreServiceInfo && message.IsDone)
                {
                    throw new CborContentException("The Owner cannot finish while it has more ServiceInfo to send.");
                }

                _ownerHasMore = message.IsMoreServiceInfo;
                _ownerIsDone |= message.IsDone;
                _turn = Turn.Device;
                completed = true;
                return message;
            }
            finally
            {
                if (!completed)
                {
                    _turn = Turn.Failed;
                }
            }
        }
    }

    /// <summary>
    /// Checks the Device completion body after an Owner-done message. In 2.0,
    /// a null replacement algorithm requires a null HMAC; otherwise the selected
    /// algorithm is required. In 1.1 the HMAC arrives during Ready, not Done.
    /// This does not commit enrollment or establish acknowledgment delivery.
    /// </summary>
    /// <param name="plaintext">The buffer containing or receiving the unprotected payload.</param>
    /// <param name="replacementAlgorithm">The algorithm negotiated for the replacement credential HMAC.</param>
    /// <exception cref="InvalidOperationException">The Owner has not finished ServiceInfo.</exception>
    /// <exception cref="CborContentException">
    /// Credential replacement requires the selected HMAC algorithm. Credential reuse requires a null replacement HMAC.
    /// </exception>
    /// <exception cref="CryptographicException">The Done20 nonce does not match the Owner challenge.</exception>
    public FdoHashValue? RecordDone(
        ReadOnlyMemory<byte> plaintext, FdoHashAlgorithm? replacementAlgorithm = null)
    {
        lock (_sync)
        {
            bool completed = false;
            try
            {
                RequireTurn(Turn.Device);
                if (!_ownerIsDone)
                {
                    throw new InvalidOperationException("The Owner has not finished ServiceInfo.");
                }

                if (_fdo11 && replacementAlgorithm is not null)
                {
                    throw new InvalidOperationException("FDO 1.1 carries the replacement HMAC in Device ServiceInfo Ready.");
                }

                ReadOnlyMemory<byte> nonce;
                FdoHashValue? hmac = null;
                if (_fdo11)
                {
                    nonce = FdoTo2CompletionCodec.DecodeFdo11Completion(plaintext);
                }
                else
                {
                    FdoTo2CompletionCodec.Done20 done = FdoTo2CompletionCodec.DecodeDone(plaintext);
                    nonce = done.Nonce;
                    hmac = done.ReplacementHmac;
                    if (replacementAlgorithm is null && hmac is not null)
                    {
                        throw new CborContentException("Credential reuse requires a null replacement HMAC.");
                    }

                    if (replacementAlgorithm is not null && hmac?.Algorithm != replacementAlgorithm)
                    {
                        throw new CborContentException("Credential replacement requires the selected HMAC algorithm.");
                    }
                }

                if (!CryptographicOperations.FixedTimeEquals(_doneNonce, nonce.Span))
                {
                    throw new CryptographicException("The completion nonce does not match the Owner challenge.");
                }

                _turn = Turn.Done;
                completed = true;
                return hmac;
            }
            finally
            {
                if (!completed)
                {
                    _turn = Turn.Failed;
                }
            }
        }
    }

    private void RequireTurn(Turn expected)
    {
        if (_turn == Turn.Failed)
        {
            throw new InvalidOperationException("The ServiceInfo state has failed.");
        }

        if (_turn != expected)
        {
            throw new InvalidOperationException("The ServiceInfo message is out of order.");
        }
    }

    private enum Turn
    {
        Device = 0,
        Owner = 1,
        Done = 2,
        Failed = 3,
    }
}
