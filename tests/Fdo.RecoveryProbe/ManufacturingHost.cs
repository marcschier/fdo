// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Fdo.Initialization;

namespace Fdo.RecoveryProbe;

[UnsupportedOSPlatform("browser")]
internal sealed class ManufacturingHost(
    FdoManufacturerInitializeProposal proposal, RecoveryJournal.SecretHandle secret)
    : IFdoDeviceInitializeHandler, IFdoManufacturerInitializeHandler
{
    private FdoDeviceInitializeCredential? _staged;
    private FdoManufacturerInitializeVoucher? _voucher;

    public ReadOnlyMemory<byte> Voucher =>
        (_voucher ?? throw new InvalidOperationException("The DI voucher was not retained.")).EncodedVoucher;

    public async Task<FdoDeviceInitializeCredential> RunAsync(ECDsa deviceKey, CancellationToken cancellationToken)
    {
        using var manufacturer = new FdoManufacturerInitializeSession(new FdoManufacturerInitializeOptions
        {
            ProtocolVersion = 101,
            Handler = this,
            UseVoucherHeaderHmac = true,
        });
        var device = new FdoDeviceInitializeSession(new FdoDeviceInitializeOptions
        {
            ProtocolVersion = 101,
            AttestationKey = deviceKey,
            Handler = this,
            UseVoucherHeaderHmac = true,
        });
        return await device.RunAsync(new Transport(manufacturer), cancellationToken).ConfigureAwait(false);
    }

    public ValueTask<IFdoDeviceInitializeHmacSecret> AuthorizeAndReserveAsync(
        Guid runId, IFdoDeviceInitializeTransport transport, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult<IFdoDeviceInitializeHmacSecret>(secret);
    }

    public ValueTask<FdoManufacturerInitializeProposal> AuthorizeAndPrepareAsync(
        FdoManufacturerInitializeRequest request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(proposal);
    }

    public ValueTask PersistVoucherAsync(FdoManufacturerInitializeVoucher voucher, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _voucher = voucher;
        return ValueTask.CompletedTask;
    }

    public ValueTask StageAsync(FdoDeviceInitializeCredential credential, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _staged = credential;
        return ValueTask.CompletedTask;
    }

    public ValueTask InstallAsync(FdoDeviceInitializeCredential credential, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!ReferenceEquals(_staged, credential) || _voucher is null ||
            !_voucher.EncodedVoucherHeaderTag.Span.SequenceEqual(credential.EncodedVoucherHeaderTag.Span))
        {
            throw new InvalidOperationException("DI did not stage and retain matching credential and voucher.");
        }

        return ValueTask.CompletedTask;
    }

    private sealed class Transport(FdoManufacturerInitializeSession manufacturer) : IFdoDeviceInitializeTransport
    {
        public async ValueTask<FdoDeviceInitializeResponse> SendAsync(
            ushort protocolVersion, FdoDeviceInitializeMessageType messageType,
            ReadOnlyMemory<byte> encodedBody, CancellationToken cancellationToken)
        {
            FdoDeviceInitializeResponse response = await manufacturer.ProcessAsync(
                protocolVersion, messageType, encodedBody, cancellationToken).ConfigureAwait(false);
            manufacturer.ConfirmResponseSent();
            return response;
        }
    }
}
