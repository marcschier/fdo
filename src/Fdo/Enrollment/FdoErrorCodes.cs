// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Cbor;
using System.Security.Cryptography;
using Fdo.Cryptography;

namespace Fdo.Enrollment;

/// <summary>Defines wire Error codes and classifies local TO2 failures.</summary>
internal static class FdoErrorCodes
{
    public const ushort InvalidToken = 1;
    public const ushort InvalidOwnershipVoucher = 2;
    public const ushort InvalidOwnerSignBody = 3;
    public const ushort InvalidIpAddress = 4;
    public const ushort InvalidGuid = 5;
    public const ushort ResourceNotFound = 6;
    public const ushort MessageBodyError = 100;
    public const ushort InvalidMessageError = 101;
    public const ushort CredentialReuseError = 102;
    public const ushort DelegateNotPermitted = 104;
    public const ushort InternalServerError = 500;

    public static ushort Classify(Exception exception) => exception switch
    {
        FdoCredentialReuseDeniedException => CredentialReuseError,
        FdoDelegateNotPermittedException => DelegateNotPermitted,
        CborContentException => MessageBodyError,
        CryptographicException or NotSupportedException => InvalidMessageError,
        _ => InternalServerError,
    };

    public static ulong NewCorrelationId()
    {
        Span<byte> value = stackalloc byte[sizeof(ulong)];
        RandomNumberGenerator.Fill(value);
        return BinaryPrimitives.ReadUInt64LittleEndian(value);
    }
}

/// <summary>Identifies a well-formed wire field with a specific TO0 Error code.</summary>
/// <param name="errorCode">The FDO 1.1 wire Error code for this field.</param>
/// <param name="message">The local diagnostic message.</param>
[SuppressMessage("Roslynator", "RCS1194", Justification = "This exception always identifies the wire field's code.")]
internal sealed class Fdo11To0FieldException(ushort errorCode, string message) : CborContentException(message)
{
    public ushort ErrorCode { get; } = errorCode;
}

/// <summary>The Device refused the Owner's credential-reuse disposition.</summary>
[SuppressMessage("Roslynator", "RCS1194", Justification = "This exception always reports the same rejection reason.")]
internal sealed class FdoCredentialReuseDeniedException : InvalidOperationException
{
    public FdoCredentialReuseDeniedException()
        : base("Credential reuse was not explicitly enabled.")
    {
    }
}
