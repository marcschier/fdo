// Copyright (c) marcschier. Licensed under the MIT License.

using System;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
#if !NETSTANDARD2_1
using System.Numerics;
#endif

namespace Fdo;

internal static class FdoGuard
{
    [SuppressMessage("Roslynator", "RCS1256", Justification = "Preserve the caller's argument name on .NET Standard.")]
    public static void ThrowIfNull(
        [NotNull] object? value, [CallerArgumentExpression(nameof(value))] string? name = null)
    {
#if NETSTANDARD2_1
        if (value is null)
        {
            throw new ArgumentNullException(name);
        }
#else
        ArgumentNullException.ThrowIfNull(value, name);
#endif
    }

    public static void ThrowIfDisposed(bool disposed, object instance)
    {
#if NETSTANDARD2_1
        if (disposed)
        {
            throw new ObjectDisposedException(instance.GetType().FullName);
        }
#else
        ObjectDisposedException.ThrowIf(disposed, instance);
#endif
    }

    public static void ThrowIfNegative(int value, [CallerArgumentExpression(nameof(value))] string? name = null)
    {
#if NETSTANDARD2_1
        if (value < 0)
        {
            throw new ArgumentOutOfRangeException(name, value, "The value must be nonnegative.");
        }
#else
        ArgumentOutOfRangeException.ThrowIfNegative(value, name);
#endif
    }

    public static void ThrowIfNegativeOrZero(int value, [CallerArgumentExpression(nameof(value))] string? name = null)
    {
#if NETSTANDARD2_1
        if (value <= 0)
        {
            throw new ArgumentOutOfRangeException(name, value, "The value must be positive.");
        }
#else
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(value, name);
#endif
    }

    public static void ThrowIfZero<T>(T value, [CallerArgumentExpression(nameof(value))] string? name = null)
#if NETSTANDARD2_1
        where T : struct, IEquatable<T>
#else
        where T : INumberBase<T>
#endif
    {
#if NETSTANDARD2_1
        if (value.Equals(default))
        {
            throw new ArgumentOutOfRangeException(name, value, "The value must not be zero.");
        }
#else
        ArgumentOutOfRangeException.ThrowIfZero(value, name);
#endif
    }

    public static void ThrowIfLessThan<T>(T value, T minimum,
        [CallerArgumentExpression(nameof(value))] string? name = null) where T : IComparable<T>
    {
#if NETSTANDARD2_1
        if (value.CompareTo(minimum) < 0)
        {
            throw new ArgumentOutOfRangeException(name, value, "The value is below the inclusive minimum.");
        }
#else
        ArgumentOutOfRangeException.ThrowIfLessThan(value, minimum, name);
#endif
    }

    public static void ThrowIfLessThanOrEqual<T>(T value, T minimum,
        [CallerArgumentExpression(nameof(value))] string? name = null) where T : IComparable<T>
    {
#if NETSTANDARD2_1
        if (value.CompareTo(minimum) <= 0)
        {
            throw new ArgumentOutOfRangeException(name, value, "The value must be above the exclusive minimum.");
        }
#else
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(value, minimum, name);
#endif
    }

    public static void ThrowIfGreaterThan<T>(T value, T maximum,
        [CallerArgumentExpression(nameof(value))] string? name = null) where T : IComparable<T>
    {
#if NETSTANDARD2_1
        if (value.CompareTo(maximum) > 0)
        {
            throw new ArgumentOutOfRangeException(name, value, "The value is above the inclusive maximum.");
        }
#else
        ArgumentOutOfRangeException.ThrowIfGreaterThan(value, maximum, name);
#endif
    }
}
