// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System;

namespace System.Runtime.Versioning;

[AttributeUsage(
    AttributeTargets.Assembly | AttributeTargets.Class | AttributeTargets.Constructor | AttributeTargets.Enum |
    AttributeTargets.Event | AttributeTargets.Field | AttributeTargets.Interface | AttributeTargets.Method |
    AttributeTargets.Module | AttributeTargets.Property | AttributeTargets.Struct,
    AllowMultiple = true, Inherited = false)]
internal sealed class UnsupportedOSPlatformAttribute(string platformName) : Attribute
{
    public string PlatformName { get; } = platformName;
}
#endif
