# Copyright (c) marcschier. Licensed under the MIT License.

param([Parameter(Mandatory)][string]$FixtureDirectory)

$ErrorActionPreference = 'Stop'
$raw = [IO.File]::ReadAllBytes((Join-Path $FixtureDirectory 'pubkey'))
$certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
    (Join-Path $FixtureDirectory 'pubkey.crt'))
try {
    $key = $certificate.PublicKey
    if ($key.Oid.Value -cne '1.2.840.113741.1.9.4.2' -or $key.EncodedParameters.RawData.Length -ne 0) {
        throw 'Unexpected EPID group public-key algorithm or parameters.'
    }

    $der = [System.Formats.Asn1.AsnReader]::new(
        [ReadOnlyMemory[byte]]::new($key.EncodedKeyValue.RawData), [System.Formats.Asn1.AsnEncodingRules]::DER)
    $group = $der.ReadSequence()
    $id = $group.ReadInteger()
    if ($id -lt 0 -or $id -gt [uint32]::MaxValue -or $raw.Length -ne 324 -or
        ([uint32]$id).ToString('X8') -cne [Convert]::ToHexString($raw, 0, 4)) {
        throw 'The X.509 group identifier differs from the SDK group key.'
    }

    $offset = 4
    foreach ($width in 64, 64, 192) {
        $point = $group.ReadOctetString()
        if ($point.Length -ne $width + 1 -or $point[0] -ne 4 -or
            [Convert]::ToHexString($point, 1, $width) -cne [Convert]::ToHexString($raw, $offset, $width)) {
            throw 'An X.509 group element differs from the SDK group key.'
        }

        $offset += $width
    }

    $group.ThrowIfNotEmpty()
    $der.ThrowIfNotEmpty()
    Write-Output 'Historical X.509, binary certificate and SDK group key agree on the group ID and all three elements.'
    Write-Output 'This checks representation only. No issuer or certificate signature was authenticated.'
} finally {
    $certificate.Dispose()
}
