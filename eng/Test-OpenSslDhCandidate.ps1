# Copyright (c) marcschier. Licensed under the MIT License.

param(
    [Parameter(Mandatory)][string]$OpenSsl,
    [Parameter(Mandatory)][string]$WorkDirectory
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (Test-Path -LiteralPath $WorkDirectory) {
    throw 'The OpenSSL DH probe requires a fresh scratch directory.'
}

function Invoke-OpenSsl([string[]]$Arguments) {
    & $OpenSsl @Arguments
    if ($LASTEXITCODE) {
        throw "OpenSSL $($Arguments[0]) failed with exit code $LASTEXITCODE."
    }
}

$version = Invoke-OpenSsl @('version')
if ($version -notmatch '^OpenSSL 3\.') {
    throw "Expected an OpenSSL 3 CLI, got: $version"
}
Write-Host "$([Runtime.InteropServices.RuntimeInformation]::RuntimeIdentifier): $version"
$work = (New-Item -Path $WorkDirectory -ItemType Directory).FullName
$private = Join-Path $work 'private.pem'
$peer = Join-Path $work 'peer.pem'
$public = Join-Path $work 'public.pem'
$otherPublic = Join-Path $work 'other-public.pem'
$secret = Join-Path $work 'secret.bin'
$peerSecret = Join-Path $work 'peer-secret.bin'
$wrongSecret = Join-Path $work 'wrong-secret.bin'

try {
    $cases = @(
        @{ Group = 'modp_2048'; Width = 256; ExponentLimit = 256 }
        @{ Group = 'modp_3072'; Width = 384; ExponentLimit = 768 }
    )
    foreach ($case in $cases) {
        $group = "group:$($case.Group)"
        $limit = "priv_len:$($case.ExponentLimit)"
        Invoke-OpenSsl @('genpkey', '-algorithm', 'DH', '-pkeyopt', $group, '-pkeyopt', $limit, '-out', $private)
        Invoke-OpenSsl @('genpkey', '-algorithm', 'DH', '-pkeyopt', $group, '-pkeyopt', $limit, '-out', $peer)
        Invoke-OpenSsl @('pkey', '-in', $private, '-pubout', '-out', $public)
        Invoke-OpenSsl @('pkey', '-in', $peer, '-pubout', '-out', $otherPublic)
        Invoke-OpenSsl @('pkey', '-pubin', '-in', $otherPublic, '-pubcheck', '-noout')
        Invoke-OpenSsl @('pkeyutl', '-derive', '-inkey', $private, '-peerkey', $otherPublic,
            '-pkeyopt', 'dh_pad:1', '-out', $secret)
        Invoke-OpenSsl @('pkeyutl', '-derive', '-inkey', $peer, '-peerkey', $public,
            '-pkeyopt', 'dh_pad:1', '-out', $peerSecret)
        $left = [IO.File]::ReadAllBytes($secret)
        $right = [IO.File]::ReadAllBytes($peerSecret)
        try {
            if ($left.Length -ne $case.Width -or $right.Length -ne $case.Width -or
                ![Linq.Enumerable]::SequenceEqual[byte]($left, $right) -or
                [Array]::TrueForAll($left, [Predicate[byte]]{ param($value) $value -eq 0 })) {
                throw "$($case.Group) did not produce equal, nonzero, padded secrets."
            }
        } finally {
            [Array]::Clear($left)
            [Array]::Clear($right)
        }
        Write-Host "$($case.Group): both peers derived $($case.Width) matching bytes."
    }

    Invoke-OpenSsl @('genpkey', '-algorithm', 'DH', '-pkeyopt', 'group:modp_2048', '-out', $private)
    $mismatch = & $OpenSsl pkeyutl -derive -inkey $private -peerkey $otherPublic `
        -pkeyopt 'dh_pad:1' -out $wrongSecret 2>&1
    if (!$LASTEXITCODE -or ($mismatch -join "`n") -notmatch 'mismatching domain parameters|different parameters' -or
        ((Test-Path -LiteralPath $wrongSecret) -and (Get-Item -LiteralPath $wrongSecret).Length -ne 0)) {
        throw 'OpenSSL did not reject the mismatched MODP group without producing a secret.'
    }
    Write-Host 'OpenSSL rejected a peer in a different MODP group.'
} finally {
    foreach ($file in $private, $peer, $public, $otherPublic, $secret, $peerSecret, $wrongSecret) {
        if (Test-Path -LiteralPath $file) {
            Remove-Item -LiteralPath $file
        }
    }
    Remove-Item -LiteralPath $work
}
