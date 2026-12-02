# Copyright (c) marcschier. Licensed under the MIT License.

param([Parameter(Mandatory)][string]$OutputPath)

$ErrorActionPreference = 'Stop'
if (!$IsWindows -or ![IO.Path]::IsPathFullyQualified($OutputPath)) {
    throw 'The test-only SymCrypt projection requires Windows and an absolute output path.'
}

$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../src/Fdo/Cryptography/FdoKeyExchangeSuites.cs') -Raw
$pattern = '(?m)^    public static FdoDhKeyExchange CreateFdo11Dh\(FdoKeyExchangeSuite suite\) => suite switch\s+\{[^}]+\};'
if ([regex]::Matches($source, $pattern).Count -ne 1) {
    throw 'Expected exactly one FDO 1.1 DH factory to project.'
}

$replacement = @'
    public static IFdoPairedKeyExchange CreateFdo11Dh(FdoKeyExchangeSuite suite) =>
        Fdo.StandardCryptoProbe.WindowsSymCryptFdo11Probe.Create(suite);
'@
[IO.File]::WriteAllText($OutputPath, ($source -replace $pattern, $replacement))
