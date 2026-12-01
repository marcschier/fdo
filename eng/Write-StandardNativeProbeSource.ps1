# Copyright (c) marcschier. Licensed under the MIT License.

param(
    [Parameter(Mandatory)][ValidateSet('Ctr', 'Dh')][string]$Primitive,
    [Parameter(Mandatory)][string]$OutputPath
)

$ErrorActionPreference = 'Stop'
$crypto = Join-Path $PSScriptRoot '../src/Fdo/Cryptography'
$file = if ($Primitive -eq 'Ctr') { 'FdoAesCtr.cs' } else { 'FdoDhKeyExchange.cs' }
$source = Get-Content -LiteralPath (Join-Path $crypto $file) -Raw
$nativeImport = '(?m)^    \[LibraryImport\("([^"]+)", EntryPoint = "([^"]+)"(, StringMarshalling = StringMarshalling\.Utf16)?\)\]\r?\n(    private static (?:unsafe )?)partial '
$declarations = [regex]::Matches($source, $nativeImport)
if ($declarations.Count -eq 0 -or $declarations.Count -ne [regex]::Matches($source, '\[LibraryImport\(').Count) {
    throw "$file contains unrecognized native declarations."
}

$probe = $source -replace $nativeImport, {
    $library = $_.Groups[1].Value
    $symbol = $_.Groups[2].Value
    $options = switch -CaseSensitive ($library) {
        'bcrypt.dll' { ', CallingConvention = CallingConvention.Winapi'; break }
        'libcrypto.so.3' { ', CallingConvention = CallingConvention.Cdecl'; break }
        '/usr/lib/libSystem.B.dylib' { ', CallingConvention = CallingConvention.Cdecl'; break }
        default { throw "Unrecognized native provider: $library" }
    }
    if ($_.Groups[3].Success) {
        $options += ', CharSet = CharSet.Unicode'
    }
    $directory = if ($library -ceq 'bcrypt.dll') { 'System32' } else { 'SafeDirectories' }
    @"
    [DllImport("$library", EntryPoint = "$symbol", ExactSpelling = true$options)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.$directory)]
$($_.Groups[4].Value)extern$([char]32)
"@
}
if ($Primitive -eq 'Dh') {
    # Include the actual interface, not the unrelated suite factory.
    $suites = Get-Content -LiteralPath (Join-Path $crypto 'FdoKeyExchangeSuites.cs') -Raw
    $contract = [regex]::Match($suites, '(?ms)^internal interface IFdoPairedKeyExchange : IDisposable\r?\n\{.*?^\}')
    if (!$contract.Success) {
        throw 'The finite-field DH interface could not be located.'
    }

    $probe += "`n" + $contract.Value + "`n"
}
Set-Content -LiteralPath $OutputPath -Value $probe -Encoding utf8 -NoNewline
