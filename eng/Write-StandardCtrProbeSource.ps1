# Copyright (c) marcschier. Licensed under the MIT License.

param(
    [Parameter(Mandatory)][string]$OutputPath
)

$ErrorActionPreference = 'Stop'
$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../src/Fdo/Cryptography/FdoAesCtr.cs') -Raw
$nativeImport = '(?m)^    \[LibraryImport\("([^"]+)", EntryPoint = "([^"]+)"(, StringMarshalling = StringMarshalling\.Utf16)?\)\]\r?\n(    private static (?:unsafe )?)partial '
$declarations = [regex]::Matches($source, $nativeImport)
if ($declarations.Count -eq 0 -or $declarations.Count -ne [regex]::Matches($source, '\[LibraryImport\(').Count) {
    throw 'The AES-CTR source contains unrecognized native declarations.'
}

$probe = $source -replace $nativeImport, {
    $library = $_.Groups[1].Value
    $symbol = $_.Groups[2].Value
    $options = switch -CaseSensitive ($library) {
        'bcrypt.dll' { ', CallingConvention = CallingConvention.Winapi'; break }
        'libcrypto.so.3' { ', CallingConvention = CallingConvention.Cdecl'; break }
        '/usr/lib/libSystem.B.dylib' { ', CallingConvention = CallingConvention.Cdecl'; break }
        default { throw "Unrecognized AES-CTR provider: $library" }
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
Set-Content -LiteralPath $OutputPath -Value $probe -Encoding utf8 -NoNewline
