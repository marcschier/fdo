# Copyright (c) marcschier. Licensed under the MIT License.

param(
    [Parameter(Mandatory)][ValidateSet('Ctr', 'Dh', 'Ecdh')][string]$Primitive,
    [Parameter(Mandatory)][string]$OutputPath
)

$ErrorActionPreference = 'Stop'
$crypto = Join-Path $PSScriptRoot '../src/Fdo/Cryptography'
$file = switch ($Primitive) {
    'Ctr' { 'FdoAesCtr.cs' }
    'Dh' { 'FdoDhKeyExchange.cs' }
    'Ecdh' { 'FdoEcdhKeyExchange.cs' }
}
$source = Get-Content -LiteralPath (Join-Path $crypto $file) -Raw
if ($Primitive -eq 'Ecdh') {
    $probe = $source.Replace("`r`n", "`n")
    $bindings = [ordered]@{
        'using System.Security.Cryptography;' =
            "using System.Security.Cryptography;`nusing Fdo.StandardCryptoProbe;"
        'private ECDiffieHellman? _key;' = 'private NativeKeyAgreementProbe.EcdhKey? _key;'
        'ECDiffieHellman key,' = 'NativeKeyAgreementProbe.EcdhKey key,'
        'ECDiffieHellman key = ECDiffieHellman.Create(curve);' =
            'NativeKeyAgreementProbe.EcdhKey key = NativeKeyAgreementProbe.OpenEcdh(coordinateLength);'
        'ECParameters publicKey = key.ExportParameters(false);' = 'ECPoint publicKey = key.ExportPoint();'
        'publicKey.Q.' = 'publicKey.'
        ("                using ECDiffieHellmanPublicKey publicKey = peer.PublicKey;`n" +
         '                rawSecret = _key!.DeriveRawSecretAgreement(publicKey);') =
            '                rawSecret = _key!.Derive([.. x, .. y], peer.ExportSubjectPublicKeyInfo());'
    }
    foreach ($binding in $bindings.GetEnumerator()) {
        if (!$probe.Contains($binding.Key)) {
            throw "Could not locate the ECDH probe seam: $($binding.Key)"
        }

        $probe = $probe.Replace($binding.Key, $binding.Value)
    }

    $suites = Get-Content -LiteralPath (Join-Path $crypto 'FdoKeyExchangeSuites.cs') -Raw
    foreach ($declaration in 'enum FdoKeyExchangeSuite', 'interface IFdoPairedKeyExchange : IDisposable') {
        $contract = [regex]::Match($suites, "(?ms)^internal $declaration\r?\n\{.*?^\}")
        if (!$contract.Success) {
            throw "Could not locate $declaration."
        }

        $probe += "`n" + $contract.Value + "`n"
    }

    Set-Content -LiteralPath $OutputPath -Value $probe -Encoding utf8 -NoNewline
    return
}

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
Set-Content -LiteralPath $OutputPath -Value $probe -Encoding utf8 -NoNewline
