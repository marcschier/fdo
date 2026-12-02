# Copyright (c) marcschier. Licensed under the MIT License.

param(
    [Parameter(Mandatory)][ValidateSet('Dh', 'Ecdh', 'Tls', 'TlsChain')][string]$Primitive,
    [Parameter(Mandatory)][string]$OutputPath,
    [string]$WindowsOpenSslLibrary,
    [string]$WindowsOpenSslTlsLibrary
)

$ErrorActionPreference = 'Stop'
if ($Primitive -in 'Tls', 'TlsChain') {
    if (!$IsWindows -or ![IO.Path]::IsPathFullyQualified($WindowsOpenSslLibrary) -or
        ($Primitive -eq 'Tls' -and ![IO.Path]::IsPathFullyQualified($WindowsOpenSslTlsLibrary))) {
        throw 'The Windows TLS projection requires explicit provider DLL paths.'
    }

    $cryptoModule = Get-Item -LiteralPath $WindowsOpenSslLibrary
    if ($cryptoModule -isnot [IO.FileInfo] -or $cryptoModule.Extension -ine '.dll') {
        throw 'The Windows TLS projection requires an existing libcrypto DLL.'
    }

    $folder = Join-Path $PSScriptRoot '../tests/Fdo.StandardCryptoProbe.Primitives'
    $file = if ($Primitive -eq 'Tls') { 'LinuxPrivateTlsProbe.cs' } else { 'LinuxPrivateChainProbe.cs' }
    $source = Get-Content -LiteralPath (Join-Path $folder $file) -Raw
    $bindings = [ordered]@{
        'DllImportSearchPath.SafeDirectories' =
            'DllImportSearchPath.UseDllDirectoryForDependencies | DllImportSearchPath.System32'
    }
    $bindings['"libcrypto.so.3"'] = '@"' + $cryptoModule.FullName + '"'
    if ($Primitive -eq 'Tls') {
        $tlsModule = Get-Item -LiteralPath $WindowsOpenSslTlsLibrary
        if ($tlsModule -isnot [IO.FileInfo] -or $tlsModule.Extension -ine '.dll' -or
            $tlsModule.DirectoryName -ne $cryptoModule.DirectoryName) {
            throw 'The Windows TLS projection requires libssl beside libcrypto.'
        }

        $bindings['"libssl.so.3"'] = '@"' + $tlsModule.FullName + '"'
        $bindings['RuntimeInformation.IsOSPlatform(OSPlatform.Linux)'] =
            'RuntimeInformation.IsOSPlatform(OSPlatform.Windows)'
        $bindings['requires Linux OpenSSL 3.'] = 'requires the configured Windows OpenSSL 3.'
        $bindings['nint SSL_CTX_ctrl(nint context, int command, nint value'] =
            'int SSL_CTX_ctrl(nint context, int command, int value'
        $bindings['nint SSL_ctrl(nint tls, int command, nint value'] =
            'int SSL_ctrl(nint tls, int command, int value'
        $bindings['nint SSL_get_verify_result('] = 'int SSL_get_verify_result('
        $bindings['nint BIO_ctrl(nint bio, int command, nint value'] =
            'int BIO_ctrl(nint bio, int command, int value'
    } else {
        $bindings['ref byte* data, nint length'] = 'ref byte* data, int length'
    }

    foreach ($binding in $bindings.GetEnumerator()) {
        if (!$source.Contains($binding.Key)) {
            throw "Could not locate the Windows TLS projection seam: $($binding.Key)"
        }

        $source = $source.Replace($binding.Key, $binding.Value)
    }

    Set-Content -LiteralPath $OutputPath -Value $source -Encoding utf8 -NoNewline
    return
}

$crypto = Join-Path $PSScriptRoot '../src/Fdo/Cryptography'
$file = switch ($Primitive) {
    'Dh' { 'FdoDhKeyExchange.cs' }
    'Ecdh' { 'FdoEcdhKeyExchange.cs' }
}
$source = Get-Content -LiteralPath (Join-Path $crypto $file) -Raw
if ($WindowsOpenSslLibrary) {
    if (!$IsWindows -or $Primitive -ne 'Dh' -or ![IO.Path]::IsPathFullyQualified($WindowsOpenSslLibrary)) {
        throw 'An explicit OpenSSL library path is supported only for the Windows DH probe.'
    }

    $module = Get-Item -LiteralPath $WindowsOpenSslLibrary
    if ($module -isnot [IO.FileInfo] -or $module.Extension -ine '.dll') {
        throw 'The Windows DH probe requires an existing DLL.'
    }

    $platformCheck = 'if (!FdoPlatform.IsLinux())'
    if (!$source.Contains($platformCheck)) {
        throw 'Could not locate the DH platform guard.'
    }

    $source = $source.Replace($platformCheck, 'if (!FdoPlatform.IsWindows())')
    $source = $source.Replace('requires OpenSSL 3 on Linux.', 'requires the configured Windows OpenSSL 3.')
    $WindowsOpenSslLibrary = $module.FullName
}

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

if ($Primitive -eq 'Dh') {
    if (!$WindowsOpenSslLibrary -or !$source.Contains('#if !NETSTANDARD2_1')) {
        throw 'Only the Windows DH experiment uses a generated source; Linux uses the checked-in declarations.'
    }

    $source = $source.Replace('#if !NETSTANDARD2_1', '#if NETSTANDARD2_1')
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
    $libraryLiteral = '"' + $library + '"'
    $search = if ($library -ceq 'bcrypt.dll') { 'DllImportSearchPath.System32' } else {
        'DllImportSearchPath.SafeDirectories'
    }
    if ($WindowsOpenSslLibrary -and $library -ceq 'libcrypto.so.3') {
        $libraryLiteral = '@"' + $WindowsOpenSslLibrary.Replace('"', '""') + '"'
        $search = 'DllImportSearchPath.UseDllDirectoryForDependencies | DllImportSearchPath.System32'
    }
    @"
    [DllImport($libraryLiteral, EntryPoint = "$symbol", ExactSpelling = true$options)]
    [DefaultDllImportSearchPaths($search)]
$($_.Groups[4].Value)extern$([char]32)
"@
}
Set-Content -LiteralPath $OutputPath -Value $probe -Encoding utf8 -NoNewline
