# Copyright (c) marcschier. Licensed under the MIT License.

param(
    [Parameter(Mandatory)][ValidateSet('Dh', 'Tls', 'TlsChain')][string]$Primitive,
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

    $file = if ($Primitive -eq 'Tls') {
        '../tests/Fdo.StandardCryptoProbe.Primitives/LinuxPrivateTlsProbe.cs'
    } else {
        '../src/Fdo/Cryptography/FdoLinuxCertificatePath.cs'
    }

    $source = Get-Content -LiteralPath (Join-Path $PSScriptRoot $file) -Raw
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
        $bindings['X509_VERIFY_PARAM_set_flags(nint parameters, nuint flags)'] =
            'X509_VERIFY_PARAM_set_flags(nint parameters, uint flags)'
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

if (!$IsWindows -or ![IO.Path]::IsPathFullyQualified($WindowsOpenSslLibrary)) {
    throw 'The Windows DH probe requires an explicit OpenSSL DLL path.'
}

$module = Get-Item -LiteralPath $WindowsOpenSslLibrary
if ($module -isnot [IO.FileInfo] -or $module.Extension -ine '.dll') {
    throw 'The Windows DH probe requires an existing DLL.'
}

$file = 'FdoDhKeyExchange.cs'
$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot "../src/Fdo/Cryptography/$file") -Raw
$platformCheck = 'if (!FdoPlatform.IsLinux())'
if (!$source.Contains($platformCheck) -or !$source.Contains('#if !NETSTANDARD2_1')) {
    throw 'Could not locate the DH platform guard or modern imports.'
}

$source = $source.Replace($platformCheck, 'if (!FdoPlatform.IsWindows())')
$source = $source.Replace('requires OpenSSL 3 on Linux.', 'requires the configured Windows OpenSSL 3.')
$source = $source.Replace('#if !NETSTANDARD2_1', '#if NETSTANDARD2_1')
$libraryLiteral = '@"' + $module.FullName + '"'
$nativeImport = '(?m)^    \[LibraryImport\("libcrypto\.so\.3", EntryPoint = "([^"]+)"\)\]\r?\n(    private static (?:unsafe )?)partial '
$declarations = [regex]::Matches($source, $nativeImport)
if ($declarations.Count -eq 0 -or $declarations.Count -ne [regex]::Matches($source, '\[LibraryImport\(').Count) {
    throw "$file contains unrecognized native declarations."
}

$probe = $source -replace $nativeImport, {
    $symbol = $_.Groups[1].Value
    @"
    [DllImport($libraryLiteral, EntryPoint = "$symbol", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.UseDllDirectoryForDependencies | DllImportSearchPath.System32)]
$($_.Groups[2].Value)extern$([char]32)
"@
}
Set-Content -LiteralPath $OutputPath -Value $probe -Encoding utf8 -NoNewline
