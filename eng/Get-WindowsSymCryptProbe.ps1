# Copyright (c) marcschier. Licensed under the MIT License.

param(
    [Parameter(Mandatory)][string]$WorkDirectory,
    [ValidateSet('x64', 'arm64')][string]$Architecture = 'x64'
)

$ErrorActionPreference = 'Stop'
if (!$IsWindows -or ![IO.Path]::IsPathFullyQualified($WorkDirectory) -or (Test-Path -LiteralPath $WorkDirectory)) {
    throw 'The Windows SymCrypt probe needs a new, absolute work directory on Windows.'
}

$work = (New-Item -Path $WorkDirectory -ItemType Directory).FullName
$assetArchitecture = if ($Architecture -eq 'arm64') { 'arm64' } else { 'amd64' }
$archiveDigest, $expectedModuleDigest = if ($Architecture -eq 'arm64') {
    '57e0f769c9d9effdba98010997e470de90914eb81e1a99881e0fc7f61d31f5c0',
    '559e516a52211098116df3d28e6bece05fdfe460a2e5679f9e8270254cd1e742'
} else {
    '90ea7631331d23a43e0abc7f7af89b44bda67cfa183a70a8b76d988d9d3036b8',
    '55532eb177f309cc68e23e44b58b68f86e0b06cd72405cdb497b53bba09a222a'
}
$name = "symcrypt-windows-$assetArchitecture-release-103.13.0-286762b7.zip"
$archive = Join-Path $work $name
Invoke-WebRequest -Uri "https://github.com/microsoft/SymCrypt/releases/download/v103.13.0/$name" `
    -OutFile $archive -TimeoutSec 60
$digest = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ($digest -cne $archiveDigest) {
    throw 'The test-only SymCrypt release archive did not match its pinned SHA-256.'
}

$moduleDir = Join-Path $work 'module'
$null = New-Item -Path $moduleDir -ItemType Directory
$module = Join-Path $moduleDir 'symcrypt.dll'
$zip = [IO.Compression.ZipFile]::OpenRead($archive)
try {
    $entries = @($zip.Entries | Where-Object FullName -CEQ 'dll/symcrypt.dll')
    if ($entries.Count -ne 1) {
        throw "Expected one Windows $Architecture module in the pinned SymCrypt archive."
    }

    [IO.Compression.ZipFileExtensions]::ExtractToFile($entries[0], $module)
} finally {
    $zip.Dispose()
}

$moduleDigest = (Get-FileHash -LiteralPath $module -Algorithm SHA256).Hash.ToLowerInvariant()
if ($moduleDigest -cne $expectedModuleDigest) {
    throw 'The extracted SymCrypt DLL did not match its pinned SHA-256.'
}

$signature = Get-AuthenticodeSignature -LiteralPath $module
if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
    !$signature.SignerCertificate -or $signature.SignerCertificate.GetNameInfo('SimpleName', $false) -cne
        'Microsoft Corporation') {
    throw "Expected a valid Microsoft Authenticode signature on the test-only SymCrypt DLL; got $($signature.Status)."
}

Write-Host "Verified Microsoft SymCrypt $Architecture module ($moduleDigest)."
[pscustomobject]@{ Path = $module; Sha256 = $expectedModuleDigest }
