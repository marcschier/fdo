# Copyright (c) marcschier. Licensed under the MIT License.

param([Parameter(Mandatory)][string]$WorkDirectory)

$ErrorActionPreference = 'Stop'
if (!$IsWindows -or ![IO.Path]::IsPathFullyQualified($WorkDirectory) -or (Test-Path -LiteralPath $WorkDirectory)) {
    throw 'The Windows SymCrypt probe needs a new, absolute work directory on Windows.'
}

$work = (New-Item -Path $WorkDirectory -ItemType Directory).FullName
$name = 'symcrypt-windows-amd64-release-103.13.0-286762b7.zip'
$archive = Join-Path $work $name
Invoke-WebRequest -Uri "https://github.com/microsoft/SymCrypt/releases/download/v103.13.0/$name" `
    -OutFile $archive -TimeoutSec 60
$digest = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ($digest -cne '90ea7631331d23a43e0abc7f7af89b44bda67cfa183a70a8b76d988d9d3036b8') {
    throw 'The test-only SymCrypt release archive did not match its pinned SHA-256.'
}

$moduleDir = Join-Path $work 'module'
Expand-Archive -LiteralPath $archive -DestinationPath $moduleDir
(Get-Item -LiteralPath (Join-Path $moduleDir 'dll/symcrypt.dll')).FullName
