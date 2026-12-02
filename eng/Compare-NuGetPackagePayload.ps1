# Copyright (c) marcschier. Licensed under the MIT License.

param(
    [Parameter(Mandatory)][string]$QualifiedPackage,
    [Parameter(Mandatory)][string]$PublishedPackage
)

$ErrorActionPreference = 'Stop'

function Get-PackagePayload([string]$Path) {
    $files = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $zip = [IO.Compression.ZipFile]::OpenRead((Get-Item -LiteralPath $Path).FullName)
    $signed = $false
    try {
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName -ceq '.signature.p7s') {
                if ($signed) { throw 'Duplicate package signature entry.' }
                $signed = $true
                continue
            }
            $stream = $entry.Open()
            try { $files.Add($entry.FullName, [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream))) }
            finally { $stream.Dispose() }
        }
    } finally {
        $zip.Dispose()
    }

    return @{ Files = $files; Signed = $signed }
}

$qualified = Get-PackagePayload $QualifiedPackage
$published = Get-PackagePayload $PublishedPackage
if ($qualified.Files.Count -ne $published.Files.Count) {
    throw 'The published package has a different payload entry count.'
}
foreach ($file in $qualified.Files.GetEnumerator()) {
    if (!$published.Files.ContainsKey($file.Key) -or $published.Files[$file.Key] -cne $file.Value) {
        throw "The published package payload differs at $($file.Key)."
    }
}
if ($qualified.Signed -and !$published.Signed) {
    throw 'The published package is missing its signature.'
}

if ($published.Signed) {
    dotnet nuget verify (Get-Item -LiteralPath $PublishedPackage).FullName --all
    if ($LASTEXITCODE) { throw "Published package signature verification failed: $LASTEXITCODE" }
}
Write-Output 'The published package payload matches the qualified package.'
