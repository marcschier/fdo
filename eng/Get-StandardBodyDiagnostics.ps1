# Copyright (c) marcschier. Licensed under the MIT License.

param(
    [Parameter(Mandatory)][string]$WorkDirectory
)

$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $WorkDirectory) {
    throw 'The compile diagnostic requires a fresh worktree.'
}

$repo = Split-Path -Parent $PSScriptRoot
$work = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorkDirectory)
git -C $repo worktree add --detach $work HEAD
if ($LASTEXITCODE) { throw 'Could not create the compile-only worktree.' }

try {
    $files = 'FdoAesCtr.cs', 'FdoDhKeyExchange.cs'
    $import = '(?m)^    \[LibraryImport\([^\r\n]*\)\]\r?$\n^(    private static (?:unsafe )?)partial '
    foreach ($file in $files) {
        $path = Join-Path $work "src/Fdo/Cryptography/$file"
        $source = [IO.File]::ReadAllText($path)
        $count = [regex]::Matches($source, '(?m)^    \[LibraryImport\(').Count
        $rewritten = $source -replace $import, ("`n" + '${1}extern ')
        if ($count -eq 0 -or [regex]::Matches($source, $import).Count -ne $count) {
            throw "Could not isolate all native declarations in $file."
        }

        if ($file -eq 'FdoAesCtr.cs') {
            # The removed attributes are the only interop use in this file.
            $rewritten = $rewritten -replace '(?m)^using System\.Runtime\.InteropServices;\r?\n', ''
        }

        [IO.File]::WriteAllText($path, $rewritten)
    }

    Push-Location -LiteralPath $work
    try {
        Write-Host 'Compile-only diagnostic: native signatures have no implementations and must not run or be packed.'
        dotnet build src/Fdo/Fdo.csproj -c Release -p:TargetFrameworks=netstandard2.1 `
            -p:IsAotCompatible=false -p:EnablePackageValidation=false -p:IsPackable=false `
            -p:WarningsNotAsErrors=CS0626
        if ($LASTEXITCODE) { throw 'The Standard method-body diagnostic build reported failures.' }
    } finally {
        Pop-Location
    }
} finally {
    git -C $repo worktree remove --force $work
    if ($LASTEXITCODE) { throw 'Could not remove the compile-only worktree.' }
}
