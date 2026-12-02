# Copyright (c) marcschier. Licensed under the MIT License.

param(
    [Parameter(Mandatory)][string]$Directory,
    [string]$ExpectedVersion,
    [string]$ExpectedCommit,
    [switch]$RequireStandard,
    [switch]$VerifyStrongNames
)

$ErrorActionPreference = 'Stop'
$strongNameTool = $null
if ($VerifyStrongNames) {
    if (!$IsWindows) {
        throw 'Forced strong-name verification requires the Windows .NET Framework SDK.'
    }

    $sdk = Join-Path ${env:ProgramFiles(x86)} 'Microsoft SDKs/Windows/v10.0A/bin'
    foreach ($toolSet in 'NETFX 4.8.1 Tools', 'NETFX 4.8 Tools') {
        $candidate = Join-Path $sdk "$toolSet/x64/sn.exe"
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $strongNameTool = $candidate
            break
        }
    }

    if (!$strongNameTool) {
        throw 'The Windows .NET Framework SDK strong-name verifier (sn.exe) was not found.'
    }
}

function Assert-ArchiveEntries([IO.Compression.ZipArchive]$archive, [string[]]$expected, [string]$name) {
    $remaining = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($path in $expected) {
        [void]$remaining.Add($path)
    }

    foreach ($entry in $archive.Entries) {
        if (!$remaining.Remove($entry.FullName)) {
            throw "$name contains an unexpected or duplicate entry: $($entry.FullName)"
        }
    }

    if ($remaining.Count -ne 0) {
        throw "$name is missing entries: $($remaining -join ', ')."
    }
}

function Assert-MatchingPortablePdb(
    [System.Reflection.PortableExecutable.PEReader]$pe,
    [IO.Compression.ZipArchiveEntry]$entry
) {
    $debug = $pe.ReadDebugDirectory()
    $codeViews = @($debug | Where-Object Type -EQ 'CodeView')
    $checksums = @($debug | Where-Object Type -EQ 'PdbChecksum')
    if ($codeViews.Count -ne 1 -or !$codeViews[0].IsPortableCodeView -or $checksums.Count -ne 1) {
        throw "Expected a unique Portable PDB identifier and checksum for $($entry.FullName)."
    }

    $codeView = $pe.ReadCodeViewDebugDirectoryData($codeViews[0])
    $checksum = $pe.ReadPdbChecksumDebugDirectoryData($checksums[0])
    if ($checksum.AlgorithmName -cne 'SHA256' -or $checksum.Checksum.Length -ne 32) {
        throw "Expected a SHA-256 Portable PDB checksum for $($entry.FullName)."
    }

    $bytes = [IO.MemoryStream]::new()
    $stream = $entry.Open()
    try {
        $stream.CopyTo($bytes)
        $bytes.Position = 0
        $provider = [System.Reflection.Metadata.MetadataReaderProvider]::FromPortablePdbStream(
            $bytes, [System.Reflection.Metadata.MetadataStreamOptions]::LeaveOpen)
        try {
            $header = $provider.GetMetadataReader().DebugMetadataHeader
            $actualId = [System.Reflection.Metadata.BlobContentId]::new($header.Id)
            if ($actualId.Guid -ne $codeView.Guid -or $actualId.Stamp -ne $codeViews[0].Stamp -or $codeView.Age -ne 1) {
                throw "The Portable PDB identifier for $($entry.FullName) does not match the assembly."
            }

            $data = $bytes.ToArray()
            # Roslyn hashes the Portable PDB before writing the content-derived identifier.
            [Array]::Clear($data, $header.IdStartOffset, $header.Id.Length)
            $actual = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($data))
            $expected = [Convert]::ToHexString([byte[]]$checksum.Checksum)
            if ($actual -cne $expected) {
                throw "The Portable PDB checksum for $($entry.FullName) does not match the assembly."
            }
        } finally { $provider.Dispose() }
    } finally {
        $stream.Dispose()
        $bytes.Dispose()
    }
}

$nupkg = @(Get-ChildItem -LiteralPath $Directory -Filter Fdo.*.nupkg -File)
$snupkg = @(Get-ChildItem -LiteralPath $Directory -Filter Fdo.*.snupkg -File)
if ($nupkg.Count -ne 1 -or $snupkg.Count -ne 1 -or $nupkg.BaseName -cne $snupkg.BaseName) {
    throw 'Expected one Fdo package and its matching symbols package.'
}

$package = [IO.Compression.ZipFile]::OpenRead($nupkg[0].FullName)
$symbols = [IO.Compression.ZipFile]::OpenRead($snupkg[0].FullName)
try {
    $manifest = $package.GetEntry('Fdo.nuspec')
    if (!$manifest -or !$package.GetEntry('LICENSE') -or !$package.GetEntry('PackageReadme.md')) {
        throw 'Package is missing the manifest, README, or license.'
    }

    $reader = [IO.StreamReader]::new($manifest.Open())
    try { [xml]$nuspec = $reader.ReadToEnd() }
    finally { $reader.Dispose() }
    $metadata = $nuspec.package.metadata
    if ($ExpectedVersion -and ($metadata.version -cne $ExpectedVersion -or
        $nupkg[0].Name -cne "Fdo.$ExpectedVersion.nupkg")) {
        throw "The package does not match the expected version: $ExpectedVersion"
    }

    if ($ExpectedCommit -and $metadata.repository.commit -cne $ExpectedCommit) {
        throw "The package does not match the expected source commit: $ExpectedCommit"
    }

    $dependencyGroups = @($metadata.dependencies.group)
    $frameworks = @('net10.0', 'net11.0')
    $standardAssembly = $package.GetEntry('lib/netstandard2.1/Fdo.dll')
    if ($RequireStandard -and !$standardAssembly) {
        throw 'A release package must contain lib/netstandard2.1/Fdo.dll.'
    }
    if ($standardAssembly) {
        $frameworks += 'netstandard2.1'
    }

    $metadataEntries = @(
        'Fdo.nuspec'
        '_rels/.rels'
        '[Content_Types].xml'
        'package/services/metadata/core-properties/nuget.psmdcp'
    )
    $packageEntries = $metadataEntries + @('LICENSE', 'PackageReadme.md')
    if ($package.GetEntry('.signature.p7s')) {
        $packageEntries += '.signature.p7s'
    }
    $symbolEntries = $metadataEntries
    foreach ($tfm in $frameworks) {
        $packageEntries += "lib/$tfm/Fdo.dll", "lib/$tfm/Fdo.xml"
        $symbolEntries += "lib/$tfm/Fdo.pdb"
    }

    Assert-ArchiveEntries $package $packageEntries $nupkg[0].Name
    Assert-ArchiveEntries $symbols $symbolEntries $snupkg[0].Name

    if ($metadata.id -cne 'Fdo' -or $metadata.license.type -cne 'expression' -or
        $metadata.license.'#text' -cne 'MIT' -or $metadata.readme -cne 'PackageReadme.md' -or
        $metadata.repository.url -cne 'https://github.com/marcschier/fdo' -or
        $metadata.repository.commit -notmatch '^[0-9a-f]{40}$' -or $dependencyGroups.Count -ne $frameworks.Count) {
        throw 'Unexpected package metadata or missing source commit.'
    }

    foreach ($tfm in $frameworks) {
        $assembly = $package.GetEntry("lib/$tfm/Fdo.dll")
        $group = @($dependencyGroups | Where-Object {
            $_.targetFramework -ieq $tfm -or
                ($tfm -eq 'netstandard2.1' -and $_.targetFramework -ieq '.NETStandard2.1')
        })
        if ($group.Count -ne 1) {
            throw "Expected one dependency group for $tfm."
        }

        $dependencies = @($group[0].dependency)
        $cbor = @($dependencies | Where-Object id -ceq 'System.Formats.Cbor')
        $expectedCount = if ($tfm -eq 'netstandard2.1') { 3 } else { 1 }
        if ($cbor.Count -ne 1 -or $cbor[0].version -cne '10.0.15' -or $dependencies.Count -ne $expectedCount) {
            throw "Unexpected $tfm package dependencies."
        }

        if ($tfm -eq 'netstandard2.1') {
            $clock = @($dependencies | Where-Object id -ceq 'Microsoft.Bcl.TimeProvider')
            if ($clock.Count -ne 1 -or $clock[0].version -cne '10.0.15') {
                throw 'The Standard asset must retain its public TimeProvider dependency.'
            }
            $asn = @($dependencies | Where-Object id -ceq 'System.Formats.Asn1')
            if ($asn.Count -ne 1 -or $asn[0].version -cne '10.0.15') {
                throw 'The Standard asset must have its ASN.1 codec dependency.'
            }
        }

        $bytes = [IO.MemoryStream]::new()
        $stream = $assembly.Open()
        try {
            $stream.CopyTo($bytes)
            $bytes.Position = 0
            $pe = [System.Reflection.PortableExecutable.PEReader]::new($bytes)
            try {
                $flags = $pe.PEHeaders.CorHeader.Flags
                if (!$flags.HasFlag([System.Reflection.PortableExecutable.CorFlags]::StrongNameSigned) -or
                    $pe.PEHeaders.CorHeader.StrongNameSignatureDirectory.Size -lt 256) {
                    throw "The $tfm assembly is not strong-name signed."
                }
                $assemblyMetadata = [System.Reflection.Metadata.PEReaderExtensions]::GetMetadataReader($pe)
                $definition = $assemblyMetadata.GetAssemblyDefinition()
                $name = [System.Reflection.AssemblyName]::new()
                $name.SetPublicKey($assemblyMetadata.GetBlobBytes($definition.PublicKey))
                if ([Convert]::ToHexString($name.GetPublicKeyToken()) -cne 'FE3A0A00127D3C83') {
                    throw "The $tfm assembly has an unexpected strong-name identity."
                }

                Assert-MatchingPortablePdb $pe ($symbols.GetEntry("lib/$tfm/Fdo.pdb"))
                if ($VerifyStrongNames) {
                    $scratch = [IO.Directory]::CreateTempSubdirectory('fdo-strong-name-')
                    $dll = Join-Path $scratch.FullName 'Fdo.dll'
                    try {
                        [IO.File]::WriteAllBytes($dll, $bytes.ToArray())
                        $result = & $strongNameTool -vf $dll
                        if ($LASTEXITCODE) {
                            throw "Strong-name verification failed for lib/$tfm/Fdo.dll. $($result -join ' ')"
                        }

                        Write-Output "Verified the strong-name signature of lib/$tfm/Fdo.dll."
                    } finally {
                        if (Test-Path -LiteralPath $dll) {
                            Remove-Item -LiteralPath $dll
                        }
                        Remove-Item -LiteralPath $scratch.FullName
                    }
                }
            } finally { $pe.Dispose() }
        } finally {
            $stream.Dispose()
            $bytes.Dispose()
        }
    }
    Write-Output "Verified $($nupkg[0].Name): MIT, provenance, dependencies, signed assemblies, and matching symbols."
} finally {
    $symbols.Dispose()
    $package.Dispose()
}
