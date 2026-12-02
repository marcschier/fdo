# Copyright (c) marcschier. Licensed under the MIT License.

param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$WorkDirectory,
    [switch]$RestoreFromNuGetOrg,
    [switch]$GoPeer
)

$ErrorActionPreference = 'Stop'
if ($GoPeer -and ((!$IsLinux -and !$IsWindows) -or $RestoreFromNuGetOrg)) {
    throw 'The packed Go fixture requires a local archive on Linux or Windows.'
}

$file = Get-Item -LiteralPath $Package
if ($file.Name -cnotmatch '^Fdo\.(?<version>[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9a-z]+(?:[.-][0-9a-z]+)*)?)\.nupkg$') {
    throw 'Supply a versioned Fdo .nupkg.'
}
$version = $Matches.version
if (Test-Path -LiteralPath $WorkDirectory) {
    throw 'The work directory must not exist; the consumer requires a fresh restore.'
}

$asset = 'lib/netstandard2.1/Fdo.dll'
$archive = [IO.Compression.ZipFile]::OpenRead($file.FullName)
try {
    $entry = $archive.GetEntry($asset)
    if (!$entry) {
        throw "The package does not contain $asset."
    }
    $stream = $entry.Open()
    try { $expectedHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)) }
    finally { $stream.Dispose() }
} finally {
    $archive.Dispose()
}

$work = (New-Item -Path $WorkDirectory -ItemType Directory).FullName
if ($RestoreFromNuGetOrg) {
    $archiveName = "fdo.$version.nupkg"
    $download = Join-Path $work $archiveName
    $url = "https://api.nuget.org/v3-flatcontainer/fdo/$version/$archiveName"
    Invoke-WebRequest -Uri $url -OutFile $download -TimeoutSec 60
    & (Join-Path $PSScriptRoot 'Compare-NuGetPackagePayload.ps1') `
        -QualifiedPackage $file.FullName -PublishedPackage $download
} else {
    $feed = (New-Item -Path (Join-Path $work 'feed') -ItemType Directory).FullName
    Copy-Item -LiteralPath $file.FullName -Destination $feed
}
$repo = Split-Path -Parent $PSScriptRoot
if ($GoPeer) {
    $project = 'Fdo.PeerProbe.csproj'
    $consumer = Join-Path $repo 'interop/Fdo.PeerProbe'
    Copy-Item -LiteralPath (Join-Path $consumer $project) -Destination $work
    Copy-Item -Path (Join-Path $consumer '*.cs') -Destination $work
} else {
    $project = 'Fdo.PackageConsumer.csproj'
    $consumer = Join-Path $repo 'tests/Fdo.PackageConsumer'
    Copy-Item -LiteralPath (Join-Path $consumer $project) -Destination $work
    Copy-Item -Path (Join-Path $consumer '*.cs') -Destination $work
    $recovery = Join-Path $work 'Recovery'
    New-Item -Path $recovery -ItemType Directory | Out-Null
    Copy-Item -Path (Join-Path $repo 'tests/Fdo.RecoveryProbe/*.cs') -Destination $recovery
    Copy-Item -LiteralPath (Join-Path $repo 'tests/Shared/OcspFixture.cs') -Destination $work
    $smoke = (New-Item -Path (Join-Path $work 'Smoke') -ItemType Directory).FullName
    Copy-Item -Path (Join-Path $repo 'tests/Fdo.AotSmoke/*.cs') -Destination $smoke
    Copy-Item -LiteralPath (Join-Path $repo 'tests/Fdo.Tests/Transport/LoopbackHttpServer.cs') -Destination $smoke
    Copy-Item -LiteralPath (Join-Path $repo 'samples/Shared/ManufacturingFixture.cs') -Destination $work
    Copy-Item -LiteralPath (Join-Path $repo 'samples/Fdo.HttpLoopback/Program.cs') `
        -Destination (Join-Path $work 'HttpLoopback.cs')
}

$config = @'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="qualified" value="./feed" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <fallbackPackageFolders><clear /></fallbackPackageFolders>
  <packageSourceMapping>
    <packageSource key="qualified"><package pattern="Fdo" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
'@
if ($RestoreFromNuGetOrg) {
   [xml]$settings = $config
   $source = $settings.SelectSingleNode('/configuration/packageSources/add[@key="qualified"]')
   [void]$source.ParentNode.RemoveChild($source)
   $mapping = $settings.SelectSingleNode('/configuration/packageSourceMapping/packageSource[@key="qualified"]')
   [void]$mapping.ParentNode.RemoveChild($mapping)
   $config = $settings.OuterXml
}
$config | Set-Content -LiteralPath (Join-Path $work 'NuGet.Config') -Encoding utf8

Push-Location -LiteralPath $work
try {
    $buildProperties = @(
        "-p:FdoPackageVersion=$version"
        '-p:ImportDirectoryBuildProps=false'
        '-p:ImportDirectoryBuildTargets=false'
        '-p:ImportDirectoryPackagesProps=false'
    )
    if ($GoPeer) {
        $buildProperties += @('-p:TargetFramework=net8.0', '-p:CheckEolTargetFramework=false',
            '-p:LangVersion=latest', '-p:Nullable=enable', '-p:TreatWarningsAsErrors=true')
        if ($IsWindows) {
            $buildProperties += '-p:FdoWindowsPackedPeer=true'
        }
    }

    dotnet restore $project @buildProperties `
        --configfile NuGet.Config --packages (Join-Path $work 'packages') --no-http-cache
    if ($LASTEXITCODE) { throw "Package consumer restore failed: $LASTEXITCODE" }

    $assets = Get-Content -LiteralPath obj/project.assets.json -Raw | ConvertFrom-Json -AsHashtable
    $id = "Fdo/$version"
    $fdo = $assets.targets['net8.0'][$id]
    if (!$fdo -or $fdo.type -cne 'package' -or
        ($fdo.compile.Keys -join ',') -cne $asset -or ($fdo.runtime.Keys -join ',') -cne $asset -or
        @($assets.libraries.Values | Where-Object type -eq 'project').Count -ne 0) {
        throw "NuGet did not resolve exactly $asset from $id without a project reference."
    }
    $packageFolders = @($assets.packageFolders.Keys)
    $pathComparison = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    if ($packageFolders.Count -ne 1 -or ![string]::Equals(
        [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($packageFolders[0])),
        (Join-Path $work 'packages'), $pathComparison)) {
        throw 'NuGet did not use only the isolated package cache.'
    }

    if ($GoPeer) {
        $inputs = Join-Path $work 'peer-inputs'
        dotnet publish $project -c Release @buildProperties --no-restore -o (Join-Path $inputs 'probe')
        if ($LASTEXITCODE) { throw "Package peer build failed: $LASTEXITCODE" }
    }

    if ($GoPeer -and $IsWindows) {
        $previousHash = $env:FDO_PEER_STANDARD_SHA256
        try {
            $env:FDO_PEER_STANDARD_SHA256 = $expectedHash
            foreach ($group in '14', '15') {
                $case = (New-Item -Path (Join-Path $work "dh$group") -ItemType Directory).FullName
                $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
                try {
                    $listener.Start()
                    $port = $listener.LocalEndpoint.Port
                } finally { $listener.Stop() }
                Push-Location -LiteralPath $case
                try {
                    dotnet (Join-Path $inputs 'probe/Fdo.PeerProbe.dll') "http://127.0.0.1:$port/" `
                        "--fdo11-replace-dh$group-reverse"
                    if ($LASTEXITCODE) { throw "Packed Windows DH$group peer case failed: $LASTEXITCODE" }
                } finally { Pop-Location }
            }
        } finally {
            $env:FDO_PEER_STANDARD_SHA256 = $previousHash
        }
    } elseif ($GoPeer) {
        bash (Join-Path $repo 'interop/build-go-peer-v11.sh') (Join-Path $inputs 'fdo-go-peer')
        if ($LASTEXITCODE) { throw "Pinned upstream Go build failed: $LASTEXITCODE" }
        $previousHash = $env:FDO_PEER_STANDARD_SHA256
        try {
            $env:FDO_PEER_STANDARD_SHA256 = $expectedHash
            $fixtures = @(
                '--fdo11-di', '--fdo11-di-reverse', '--fdo11-di-cose-reverse',
                '--fdo11-to0', '--fdo11-to0-reverse', '--fdo11-to0-rsa-reverse', '--fdo11-to0-rsa-chain-reverse',
                '--fdo11-to1', '--fdo11-to1-reverse',
                '--fdo11-replace', '--fdo11-replace-gcm256', '--fdo11-replace-reverse',
                '--fdo11-reuse-reverse', '--fdo11-reuse-mixed-reverse', '--fdo11-reuse-mixed-inverse-reverse',
                '--fdo11-replace-rsa-reverse', '--fdo11-replace-rsa3072-reverse',
                '--fdo11-replace-dh14-reverse', '--fdo11-replace-dh15-reverse'
            )
            $failures = [Collections.Generic.List[string]]::new()
            foreach ($mode in $fixtures) {
                Write-Host "Running packed Standard peer fixture $mode"
                bash (Join-Path $repo 'interop/run-go-peer.sh') $inputs $mode
                if ($LASTEXITCODE) { $failures.Add("$mode (exit $LASTEXITCODE)") }
            }
            if ($failures.Count -ne 0) {
                throw "Packed Standard peer fixtures failed: $($failures -join ', ')."
            }
            Write-Host "Passed all $($fixtures.Count) packed Standard FDO 1.1 peer fixtures."

            $pssInputs = (New-Item -Path (Join-Path $work 'peer-pss-inputs') -ItemType Directory).FullName
            Copy-Item -LiteralPath (Join-Path $inputs 'probe') -Destination $pssInputs -Recurse
            $previousPss = $env:FDO_GO_PSS_KEYS
            try {
                $env:FDO_GO_PSS_KEYS = '1'
                bash (Join-Path $repo 'interop/build-go-peer-v11.sh') (Join-Path $pssInputs 'fdo-go-peer')
                if ($LASTEXITCODE) { throw "Go PSS fixture build failed: $LASTEXITCODE" }
            } finally {
                $env:FDO_GO_PSS_KEYS = $previousPss
            }

            foreach ($mode in '--fdo11-replace-pss256-reverse', '--fdo11-replace-pss384-reverse',
                '--fdo11-replace-pss256-cose-reverse', '--fdo11-replace-pss384-cose-reverse') {
                Write-Host "Running packed Standard peer fixture $mode with the test-only RSA-PSS key decoder"
                bash (Join-Path $repo 'interop/run-go-peer.sh') $pssInputs $mode
                if ($LASTEXITCODE) { throw "Packed Standard PSS peer exchange $mode failed: $LASTEXITCODE" }
            }
        } finally {
            $env:FDO_PEER_STANDARD_SHA256 = $previousHash
        }
    } else {
        dotnet build $project -c Release @buildProperties --no-restore
        if ($LASTEXITCODE) { throw "Package consumer build failed: $LASTEXITCODE" }
        dotnet bin/Release/net8.0/Fdo.PackageConsumer.dll $expectedHash
        if ($LASTEXITCODE) { throw "Package consumer failed: $LASTEXITCODE" }
    }
} finally {
    Pop-Location
}
