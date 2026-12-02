# Copyright (c) marcschier. Licensed under the MIT License.

[CmdletBinding(DefaultParameterSetName = 'TaggedRun')]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\z')][string]$Repository,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory, ParameterSetName = 'TaggedRun')][ValidatePattern('\A[0-9]+\z')][string]$RunId,
    [Parameter(Mandatory, ParameterSetName = 'PublishedAsset')][string]$Sha256
)

$ErrorActionPreference = 'Stop'
if ($Version -cnotmatch '\A[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9a-z]+(?:[.-][0-9a-z]+)*)?\z') {
    throw 'Supply an exact normalized NuGet package version.'
}

$tag = "v$Version"
if ($PSCmdlet.ParameterSetName -eq 'PublishedAsset') {
    if ($Sha256 -cnotmatch '\A[0-9a-f]{64}\z') {
        throw 'Supply the approved lowercase SHA-256 digest.'
    }

    $release = gh api "repos/$Repository/releases/tags/$tag" | ConvertFrom-Json
    if ($LASTEXITCODE -or !$release) {
        throw "Could not read the GitHub release for $tag."
    }

    if ($release.tag_name -cne $tag -or $release.draft -ne $false -or
        $release.prerelease -ne $Version.Contains('-')) {
        throw "GitHub release $tag must be published with the matching prerelease status."
    }

    $name = "Fdo.$Version.nupkg"
    $matched = @($release.assets | Where-Object name -CEQ $name)
    if ($matched.Count -ne 1 -or $matched[0].state -cne 'uploaded') {
        throw "GitHub release $tag must have one uploaded $name asset."
    }

    if ($matched[0].digest -cne "sha256:$Sha256") {
        throw "The recorded SHA-256 of $name on GitHub release $tag does not match the approved package."
    }

    Write-Host "GitHub release $tag contains $name with the approved SHA-256."
    return
}

$runPath = "repos/$Repository/actions/runs/$RunId"
$run = gh api $runPath | ConvertFrom-Json
if ($LASTEXITCODE -or !$run) {
    throw "Could not read CI run $RunId."
}

if ($run.path -cne '.github/workflows/ci.yml' -or $run.event -cne 'push' -or $run.head_branch -cne $tag) {
    throw "Run $RunId was not triggered by pushing the CI release tag $tag."
}

if ($run.status -cne 'completed' -or $run.conclusion -cne 'success') {
    throw "Run $RunId has not completed successfully."
}

$repo = Split-Path -Parent $PSScriptRoot
$commit = git -C $repo rev-parse --verify "refs/tags/$tag^{commit}"
if ($LASTEXITCODE -or $commit -cnotmatch '^[0-9a-f]{40}$') {
    throw "The local checkout does not contain release tag $tag."
}

if ($run.head_sha -cne $commit) {
    throw "Run $RunId did not build the current commit of $tag."
}

git -C $repo merge-base --is-ancestor $commit refs/remotes/origin/main
if ($LASTEXITCODE) {
    throw "The release tag $tag must point to a commit on origin/main."
}

$pages = gh api --paginate --slurp "$runPath/jobs" | ConvertFrom-Json -NoEnumerate
if ($LASTEXITCODE -or !$pages) {
    throw "Could not read the jobs for CI run $RunId."
}

$jobs = @($pages | ForEach-Object { $_.jobs })
$requiredJobs = @(
    'Qualify release artifact'
    'Verify the packed Standard asset on Windows x64 .NET 8'
    'Verify the packed Standard asset on Windows arm64 .NET 8'
    'Verify the packed Standard FDO 1.1 roles with the upstream Go peer'
    'Verify the packed Windows DH Owner with the upstream Go Device (x64)'
    'Verify the packed Windows DH Owner with the upstream Go Device (arm64)'
)
$unqualified = foreach ($required in $requiredJobs) {
    $matched = @($jobs | Where-Object name -CEQ $required)
    if ($matched.Count -ne 1 -or $matched[0].conclusion -cne 'success') {
        $required
    }
}

if ($unqualified) {
    throw "Run $RunId lacks a unique successful job for: $($unqualified -join '; ')."
}

$commit
