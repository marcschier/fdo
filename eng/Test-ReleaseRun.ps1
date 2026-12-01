# Copyright (c) marcschier. Licensed under the MIT License.

param(
    [Parameter(Mandatory)][ValidatePattern('\A[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\z')][string]$Repository,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9]+\z')][string]$RunId
)

$ErrorActionPreference = 'Stop'
if ($Version -cnotmatch '\A[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9a-z]+(?:[.-][0-9a-z]+)*)?\z') {
    throw 'Supply an exact normalized NuGet package version.'
}

$runPath = "repos/$Repository/actions/runs/$RunId"
$run = gh api $runPath | ConvertFrom-Json
if ($LASTEXITCODE -or !$run) {
    throw "Could not read CI run $RunId."
}

$tag = "v$Version"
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
$unqualified = foreach ($required in 'Qualify release artifact', 'Verify the packed Standard asset on Windows .NET 8') {
    $matched = @($jobs | Where-Object name -CEQ $required)
    if ($matched.Count -ne 1 -or $matched[0].conclusion -cne 'success') {
        $required
    }
}

if ($unqualified) {
    throw "Run $RunId lacks a unique successful job for: $($unqualified -join '; ')."
}

$commit
