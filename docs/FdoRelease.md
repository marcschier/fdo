# Build and release FDO

The published [`0.1.0-preview`][published-preview] contains `net10.0` and
`net11.0` assets for selected FDO 2.0 exchanges. The development branch
keeps FDO 2.0 as the default and adds opt-in FDO 1.1. A local development
package is not the proposed `0.2.0-preview` release.

Install the SDK from `global.json` and the .NET 10 runtime. Use the .NET
11 SDK to build both targets. From the repository root, run:

```powershell
dotnet restore Fdo.slnx
dotnet build Fdo.slnx -c Release --no-restore --no-incremental -p:FdoVerifyDiagnostics=true
pwsh -File eng/Test-BuildDiagnostics.ps1
dotnet format whitespace Fdo.slnx --verify-no-changes --no-restore
pwsh -File eng/Test-SourceConventions.ps1
dotnet test --project tests/Fdo.Tests/Fdo.Tests.csproj -c Release --no-build
dotnet pack src/Fdo/Fdo.csproj -c Release --no-build -o bin/packages
pwsh -File eng/Test-Package.ps1 -Directory bin/packages
```

Use an empty package output directory for each inspection. The inspector
checks the MIT license, package README, source commit, dependencies, signed
library assemblies, and local symbol package. Only `src/Fdo` is packable.
`nuget.config` limits restore and advisory checks to NuGet.org. Build
tools are private assets and do not become package dependencies.

The diagnostic check requires a compiler report for every project and target.
It rejects unresolved errors, warnings, and informational diagnostics. A
suppression belongs next to the affected symbol or test convention, with a
reason. For example, the HTTP overloads retain their existing positional
parameter order, and protocol exceptions retain their required failure data.

## Assembly identity and versions

The FDO assembly and its friend test assembly use the FDO-specific
`eng/Fdo.snk` strong-name identity (`fe3a0a00127d3c83`). This committed key
is a reproducible .NET assembly identity, not a credential, a certificate
of origin, or a security boundary. Do not use it to authenticate anything.
Consumers of an unsigned local build need to rebuild against the signed
assembly; the identities are not interchangeable.

Nerdbank.GitVersioning uses Git history and `version.json`. Ordinary builds
are previews. Release tags are eligible for a public version only when the
tag matches the generated package version. Use a full checkout for release
builds and pack from a clean commit, not a dirty worktree.

## Publication gates

To inventory downlevel compiler gaps while `netstandard2.1` is disabled,
dispatch **CI** with `diagnose_standard` enabled. It compiles only the
production project against the Standard reference contract and reports
any errors. That dispatch does not pack or qualify the Standard asset.
The same dispatch runs CBC, GCM, CCM, bound-socket, and public HTTP
handler tests on .NET 8 against a separate test-only Standard assembly.
The handler probe covers plain loopback HTTP. A separate bound TLS
probe checks SNI, strict HTTP/1.1 ALPN, pre-write rejection and handshake
cancellation on Windows and Linux. Its .NET 8 test host supplies the
private-root policy; Standard cannot construct it with its own API
surface. These checks do not qualify a complete transport, FDO session
or the packed Standard asset. The probe reports when CCM is unavailable.
The Linux OpenSSL and Windows Crypt32 probes also validate private
chains from explicit certificates without issuer downloads. A separate
OpenSSL client tests that policy inside the native TLS handshake on
Windows x64 and Linux x64 and ARM64. It sends one HTTP/1.1 POST to an
approved loopback address and checks response-start cancellation and
TLS close notifications without replay. The runner's Windows DLLs are
not shipped or approved for deployment. The linked response reader
checks bounded fixed-length and chunked responses. It supports a subset
of HTTP/1.1; the Windows TLS path remains test-only.
The same hosted jobs run FDO 1.1 and 2.0 Device Initialize and protected
FDO 1.1 TO2 replacement using the test-only Standard transport with
the .NET 11 FDO roles. They check the wire handoff and persistence order.
They do not replace either standalone .NET 8 package consumer.
It also evaluates Bouncy Castle CCM and CTR with the restored .NET 6
asset, without using the software AES table engine or adding a
production dependency. Linux and macOS runners exercise the installed
OpenSSL CLI's padded DH agreement and wrong-group rejection. This does
not qualify a production native binding. The same isolated tests also
exercise the checked-in Standard raw ECDH and CTR bindings on Windows
and Linux, and the checked-in Linux DH bindings.
The Windows OpenSSL DH probe uses the runner's DLL by absolute path
and checks a missing path, wrong architecture, and missing export.
Separate Windows x64 and ARM64 prototypes use the pinned, signed
Microsoft SymCrypt DLL to exercise both DH groups in paired TO2.
Neither probe establishes production provisioning or servicing,
and neither native library is packaged.

After the Standard diagnostic compile succeeds, dispatch **CI** on the
branch with `diagnose_standard_package`. This packs three signed assets
under a commit-suffixed diagnostic version. The .NET 8 consumers on
Linux x64, Windows x64, and Windows ARM64 restore the same archive
and match the loaded Standard DLL to the packaged bytes. They run
FDO 2.0 DI, voucher transfer, TO0, TO1,
and protected `fdo.csr` simple enrollment over loopback HTTP. They also
run FDO 1.1 replacement recovery, every exposed FDO 1.1 cipher suite
with delivered and lost `Done2`, both RSA-OAEP exchange sizes,
replacement over TCP and host-authenticated TLS, and voucher admission
with good and revoked signed CRLs. Both run DI over private CA
HTTPS with and without ALPN and check that a wrong CA or name sends no
POST. Both run protected FDO 1.1 TO2 replacement at an approved IP and
check that losing `Done2` does not release a completed credential or
replay `Done`. The Linux consumer also checks signed good and revoked
OCSP status when the CRL is unavailable, including `Offline` admission
without another request. It verifies `DHKEXid14` and `DHKEXid15` offers
on the wire and completes replacement with RSA-PSS initial Owner keys.
Both hosted Windows consumers also run approved-IP replacement with
system trust. It checks the original DNS name in SNI and HTTP, rejects
an untrusted CA or wrong name before a POST, and verifies removal of the
test root from the disposable runner.
A separate Linux .NET 8 job restores the same archive and runs all 19
existing FDO 1.1 fixtures against the pinned upstream Go peer. Each
fixture verifies the loaded Standard DLL hash. Four additional RSA-PSS
cases cover both profiles with SPKI and `COSE_Key` Manufacturer and
current Owner keys. They use a test-only Go key decoder and do not
qualify unmodified Go key parsing. The diagnostic artifact cannot be
used for staging or publication.
Separate Windows x64 and ARM64 Go jobs restore the same archive and
exercise both finite-field DH groups with host-provisioned SymCrypt.

Dispatch **CI** with `diagnose_epid` to check the pinned Intel SDK's
EPID 1.1 verifier against its own signature and revocation vectors.
This job does not build `Fdo`. It does not test FDO framing, Device
signing, production group material, or EPID 1.0.

Local packing, pull requests, and ordinary branch CI do not publish packages.
Before releasing, configure GitHub Packages access and the `release`
environment. For NuGet.org, configure a [Trusted Publishing policy] for
`marcschier/fdo`, workflow `nuget.yml`, environment `release`, with permission
to publish `Fdo`. The first release needs permission to publish a new package.
Set the `NUGET_USER` secret to the NuGet.org profile name, not an email address.

Before asking to merge or tag, dispatch **CI** on the exact candidate
with `qualify_release_candidate` enabled. Linux packs once, inspects all
three assets, and runs the standalone .NET 8 consumer. Inspection rejects
duplicate archive entries, extra package or symbol files, and dependencies
outside the target's expected set. It also checks each Portable PDB's
identifier and SHA-256 against its assembly. The current package does not
bundle a native provider. Both Windows consumers download that same
artifact, check its SHA-256, and verify that .NET 8 runs natively on
the requested architecture. Windows x64 also verifies all three
assembly signatures with `sn.exe -vf`. Neither consumer rebuilds `Fdo`.
Each Go job also checks that package digest and runs its FDO 1.1 cases
against the restored Standard DLL. Repeat qualification on the merged
commit. Staging requires a tagged run that passes all three consumers
and the Go jobs on Linux, Windows x64, and Windows ARM64.

1. Dispatch **CI** on the candidate branch with `preflight_release_version`
   set to the exact candidate version. This runs only the read-only version
   check, even before **Check Fdo release version availability** is registered
   on `main`. An inaccessible feed or API is not evidence that the version is
   available. After approval, push a new version tag for a qualified commit in
   `main`.
   Tag CI runs the managed and NativeAOT matrix and checks the package
   version and source commit against the tag. It requires the Standard,
   .NET 10 and .NET 11 assets, then restores standalone .NET 8 consumers
   of the same tagged package on Linux x64, Windows x64, and Windows ARM64.
   Each checks the loaded Standard DLL hash and runs version-101 replacement recovery and paired
   version-200 enrollment from DI through authenticated `DoneAck`. The
   same tagged package is used for the Go peer matrix. Tag CI uploads the
   package, symbols and SHA-256 checksums as run artifacts. It does not
   publish to any feed.
2. After reviewing the exact artifacts and approving staging, run **Stage
   Fdo in GitHub Packages** from `main` with the version, successful tagged
   CI run ID and approved `.nupkg` SHA-256. It verifies the tag, source
   commit and digest before sending the existing artifact, then checks the
   copy downloaded from the feed. A version collision is an error, not
   evidence that the desired bytes are already staged.

   From a checkout with the tag and `origin/main`, run
   `./eng/Test-ReleaseEvidence.ps1 -Repository marcschier/fdo -Version <version> -RunId <id>`
   to check the same CI-run eligibility without downloading or publishing
   anything. The digest check still runs separately during staging.
3. After publication approval, create the GitHub release from the existing
   tag. Attach the inspected package and symbols. Mark prerelease versions
   as prereleases.
4. Run **Promote Fdo to NuGet.org** from `main` with the exact staged version
   and approved SHA-256. It requires the published GitHub release to
   contain the same `.nupkg` digest, then verifies the download from
   staging before requesting the short-lived trusted publishing token.
   It does not rebuild or ignore duplicate versions.
5. Verify the GitHub release tag and downloads against the approved commit
   and checksums. On the hosted validation runner, run
   `eng/Test-StandardPackageConsumer.ps1 -RestoreFromNuGetOrg` with
   `-Package` pointing to the qualified `.nupkg` and `-WorkDirectory`
   pointing to a fresh scratch path. It downloads the public package,
   verifies its contents and any repository signature, then restores
   from NuGet.org only and repeats the loaded-assembly and protocol checks.

The next preview requires the remaining [FDO 1.1 qualification](Fdo11Coverage.md)
and [FDO 2.0 regression checks](FdoQualification.md). The single package
must contain all three signed assets: `netstandard2.1`, `net10.0`, and
`net11.0`. A standalone .NET 8 app must restore that exact package and
match the loaded Standard DLL to the archive entry by SHA-256. A probe
assembly, a successful compile, or a .NET 8 app referencing the source
project cannot substitute for this check.

The Windows Standard DH14/15 implementation now passes paired
qualification on x64 and ARM64 when the deploying operator provisions
the signed SymCrypt DLL. The diagnostic package contains the managed
binding, not the native DLL. See [host setup](FdoHosting.md) for
installation, admission, and update responsibilities. The tagged
package must repeat both Windows checks.

`0.2.0-preview` remains blocked on two items:
- **EPID10/11.** The archived Intel SDK verifies its own EPID 1.1
  vectors. It does not qualify FDO-framed signing or verification for
  either variant, or supply deployment group trust and revocation material.
  Adopt a provider only after those inputs and evidence are available
  for Device, Owner and Rendezvous.
- **TO2 Error on rejected Device proof.** FDO 1.1 §5.5.6 requires an
  Error when the signature fails verification. The Owner cannot send a
  negotiated-channel Error without deriving keys from the rejected
  proof, and the current policy forbids both that and a clear fallback.
  Completing this item requires authoritative clarification or an agreed
  wire change that preserves the authentication requirement.

Linux Standard revocation uses a separate cache and narrower redirect
rules than modern .NET. See the [FDO 1.1 coverage matrix](Fdo11Coverage.md)
for wire and compatibility gaps. The diagnostic package checks have
passed; the exact release package still needs all three standalone consumers
and the Go peer matrix. Do not merge for release, tag, stage, or publish
a partial preview. Each action requires explicit approval.

Review the [qualification limits](FdoQualification.md) and
[changelog](../CHANGELOG.md) before approving any release.

[Trusted Publishing policy]: https://learn.microsoft.com/nuget/nuget-org/trusted-publishing
[published-preview]: https://www.nuget.org/packages/Fdo/0.1.0-preview
