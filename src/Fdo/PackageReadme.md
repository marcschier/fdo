# Fdo

Fdo is a FIDO Device Onboard library for .NET. Your application supplies
peer and destination authorization, credential storage, and recovery
policy. The library handles wire encoding, signature verification, and
protocol state.

The [published `0.1.0-preview`][published] targets .NET 10 and 11 with
selected **FDO 2.0** exchanges (wire version 200). FDO 2.0 remains the
default. The development branch adds opt-in **FDO 1.1** exchanges (wire
version 101) for the unreleased `0.2.0-preview`; neither those changes
nor the planned `netstandard2.1` asset are in `0.1.0-preview`.
The development branch has qualified the Standard asset in a diagnostic
package on .NET 8. The release still requires EPID10 and EPID11
qualification and verification of the exact release package.

The preview is for evaluation, not FIDO certification. Fdo is
MIT-licensed; see `LICENSE` in the package.

Start with the [FDO 2.0 loopback example][example] and the
[hosting guide for the published preview][hosting]. The
[FDO 1.1 coverage matrix][coverage] at the verified development commit records
version-101 evidence and remaining gaps. See the
[qualification notes][qualification] for the published preview's
paired paths and platform limits.

[published]: https://www.nuget.org/packages/Fdo/0.1.0-preview
[example]: https://github.com/marcschier/fdo/tree/v0.1.0-preview/samples/Fdo.HttpLoopback
[hosting]: https://github.com/marcschier/fdo/blob/v0.1.0-preview/docs/FdoHosting.md
[coverage]: https://github.com/marcschier/fdo/blob/c74ca3e9040f6a4a5f14fd842bc050e4d9d3f134/docs/Fdo11Coverage.md
[qualification]: https://github.com/marcschier/fdo/blob/v0.1.0-preview/docs/FdoQualification.md
