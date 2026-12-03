# Fdo

Fdo is a FIDO Device Onboard library for .NET. Your application supplies
peer and destination authorization, credential storage, and recovery
policy. The library handles wire encoding, signature verification, and
protocol state.

The [published `0.1.0-preview`][published] targets .NET 10 and 11 with
selected **FDO 2.0** exchanges (wire version 200). FDO 2.0 remains the
default. `0.2.0-preview` adds opt-in certificate-backed **FDO 1.1**
exchanges (wire version 101) and a `netstandard2.1` asset alongside
`net10.0` and `net11.0`. The Standard asset has diagnostic evidence on
.NET 8 for Linux x64 and Windows x64 and ARM64. EPID10 and EPID11 are
not supported.

The preview is for evaluation, not FIDO certification. Fdo is
MIT-licensed; see `LICENSE` in the package.

Start with the [FDO 2.0 loopback example][example] and the
[hosting guide for the published preview][hosting]. The
[FDO 1.1 coverage matrix][coverage] at the verified development commit records
version-101 evidence and remaining gaps. See the
[qualification notes][qualification] for tested paths and platform limits.

[published]: https://www.nuget.org/packages/Fdo/0.1.0-preview
[example]: https://github.com/marcschier/fdo/tree/v0.1.0-preview/samples/Fdo.HttpLoopback
[hosting]: https://github.com/marcschier/fdo/blob/v0.1.0-preview/docs/FdoHosting.md
[coverage]: https://github.com/marcschier/fdo/blob/c74ca3e9040f6a4a5f14fd842bc050e4d9d3f134/docs/Fdo11Coverage.md
[qualification]: https://github.com/marcschier/fdo/blob/main/docs/FdoQualification.md
