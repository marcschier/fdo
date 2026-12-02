# FDO for .NET

A FIDO Device Onboard (FDO) library for .NET. Run the Device, Manufacturer,
Owner, and Rendezvous roles over HTTP or HTTPS, or supply your own transport.
Licensed under the [MIT License](LICENSE).

## Protocol versions

| Version | Availability |
|---|---|
| [FDO 2.0][fdo20] (wire version 200) | Default. The [published `0.1.0-preview`][published] targets .NET 10 and 11 and covers selected paired paths. |
| [FDO 1.1][fdo11] (wire version 101) | Opt-in on the development branch, not in `0.1.0-preview`. See the [coverage matrix](docs/Fdo11Coverage.md) for implemented paths, unchanged peer results, and gaps. |

The `0.2.0-preview` candidate includes `netstandard2.1`, `net10.0`,
and `net11.0`. It covers selected certificate-backed exchanges and does
not support EPID10 or EPID11. It does not claim full qualification for
either protocol version.

## What it does

- Initialize a Device and transfer its ownership voucher.
- Register and discover an Owner. FDO 2.0 also has opt-in delegated
  discovery and paging for paired peers.
- Enroll the Device over protected TO2 and retain or replace its FDO credential.

Your application authorizes peers and destinations and supplies credential
storage. The library handles messages, signatures, and protocol state.

## Quick start

The existing samples use **FDO 2.0**. Install the .NET 11 SDK and the
.NET 10 runtime. From the repository root, initialize a Device and
transfer its voucher in process:

```powershell
dotnet run --project samples/Fdo.InProcess --framework net10.0
```

The sample uses ephemeral keys. Look for `FDO initialization complete`.
Try the [HTTP loopback sample](samples/Fdo.HttpLoopback/README.md) to host
the Manufacturer over HTTP.

To build the library and test project together:

```powershell
dotnet build Fdo.slnx
```

## Documentation

- [Documentation index](docs/README.md): hosting, recovery, trust, and integration.
- [Host the FDO roles](docs/FdoHosting.md#choose-a-protocol-version): choose a version and matching role APIs.
- [Qualification and support](docs/FdoQualification.md): tested paths and limitations.
- [Changelog](CHANGELOG.md)

[fdo20]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v2.0-20260402/FIDO-Device-Onboard-PS-v2.0-20260402.html
[fdo11]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html
[published]: https://www.nuget.org/packages/Fdo/0.1.0-preview
