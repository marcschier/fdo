# Fdo

Fdo is a FIDO Device Onboard library for .NET. FDO 2.0 remains the default;
FDO 1.1 is opt-in. Your application supplies peer and destination authorization,
credential storage, and recovery policy. The library handles wire encoding,
signature verification, and protocol state.

This preview package is intended for evaluation. See the coverage matrices
for supported exchanges, platforms, and independent peer results. These
results are not FIDO certification. Fdo is MIT-licensed; see `LICENSE` in
the package.

Start with the [loopback example](https://github.com/marcschier/fdo#quick-start). See the
[hosting guide](https://github.com/marcschier/fdo/blob/main/docs/FdoHosting.md)
for the public role APIs and callbacks, and the
[qualification notes](https://github.com/marcschier/fdo/blob/main/docs/FdoQualification.md)
for FDO 2.0 paths and platform limits. The
[FDO 1.1 coverage matrix](https://github.com/marcschier/fdo/blob/main/docs/Fdo11Coverage.md)
records version-101 qualification separately.
