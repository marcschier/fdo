# Changelog

## 0.2.1-preview

- Add authorized import of an already installed initial FDO 1.1 Device
  credential, preserving the exact voucher header and RendezvousInfo.
  Bind the provisioned Device GUID, Manufacturer key digest, certificate
  chain and local attestation identity without signing, connecting or
  writing to storage.
- Qualify imported credentials through TO1 and TO2 with managed tests,
  NativeAOT and standalone .NET 8 consumers of the exact signed package.
- Document the host provisioning contract and GDS consumer handoff.
  Deployed GDS certificate installation remains a separate acceptance step.

## 0.2.0-preview

- Add opt-in FDO 1.1 Device Initialize, voucher transfer and signed return,
  TO0 registration, TO1 discovery, and protected TO2 reuse and replacement.
  FDO 2.0 remains the default. The preview does not support EPID10 or EPID11.
- Include a signed `netstandard2.1` assembly alongside `net10.0` and
  `net11.0`. See the [qualified platforms](docs/FdoQualification.md).
- Add version-101 TCP and TLS bindings, bounded authenticated ServiceInfo
  with host-defined handlers, and phase-aware Error reporting.
- Add RSA Owner certificate-chain validation and RSA-PSS ownership over
  supported finite-field DH. RSA-PSS keys are not used for OAEP.
- Add opt-in FDO 1.1 DH14/15 on Windows x64 and ARM64 in the Standard asset
  using host-provisioned SymCrypt. No native DLL is bundled or downloaded.
- Decode compressed P-256 and P-384 COSE EC2 Owner keys in FDO 1.1
  without rewriting the signed voucher bytes.
- Qualify replacement recovery across process restarts. A completed
  credential is available for resale only with a persisted authenticated
  Done2. Hosts still own durable storage and recovery policy.
- Separate release qualification, GitHub Packages staging, and NuGet.org
  promotion. The release requires all three signed assemblies and proof
  that .NET 8 loads the exact packed Standard assembly.

See the [FDO 1.1 coverage matrix](docs/Fdo11Coverage.md) for verified paths
and known limits.

## 0.1.0-preview

- Add paired FDO 2.0 Device Initialize, voucher transfer, and direct and
  delegated Rendezvous exchanges.
- Add protected paired enrollment with credential reuse and replacement, and
  selected `fdo.csr` operations. See [qualification and support](docs/FdoQualification.md)
  for protocol and platform limits.
- License the project under MIT and include the license in the NuGet package.
- Add runnable Device initialization and voucher transfer samples for
  in-process and HTTP loopback transports.
