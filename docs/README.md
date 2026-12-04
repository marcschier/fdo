# FDO documentation

The existing samples run FDO 2.0. Start with the
[in-process sample](../samples/Fdo.InProcess/README.md) to initialize a
Device and transfer its voucher. The
[HTTP loopback sample](../samples/Fdo.HttpLoopback/README.md) shows how to
connect the same roles through the HTTP binding. For the opt-in FDO 1.1
development paths, start with [Choose a protocol version](FdoHosting.md#choose-a-protocol-version).

| Topic | What it covers |
|---|---|
| [Host the FDO roles](FdoHosting.md) | Public role APIs, callbacks, message limits, and host responsibilities. |
| [Integration design](FdoIntegrationDesign.md) | Trust boundaries, state transitions, and paired wire choices. |
| [Host recovery](FdoHostRecovery.md) | Reconcile uncertain storage, installation, and delivery outcomes. |
| [Initial FDO 1.1 credential import](Fdo11InitialCredentialImport.md) | Import an already installed initial credential and hand it to the separate GDS consumer. |
| [Private HTTPS trust](FdoPrivateHttpsTrust.md) | Trust a private CA without changing machine trust stores. |
| [Delegated Rendezvous](FdoDelegatedRendezvous.md) | Registration authority, source admission, and paged discovery. |
| [Offline Delegate status](FdoOfflineDelegateRevocation.md) | Verify status evidence before accepting delegated authority. |
| [Voucher X5CHAIN](FdoVoucherX5Chain.md) | Encode and verify certificate-chain Owner keys. |
| [Qualification and support](FdoQualification.md) | Evidence by platform and role, including NativeAOT and peer limits. |
| [Interoperability probe](../interop/README.md) | Run the pinned Go peer against the .NET Device in isolation. |
| [Base Profile audit](FdoBaseProfileAudit.md) | Requirements and remaining support gaps. |
| [FDO 1.1 coverage matrix](Fdo11Coverage.md) | FDO 1.1 requirements and evidence still needed. |
| [Changelog](../CHANGELOG.md) | User-visible changes by version. |
| [Build and release](FdoRelease.md) | Signed assembly identity, local package checks, and gated publication. |
