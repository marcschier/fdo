# Import an installed initial FDO 1.1 Device credential

`Fdo.Initialization.Fdo11InitialDeviceCredential.ImportAuthorized` reconstructs
an already installed **initial** version-101 credential from a protected host
record. It does not run DI, install a credential, or authorize TO1 or TO2.
FDO 2.0 remains the default. This API is a source change after the
`0.2.0-preview` baseline, not a change to an already published package.

## Host contract and inputs

Before calling, verify the record's integrity, provenance and current
installed status, bind the record and key handles to this Device, and fence
stale or concurrent updates. Keep the record authorized and fenced through
use. Supply `Fdo11InitialDeviceCredentialOptions` with:

| Property | Required source and meaning |
|---|---|
| `ProvisioningRecordId` | Nonempty local record ID. Becomes `RunId` for correlation only; it is not DI-completion evidence. |
| `EncodedVoucherHeaderTag` | Exact installed header, including the CBOR byte-string wrapper. |
| `ExpectedDeviceGuid` | Independently trusted 16-byte GUID in FDO wire order, not `Guid.ToByteArray()` order. |
| `EncodedExpectedManufacturerKeyHash` | Independently trusted encoded FDO Hash, including its algorithm, of the exact provisioned manufacturer public-key encoding. |
| `EncodedDeviceCertificateChain` | Exact provisioned leaf-first voucher certificate array. A one-certificate chain is still an array in version 101. |
| `AttestationKey` | Host-reopened local ECDSA handle for this Device. Import inspects only its public identity. |
| `HmacSecret` | Host-reopened opaque `IFdoDeviceInitializeHmacSecret` from the same authorized record. |

Do not construct the independent anchors by hashing or copying the untrusted
header during import. A GUID, manufacturer digest and secret alone cannot
recover omitted header bytes, DeviceInfo or RendezvousInfo. Require an
authorized export or reprovisioning rather than synthesizing missing fields.
Do not put secret bytes in CLI arguments, environment variables, or logs.

The synchronous import validates bounded version-101 encodings and
RendezvousInfo structure, the independent GUID, the ordered chain digest,
the supported signing leaf's public identity against the local key, the DI
Device/manufacturer key-type HMAC selection, the handle's declared algorithm
and size, and the typed digest of the exact encoded manufacturer key. It
does not normalize that key or rewrite the header or RV directives. The
returned credential snapshots the header, GUID and embedded RV metadata;
later mutation of the input buffers does not change it.

These are consistency checks, not PKI trust validation, private-key possession,
or authentication of the HMAC secret. A different secret with identical
metadata can pass import. TO2 must still compute the voucher HMAC over the
Owner's exact header **contents**, excluding the byte-string wrapper, and
verify the voucher and Owner before sending Device proof.

Import performs no HMAC calls, signatures, network requests, DI callbacks or
writes. It does not retain or dispose the supplied attestation key. The
credential retains the HMAC handle; the host owns both handles' lifetime,
disposal and protected persistence. Failure throws instead of returning an
active-looking value. Success represents the credential the host says is
already installed: `Active` does not mean the importer installed it.

The header cannot prove DI completion or distinguish initial provisioning
from replacement. For replacement, retain the separate staging, active-store,
authenticated Device Done2 and Owner commit records required by
`Fdo11ReplacementRecovery`; never substitute this import for that contract.

## GDS consumer handoff

This repository changes only Fdo. The separate opt-in GDS version-101 path
must load the complete protected initial provisioning record and independently
bound Device identity, reopen both handles through host stores, and import
**before opening a connection**. Preserve the existing version-200 path.

Build Device TO1 lookups from the imported credential's provisioned RV bytes.
Import does not decide directive eligibility, select endpoints, resolve DNS
or admit destinations. Apply the existing role and host policy, authenticate
the Rendezvous exchange, and retain the matching TO1 result required by TO2.
Separately authorize credential reuse and the Owner destination before
creating `Fdo11DeviceReuseSession`. Direct bypass requires a valid installed
directive and separate host approval; legacy configuration is not a bypass.

At [OPCFoundation/UA-.NETStandard#5202](https://github.com/OPCFoundation/UA-.NETStandard/pull/5202)
head `a10da59`, the UA-side
`Opc.Ua.Gds.Fdo.Fdo11DeviceEnrollment` wrapper already accepts the imported
`FdoDeviceInitializeCredential`, matching TO1 result, attestation key, devmod
metadata, CSR and handler. Use that wrapper after separate endpoint admission.
It configures its own ServiceInfo module and installs only after wire
completion and validation. Its HTTP wrapper accepts an admitted URI, private
trust and cancellation; it does not accept an approved-IP argument.

Keep GDS certificate trust, CSR/enrollment validation, completion and
installation policy separate from FDO credential consistency. Import neither
issues nor activates an OPC UA certificate and does not add an enrollment
module or trust provider.

## Qualification handoff

The upstream fixtures must import real DI output for HMAC-SHA-256 and
HMAC-SHA-384, reopen non-exporting handles, and exercise the exact encoded
header/RV/identity and failure boundaries. The standalone .NET 8 package
consumer must load the exact signed packed Standard asset, reconstruct from
persisted bytes, complete certificate-backed version-101 TO1 and TO2 reuse
through authenticated Done2 against the paired upstream roles, and leave the
credential unchanged. Rejection must not automatically switch protocol
versions. Retain the version-200 default and replacement-recovery scenarios.
Use the existing hosted Standard platform matrix and modern managed and
NativeAOT jobs; paired tests are not independent-peer qualification.

The GDS acceptance run is separate: use a provisioned Device and separately
hosted Owner and Rendezvous, record their admitted endpoints and trust
configuration, and check that any installed enrollment certificate is the
one actually used for the subsequent OPC UA connection. Record the exact
Fdo package version and assembly digest, UA revision, provisioning fixture
identity (not secrets), TO1 result binding, authenticated Done2 and unchanged
FDO credential. The upstream paired fixtures cannot establish that GDS
installation or OPC UA connection behavior.
