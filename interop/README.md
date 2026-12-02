# FDO interoperability probes

## FDO 1.1 candidate

`bash interop/build-go-peer-v11.sh <output-binary>` prepares the
[unmodified upstream Go example](https://github.com/fido-device-onboard/go-fdo/tree/65061850e1c91a2cfe83c2dea748989a7e70c110)
with Go 1.26.10. The builder checks the source archive digest and does not
apply any of the patches below. When cross-building for the Windows
DH prototype, it overlays only the CLI's Linux-only TPM helper with a
software-key-only stub. The normal Linux build is unchanged.

Use a separate artifact directory to try the certificate-backed Device
Initialize exchange without running TO1 or TO2:

```bash
bash interop/build-go-peer-v11.sh "$PWD/bin/interop-v11/fdo-go-peer"
dotnet publish interop/Fdo.PeerProbe -c Release -o bin/interop-v11/probe
bash interop/run-go-peer.sh "$PWD/bin/interop-v11" --fdo11-di
```

The probe reports `version=101 phase=DI outcome=complete` only after it
installs the fixture credential. It does not follow the voucher's
rendezvous instructions in this mode. Pass `--fdo11-to1` instead to query
the same loopback server and check its untrusted HTTP redirect. This mode
does not follow the redirect or start TO2.

The `diagnose_standard_package` CI dispatch also restores the exact
diagnostic archive in a standalone .NET 8 probe. It checks the loaded
`netstandard2.1/Fdo.dll` hash inside each peer container and runs all 19
existing FDO 1.1 fixtures. The Go source and revision are unchanged.

Four separate RSA-PSS replacement fixtures use the same archive with a
test-only key decoder overlaid into the Go peer. They run PS256/DH14
and PS384/DH15 with the Manufacturer and current Owner keys encoded as
constrained SPKI or signing-only `COSE_Key`. All four save a replacement
credential with an SPKI Owner key. The upstream COSE verifier, DH
exchange, FDO state machine, and credential writer are unchanged. These
fixtures do not qualify either RSA-PSS encoding with unmodified Go.

Pass `--fdo11-di-reverse` to run version-101 Device Initialize with the
unmodified Go Device and .NET Manufacturer. The fixture verifies the Device's
P-256 CSR and confirms voucher retention and `DI.Done` handoff. It then
checks that Go saved an active credential with the same GUID, manufacturer
key hash, and loopback rendezvous directive, and that its secret reproduces
the voucher HMAC. The credential stays in disposable container scratch
storage and is not printed. This mode does not start TO1 or TO2.

Pass `--fdo11-di-cose-reverse` for the same exchange with the Go Device
requesting the standardized COSE key format. The .NET Manufacturer sends
an uncompressed P-256 EC2 key and the fixture checks that the installed
credential hashes that exact encoding and reproduces the retained HMAC.

Pass `--fdo11-to1-reverse` to continue from reverse DI. A .NET Owner registers
the voucher with .NET Rendezvous. The pinned Go Device then performs TO1
and stops without connecting to the Owner. The fixture checks the final
response handoff and that TO1 returned the exact registered redirect.

Pass `--fdo11-replace-reverse` to let the Go Device follow the redirect and
run ECDH256/AES-128-GCM TO2 with a .NET Owner. The fixture requires a
replacement voucher commit and Done2 handoff, then reopens the Go credential
and checks the new GUID, rendezvous directive, Owner key hash, and matching
voucher HMAC. The Go CLI preserves its existing HMAC secret. The fixture
does not qualify fresh secret generation or durable .NET Owner storage.

Pass `--fdo11-to0` to initialize a fresh voucher in .NET, register it over
HTTP with the unmodified Go Rendezvous server, and look it up in a separate
TO1 session. The fresh GUID and expected Owner address distinguish this
registration from the example's pre-seeded records. The [wire TO0 run][go-to0-run]
checked the accepted registration lifetime and the returned address without
following it.

Pass `--fdo11-to0-reverse` to run the opposite wire exchange. The unmodified Go
example generates an ephemeral Owner key and imports a fresh certificate-backed
voucher extended to that key. The Go Owner then registers by HTTP with the .NET
Rendezvous. The probe checks the bounded registration lifetime, retained voucher
identity and certificate chain, and final HTTP handoff. A separate .NET Device
TO1 exchange must retrieve the exact stored signed redirect. It checks the
advertised destination without following it. This fixture uses an in-memory
registration store and does not qualify persistence, a Go Device, or TO2.

Pass `--fdo11-to0-rsa-reverse` to run the same registration and lookup
with a voucher extended to the Go Owner's RSA2048RESTR key. The Device
attestation certificate remains P-256. This mode exercises the .NET
Rendezvous role's RSA voucher and redirect checks, not RSA TO2.

Pass `--fdo11-to0-rsa-chain-reverse` to use RSA2048RESTR X5CHAIN
with a leaf and issuer for each Owner. .NET Rendezvous checks the
current Owner chain against an independently configured private root.
The [single-certificate diagnostic](https://github.com/marcschier/fdo/actions/runs/46485917768/job/142085334351)
stopped before TO0: the unchanged Go Owner expects a certificate array
and does not accept a single-certificate byte string.

The **Go peer interoperability** workflow runs each mode as a separate job.

Pass `--fdo11-replace` to run the unmodified Go Owner without credential
reuse and with AES-128-GCM. Pass `--fdo11-replace-gcm256` for the same
exchange with AES-256-GCM. The probe checks Device activation and authenticated `Done2` using
an in-memory fixture host. The [replacement run][go-replacement-run] passed
against the unmodified Go Owner; it does not qualify durable recovery or resale.

The `--fdo11-replace-asym` and `--fdo11-replace-dh` diagnostic modes request
an RSA2048RESTR voucher with a P-256 Device certificate. The [pinned Go run][go-rsa-run]
completed DI and TO1, then rejected both modes at HelloDevice. Its TO2 Owner
requires the Device signature type to match the voucher manufacturer key type.
FDO 1.1 §3.6.5 permits ECDSA Device attestation with an RSA Owner. The
fixtures leave Go unchanged and do not count as passing RSA or DH interop.

The [reverse RSA and DH fixtures][go-reverse-rsa-dh] use the unchanged Go
P-256 Device and the .NET Manufacturer, Rendezvous and Owner. They complete
replacement with RSA2048RESTR using ASYMKEX2048 or DHKEXid14, or with a
3072-bit RSAPKCS Owner using ASYMKEX3072 or DHKEXid15. All four check Done2,
the Owner commit, and the saved Go credential against the replacement voucher.

The `--fdo11-replace-mixed-reverse` diagnostic provisions an unchanged Go
P-256 Device against a .NET P-384 Manufacturer and Owner. In the [hosted
attempt][go-mixed-reverse], DI ended with an FDO Error before TO2. The pinned
Go Device [chooses SHA-256 from the smaller key size][go-hash-selection],
whereas the [FDO 1.1 hash selection table][fdo11-hash-selection] specifies
SHA-384/HMAC-SHA384 for this pairing and marks it not recommended. The
fixture does not relax DI to reach TO2.

The [mixed-curve reuse fixtures][go-mixed-reuse] isolate TO2 from that
DI difference. They provision matching test credentials and vouchers with
SHA-384/HMAC-SHA384, then run the unchanged Go Device through TO1 and TO2.
The P-256 Device uses ECDH384 with a P-384 .NET Owner; the P-384 Device uses
ECDH256 with a P-256 .NET Owner. Both use A128GCM and check protected Done2
and an unchanged credential file. Neither qualifies mixed DI or replacement.

The `--fdo11-reuse` mode is a diagnostic reproduction, not a passing
fixture. The [isolated run][go-reuse-run] accepted the protected SetupDevice
and ServiceInfo Ready exchange, but the Go example returned an unexpected
message type on the first DeviceServiceInfo request. In the pinned Go
source, credential reuse skips storing a replacement GUID, while the
ServiceInfo context requires one. The fixture does not patch the peer or
treat the rejection as success and has not verified protected Done2.

The [reverse reuse fixture][go-reverse-reuse] passes the unchanged Go
Device through protected Done2 with the .NET Owner using ECDH256/A128GCM.
It rejects the CLI's TO2 failure log even if the process exits successfully
and checks that the saved credential is byte-for-byte unchanged.

## FDO 2.0 adapted fixture

This probe runs the FDO .NET Device against the public Go example
Manufacturer, Rendezvous, and Owner roles. It pins the
[Go reference candidate](https://github.com/bkgoodman/go-fdo/tree/930d18f414353903e8e9b847cb2cf3d37e0497ce)
and archive SHA-256. The peer is Apache-2.0; the runner fetches it for
validation rather than copying it into the repository or package.

The build configures the example to send no vendor flags and omits its
delay-only test directive. The runner advertises `rvserver.local` for
Device Initialize, but the probe admits only that name and port and
connects to `127.0.0.1` without a DNS lookup. For the direct FDO 2.0
fixture, the Go Owner writes a fifth address field, `RVPref`, as CBOR
null before signing the redirect. This follows the non-delegated prose
in [FDO 2.0 §3.3.17][rv-address]; the CDDL lists the field as a map.
The [build-time patch](go-peer-direct-rvpref.patch) applies only to the
downloaded test peer and leaves the upstream pin unchanged. The
Rendezvous Server does not change the signed address.

For `TO2.OVNextEntry20`, the [fixture patch](go-peer-ov-next-entry.patch)
embeds the tagged voucher entry directly, as [FDO 2.0 §5.5.9][ov-next-entry]
specifies. The unpatched Go example puts an extra byte string around it.
The patch does not change the signed voucher entry.

For protected TO2, the fixture's A256GCM sender and receiver use the same
role-separated counters as the .NET paired profile. The fresh fixture
process accepts one session and at most 64 protected request/response
pairs. The upstream example uses random IVs; the .NET policy is unchanged.
The [fixture Owner module](go-peer-simple-enrollment.go) activates `fdo.csr`
and handles one P-256 simple-enrollment request using the paired Base64
text convention. It checks the CSR signature and issues a certificate
from the fixture's ephemeral CA.

On Linux x64, install Go 1.26.10, the .NET 11 SDK, Git, and Docker or Podman.
From the repository root, prepare the artifacts, then run them together
with only loopback networking:

```bash
bash interop/build-go-peer.sh "$PWD/bin/interop/fdo-go-peer"
dotnet publish interop/Fdo.PeerProbe -c Release -o bin/interop/probe
bash interop/run-go-peer.sh "$PWD/bin/interop"
```

Set `CONTAINER_ENGINE=podman` for Podman. The build downloads the pinned
peer and Go modules. The run uses a separate container with no external
network, a read-only artifact mount, and a disposable database. Do not
give the probe production credentials or enable peer debug logging.

The probe reports each completed phase and stops at the first rejection.
A passing run prints `phase=TO2 outcome=complete` after authenticating
`DoneAck20` and installing the enrollment certificate. The Device matches
the issued key to the synthetic CSR; that check is not production
certificate trust policy.

The [unconfigured Go example](https://github.com/marcschier/fdo/actions/runs/45828125680)
sent an unsolicited vendor flag. With that flag disabled in isolation,
the Device rejected the missing `rvserver.local` directive. The configured
fixture completes DI, including credential installation, and TO1.
The .NET Device accepts the mixed `TO1.HelloRVAck` capabilities and reads
the five-field `TO1.RVRedirect` address without following it outside
loopback. With the voucher envelope, counter and enrollment fixture
changes, the isolated ECDH256/A256GCM exchange completes TO2 with
credential reuse. This qualifies the configured fixture only. It does
not demonstrate compatibility with the unmodified Go peer or establish
FDO Base Profile conformance.

[rv-address]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v2.0-20260402/FIDO-Device-Onboard-PS-v2.0-20260402.html#rvto2addr
[ov-next-entry]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v2.0-20260402/FIDO-Device-Onboard-PS-v2.0-20260402.html#MSGT2-63
[go-reuse-run]: https://github.com/marcschier/fdo/actions/runs/46384436462/job/141731118034
[go-reverse-reuse]: https://github.com/marcschier/fdo/actions/runs/46731391450/job/142943420899
[go-replacement-run]: https://github.com/marcschier/fdo/actions/runs/46389450274/job/141747957562
[go-to0-run]: https://github.com/marcschier/fdo/actions/runs/46395278438/job/141767609297
[go-rsa-run]: https://github.com/marcschier/fdo/actions/runs/46402796747
[go-reverse-rsa-dh]: https://github.com/marcschier/fdo/actions/runs/46730751650
[go-mixed-reverse]: https://github.com/marcschier/fdo/actions/runs/46729369575/job/142936368470
[go-mixed-reuse]: https://github.com/marcschier/fdo/actions/runs/46736825888
[go-hash-selection]: https://github.com/fido-device-onboard/go-fdo/blob/65061850e1c91a2cfe83c2dea748989a7e70c110/voucher.go#L537-L555
[fdo11-hash-selection]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#hashhmac
