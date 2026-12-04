# FDO 1.1 requirements and evidence

The target is the [FDO 1.1 Proposed Standard, April 19, 2022][spec],
including the standardized options. The library implements the version-101
paths identified below, not the complete FDO 1.1 profile. FDO 2.0 remains
the default, and its tests do not count as 1.1 evidence.
`0.2.0-preview` covers selected certificate-backed paths and does not
support EPID10 or EPID11. For API and transport selection,
see the [FDO 1.1 hosting steps](FdoHosting.md#fdo-11-wire-version-101-unreleased).
For version-200 evidence, see [qualification and support](FdoQualification.md).

The source also provides an explicit [initial credential import](Fdo11InitialCredentialImport.md).
It checks exact provisioning bytes and independent identities without running DI
or installing a credential. It is not replacement recovery or evidence that the
separate GDS consumer has completed enrollment.

The Base Profile assigns different minima by role. For example, an Owner
must support all applicable Base Profile TO2 cryptographic combinations;
a Device must support at least one. This project's full-options scope
goes beyond the Device minimum. Intel EPID 1.0 and 1.1 verification is a
Base Profile requirement for Rendezvous and Owner, not just an optional
extension. Treat provider availability as a requirement, not a way to
remove those rows.

| Specification | Requirement or option | Roles | Current gap and required evidence |
|---|---|---|---|
| [§§1.1, 2.1, 4.1][version] | Version 101, request and response ordering, message type and length bounds | All | HTTP and stream bindings select version 101 explicitly. Role and framing tests reject unexpected versions and oversized or truncated messages. Audit limits at each TO2 transition and keep version 200 as the default. |
| [§1.5.1][profile], [§4.3][transport] | HTTP and HTTPS: Rendezvous TO0/TO1, Owner TO0/TO2, Device TO1/TO2 (at least one on Device) | Device, Owner, Rendezvous | Client and server bind to version 101 and carry a session token across requests. The TO2 Owner finishes after handing off Done2. Paired replacement fixtures exercise live HTTP and, on Linux, rejection of an untrusted HTTPS certificate followed by successful replacement with the configured private CA. Error policy remains open. |
| [§§3.3.1, 4.2][transport] | Five-element StreamMsg, prescribed length encoding, TCP and TLS streams | All where a stream is used | `Fdo11Stream` binds one DI, TO0, TO1, or protected TO2 session to a host-owned TCP or authenticated TLS stream. The codec caps the entire frame at 65535 bytes. The paired DI-through-TO2 fixture exercises TCP across the hosted OS matrix and authenticated TLS on Linux. A separate [packed .NET 8 fixture][standard-packed-stream] verifies protected TO2 replacement on Windows and Linux over both TCP and host-authenticated TLS, using the initial Owner bypass. Independent peer coverage remains HTTP-only. |
| [§§3.1–3.3][encoding] | CBOR primitives, COSE, EAT, public key formats, hash/HMAC, nonce, GUID, address and IV types | All | Audit each 1.1 encoding and array or map constraint. Preserve authenticated bytes; use authoritative byte vectors where available. |
| [§§1.5.2, 3.5; Appendix B][attestation] | ECDSA P-256/P-384, X.509/X5CHAIN and certificate trust | Device, Manufacturer, Owner, Rendezvous | Qualify both curves and encodings. Test the credential chain and reject incorrect signer, nonce, or certificate binding. |
| [§§1.5.2, 3.5.1; Appendix D][epid] | EPID10 and EPID11 attestation | Device, Owner, Rendezvous | Provider not selected. Exercise real signing and verification, the variant-specific eA/eB and signature encodings, and group or revocation policy. Use known-good and rejection vectors for each variant. |
| [§§1.5.3, 3.3.4, 3.4.2–3.4.3][voucher] | Create, persist, transfer and extend 1.1 vouchers; SHA-256/384, HMAC-SHA-256/384, RSA2048RESTR and RSAPKCS, both ECDSA curves, and other standardized encodings/options where applicable | Manufacturer, supply-chain host, Owner | Version-101 transfer supports SPKI, leaf-first ECDSA and RSA X5CHAIN, and public COSE_Key for P-256/P-384 EC2 and RSA. The EC2 decoder accepts compressed or uncompressed points. [Packed RSA-PSS fixtures][standard-packed-pss-go] used SPKI and COSE_Key with a test-only Go decoder. Version 200 does not opt into COSE_Key, RSA-PSS, or RSA X5CHAIN. Device and Rendezvous hosts can validate the current voucher Owner's X5CHAIN against an independent private root; past-Owner certificate policy is separate. |
| [§§3.4.4–3.4.6][voucher] | Voucher recovery/reset and party-specific validation | Device, Manufacturer, Owner, Rendezvous | Device TO2 checks installed anchors and the voucher HMAC; Owner and Rendezvous check certificate trust and the ordered entries before accepting the voucher. Go fixtures exercise voucher validation on the Device and direct TO0. `RestoreFdo11ReturnedVoucher` checks a signed return and restores the first earlier prefix without changing the Device. [Local process-termination tests][recovery-ci] cover replacement recovery. Factory reset and credential custody belong to the host. |
| [§§3.3.13–3.3.14, 3.7][rendezvous] | Role-scoped RendezvousInfo, addresses, transport choice, delays, bypass, TLS certificate hash directives and external information | Device, Owner | Role-scoped discovery supports HTTP(S), TCP and TLS, plus explicit delays. HTTPS lookup and direct TO2 bypass check the Device's SHA-256 leaf pin in addition to normal TLS trust. The stream bypass checks the actual peer leaf of the host-authenticated TLS stream. Built-in runners reject authority pins when they cannot identify the server-supplied certificates used in the validated chain. Hosts with that evidence can use `RunWithAuthenticatedBypassPeerAsync` on a transport bound to the same TLS connection. Bypass exposes `RVExtRV` for host-defined mechanisms and allows direct TO2 with a zero-entry voucher only for the authenticated initial Owner. |
| [§5.1.1][messages] | Error 255 encoding, error codes, termination and handling before/after session protection | All | DI, TO0 and TO1 bindings validate received Errors against the preceding message. HTTP hosts can retain completed bindings briefly for one correlated Error. An opt-in TO2 HTTP binding accepts only a protected Error naming Done2. Stream hosts can set a bounded post-final read and never acknowledge an Error. The Manufacturer rejects malformed DI bodies before invoking the host callback for that turn. Rendezvous returns `RESOURCE_NOT_FOUND` for missing or expired TO1 registrations and rejects malformed Hello, invalid OwnerSign or invalid TO1 proof. The TO2 Owner can reject Hello or a voucher-entry request with a clear Error and an authenticated protected request with a sealed Error. The Device sends a protected Error when it rejects authenticated SetupDevice, OwnerServiceInfoReady, OwnerServiceInfo, or Done2. It sends nothing when authentication fails. A final Error does not undo a write. Other automatic Error turns remain open. |
| [§5.2.1][messages] | DI.AppStart (10) | Device, Manufacturer | Version-101 roles exchange one field without 2.0 capabilities. Both the [Go Manufacturer][peer-di] and the [Go Device][peer-reverse-di] fixtures reach installation. The reverse fixture checks the saved active credential against the retained .NET voucher. |
| [§5.2.2][messages] | DI.SetCredentials (11) | Manufacturer, Device | The Device checks the version-101 header and stages credentials through the host before SetHMAC. The Manufacturer can encode the initial ECDSA Owner key as X5CHAIN or uncompressed COSE EC2. The credential hashes the exact encoded key, not normalized SPKI. Non-certificate attestation remains open. |
| [§5.2.3][messages] | DI.SetHMAC (12) | Device, Manufacturer | Use the exact encoded header contents, excluding the byte-string wrapper. This follows §3.4.2 and the pinned Go peer; the wording in §5.2.2 refers more broadly to the message body. Test both algorithms and reject a wrapper-inclusive HMAC. |
| [§5.2.4][messages] | DI.Done (13) | Manufacturer, Device | Version-101 certificate-backed ECDSA roles use host persistence and installation callbacks. The .NET Device completed DI over HTTP with the [unmodified Go Manufacturer][peer-di]. Other attestation options remain open. |
| [§§5.3.1–5.3.2][messages] | TO0.Hello (20), HelloAck (21) | Owner, Rendezvous | The 1.1 path exchanges the empty Hello and a fresh server nonce in HelloAck. The Owner reports a malformed HelloAck before sending OwnerSign. The [paired fixture][paired-resale] checks that changing the challenge prevents registration. |
| [§5.3.3][messages] | TO0.OwnerSign (22) | Owner, Rendezvous | The signed redirect includes the hash of the exact TO0 data and uses empty 1.1 external AAD. The paired .NET Rendezvous checks voucher authority, signature, data hash, address list, and session nonce before storing the redirect. The [wire fixture][peer-to0] also sends OwnerSign to the unmodified Go Rendezvous. |
| [§5.3.4][messages] | TO0.AcceptOwner (23) | Rendezvous, Owner | Wire TO0 passed with a [.NET Owner and Go Rendezvous][peer-to0] and with an unmodified Go Owner registering with .NET Rendezvous using [ECDSA][peer-reverse-to0] or [RSA2048RESTR SPKI][peer-reverse-rsa-to0]. The reverse fixtures check the stored record and handoff, then retrieve the exact signed redirect in a separate TO1 exchange with an ECDSA Device. Versions 101 and 200 require separate stores. |
| [§§5.4.1–5.4.2][messages] | TO1.HelloRV (30), HelloRVAck (31) | Device, Rendezvous | The roles look up the GUID and exchange a fresh nonce and `SigInfo` without 2.0 capabilities. The Device sends a terminal Error for a malformed HelloRVAck or changed attestation type. The paired and [Go Rendezvous][peer-to0] fixtures complete lookup. |
| [§5.4.3][messages] | TO1.ProveToRV (32) | Device, Rendezvous | The Rendezvous role verifies the ECDSA proof, nonce, and UEID with the key bound to the registration before returning the redirect. The [unmodified Go Device][peer-reverse-to1] used its DI credential to retrieve the exact stored redirect from .NET Rendezvous. Other attestation forms remain open. |
| [§5.4.4][messages] | TO1.RVRedirect (33) | Rendezvous, Device | The certificate-backed server returns the original signed blob after a valid ECDSA proof. The Device exposes ordered HTTP(S), TCP and TLS candidates as untrusted and verifies the redirect against the voucher-proven Owner key during TO2. The [Go fixture][peer-replacement] exercised HTTP; the paired fixture checks mixed address order. |
| [§§3.6.1–3.6.3, 3.6.5][kex] | ECDH256/384, DHKEXid14/15, ASYMKEX2048/3072 and applicable key combinations | Device, Owner | The exchange follows the voucher Owner key, independent of the Device attestation curve. On Linux, the unchanged Go Device completed [RSA/DH replacement][peer-reverse-rsa-dh-to2] and [reuse with both mixed ECDH curve pairings][peer-reverse-mixed-pairings]. The mixed-curve fixtures provision credentials outside Go DI. Linux DH accepts short public values and normalizes them before validation and agreement. |
| [§3.6.4 and §4.4][kex] | 1.1 KDF and protected bodies: AES-GCM, AES-CCM, CBC/CTR with HMAC | Device, Owner | The Device defaults to AES-128-GCM. The ECDH roles also support AES-256-GCM, both CCM key and nonce lengths, and CBC/CTR with HMAC-SHA-256/384 on supported platforms. The [Go AES-256-GCM fixture][peer-gcm256] verified replacement through Done2. CBC/CTR use the 1.1 Appendix C COSE algorithm IDs and §4.4 IV rules. The pinned Go peer uses different inner IDs and random CTR IVs per message, so paired tests cover CBC/CTR. Other key exchanges remain open. |
| [§§5.5.1–5.5.2][messages] | TO2 bounds and HelloDevice (60) | Device, Owner | The roles send and check one selected KEX/cipher pair without 2.0 capabilities. The Owner returns `RESOURCE_NOT_FOUND` if the request names a different Device. Zero selects the default. Stream roles reserve nine bytes for the tokenless TO2 envelope at the frame ceiling; the HTTP Owner advertises the binding's configured receive limit. `ProveOVHdr` uses the default send limit; subsequent Owner bodies, including protected responses, must fit the Device's advertised receive limit. |
| [§5.5.3][messages] | TO2.ProveOVHdr (61) | Owner, Device | The Owner signs the exact HelloDevice transcript. The Device binds the proof to the installed credential, ordered entries, and any TO1 redirect before using the exchange key. The Device can send a terminal clear Error for a malformed proof or entry before sending ProveDevice. Paired bypass also exercises a zero-entry voucher with the initial Owner key. |
| [§§5.5.4–5.5.5][messages] | TO2.GetOVNextEntry (62), OVNextEntry (63) | Device, Owner | The Device requests entries in order and verifies the exact signed entries before accepting the Owner. If voucher or Owner validation fails before key exchange, it can send a clear Error naming the last voucher response without sending its own proof. The zero-entry bypass test checks that no entry request is sent. |
| [§5.5.6][messages] | TO2.ProveDevice (64) | Device, Owner | The Owner checks the Device GUID, challenge, and signature before deriving the protected channel. A well-formed proof for this session with an invalid signature gets one terminal Error 255 (code 101). Malformed or mismatched proofs still terminate without an FDO response. EPID and other attestation forms remain open. |
| [§5.5.7][messages] | TO2.SetupDevice (65) | Owner, Device | The Device authenticates the protected body, verifies the Owner2 signature and Device challenge, and stages replacement or accepts explicitly authorized reuse. The Go replacement fixture exercises this path. |
| [§§3.8, 5.5.8–5.5.11][serviceinfo] | Device/Owner ServiceInfo Ready (66/67), Device/Owner ServiceInfo (68/69), `devmod`, module selection/activation, wire sizes and continuation | Device, Owner | [Paired tests][paired-batching] exercise exact limits and multi-message `devmod`. The Device can advertise the optional standard `devmod` fields. [Host module tests][module-ci] exercise selection from authenticated inventory, dispatch after assembly, continuation in both directions, and rejection before completion when a required module is missing. Owner callbacks can read the validated `devmod` fields, including the exact binary serial number. The library sends `active=false` for an unavailable module and does not dispatch values after deactivation. Host handlers are opt-in and do not implement application-specific modules. |
| [§§5.5.12–5.6][messages] | Done (70), Done2 (71), post-success transition | Device, Owner | The Device checks the nonce in protected Done2 before exposing the completed replacement credential. The [unmodified Go Device][peer-reverse-to2] completed replacement with the .NET Owner and saved a credential that reproduces the committed voucher HMAC. The Go fixture does not verify secret rotation or durable Owner storage. The [.NET recovery probe][recovery-ci] kills the writer at five points and verifies that a fresh process can recover a reusable credential only after authenticated Done2 was persisted. |
| [§6][resale] | Resale protocol and behavior for parties not supporting resale | Device, Owner | The Device sends the replacement HMAC in Ready and activates at Done. The Owner commits the voucher before returning Done2. After authenticating Done2, the Device exposes the replacement credential for a host-authorized resale. The [.NET recovery probe][recovery-ci] verifies a competing process cannot acquire the live writer's lease and completes resale to a second Owner after recovery. It does not model power loss or distributed fencing. The [unmodified Go fixture][peer-replacement] verifies the first replacement, not resale. |
| [§7][reuse] | Credential Reuse Protocol | Device, Owner | Opt-in Device and Owner roles use the certificate-backed ECDH AEAD path with no application modules. The [unchanged Go Device][peer-reverse-reuse] completed reuse with the .NET Owner and kept its credential unchanged. The [opposite direction][peer-reuse] reached protected ServiceInfo but did not complete. |

The Windows Release `FdoCborCodecTests` run passed 93 cases on each of
`net10.0` and `net11.0`, including the exact version-101 envelope, rejection
of other versions and noncanonical lengths, and the 65535-byte limit. This
does not qualify stream I/O or any peer exchange.

A later source-only Windows Release build of the production project for
`net10.0` passed with analyzers enabled and no warnings or errors. It used
existing restore assets. This checks compilation only. Later hosted
managed runs exercised the paired reuse and replacement paths.

The [independent Go peer run][peer-di] passed at `2b4337f`. The .NET Device
completed version-101 DI and installed the credential returned by the
unmodified Go Manufacturer. The subsequent [replacement run][peer-replacement]
at `31a709b` added version-101 TO1 and TO2 through authenticated Done2.
Those fixtures seed the Rendezvous store. The separate [wire TO0 run][peer-to0]
at `fba6b06` checked direct registration from a .NET Owner to a Go Rendezvous
server, then queried that registration in TO1. An adapted FDO 2.0 fixture is
not 1.1 evidence.

Version-101 Error decoding permits an absent diagnostic correlation ID,
as described in §5.1.1. This field does not correlate protocol turns:
the preceding message ID is still required and is checked separately.
For a tokenless HTTP Error 1, an absent diagnostic ID does not change
whether the client recognizes an Error naming the request or rejects one
naming another turn. Version-200 decoding is unchanged.

If a well-formed `TO2.ProveDevice` names the expected Device and Owner
challenge and carries a correctly framed contribution for the chosen
key exchange, but its signature fails verification, the Owner sends one
clear Error 255 (code 101) and ends the session without deriving keys.
HTTP returns 500 with the active token; the stream binding sends a
tokenless frame. The description is fixed and does not identify a key
or verifier failure. A structurally invalid proof or mismatched claim
still ends the admitted exchange without an FDO body. Invalid HTTP
authorization does not enter the role or receive this Error.

The Device accepts this clear Error only as an untrusted abort naming
`ProveDevice`, not evidence of peer identity. It sends nothing further
and does not stage or activate a credential. Clear Errors are not
accepted in place of protected Errors on subsequent turns.
The [packed HTTP run][standard-packed-proof-rejection] verified both
outcomes on Linux x64 and Windows x64 and ARM64 .NET 8.

For version-101 HTTP discovery, a well-formed `RESOURCE_NOT_FOUND` Error
that names `HelloRV` ends that attempt and lets the plan offer the next
candidate. The next connection still requires host authorization. A wrong
preceding message ID or another peer Error stops the plan.

For Device TO1 or Owner TO0, `BindDnsAddresses` snapshots an ordered set of
host-resolved addresses per DNS candidate. The HTTP step runner admits and
connects to one bound address at a time without substituting it for the
original HTTP authority or TLS name. Host-managed streams and external
bypass still require host endpoint selection and authentication.

For Device TO2 over HTTP(S), reuse and replacement can connect to one
host-approved IP for the original DNS URI. The host orders and admits
the destinations under §4.3; the runner does not select another address
after a failure or retry a TO2 exchange.

At `259485e`, the [six Go jobs][current-peer], the Linux and Windows managed
jobs, and all six [NativeAOT jobs][current-ci] passed. The managed fixtures
cover zero-entry direct TO2 reuse and replacement, and Linux exercises the
HTTPS leaf hash against both trusted and untrusted certificates. The first
macOS managed attempt was canceled before it obtained a runner; the retry
ran but three loopback tests timed out. A passing forward Go fixture does not establish
reverse-role, independent bypass, or independent RSA/DH evidence.

The [mixed-curve diagnostic](../interop/README.md#fdo-11-candidate)
left the Go peer unchanged. A P-256 Go Device reached DI against a P-384
.NET Manufacturer but failed before TO2. The peer selects SHA-256 from the
smaller key; the pinned edition specifies SHA-384/HMAC-SHA384 for these
curves. The [mixed-curve reuse fixtures][peer-reverse-mixed-pairings]
provision each voucher and matching test-only credential outside Go DI.
The [P-256 Go Device][peer-reverse-mixed-reuse] completed TO1 and TO2 with
a P-384 .NET Owner over ECDH384/A128GCM. The [P-384 Go Device][peer-reverse-mixed-inverse]
did the same with a P-256 .NET Owner over ECDH256/A128GCM. Both accepted
protected Done2 and kept the exact credential. This does not qualify
mixed-curve DI, replacement, or Go in the Owner role.

At `9681aca`, [managed CI and all six NativeAOT jobs][ec2-ci] passed,
including the macOS .NET 11 job on its same-commit retry. [All eleven
Go jobs][ec2-peer] passed at `97d09dd`, whose only difference from
`9681aca` is an XML documentation line. The reverse EC2 DI fixture
compares the Go Device's saved credential hash and HMAC with the
.NET Manufacturer's voucher.

The version-101 EC2 decoder accepts the [RFC 8152][cose-ec2] boolean Y
parity field. It expands the public coordinate on P-256 or P-384 and
imports the point using the same platform ECDSA API as uncompressed
EC2. The signed key bytes are retained, and the encoder still emits
both coordinates. The decoder rejects X outside the field and X with
no point on the selected curve. No private-key or agreement operations
use this conversion.

The [paired compressed-anchor cases][compressed-anchor-ci] use each
curve's compressed manufacturer key in a voucher extension and in the
Device's installed anchor. The Rendezvous store keeps the exact encoded
key, TO1 returns the exact signed redirect, and TO2 reaches authenticated
Done2 with a different Device attestation curve. The pinned Go peer
rejects the Boolean Y field, so this is not independent peer evidence.

All twelve [Go jobs][rsa-peer] passed at `193dd8f`. The new reverse
RSA2048RESTR case verified a signed SPKI voucher and redirect at .NET
Rendezvous and retrieved that exact redirect in TO1. It does not cover
RSA COSE_Key or RSA Owner TO2.

At `a784a1c`, [Linux managed CI][final-error-ci] passed both modern
frameworks and [all twelve Go jobs][final-error-peer] passed. The paired
tests distinguish an authenticated invalid Done2 from a tampered body
and check the HTTP acknowledgment, stream no-reply behavior, and
preservation of the DI voucher after a final Error.

Device Credential persisted format in §3.4.1 and the DI protocol in §5.2
are non-normative; the latter is still in scope as the standardized wire
option for provisioning. The TPM credential storage draft, DIUN in peer
projects, and hypothetical ServiceInfo modules in §3.8 are not
interoperable features specified by this edition.

The pinned edition defines `devmod` and the module exchange in §3.8.
Its TPM, file transfer, and firmware examples do not define additional
wire modules. At `3cc9303`, [Windows and Linux managed CI][module-ci]
exercised the host module handlers on .NET 10 and 11. The [12 Go jobs][module-peer]
check the existing independent paths, not interoperability of a
host-defined application module. At `3581024`, [Windows and Linux
managed CI][deactivate-ci] also checked Owner-driven deactivation and
the distinction between a malformed voucher-entry request (100) and
a valid request for the wrong entry (101).

At `e5d60e6`, [Windows and Linux managed CI][cose-operations-ci] verified
public COSE key IDs and operation restrictions on both modern targets.
The key ID is retained in the signed bytes, not used to select a trusted
key. If `key_ops` is present, it must permit signature verification.
RSA keys limited to signatures cannot be used for OAEP. The [12 Go
jobs][cose-operations-peer] exercise existing independent paths; they
do not independently qualify these metadata fields.

The [Linux RSA-PSS run][pss-ci] at `25ce118` exercised 2048- and
3072-bit signing-only SPKI in a paired voucher transfer, TO0 registration,
and protected TO2 reuse and replacement over DHKEXid14/15. The tests
reject incompatible SPKI hash, MGF1 or salt constraints, PKCS#1 v1.5
signatures under PSS, and use of PSS for OAEP. The pinned 1.1 edition
defines the RSA-PSS key type and references RFC 4055; the library uses
the [registered PS256 and PS384 identifiers][pss-cose] for signatures,
not the PKCS#1 v1.5 identifiers listed in the edition's signature table.
At `7c64092`, [Windows and Linux managed CI][pss-cose-ci] also checked
RSA-PSS COSE_Key in both sizes and rejected incompatible key operations
and signature identifiers. The paired Linux tests exercised TO2 over
finite-field DH; this does not add a crypto provider.
The [unchanged Go peer][pss-peer] supports PSS signatures but leaves
`id-RSASSA-PSS` SPKI parsing to Go's `x509.ParsePKIXPublicKey`, which
does not recognize that key OID. Its passing jobs are regression
evidence, not independent RSA-PSS wire interoperability.

The [packed RSA-PSS run][standard-packed-pss-go] used the same
Standard DLL as the standalone Windows and Linux .NET 8 consumers.
The Go Device completed FDO 1.1 initialization and protected replacement
on Linux with PS256 over `DHKEXid14` and PS384 over `DHKEXid15`. Each
profile ran twice, with the Manufacturer and current Owner keys encoded
as constrained SPKI or a signing-only `COSE_Key`. Only the Go key
decoder was adapted. The original key bytes stayed in the signed
transcripts, and upstream Go verified the COSE signatures, derived the
channel, and saved the replacement credential. The new Owner key in
`SetupDevice` was SPKI in all four cases. This does not qualify either
RSA-PSS encoding with unmodified Go or qualify these exchanges on Windows.

`Fdo11RsaPssVectorTests` uses public fixtures generated outside Fdo.
OpenSSL 3.5.9 signed fixed [COSE Sign1 inputs][cose-sign1] with empty
external AAD and CBOR payload `8101`, using [RFC 8230 PS256 and
PS384][pss-cose] with 32- and 48-byte salts and matching MGF1
hashes. The fixtures use signing-restricted DER SubjectPublicKeyInfo
or a public RSA COSE_Key and exercise Fdo's tagged Sign1 verification
and rejection of changed bytes. This is signature-format evidence,
not an RSA-PSS voucher transfer with an independent FDO peer.

At `06d76e6`, [Windows and Linux managed CI][rsa-chain-ci] verified RSA Owner X5CHAIN
with trusted and untrusted roots in both TO0 and TO2, as well as RSA
certificate key usage restrictions. It also checked that TO0 reports
wrong-width voucher GUIDs as `INVALID_GUID` and wrong-width IP fields
as `INVALID_IP_ADDRESS` only after checking the redirect signature and
its binding to the TO0 data. None of those failures writes a registration.

The [unchanged Go RSA X5CHAIN job][rsa-chain-peer] at `06d76e6` registered
a two-certificate RSA2048RESTR chain with .NET Rendezvous and retrieved
the exact signed redirect in TO1. .NET verified the current Owner's
chain against the independently configured private root. Go rejected
the single-certificate byte string in an earlier diagnostic. This
evidence does not extend to RSA-PSS, RSA COSE_Key or RSA Owner TO2.
All thirteen [peer jobs][rsa-chain-matrix] passed at this commit.

All 17 [peer jobs][peer-reverse-rsa-dh-to2] passed at `e338efb`. The
unchanged P-256 Go Device completed TO2 replacement with a .NET
RSA2048RESTR Owner using ASYMKEX2048 and DHKEXid14, and with an RSAPKCS
3072-bit Owner using ASYMKEX3072 and DHKEXid15. Each fixture checked
Done2, the .NET Owner commit, and the Device's saved credential, including
its replacement GUID, rendezvous info, initial Owner key hash, and HMAC.
This is Linux SPKI replacement evidence, not RSA-PSS, RSA COSE_Key or
Standard-package evidence.

The [reverse reuse fixture][peer-reverse-reuse] ran the same pinned Go
Device against the .NET Owner with ECDH256/A128GCM. It checked the
Owner's Done2 handoff, the absence of a Go TO2 failure, and an unchanged
Device credential file. The Go Owner's ServiceInfo failure in the
opposite direction remains a peer limitation.

At `0669f7c`, [Linux managed CI][coap-ci] checked that version-101 Device
discovery preserves CoAP over TCP and UDP and that signed TO1 redirects
retain CoAP and secure CoAP as separate Owner transport identifiers.
These routes require a host-supplied transport. The [13 peer regressions][coap-peer]
do not establish a CoAP exchange.

At `5c30172`, [Windows and Linux managed CI][network-ci] exercised Device
user-input, Wi-Fi and medium instructions. These instructions accompany
the candidate across DNS expansion for host approval. The Owner ignores them,
and the HTTP step runner rejects an attempt that needs host network
selection without opening a connection. The same run checked that the
portable certificate loader preserves exact DER and rejects PFX and
trailing bytes. It did not build a Standard assembly.

The managed `Fdo.RecoveryProbe` passed on [Windows, Linux, and macOS][recovery-ci]
at `289514b` on .NET 10 and 11. It uses separate writer and recovery
processes and interrupts replacement after staging, activation, Owner
commit, an in-process transport handoff before Device receipt, or
persisted Device Done2. A competing process cannot acquire the live
writer's exclusive fixture lease. After the writer is killed, two fresh
processes reopen the same records and HMAC reference. Only the persisted
Done2 case completes a later authorized transfer to a second Owner.
This tests local process termination, not a production keystore,
distributed fencing, or power-loss durability.

## EPID candidate evidence

| FDO wire variant | Device signing | Rendezvous and Owner verification | Group and revocation material |
|---|---|---|---|
| EPID10 (`StEPID10`) | No qualified signer or FDO-framed vector. | No candidate establishes EPID10 verification. Sending the proof to an EPID11 verifier does not establish equivalence. | No qualified source for the Sigma 1.0 group certificate and associated trust material. |
| EPID11 (`StEPID11`) | The archived verifier does not supply FDO member signing. | Intel SDK 8.0.0 has an EPID 1.1 verifier with SDK-format vectors. No FDO TO1 or TO2 exchange is qualified. | SDK test data covers private-key, signature and group revocation. A deployment still needs trusted group certificates, current revocation material and a maintainer. |

The [pinned EPID 1.1 verifier probe][epid-sdk-probe] passed five SDK tests
on Ubuntu x64: a valid signature with all three revocation lists, a
mismatched message, and one rejection for each revocation-list type.
The runner used the unmodified archived source at `ceb0a9e`. This does
not verify either exact FDO wire format or recommend production adoption.

The historical SDO Client SDK has an [EPID signer][sdo-epid-signer]
before its [removal][sdo-epid-removal], but it is not a signer for either
required variant. Its build [pins an Intel SDK revision][sdo-epid-sdk-pin],
and its wrapper calls `EpidSign` with the SDK's
[EPID 2.0 types][sdo-epid2-types]. The same revision documents its
[EPID 1.1 types][sdo-epid11-types] as verifier-only. The historical
signer and demo material therefore do not qualify FDO EPID10 or EPID11.
The release still requires evidence for both exact formats, including
trusted group certificates and current revocation material.

The [FDO verifier v1.1.9 release][epid-verifier-release] bundles a
historical `cryptoMaterial.tgz` snapshot. Its production catalog has
9,673 EPID 1.1 group directories, with legacy binary group certificates,
X.509 group certificates where present, and revocation-list files. The
other production catalog is EPID 2.0, not a separately identified
EPID10 catalog. The outer archive matched the publisher's SHA-256, and
the detached CMS signature matched the exact nested archive using its
embedded Intel SDO signer. This verified the signature math, not the
signer's trust chain. The signer certificate expired in 2019, and the
sampled EPID 1.1 SigRL file dates from 2019. This can supply historical
test inputs, not current revocation evidence, a Device signer, or a
known-good FDO proof. The public [Intel CSE client build][fdo-cse-client]
uses ECDSA P-384 and does not fill the signing gap.

All 11 production EPID 1.1 `sigrl.signed` entries in that snapshot
match the Appendix D header, group ID, and expected length. Seven
groups also have both certificate encodings and the raw list.
For group `000004DB`, the Appendix D EPID11 `eB` is 1,443 bytes:
392-byte and 837-byte certificates and a 208-byte signed list, each
preceded by a two-byte network-order length. The [pinned Java PRI][epid-pri-negotiation]
fetches the raw list instead. For this group its `eB` is 1,375 bytes:
the raw list has the same entries but omits the four-byte file header
and 64-byte signature. PRI also emits three fields for EPID10, where
Appendix D specifies just the legacy certificate. The archive can
exercise negotiation framing, but matching a layout does not verify
individual list signatures or prove that a Device accepts it.

The [historical SDK input probe][epid-historical-sdk] admitted the
archived group `000004DB` public key and its raw SigRL through Intel
SDK 8.0.0. The SDK rejected the signed wire wrapper passed directly,
a truncated raw list, and a wrong-group list. A production verifier
would still have to authenticate the signed list and check freshness
before passing its raw payload to the SDK. No Device proof was tested.

The [issuer-file probe][epid-historical-issuer] confirmed that the
legacy binary certificate contains the exact raw SDK group key.
Both historical wrappers start with `00 01`, as Appendix D specifies
for the signed list; Intel SDK 8.0.0 expects `01 00` for legacy issuer
files and rejects these wrappers before signature verification. Its
own signed group-file control passed. A production verifier cannot
rewrite the version bytes: they are part of what was signed. This
check does not establish an approved issuer or authenticate either
historical wrapper.

The [historical X.509 probe][epid-historical-x509] checked the same
group's certificate using the EPID public-key OID
`1.2.840.113741.1.9.4.2`. Its DER public key encodes the group ID as
an integer and each of the three group elements as an octet string
with a `04` prefix. The ID and element bytes matched the raw SDK key
and the binary certificate. This verifies that the two historical
certificate forms carry the same key, not that either is trusted.

The historical group certificate points to an [Intel CRL][intel-epid-crl].
Intel still serves it over HTTPS, but the DER list has a `thisUpdate`
of April 10, 2017, no `nextUpdate`, and no independently verified
issuer chain in this check. HTTP availability does not establish
freshness or supply current EPID member and signature revocation data.

The [FIDO Alliance public conformance suite][fdo-functional] does not
fill the proof gap. In [release v0.6.0][fdo-conformance-v060], the
[signing code][fdo-conformance-sign] explicitly rejects both EPID
variants, and the [voucher verifier][fdo-conformance-voucher] rejects
the null Device certificate chain required for EPID. The maintainers
also confirmed the unsupported case in [the EPID voucher report][fdo-conformance-epid-issue].
Intel's [FDO setup guide][intel-client-fdo] lists a separate Client-FIDO
for DAL-enabled devices. That is a lead for obtaining an authorized
hardware reference, not a publicly verified signer or proof for
either exact FDO variant.

For each variant, qualification needs an approved provider and a
replayable FDO 1.1 fixture. Keep the exact `eA`, `eB`, signed EAT
bytes, and challenge for both TO1 and TO2, together with the expected
group, issuer, and revocation verdict at a stated verification time.
Verify that each role rejects a changed challenge, mismatched group,
and revoked signer. Historical fixture trust is separate from the
production source and update policy. Do not include production member
keys in the fixture.

## Downlevel provider feasibility

The .NET Standard 2.1 reference assembly lacks the newer guard methods,
`HashCode.AddBytes`, random-byte allocation, uppercase hex conversion, and
the big-endian `Guid` constructor. It exposes `RandomNumberGenerator.Fill`,
`HashAlgorithm.TryComputeHash`, `CryptographicOperations.FixedTimeEquals`,
and `RuntimeInformation.IsOSPlatform`. Internal wrappers now cover the
random-byte allocation and big-endian GUID constructor. The modern targets
continue to use the original BCL paths. Internal guards preserve the
rejected values and parameter names, and the disposed-object name; the
Standard implementations still need validation from the packed asset.
The Standard GUID path also needs compiled consumer evidence.

Cold-path diagnostics and already-completed asynchronous responses use
Standard-compatible BCL calls. The default discovery jitter still uses
`Random.Shared` on modern targets; its Standard branch uses a source
owned by the attempt plan. Future Standard builds use `RuntimeInformation`
for existing platform checks and retain the unsupported-platform
annotation. No provider or supported platform changes. This does not
enable the Standard asset.

The project references `Microsoft.Bcl.TimeProvider` only when targeting
`netstandard2.1` so the Standard asset can retain the public
`System.TimeProvider` properties. That target is still disabled;
runtime type forwarding and the packed dependency group remain unverified.
The portable SPKI encoder uses the public `PublicKey` fields without
changing the modern export path. The portable PKCS#10 path verifies
the original signed request bytes with platform RSA PKCS#1, RSA-PSS,
or ECDSA and retains the exact SPKI and enrollment attributes.
Other CSR algorithms are not qualified for the Standard asset.
The future Standard target references `System.Formats.Asn1` for the
library's DER codecs. The modern targets use the runtime implementation.
For the future Standard path, the certificate loader requires one DER
sequence, checks that the content type is a certificate rather than a
container, and compares the loaded DER against its input. It does not
replace certificate chain validation.
The portable ECDSA adapter uses the public fixed-field signature API.
For a DER signature it checks and converts the two integer fields before
asking the platform ECDSA implementation to verify the original signed
bytes. Modern targets keep their explicit BCL signature formats.
The future Standard AEAD path uses the existing BCL GCM and CCM classes
where their constructors are supported. FDO still requires a 16-byte
tag before either BCL call. This does not qualify CCM on hosts that lack
it, or add a new provider.
The installed `System.Formats.Cbor` 10.0.15 package has a `netstandard2.0`
asset; its additional dependency group must be checked when packing `Fdo`.
The [Microsoft.Bcl.Cryptography build][bcl-crypto] can supply
`X509CertificateLoader` to .NET Standard, but it compiles its `AesGcm`
backport only for .NET Framework. It does not supply raw ECDH or CCM
to the .NET Standard asset.
The reference assembly also lacks `HttpVersionPolicy`, the cancellable
`HttpContent.ReadAsStreamAsync` overload, and `X509ChainPolicy.TrustMode`.
The portable one-shot request serializer captures caller cancellation for
the older `HttpContent` override and still rejects a second serialization.
That does not prove exact version selection, transport-driven cancellation,
or absence of replay by a handler that already buffered the request.
The [hosted compile-only check][standard-compile] no longer reports the
unavailable cancellation-aware override. It still stops at the existing
CTR and finite-field DH native declarations, which use newer interop
attributes. This check is not a full inventory of later compiler errors
or evidence that a Standard package can be produced.
An HTTP compatibility implementation needs evidence that version selection,
request replay protections, cancellation, and private trust policy still
hold. Compiling without those safeguards is not equivalent behavior.

The [method-body diagnostic][standard-bodies] isolates those declarations
without providing native implementations. It exposed additional gaps:
raw ECDH, certificate chain policy and CRL loading, AES-CBC one-shot APIs,
and `SocketsHttpHandler` and related HTTP APIs. The portable CBC branch
uses the platform `Aes` transform with PKCS#7 and clears temporary key and
input copies. The [follow-up compile][standard-portable-fixes] no longer
reports CBC errors. The modern one-shot paths are unchanged.

The [source-linked Standard AES probe][standard-aes-probe] ran 28 cases
on .NET 8.0.34 per runner. It loaded a separate `netstandard2.1` assembly
built from the production primitive sources. AES-CBC and AES-GCM passed on
Windows x64, Linux x64 and macOS ARM64. AES-CCM passed on Windows and
Linux; on macOS, the runtime reported CCM unavailable and the probe
verified that the portable code rejected the operation. This does not
qualify a replacement CCM provider, a full FDO exchange, or the package.

For CA distribution, the portable CRL reader checks the DER
`CertificateList` structure and exact input boundary without verifying
the signature, trust, or freshness. The host still owns those decisions,
and distribution preserves the original bytes. Modern targets keep
the platform CRL loader.

The [.NET 8 HTTP/1.1 handler][net8-http11] permits a connection retry on
premature EOF before a request body starts, not after sending a nonempty
body without `Expect: 100-continue`. This is source evidence for one
handler path only. Standard cannot directly select that handler by type
or supply its private-root-only and no-download TLS policy. Substituting
another handler without verifying the same controls would change the
library's security guarantees.

For a host-selected IP, the Standard connector uses the public
`SocketAsyncEventArgs` connect and cancellation APIs. The
[Standard compile diagnostic][standard-bound-socket] no longer reports
the bound-socket API error. The [Linux managed tests][bound-socket-tests]
verify selection of the supplied endpoint, rejection before starting a
canceled connect, and closure of a socket when cancellation interrupts
an in-flight connect. The [isolated .NET 8 probe][standard-socket-runtime]
ran the same tests against the helper compiled for `netstandard2.1`.
The selected endpoint and pre-cancellation cases passed on Windows x64,
Linux x64 and ARM64, and macOS ARM64. The pending-cancellation case uses
a Linux-specific listener backlog and passed on both Linux architectures.
This does not qualify the Standard HTTP handler or its TLS trust policy.

The [public handler probe][standard-http-runtime] also compiled a test
client against Standard and ran it on .NET 8.0.34. On Windows x64, Linux
x64 and ARM64, and macOS ARM64, `HttpClientHandler` sent a nonempty
HTTP/1.1 POST without `Expect: 100-continue` and did not resend it after
the loopback peer read the body and closed without a response. Waiting
for headers and reading a stalled body honored cancellation. Stream
acquisition completed immediately in the tested streaming response;
this is not evidence that the Standard API can cancel asynchronous
stream acquisition. The tests used plain loopback HTTP. They do not
qualify exact version selection over TLS, a host-bound destination
with its original DNS name, or the private-root and no-download rules.
The [handler's public TLS callback][net8-httpclienthandler] does not
configure the underlying chain policy. The candidate is not used by FDO.

The [bound TLS probe][standard-tls-alpn] combined the Standard socket
connector and `SslStream` on .NET 8. On Windows x64, Linux x64 and Linux
ARM64, an explicitly approved loopback IP received an HTTP/1.1 POST
with the original DNS authority. The server observed that DNS name
in SNI, and the client required HTTP/1.1 ALPN before writing. A wrong
name, an unrelated private root, HTTP/2-only ALPN and absent ALPN each
prevented the first HTTP write. Cancellation after ClientHello stopped
the handshake without another connection.

The .NET 8 harness supplied `SslClientAuthenticationOptions` with a
private-root-only `CertificateChainPolicy` and issuer downloads disabled.
Standard can pass those options to `SslStream`, but it cannot construct
that policy using its reference APIs. This probe also does not qualify
missing intermediates, servers without ALPN, response parsing, or replay
handling after an HTTPS request. It does not change the production transport.

The [Linux private-chain probe][standard-linux-private-chain] compiled
OpenSSL 3 bindings against Standard and ran on .NET 8 on Linux x64 and
ARM64. It builds a path in an empty OpenSSL store populated only with the
configured root and uses the supplied intermediate as untrusted chain input.
An unrelated root, a missing intermediate, a wrong DNS name, and a
client-auth-only leaf all failed validation. The leaf pointed to a local
issuer URL and the verifier opened no connection to that listener.

The [Windows private-chain probe][standard-windows-private-chain] passed
the same cases on Windows x64 .NET 8. Its Standard assembly calls
Crypt32 with an [exclusive root store][windows-chain-engine], disables
AIA and automatic root updates, requests server authentication usage,
and applies the SSL name policy. When the policy accepts, the probe
compares the selected leaf, intermediate and root DER to the explicit
inputs. Neither the Windows nor the Linux probe changes system trust.

The [Crypt32 voucher-chain run][standard-windows-voucher-chain] also
checks the exact order of the supplied certificates, with or without
the root in the voucher. On Windows x64 .NET 8, `NoCheck` accepted the
path without fetching a CRL. `Offline` rejected the uncached path and
did not open a connection. `Online` fetched a signed CRL from the
fixture and distinguished a valid leaf from a revoked one. `Offline`
then returned the same verdict from the cache, matching .NET's
`X509Chain` in both cases. This qualifies the linked Windows chain
implementation, not a complete Standard FDO asset.

The [Linux voucher-chain run][standard-linux-voucher-chain] linked the
checked-in OpenSSL implementation on .NET 8 x64 and ARM64. It checked the
exact supplied leaf and intermediate order, with or without the configured
root in the voucher. With explicitly supplied CRLs it accepted a current,
valid path and rejected revoked leaves and intermediates, missing CRLs,
expired CRLs, and an altered CRL signature. It checks each non-root
certificate separately because OpenSSL's all-chain CRL flag also checks
the trust anchor. The fixture supplies the CRLs directly; it does not
qualify Linux offline caching, online CRL or OCSP retrieval, or integration
with the shared voucher trust policy.

The [Linux OCSP run][standard-linux-voucher-ocsp] checks supplied responses
against the exact certificate identifier in the validated voucher path.
On .NET 8 x64 and ARM64, it accepted a response signed by the issuer or an
authorized delegated responder, distinguished good, revoked, unknown and
stale status, and rejected the wrong serial, an unauthorized signer,
duplicate identifiers, a damaged signature and trailing data. A good
response without a next-update time or older than the four-day cache window
was not eligible for caching. This checks verification and cache admission
criteria only; it does not fetch or cache responses.

The [Linux revocation request run][standard-linux-revocation-requests]
verified selection of HTTP CRL distribution points and OCSP responders
without treating `caIssuers` as a revocation endpoint. The Standard
encoder produces a nonce-free OCSP GET with one DER certificate
identifier. Tests decoded the request and checked both issuer hashes
and the exact certificate serial. They also checked that endpoint
selection skips URLs with credentials or fragments and that the GET
retains the responder authority and query. No request was sent.

The [revocation download run][standard-linux-revocation-retrieval]
then exercised the Standard HTTP client on loopback. It retrieved
the exact CRL and OCSP response bytes, bounded both fixed-length and
chunked responses, and canceled stalled reads using either the caller's
token or the download time budget. A redirect was rejected without
contacting the other endpoint. This is a conservative candidate policy:
it does not qualify parity with the existing .NET redirect rules,
the use of fetched evidence in the voucher policy, or offline caching.

The [Linux OCSP cache run][standard-linux-ocsp-cache] fetched signed
responses on .NET 8 x64 and ARM64. It checked the exact GET request and
returned cached good or revoked status without a connection in `Offline`
mode. A cache miss, a different leaf or an invalid path did not trigger an
offline request. Unknown, expired and tampered responses did not become
usable offline evidence. The cache is process-local; this does not
qualify persistent caching or integration with the voucher policy.

The [Linux CRL cache run][standard-linux-crl-cache] retrieved the DER CRL
for the selected leaf or intermediate on .NET 8 x64 and ARM64. The
linked verifier accepted a current issuer-signed CRL, detected leaf and
intermediate revocation, and rejected an unrelated issuer, an expired
CRL, an altered signature and trailing data. `Offline` used only
verified evidence for the selected certificate, without a connection.
CRL and OCSP cache entries are separate and share an 8 MiB, 128-entry
process-local limit.

The [expired CRL run][standard-linux-expired-crl] adds a second OpenSSL
check when a CRL has expired. On .NET 8 x64 and ARM64, a correctly signed
expired CRL could still establish that the exact leaf or intermediate was
revoked. It could not establish good status. A damaged signature or a
future-dated CRL did not establish revocation. An expired response was not
stored in the process cache; offline retention and CRL-to-OCSP fallback
are not qualified by this run.

The [PEM CRL run][standard-linux-pem-crl] adds support for a single
`X509 CRL` PEM block on Linux .NET 8 x64 and ARM64. The downloader accepts
LF or CRLF and normalizes the body to DER before the same issuer, signature,
scope and freshness checks. Wrong labels, invalid Base64, appended text,
concatenated blocks and trailing bytes inside the decoded DER were rejected.

The [Linux path revocation run][standard-linux-revocation-fallback]
checks every non-root certificate. It consulted signed OCSP when a CRL
was unavailable or left status unknown, but not when the CRL established
good or revoked status. A verified expired CRL that lists the certificate
now stays in the bounded process cache. `Offline` retains that revocation
even with a cached good OCSP response. `Online` attempts to refresh the
expired CRL and retains revocation if the download fails. A good leaf
without a definitive intermediate status did not establish a good path.

The [Linux disk cache run][standard-linux-revocation-disk] used an
explicit private directory. A fresh checker instance reused a signed
CRL, signed OCSP response or verified expired CRL that lists the
certificate as revoked, without using the network. The checker
reverified stored bytes and rejected a damaged CRL and an OCSP response
for a different certificate. The store caps published entries at 128
and 8 MiB total, and replaces entries under a writer lock. This run
does not qualify independent processes, writer contention, or
interruption during a write.

The [cross-process cache run][standard-linux-revocation-cross-process]
repeated the offline checks in independent .NET 8 processes on Linux
x64 and ARM64. It also held the actual writer lock while staging a
test-only unpublished file. A competing writer was rejected and a
reader still saw the published entry. After the lock holder was killed,
a new writer replaced that entry and removed the unpublished file. This
does not test power-loss durability or cache behavior on network filesystems.

The [Linux cache directory run][standard-linux-revocation-directory]
qualified selection of `fdo-revocation-v1` under an absolute
`XDG_CACHE_HOME`, or under `~/.cache` when the override is relative.
On the hosted .NET 8 Linux runners, `Offline` left a missing directory
untouched and `Online` created missing directories with mode `0700`.
Both modes rejected symlinks, writable-by-other-users ancestors,
non-private leaves and a regular file in place of the cache directory.
The selector uses Linux `statx`; this evidence covers the hosted
x64 and ARM64 distributions, not every Linux libc or filesystem.

The [shared Standard voucher policy run][standard-voucher-policy]
exercised the same pinned-certificate policy used for Device and current
Owner voucher paths. The Standard implementation uses Crypt32 on Windows
and OpenSSL on Linux. On linked .NET 8, both accepted `NoCheck` without a
download, rejected a cold `Offline` check, and distinguished current good
and revoked status in `Online` then `Offline`. Linux used independent
processes and the private user cache. A wrong Linux anchor was rejected
before accessing the cache or revocation endpoint. Modern .NET continues
to use `X509Chain`. At this checkpoint the production Standard compile
still reported HTTP errors; this run did not build the Standard package.

The [packed Owner revocation run][standard-packed-owner-revocation]
verified the public FDO 1.1 Owner's voucher admission on Windows and
Linux .NET 8 using the same Standard DLL. With unique issuer-signed
loopback CRLs, `NoCheck` accepted without a fetch, cold `Offline`
rejected without a fetch, and `Online` fetched once and distinguished
good from revoked. Warm `Offline` preserved both verdicts without a
second request. This does not qualify revocation across every CRL
profile or certificate authority. A [follow-up packed run][standard-packed-owner-ocsp]
checked Linux fallback after an HTTP 404 CRL response. The public Owner
admitted a voucher with signed good OCSP status and rejected one with
signed revoked status. Cold `Offline` sent no request. After `Online`,
`Offline` admitted the good voucher and continued to reject the revoked
one without another request. The Windows consumer in that run still
tested CRLs, not OCSP.

The [missing-next-update CRL run][standard-linux-crl-no-next-update]
verified that a CRL without `nextUpdate` can establish good status
for less than three days from its signed `thisUpdate`. Reopening or
downloading the CRL does not restart that window. An older issuer-signed
CRL can still establish revocation, but not good status. A future
`thisUpdate` or a damaged signature does not establish revocation.

The [Linux redirect run][standard-linux-revocation-redirects] followed
relative and absolute CRL and OCSP redirects at the original HTTP
origin. The downloader allows at most five hops under one cancellation
deadline and retains the response size limit. It rejects a change of
scheme, host, or port, as well as credentials, fragments, and repeated
`Location` fields, without contacting the redirect target. This policy
is narrower than the modern .NET downloader's redirect handling.

[The .NET 10 revocation implementation][dotnet-linux-chain] uses
[OpenSSL's PEM reader][dotnet-linux-assets] instead of requiring a
single standalone block, and its [CRL cache][dotnet-linux-crl-cache]
uses file modification time when deciding whether to refresh a CRL
without `nextUpdate`. The private Standard cache does not read or
modify that cache. The differences in accepted revocation inputs
remain unqualified for parity.

The [native Linux TLS probe][standard-linux-private-tls] uses the
Standard socket connector and an OpenSSL client with only the configured
private root. It passed on .NET 8 on Linux x64 and ARM64. The approved
address received an HTTP/1.1 POST with the original DNS authority and
SNI. Wrong root, missing intermediate, wrong name and client-only EKU
each stopped the native TLS handshake before the POST or any connection
to the issuer URL. Canceling a stalled handshake after ClientHello stopped
the probe without writing or reconnecting.

The [Standard OpenSSL transport run][standard-openssl-tls-core] linked
`FdoOpenSslTlsTransport` from the production source tree. On Linux x64
and ARM64 .NET 8, its leaf-pin check received the exact peer leaf DER
after private-root and name validation and before any POST. A matching
pin allowed the request. A mismatched pin stopped it, and an untrusted
chain stopped the exchange before the pin check ran. The same cases
passed in the Windows test-only OpenSSL projection. At this checkpoint
the shipping HTTP client did not invoke this transport.

The [native Linux response probe][standard-linux-tls-response] waited
for the approved peer to read the entire POST and for the client's
native read to block. It then read the first response byte, distinguished
a TLS `close_notify` from an abrupt TCP close, and canceled a stalled
read. None of those cases opened a second connection or resent the POST.

The [Windows native TLS run][standard-windows-native-tls] passed the same
handshake and response cases on Windows x64 .NET 8 without changing
system trust. The probe drives OpenSSL through memory BIOs
on the approved .NET socket stream rather than passing a Windows socket
handle through OpenSSL's `int` descriptor interface. It verified that the
configured OpenSSL 3.6.5 `libssl-3-x64.dll` and `libcrypto-3-x64.dll`
were mapped from the runner's Program Files directory. The job logs both
DLL SHA-256 values. Linux x64 and ARM64 passed the same probe.

The Windows TLS fixture omits the issuer URL in the missing-intermediate
case to prevent the Schannel **test server** from trying to complete its
own chain. The Windows standalone chain case retains the URL and checks
that it is not contacted. The Windows TLS run is not evidence that a
Windows deployment has an approved source or patch owner for either DLL.

The standalone validators cannot enforce this policy inside `SslStream`. In .NET 8,
[`SslStream` evaluates the certificate before invoking the validation
callback][net8-ssl-callback-order]. Installing either verifier as a callback
alone would not suppress that earlier validation.

The [bounded response reader][standard-native-http-framing] ran over the
same native TLS path on Windows x64, Linux x64 and Linux ARM64. It read
complete `Content-Length` and single `chunked` responses, preserving the
status, FDO headers and exact CBOR bytes. It rejected duplicate lengths,
mixed length and transfer coding, an oversized declared body, and
truncation in both body formats. No case opened a second connection.

The [expanded response framing run][standard-expanded-http-framing]
linked `FdoBoundedHttpResponse` from the production source tree into
the native TLS probe. On Windows x64, Linux x64 and Linux ARM64 .NET 8,
it skipped bounded informational responses without using their FDO
headers, read HTTP/1.0 and bodyless responses, and read a close-delimited
body through TLS `close_notify`. It rejected an oversized close-delimited
body, informational responses that advertise a body, a protocol upgrade,
and too many informational responses.

The [chunk metadata run][standard-http-chunk-metadata] accepted valid
extensions and trailers in chunked responses. Both count toward the same
16 KiB HTTP metadata limit. The reader validates and discards trailers,
so they cannot supply or replace FDO response headers. A response at
the limit passed; one byte over, malformed metadata, and a missing
trailer terminator were rejected. Content encodings remain unsupported.

The [repeated-header run][standard-http-repeated-headers] accepted
repeated unrelated fields, such as `Set-Cookie` and `Via`, without
forwarding them to the FDO session. Those fields still count toward
the 16 KiB metadata limit. Repeated framing, content, authorization,
message-type, and redirect fields remain errors, regardless of case.

The [Standard HTTP session run][standard-http-session-api] qualified
cancellation while a response content factory is still opening a stream.
The session returns the caller's cancellation token and disposes any
stream that arrives later; .NET Standard cannot interrupt the factory
itself. A pre-canceled operation does not start the factory. The linked
tests also read from a real `HttpClientHandler` response.

The [Standard direct HTTP run][standard-direct-http] compiled the full
production library against `netstandard2.1`, without packing it.
The Standard client uses one direct HTTP/1.1 POST for paired clear HTTP
and uses distro OpenSSL on Linux with private CA HTTPS. Unbound HTTPS
without a private CA uses platform validation. That checkpoint rejected
private CA HTTPS on Windows and approved-IP HTTPS without a configured
private CA rather than dropping the address or trust policy. The linked
tests verified that an approved IP receives the original DNS authority,
and that peer EOF or an HTTP redirect does not replay the POST. On each
Windows and Linux runner, four modern role integration cases exercised
the same direct request and response code over the linked TLS exchange.
This does not qualify production Windows private TLS or the packed DLL.

The [approved-IP system TLS run][standard-bound-system-tls] added
platform trust to that direct path. Linux .NET 8 x64 and ARM64
subprocesses used a process-local CA bundle, without changing machine
trust. The client authenticated the DNS name, retained it in SNI and the
HTTP authority, and sent one POST to the approved address. A wrong CA,
name or leaf pin stopped the exchange before a POST. The client also
accepted an authenticated HTTP/1.1 peer that did not negotiate ALPN.
Positive system TLS on Windows and the packed DLL's approved-IP path
were not exercised by this run.

The [packed Windows system TLS run][standard-packed-windows-system-tls]
exercised the public FDO 1.1 replacement path on Windows .NET 8 without
a private CA override. The Device connected to the approved loopback IP,
sent the Owner DNS name in SNI and the HTTP authority, authenticated
`Done2`, and matched the Owner's commit. An untrusted CA and a wrong DNS
name each prevented any HTTP request or credential change. The test
installed only its fresh public root certificate on a disposable GitHub
runner and verified its removal. Fdo itself did not change system trust.

The [diagnostic package run][standard-diagnostic-package] packed
`netstandard2.1`, `net10.0` and `net11.0` together and checked their
strong-name identity and symbols. Standalone Windows and Linux .NET 8
apps restored the same archive without project references, selected
`lib/netstandard2.1/Fdo.dll` for compile and runtime, and verified the
loaded DLL by SHA-256. Both ran default FDO 2.0 Device Initialize over
loopback HTTP, transferred the voucher, and passed all five FDO 1.1
replacement recovery checkpoints. This does not qualify private TLS
from the packed assembly or a tagged release artifact.

The [packed Linux private HTTPS run][standard-packed-linux-tls] used
the public Device and Manufacturer HTTP interfaces from the restored
Standard DLL. On Linux .NET 8, a wrong CA and a wrong server name were
rejected before the Manufacturer received a POST. The configured CA
and matching IP subject alternative name allowed the two FDO 2.0 DI
requests, final response handoff and voucher transfer. The Windows
consumer loaded the same Standard DLL and passed its clear-HTTP and
recovery checks; this run did not exercise Windows private HTTPS.

The [packed ALPN run][standard-packed-private-alpn] repeated Linux
private HTTPS with explicit HTTP/1.1 ALPN and with no selection. Both
completed FDO 2.0 DI and voucher transfer. In each mode, a wrong CA or
name stopped the connection before a POST. Standard OpenSSL offers
only HTTP/1.1 and accepts no ALPN selection after a trusted handshake;
it does not retry failed handshakes or accept a different selected
protocol. Windows loaded the same diagnostic DLL but did not exercise
private HTTPS.

The [Windows platform private HTTPS run][standard-windows-platform-private-https]
exercised the same diagnostic package on Windows and Linux .NET 8.
Windows uses `SslStream` with the runtime's public chain policy, not the
test-only OpenSSL projection. A [linked policy test][standard-windows-platform-policy]
checked that the client configures only the explicit root, server
authentication usage, and disabled issuer downloads before connecting.
The [live missing-issuer test][standard-windows-platform-tls-aia]
confirmed that a leaf-only server with a loopback issuer URL is
rejected with an incomplete-chain error before the POST. The client
made no connection to the issuer URL. OpenSSL ran only as the test server.
The packed Windows consumer completed FDO 2.0 DI with and without ALPN,
rejected a wrong CA and name before sending a POST, and completed
approved-IP FDO 1.1 replacement. Losing `Done2` did not replay `Done`
or expose a completed credential. This does not qualify older or trimmed
Windows runtimes or make Windows finite-field DH available.

The [packed protected replacement run][standard-packed-private-to2]
used both public FDO 1.1 roles from the Standard DLL on Linux .NET 8.
TO2 connected only to the fixture's approved loopback IP while retaining
the Owner DNS name in HTTPS. The Device used the same authorization token
after `HelloDevice` and sent one `Done`. After authenticating `Done2`,
the Device exposed a replacement credential whose GUID and voucher
header matched the Owner's commit. When the fixture closed the connection
after commit but before sending `Done2`, the Device reported a network
failure, did not resend `Done`, and exposed no completed credential.
This fixture uses provisioned Rendezvous bypass; it does not qualify
independent TO0 or TO1 exchanges.

The [packed AES-CTR replacement run][standard-packed-ctr-to2] exercised
both FDO 1.1 AES-CTR/HMAC suites over loopback HTTP from the same
Standard DLL on Windows and Linux .NET 8. In both suites, an authenticated
`Done2` produced a credential matching the Owner's commit. Dropping
`Done2` after commit resulted in one `Done` request and no completed
credential. This qualifies the packed Windows CNG and Linux OpenSSL CTR
paths in a protected exchange, not Windows private HTTPS or finite-field DH.

The [packed cipher matrix][standard-packed-cipher-matrix] repeated
replacement over HTTP on Windows and Linux .NET 8 for all ten FDO 1.1
cipher suites exposed by Fdo: two GCM, four CCM, two CBC/HMAC and two
CTR/HMAC. Each case checked the cipher in `HelloDevice`, authenticated
`Done2`, and matched the completed credential to the Owner's commit.
Each also dropped `Done2` after commit and verified one `Done` request
and no completed credential. These were paired Fdo roles, not an
independent peer matrix for every cipher.

The [native Windows ARM64 consumer][standard-packed-windows-arm64]
restored the same diagnostic archive as Windows x64 and Linux x64.
It verified the .NET 8 process architecture and loaded Standard DLL hash,
then ran the Windows CNG cipher paths, TCP and authenticated TLS,
private and system-trust HTTPS, signed CRL admission and recovery.
It also completed the paired FDO 2.0 CSR enrollment. This archive
does not enable finite-field DH on Windows.

The [packed RSA-OAEP run][standard-packed-rsa-oaep] used the same
Standard DLL for both Device and Owner on Windows and Linux .NET 8.
The Device offered `ASYMKEX2048` for an RSA2048RESTR Owner and
`ASYMKEX3072` for a 3072-bit RSAPKCS Owner. Both exchanges authenticated
`Done2` with A128GCM and produced a credential matching the Owner
commit. These cases do not use finite-field DH.

The [packed Linux DH run][standard-packed-dh-to2] checked `DHKEXid14`
and `DHKEXid15` in the actual `HelloDevice` requests from the Standard
DLL. The 2048-bit RSA-PSS initial Owner used SPKI; the 3072-bit initial
Owner used `COSE_Key`. Both FDO 1.1 replacement exchanges authenticated
`Done2` and produced credentials matching the Owner's commit. This
exercises the packed Linux OpenSSL DH path with two FDO roles from the
same library. It does not qualify an independent RSA-PSS peer or
Windows DH.

The [packed upstream peer run][standard-packed-go-peer] used the same
diagnostic package as the Windows and Linux .NET 8 consumers. A separate
.NET 8 probe verified the loaded Standard DLL by SHA-256 inside the
network-isolated peer container. The unchanged Go Device at the pinned
revision completed FDO 1.1 DI and protected replacement with the packed
.NET Owner for `ASYMKEX2048`, `ASYMKEX3072`, `DHKEXid14`, and
`DHKEXid15`. This qualifies those RSA2048RESTR and RSAPKCS exchanges on
Linux x64; it does not qualify RSA-PSS with the independent peer.

The [full packed upstream run][standard-packed-full-peer-matrix]
repeated all 19 existing FDO 1.1 Go fixtures on Linux x64 .NET 8.
Each fixture loaded the same Standard DLL by SHA-256. The cases
covered DI, TO0 and TO1 in both directions, protected TO2 replacement
and reuse, and both mixed-curve reuse pairings. The mixed-curve cases
still use out-of-band provisioning, not independent mixed-curve DI.
The run covers the existing fixture matrix, not every FDO 1.1 option.

The [Device Initialize integration fixture][standard-native-di] uses
the .NET 11 Device and Manufacturer implementations and production HTTP
session code with a test-only Standard TLS transport. Both FDO 1.1 and
2.0 passed on Windows x64, Linux x64 and Linux ARM64. Each exchange used
the two expected POSTs, sent the server-issued authorization token on
the second, and retained matching voucher and credential GUIDs. The
fixture verified the voucher HMAC, persistence before credential
installation, and `Done` on both roles. This checks DI composition;
it does not run the FDO protocol from a packed Standard assembly.

The [protected replacement fixture][standard-native-to2] then exercised
the .NET 11 FDO 1.1 Device and Owner over the same Standard transport
on all three hosts. DI, TO0 and TO1 set up the credential and signed
redirect over TCP. TO2 used the signed HTTPS destination, kept the
HTTP authority and session token, and sent a protected `Done`. The
Owner committed once before handing off `Done2`. The Device
authenticated `Done2` and exposed a new credential whose GUID,
voucher header and HMAC matched the Owner's commit. The same run
passed both DI controls. This does not qualify a packed Standard FDO DLL.

The [lost Done2 variant][standard-native-lost-done2] closes the real
HTTPS connection after the protected `Done` and the single Owner
commit, before writing `Done2`. On Windows x64, Linux x64 and Linux
ARM64, the Device reported a network failure and ended its HTTP
session. It did not replay `Done` or open another connection. Its
activated credential still matched the committed voucher, but
`TryGetCompletedCredential` returned no credential for resale without
the authenticated acknowledgment. This exercises the wire failure;
the separate recovery fixture exercises process termination.

A Windows .NET 8 smoke used a separate `netstandard2.1` probe assembly and
the `netstandard2.0` asset from [Bouncy Castle 2.7.0][bc]. AES-GCM and AES-CTR
matched known answers. AES-128/256-CCM with 7- and 13-byte nonces matched
the .NET 8 implementation, decrypted successfully, and rejected altered tags.
P-256 and P-384 raw ECDH matched .NET 8. This proves selected primitive
behavior, not FDO wire interoperability, side-channel resistance, or support
for protected private keys. The probe did not build `Fdo`.

The pinned release uses `BigInteger.ModPow` with the private exponent in
[finite-field agreement][bc-dh] and [public key generation][bc-dh-key].
Its [exponent-dependent windowing][bc-bigint] does not meet the library's
constant-time DH requirement. The smoke did not qualify DH or either EPID
variant.

Bouncy Castle is approved for review as a CCM/CTR provider only for the
`netstandard2.1` asset. The [test-only .NET 8 probe][standard-bc-probe]
resolved the package's .NET 6 asset on Windows and Linux x64 and verified
that it selected AES-NI. The candidate matched platform CCM for both
key sizes and both FDO nonce lengths, rejected altered tags, and matched
NIST CTR vectors through a partial block for both key sizes.

The [ARM64 probe][standard-arm64-probe] observed the [software AES
engine][bc-aes] on both Linux and macOS. That engine uses secret-indexed
tables; the probe does not pass it a key. The candidate's
[key parameter][bc-key] owns a
managed copy, and its [AES-NI engine][bc-x64-aes] retains managed round
keys without a public clear or dispose operation. The [CCM packet
path][bc-ccm] clears temporary plaintext and only copies it out after
checking the tag. The [CTR mode][bc-ctr] increments the full counter
block, so FDO would still need to enforce its 32-bit counter limit.
These results do not qualify production adoption. Bouncy Castle is
referenced only from the isolated probe; no production dependency or
binding has been added.

The [platform AES probe][standard-bc-platform-aes] supplied .NET's
`Aes` transform to the existing Bouncy Castle CCM and CTR modes. It
did not instantiate Bouncy Castle's software AES engine for those
operations. On .NET 8.0.34, all four NIST CCM vectors matched, a modified
tag left the caller's plaintext buffer untouched, and both CTR vectors
matched through a partial block on Windows x64, Linux x64 and ARM64, and
macOS ARM64. This bypasses Bouncy Castle's ARM64 table fallback in the
probe. It does not resolve the mode's retained managed key copy or
qualify a Standard-compiled adapter against the consumer-selected
Bouncy Castle assembly. Bouncy Castle remains test-only.

The [native ECDH probe][standard-native-ecdh] built test-only P/Invoke
declarations against Standard and ran them on .NET 8. On Windows x64
with CNG and Linux x64 and ARM64 with OpenSSL, native providers generated
P-256 and P-384 ephemeral keys and exported only public coordinates.
The 32- and 48-byte raw secrets matched the .NET peer; the CNG path
normalized its little-endian result. Both providers rejected the
off-curve zero point on both curves. This does not yet verify
production library loading or servicing. In a separate [fixed-vector
run][standard-native-ecdh-vectors], both providers matched RFC 5903
on both curves with the parties swapped and preserved a leading zero
in the fixed-width secret. Only the fixed public test fixtures were
imported as private keys; production-generated keys were not involved.

The [FDO exchange probe][standard-native-ecdh-lifecycle] compiled the
existing ECDH exchange sources against Standard, substituting only the
test-only native key backend. The existing tests passed on Windows
x64 and Linux x64 and ARM64. They verify the role-ordered KDF input,
derived-key protection, rejection of malformed and reflected peer
parameters, and consumption of the key on success and failure.
This tests the proposed backend with the existing exchange logic,
not the complete TO2 flow or a production binding.

The [checked-in Standard ECDH integration][standard-checked-in-ecdh]
replaces that source projection with the actual exchange and native
provider source. On Windows x64, Linux x64 and Linux ARM64, .NET 8
passed the RFC 5903, fixed-width, invalid-point and exchange-lifecycle
checks. CNG and OpenSSL generate the ephemeral private keys; the
library exports only their public coordinates. Fixture private-key
imports are excluded from the shipping project. Modern targets still
use the BCL. The full Standard build no longer reports raw ECDH errors.

The [native Standard projection][standard-native-ctr-dh] also ran the
existing AES-CTR tests on Windows x64, Linux x64 and Linux ARM64. It
compiled the production source into the isolated probe with `DllImport`
in place of `LibraryImport`; the counter construction and wrap guard
were unchanged. The same run exercised the existing Linux DH14/15
source this way and passed the padded-width, invalid peer, and
single-use tests on both Linux architectures. The run logged the
actual `bcrypt.dll` and `libcrypto.so.3` paths and SHA-256 values.
These observations do not qualify production library loading or
behavior with missing or incompatible binaries.

The [checked-in Standard bindings][standard-checked-in-ctr-dh] now use
CNG AES-CTR on Windows and distro OpenSSL 3 for AES-CTR and DH14/15 on
Linux. The linked-source .NET 8 cases passed on Windows x64, Linux x64 and
Linux ARM64. The modern targets retain their existing imports and macOS
CTR path. The full Standard compile no longer reports CTR or DH
declaration errors. Certificate trust and HTTP transport still prevent
the Standard build. This does not enable a Standard package.

Windows CNG documents custom DH parameters but does not document control
of the generated private exponent width. The [Windows generation
probe][standard-cng-dh] used the RFC 3526 parameters and generated eight
keys per group. It observed 249 to 256 bits for DH14 (one exact 256-bit
result) and 254 to 256 bits for DH15 (none at 768 bits). It cleared the
disposable key blobs and reported only lengths. This CNG path does not
preserve the existing exact-width policy on the tested host. A
host-provisioned OpenSSL route on Windows remains a candidate only if its
binary provenance, load location, and servicing owner can be established.

The [Windows CNG import run][standard-cng-dh-import] checked the
[documented DH private-key blob][windows-dh-key-blob] with complete,
known-valid group 14 and 15 fixture keys. On Windows .NET 8, CNG
accepted the 256- and 768-bit fixture exponents and both sides returned
the expected full-width raw secret. The fixture computed public values
outside CNG using fixed, non-secret test inputs. This qualifies import and
agreement, not live exact-width generation, constant-time derivation
of the local public value, or production Windows DH.

The [Windows SymCrypt run][standard-windows-symcrypt-dh] tested the
checksum-pinned Microsoft SymCrypt 103.13.0 Windows x64 release module.
For RFC 3526 groups 14 and 15, it imported only a fixed 256- or 768-bit
test exponent, derived the public value in the DLL, and matched independent
public and shared-secret results. The [pinned source][symcrypt-dh-import]
uses its side-channel-safe modular exponentiation for this import. This
is a different module from the Windows CNG API. The run did not qualify
live key generation, a packaged provider, or deployment and servicing.
The DLL is downloaded only by the hosted test.

The [fresh-key run][standard-windows-symcrypt-live-dh] used the Windows
runtime RNG to sample 256- and 768-bit exponents with the top bit set.
SymCrypt derived each public value natively; an independent OpenSSL
test peer computed the same full-width shared secret for both groups.
The test ran two fresh agreements per group and cleared temporary
exponents and shared secrets. It does not qualify FDO wire behavior or
approve either DLL for production Windows DH.

The [peer-share run][standard-windows-symcrypt-share-checks] verified
public-key validation in the same Windows module for both groups.
It rejected out-of-range values and an in-range value outside the
subgroup, and accepted a valid one-byte public share. The resulting
secret kept its full group width. Fresh cross-provider agreements also
passed using FDO 1.1 minimal unsigned public encoding. These checks do
not qualify a complete Windows FDO exchange or ship SymCrypt.

The [Windows SymCrypt wire run][standard-windows-symcrypt-wire] used
the public Device and Owner roles over loopback HTTP on Windows .NET 8.
The separately named, non-packable Standard prototype substituted
SymCrypt only at the FDO 1.1 DH factory. Both `DHKEXid14` and `DHKEXid15`
appeared in `HelloDevice`; both exchanges authenticated `Done2` and
produced a credential matching the Owner's commit. Both roles used the
same prototype. This is not independent peer evidence or approval to
deploy the DLL, and it does not enable DH in the shipping Windows asset.

The [Windows upstream peer run][standard-windows-symcrypt-go-peer] used
the same test-only Standard prototype as Owner on Windows .NET 8. The
pinned Go Device completed DI and protected replacement with both
`DHKEXid14` and `DHKEXid15`; the harness checked the committed voucher
against the credential saved by the Device. The Windows Go build
disabled only the unused Linux TPM CLI helper. The protocol and
software-key implementation were unchanged. These cases used
RSA2048RESTR and 3072-bit RSAPKCS, not independent RSA-PSS. They do
not approve deployment or change the packed Windows asset.

The [signed SymCrypt probe][standard-windows-symcrypt-signed] checked the
Microsoft release ZIP and extracted x64 DLL against separate SHA-256
pins, then required a valid Microsoft Corporation Authenticode
signature. The hosted probe extracted only that DLL. Both DH groups
completed with paired Windows .NET 8 roles and again with the pinned Go
Device and .NET Owner. This verifies the test binary's publisher and
identity, not the source-to-binary build or the Windows ARM64 release.
The [controlled-load run][standard-windows-symcrypt-path] repeated both
Windows exchanges with dependency directory searches restricted to
System32. Before calling the SymCrypt API, the probe checked that Windows
had mapped the exact requested DLL path. It still assumes the test
directory is trusted: the path check runs after Windows maps the DLL,
and does not establish the identity of dependencies already loaded by
the process.
The [ARM64 prototype run][standard-windows-symcrypt-arm64] repeated
paired DH14 and DH15 replacement in a native Windows ARM64 .NET 8
process. The ARM64 DLL had its own archive and module SHA-256 pins and
a valid Microsoft Authenticode signature. Both exchanges authenticated
`Done2` and matched the Owner commit. The [native Go follow-up][standard-windows-symcrypt-native-go]
verified the Go executable's PE architecture and ran it against a
.NET 8 Owner of the same architecture on Windows ARM64 and x64.
On both platforms the Device completed DI and saved replacement
credentials for DH14 with RSA2048RESTR and DH15 with 3072-bit RSAPKCS.
Only the unused Windows TPM CLI hook was changed in the Go build.
Neither run qualifies a shipping asset or approves deployment.
The [load-time pin run][standard-windows-symcrypt-load-pin] repeated the
paired and Go exchanges on both architectures. The probe now hashes
the DLL through a file handle that denies writes and deletion while
Windows maps it, and rejects a different digest before loading.
The directory and its parents must still be trusted. This check is
not production deployment or servicing approval.
[Microsoft's servicing guidance][symcrypt-servicing] recommends that
application developers update their deployed copy. Production still
needs an approved installation location, update owner, and
shipping-package qualification; Windows Update does not service this
separately provisioned copy.

The [hosted Windows DH probe][standard-windows-openssl-dh] ran the
existing DH14/15 implementation compiled against Standard on Windows x64
with .NET 8.0.34. It used the runner's OpenSSL 3.6.5 DLL at
`C:\Program Files\OpenSSL\bin\libcrypto-3-x64.dll` (SHA-256
`510787885ADDF2AE963E2A0CE37D278592074EC2FCA8CDEF914E531852C54EAE`).
The probe bound its imports to that absolute path, limited dependency
search to the DLL's directory and System32, and verified the mapped
module path. Both groups passed the existing agreement, fixed-width
output, peer rejection, and single-use tests. The unchanged generation
code checks the private exponent is exactly 256 or 768 bits before use.
The [loader follow-up][standard-windows-native-load] used a test-only
Standard `LoadLibraryExW` binding with the same search flags. It
rejected a missing absolute path even with an identically named OpenSSL
module already loaded, a 32-bit DLL in the x64 process, and a 64-bit DLL
without the required `BN_new` export. These runs do not establish
deployment provenance, dependency identity, or patch ownership.
Those OpenSSL results remain test-only. The approved host-provisioned
SymCrypt binding is now part of the .NET Standard FDO 1.1 implementation.
The [packed Windows DH run][standard-packed-windows-dh] used the same
managed DLL on Windows x64 and ARM64 .NET 8. Both refused DH before
configuration, rejected a relative path and a wrong digest, and then
completed DH14 and DH15 with the approved module. The separate
[packed Windows Go jobs][standard-production-dh-go] loaded the same
Standard DLL as the paired consumers. On Windows x64 and ARM64, the
pinned native Go Device completed DI and replaced its credential with
DH14/RSA2048RESTR and DH15/3072-bit RSAPKCS. Only the unused TPM CLI hook
was adapted for Windows. The normal release artifact still needs
qualification after the remaining release blockers close. See
[host setup](FdoHosting.md) for deployment.

A separate Windows x64 .NET 8 smoke loaded a `netstandard2.1` assembly
with scratch-only P/Invoke bindings to the installed OpenSSL 3.5.9 DLL
(`SHA-256 F8839FD7D5B5E7B1763C88705538C5762A2F97DF17F37092E37DE3C663F30B1E`).
For groups 14 and 15, it checked exact 256- and 768-bit private exponents,
matching 256- and 384-byte shared secrets, rejection of `0`, `p-1` and
out-of-subgroup `p-2`, and key consumption on rejection. The probe reused
the current Linux implementation's explicit constant-time exponentiation
entry point for public values and padded EVP agreement. It did not measure
end-to-end timing, settle 1.1 wire encoding, or qualify OpenSSL distribution,
servicing, other platforms, or production bindings.

The [OpenSSL 3.5.9 DH provider][openssl-dh-provider] uses padded secret
output when requested. Its [DH implementation][openssl-dh-key] marks
the private exponent for the [constant-time Montgomery
path][openssl-bn-exp]. This is source evidence for the built-in provider,
not an end-to-end timing claim. OpenSSL publishes
[Apache-2.0 source and the 3.5 LTS lifecycle][openssl-source].
The [hosted CLI probe][standard-arm64-probe] used OpenSSL 3.5.9 on macOS
ARM64, 3.5.5 on Linux x64 and 3.0.13 on Linux ARM64. Each derived
matching, padded 256- and 384-byte secrets for MODP 2048 and 3072 and
rejected a peer in the wrong group without producing a secret. The CLI
sets maximum exponent lengths; it does not prove FDO's exact exponent
generation or wire behavior. This evidence does not establish who
supplies, verifies, and services the Windows and macOS binaries for `Fdo`.

[spec]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html
[cose-ec2]: https://www.rfc-editor.org/rfc/rfc8152.html#section-13.1.1
[cose-sign1]: https://www.rfc-editor.org/rfc/rfc8152.html#section-4.4
[version]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#FIDOIOTVersion
[profile]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#fido-device-onboard-base-profile-normative
[transport]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#datatrans
[encoding]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#protocol-encoding-and-primitives
[attestation]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#DevAttnProt
[epid]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#EPIDConsiderations
[voucher]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#device-credential--ownership-voucher
[rendezvous]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#RVInfo
[kex]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#kex
[serviceinfo]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#ServiceInfo
[messages]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#ProtDesc
[resale]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#resale
[reuse]: https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#credreuse
[peer-di]: https://github.com/marcschier/fdo/actions/runs/46377486177
[peer-reverse-di]: https://github.com/marcschier/fdo/actions/runs/46423162192/job/141863260048
[peer-to0]: https://github.com/marcschier/fdo/actions/runs/46395278438/job/141767609297
[peer-reverse-to0]: https://github.com/marcschier/fdo/actions/runs/46419664744/job/141851257348
[peer-reverse-rsa-to0]: https://github.com/marcschier/fdo/actions/runs/46470531251/job/142030853681
[rsa-peer]: https://github.com/marcschier/fdo/actions/runs/46470531251
[recovery-ci]: https://github.com/marcschier/fdo/actions/runs/46471029536
[final-error-ci]: https://github.com/marcschier/fdo/actions/runs/46474168957/job/142043995379
[final-error-peer]: https://github.com/marcschier/fdo/actions/runs/46474160538
[module-ci]: https://github.com/marcschier/fdo/actions/runs/46477983078
[module-peer]: https://github.com/marcschier/fdo/actions/runs/46477975450
[deactivate-ci]: https://github.com/marcschier/fdo/actions/runs/46478909059
[cose-operations-ci]: https://github.com/marcschier/fdo/actions/runs/46480014412
[cose-operations-peer]: https://github.com/marcschier/fdo/actions/runs/46480006652
[pss-ci]: https://github.com/marcschier/fdo/actions/runs/46483816406/job/142077913876
[pss-peer]: https://github.com/marcschier/fdo/actions/runs/46483809215
[standard-packed-pss-go]: https://github.com/marcschier/fdo/actions/runs/46849433308/job/143350693093
[pss-cose]: https://www.rfc-editor.org/rfc/rfc8230.html#section-2
[pss-cose-ci]: https://github.com/marcschier/fdo/actions/runs/46604927283
[rsa-chain-ci]: https://github.com/marcschier/fdo/actions/runs/46487776692
[rsa-chain-peer]: https://github.com/marcschier/fdo/actions/runs/46487766314/job/142091838583
[rsa-chain-matrix]: https://github.com/marcschier/fdo/actions/runs/46487766314
[coap-ci]: https://github.com/marcschier/fdo/actions/runs/46604195178/job/142492690557
[coap-peer]: https://github.com/marcschier/fdo/actions/runs/46604185724
[network-ci]: https://github.com/marcschier/fdo/actions/runs/46606173824
[standard-compile]: https://github.com/marcschier/fdo/actions/runs/46611138344/job/142516395566
[standard-bodies]: https://github.com/marcschier/fdo/actions/runs/46622081935/job/142554189713
[standard-portable-fixes]: https://github.com/marcschier/fdo/actions/runs/46622452298/job/142555445755
[standard-aes-probe]: https://github.com/marcschier/fdo/actions/runs/46626470508
[standard-bc-probe]: https://github.com/marcschier/fdo/actions/runs/46627005957
[standard-bc-platform-aes]: https://github.com/marcschier/fdo/actions/runs/46649899682
[standard-native-ecdh]: https://github.com/marcschier/fdo/actions/runs/46655992528
[standard-native-ecdh-vectors]: https://github.com/marcschier/fdo/actions/runs/46658503554
[standard-native-ecdh-lifecycle]: https://github.com/marcschier/fdo/actions/runs/46662132624
[standard-native-ctr-dh]: https://github.com/marcschier/fdo/actions/runs/46656839176
[standard-checked-in-ctr-dh]: https://github.com/marcschier/fdo/actions/runs/46813329534
[standard-checked-in-ecdh]: https://github.com/marcschier/fdo/actions/runs/46813935351
[standard-cng-dh]: https://github.com/marcschier/fdo/actions/runs/46659103388/job/142683483287
[standard-cng-dh-import]: https://github.com/marcschier/fdo/actions/runs/46842144449/job/143325198967
[windows-dh-key-blob]: https://learn.microsoft.com/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_dh_key_blob
[standard-windows-symcrypt-dh]: https://github.com/marcschier/fdo/actions/runs/46843263096/job/143329010481
[standard-windows-symcrypt-live-dh]: https://github.com/marcschier/fdo/actions/runs/46844033180/job/143331636347
[standard-windows-symcrypt-share-checks]: https://github.com/marcschier/fdo/actions/runs/46844944551/job/143334751456
[standard-windows-symcrypt-wire]: https://github.com/marcschier/fdo/actions/runs/46846128537/job/143338762075
[standard-windows-symcrypt-go-peer]: https://github.com/marcschier/fdo/actions/runs/46847249094/job/143343169090
[symcrypt-dh-import]: https://github.com/microsoft/SymCrypt/blob/v103.13.0/lib/dlkey.c
[symcrypt-servicing]: https://github.com/microsoft/SymCrypt/blob/v103.13.0/README.md#versioning-and-servicing
[standard-windows-symcrypt-signed]: https://github.com/marcschier/fdo/actions/runs/46858590526/job/143381964505
[standard-windows-symcrypt-path]: https://github.com/marcschier/fdo/actions/runs/46859371517
[standard-windows-symcrypt-arm64]: https://github.com/marcschier/fdo/actions/runs/46865891934/job/143407062680
[standard-windows-symcrypt-native-go]: https://github.com/marcschier/fdo/actions/runs/46866558345
[standard-windows-symcrypt-load-pin]: https://github.com/marcschier/fdo/actions/runs/46867342200
[standard-packed-windows-dh]: https://github.com/marcschier/fdo/actions/runs/46875319591
[standard-production-dh-go]: https://github.com/marcschier/fdo/actions/runs/46876301221
[standard-windows-openssl-dh]: https://github.com/marcschier/fdo/actions/runs/46662921582/job/142697030272
[standard-windows-native-load]: https://github.com/marcschier/fdo/actions/runs/46664568094/job/142702881989
[standard-arm64-probe]: https://github.com/marcschier/fdo/actions/runs/46630778718
[epid-sdk-probe]: https://github.com/marcschier/fdo/actions/runs/46622452298/job/142555446317
[sdo-epid-signer]: https://github.com/secure-device-onboard/client-sdk/blob/f7c5cd7c4b3834b8233f65cb28dd3e78cba1b3b6/crypto/epid/epid_sdk_interface.c
[sdo-epid-removal]: https://github.com/secure-device-onboard/client-sdk/commit/c14a5c596b3bd8437b2ae2fb29cf470c8bd36a9d
[sdo-epid-sdk-pin]: https://github.com/secure-device-onboard/client-sdk/blob/f7c5cd7c4b3834b8233f65cb28dd3e78cba1b3b6/utils/build_epid-sdk.sh
[sdo-epid2-types]: https://github.com/Intel-EPID-SDK/epid-sdk/blob/29965f89eab7b8591564d4dde05b0b3c00ade4cd/epid/common/types.h
[sdo-epid11-types]: https://github.com/Intel-EPID-SDK/epid-sdk/blob/29965f89eab7b8591564d4dde05b0b3c00ade4cd/epid/common/1.1/types.h
[epid-verifier-release]: https://github.com/fido-device-onboard/release-fidoiot/releases/tag/v1.1.9
[fdo-cse-client]: https://github.com/fido-device-onboard/client-sdk-fidoiot/blob/27b066efd913309bbf345e32fa1c48ebe4df346f/docs/cse.md
[epid-pri-negotiation]: https://github.com/fido-device-onboard/pri-fidoiot/blob/ff5235be0220ef4dd30b57dc300c8d40de5167d4/protocol/src/main/java/org/fidoalliance/fdo/protocol/EpidService.java#L109-L209
[epid-historical-sdk]: https://github.com/marcschier/fdo/actions/runs/46884169640/job/143470814007
[epid-historical-issuer]: https://github.com/marcschier/fdo/actions/runs/46884973826/job/143473629576
[epid-historical-x509]: https://github.com/marcschier/fdo/actions/runs/46885663297/job/143476042113
[intel-epid-crl]: https://upgrades.intel.com/content/CRL/EPID.crl
[fdo-functional]: https://fidoalliance.org/fdo-functional-certification/
[fdo-conformance-v060]: https://github.com/fido-alliance/iot-fdo-conformance-tools/releases/tag/v0.6.0
[fdo-conformance-sign]: https://github.com/fido-alliance/iot-fdo-conformance-tools/blob/f3c7e50e55fa74e2661aa5738a5b3fe6b8b871d0/core/shared/signing.crypto.go
[fdo-conformance-voucher]: https://github.com/fido-alliance/iot-fdo-conformance-tools/blob/f3c7e50e55fa74e2661aa5738a5b3fe6b8b871d0/core/shared/voucher.go
[fdo-conformance-epid-issue]: https://github.com/fido-alliance/iot-fdo-conformance-tools/issues/21#issuecomment-1549775076
[intel-client-fdo]: https://cdrdv2-public.intel.com/749823/749823_FDO%20Getting%20Started%20Guide_Rev1.0.pdf
[net8-http11]: https://github.com/dotnet/runtime/blob/v8.0.34/src/libraries/System.Net.Http/src/System/Net/Http/SocketsHttpHandler/HttpConnection.cs
[standard-bound-socket]: https://github.com/marcschier/fdo/actions/runs/46642578337/job/142625307535
[bound-socket-tests]: https://github.com/marcschier/fdo/actions/runs/46642537891/job/142625158599
[compressed-anchor-ci]: https://github.com/marcschier/fdo/actions/runs/46646457654/job/142639087453
[standard-socket-runtime]: https://github.com/marcschier/fdo/actions/runs/46644420801
[standard-http-runtime]: https://github.com/marcschier/fdo/actions/runs/46648509577
[net8-httpclienthandler]: https://github.com/dotnet/runtime/blob/v8.0.34/src/libraries/System.Net.Http/src/System/Net/Http/HttpClientHandler.cs
[standard-tls-alpn]: https://github.com/marcschier/fdo/actions/runs/46739355933
[standard-linux-private-chain]: https://github.com/marcschier/fdo/actions/runs/46739934157
[standard-linux-private-tls]: https://github.com/marcschier/fdo/actions/runs/46742003553
[standard-linux-tls-response]: https://github.com/marcschier/fdo/actions/runs/46742461043
[standard-openssl-tls-core]: https://github.com/marcschier/fdo/actions/runs/46825103156
[standard-expanded-http-framing]: https://github.com/marcschier/fdo/actions/runs/46824541994
[standard-http-chunk-metadata]: https://github.com/marcschier/fdo/actions/runs/46832327168
[standard-http-repeated-headers]: https://github.com/marcschier/fdo/actions/runs/46839289627
[standard-http-session-api]: https://github.com/marcschier/fdo/actions/runs/46825782500
[standard-direct-http]: https://github.com/marcschier/fdo/actions/runs/46826820426
[standard-bound-system-tls]: https://github.com/marcschier/fdo/actions/runs/46831229906
[standard-packed-windows-system-tls]: https://github.com/marcschier/fdo/actions/runs/46854538643/job/143368422235
[standard-diagnostic-package]: https://github.com/marcschier/fdo/actions/runs/46827727628
[standard-packed-linux-tls]: https://github.com/marcschier/fdo/actions/runs/46829916704
[standard-packed-private-alpn]: https://github.com/marcschier/fdo/actions/runs/46832891738
[standard-windows-platform-private-https]: https://github.com/marcschier/fdo/actions/runs/46839948074
[standard-windows-platform-policy]: https://github.com/marcschier/fdo/actions/runs/46839947986
[standard-windows-platform-tls-aia]: https://github.com/marcschier/fdo/actions/runs/46841327526/job/143322411823
[standard-packed-private-to2]: https://github.com/marcschier/fdo/actions/runs/46833590077
[standard-packed-ctr-to2]: https://github.com/marcschier/fdo/actions/runs/46834476279
[standard-packed-cipher-matrix]: https://github.com/marcschier/fdo/actions/runs/46855552355
[standard-packed-windows-arm64]: https://github.com/marcschier/fdo/actions/runs/46870853931/job/143424883115
[standard-packed-rsa-oaep]: https://github.com/marcschier/fdo/actions/runs/46857616903
[standard-packed-proof-rejection]: https://github.com/marcschier/fdo/actions/runs/46879349228
[standard-packed-stream]: https://github.com/marcschier/fdo/actions/runs/46863348153
[standard-packed-dh-to2]: https://github.com/marcschier/fdo/actions/runs/46835072195
[standard-packed-go-peer]: https://github.com/marcschier/fdo/actions/runs/46835713369
[standard-packed-full-peer-matrix]: https://github.com/marcschier/fdo/actions/runs/46838596827
[standard-windows-native-tls]: https://github.com/marcschier/fdo/actions/runs/46744018598/job/142988631627
[standard-native-http-framing]: https://github.com/marcschier/fdo/actions/runs/46744732332
[standard-native-di]: https://github.com/marcschier/fdo/actions/runs/46745450078
[standard-native-to2]: https://github.com/marcschier/fdo/actions/runs/46746422347
[standard-native-lost-done2]: https://github.com/marcschier/fdo/actions/runs/46747192443
[standard-windows-private-chain]: https://github.com/marcschier/fdo/actions/runs/46741102625/job/142978211196
[standard-windows-voucher-chain]: https://github.com/marcschier/fdo/actions/runs/46815729420/job/143236757371
[standard-linux-voucher-chain]: https://github.com/marcschier/fdo/actions/runs/46816562336
[standard-linux-voucher-ocsp]: https://github.com/marcschier/fdo/actions/runs/46817499502
[standard-linux-revocation-requests]: https://github.com/marcschier/fdo/actions/runs/46818046227
[standard-linux-revocation-retrieval]: https://github.com/marcschier/fdo/actions/runs/46818503977
[standard-linux-revocation-redirects]: https://github.com/marcschier/fdo/actions/runs/46837021739
[standard-linux-ocsp-cache]: https://github.com/marcschier/fdo/actions/runs/46819001891
[standard-linux-crl-cache]: https://github.com/marcschier/fdo/actions/runs/46819527072
[standard-linux-expired-crl]: https://github.com/marcschier/fdo/actions/runs/46820006669
[standard-linux-pem-crl]: https://github.com/marcschier/fdo/actions/runs/46820473307
[standard-linux-crl-no-next-update]: https://github.com/marcschier/fdo/actions/runs/46836465953
[standard-linux-revocation-fallback]: https://github.com/marcschier/fdo/actions/runs/46820976514
[standard-linux-revocation-disk]: https://github.com/marcschier/fdo/actions/runs/46821597076
[standard-linux-revocation-cross-process]: https://github.com/marcschier/fdo/actions/runs/46822096930
[standard-linux-revocation-directory]: https://github.com/marcschier/fdo/actions/runs/46822622303
[standard-voucher-policy]: https://github.com/marcschier/fdo/actions/runs/46823209555
[standard-packed-owner-revocation]: https://github.com/marcschier/fdo/actions/runs/46837870797
[standard-packed-owner-ocsp]: https://github.com/marcschier/fdo/actions/runs/46851516326/job/143357182413
[dotnet-linux-chain]: https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslX509ChainProcessor.cs
[dotnet-linux-assets]: https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslCertificateAssetDownloader.cs
[dotnet-linux-crl-cache]: https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslCrlCache.cs
[windows-chain-engine]: https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/ns-wincrypt-cert_chain_engine_config
[net8-ssl-callback-order]: https://github.com/dotnet/runtime/blob/v8.0.34/src/libraries/System.Net.Security/src/System/Net/Security/SslStream.Protocol.cs#L1051-L1087
[proof-rejection-ci]: https://github.com/marcschier/fdo/actions/runs/46622464100/job/142555658599
[peer-reverse-to1]: https://github.com/marcschier/fdo/actions/runs/46429960752/job/141886946945
[peer-reverse-to2]: https://github.com/marcschier/fdo/actions/runs/46431257842/job/141891513115
[peer-reverse-rsa-dh-to2]: https://github.com/marcschier/fdo/actions/runs/46730751650
[peer-reverse-reuse]: https://github.com/marcschier/fdo/actions/runs/46731391450/job/142943420899
[peer-reverse-mixed-reuse]: https://github.com/marcschier/fdo/actions/runs/46735764808/job/142959080052
[peer-reverse-mixed-inverse]: https://github.com/marcschier/fdo/actions/runs/46736825888/job/142962864012
[peer-reverse-mixed-pairings]: https://github.com/marcschier/fdo/actions/runs/46736825888
[peer-reuse]: https://github.com/marcschier/fdo/actions/runs/46384436462/job/141731118034
[peer-replacement]: https://github.com/marcschier/fdo/actions/runs/46389450274/job/141747957562
[peer-gcm256]: https://github.com/marcschier/fdo/actions/runs/46396913166/job/141773164984
[paired-resale]: https://github.com/marcschier/fdo/actions/runs/46392469720
[paired-batching]: https://github.com/marcschier/fdo/actions/runs/46393605594
[peer-batching-regression]: https://github.com/marcschier/fdo/actions/runs/46393614268
[current-ci]: https://github.com/marcschier/fdo/actions/runs/46415027485
[current-peer]: https://github.com/marcschier/fdo/actions/runs/46415021996
[ec2-ci]: https://github.com/marcschier/fdo/actions/runs/46447198798
[ec2-peer]: https://github.com/marcschier/fdo/actions/runs/46446828807
[bcl-crypto]: https://github.com/dotnet/runtime/blob/v10.0.15/src/libraries/Microsoft.Bcl.Cryptography/src/Microsoft.Bcl.Cryptography.csproj
[bc]: https://www.nuget.org/packages/BouncyCastle.Cryptography/2.7.0
[bc-key]: https://github.com/bcgit/bc-csharp/blob/4007498b13582d90ee1eda5d9920c324428b98b3/crypto/src/crypto/parameters/KeyParameter.cs
[bc-x64-aes]: https://github.com/bcgit/bc-csharp/blob/4007498b13582d90ee1eda5d9920c324428b98b3/crypto/src/crypto/engines/AesEngine_X86.cs
[bc-ccm]: https://github.com/bcgit/bc-csharp/blob/4007498b13582d90ee1eda5d9920c324428b98b3/crypto/src/crypto/modes/CcmBlockCipher.cs
[bc-ctr]: https://github.com/bcgit/bc-csharp/blob/4007498b13582d90ee1eda5d9920c324428b98b3/crypto/src/crypto/modes/SicBlockCipher.cs
[openssl-source]: https://openssl-library.org/source/
[openssl-dh-provider]: https://github.com/openssl/openssl/blob/openssl-3.5.9/providers/implementations/exchange/dh_exch.c
[openssl-dh-key]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/dh/dh_key.c
[openssl-bn-exp]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_exp.c
[bc-dh]: https://github.com/bcgit/bc-csharp/blob/4007498b13582d90ee1eda5d9920c324428b98b3/crypto/src/crypto/agreement/DHBasicAgreement.cs
[bc-dh-key]: https://github.com/bcgit/bc-csharp/blob/4007498b13582d90ee1eda5d9920c324428b98b3/crypto/src/crypto/generators/DHKeyGeneratorHelper.cs
[bc-bigint]: https://github.com/bcgit/bc-csharp/blob/4007498b13582d90ee1eda5d9920c324428b98b3/crypto/src/math/BigInteger.cs
[bc-aes]: https://github.com/bcgit/bc-csharp/blob/4007498b13582d90ee1eda5d9920c324428b98b3/crypto/src/crypto/engines/AesEngine.cs
