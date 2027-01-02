# Confidential.AI Attestation Verification Library

A Go library for generating and verifying hardware attestations from Google Cloud confidential computing environments, supporting both AMD SEV-SNP and Intel TDX technologies.

## Features

- **Hardware Attestation Generation**: Generate attestations from confidential VMs
- **Attestation Verification**: Verify attestations with configurable nonce validation
- **Multi-TEE Support**: Compatible with AMD SEV-SNP and Intel TDX
- **C FFI Support**: Optional C-compatible shared library for integration with other languages

## Supported Technologies

- AMD SEV-SNP (Secure Encrypted Virtualization - Secure Nested Paging)
- Intel TDX (Trust Domain Extensions)

## Evidence-envelope verification (`attestation/...`)

Alongside the original go-tpm-tools (GCE-style) flow in the `attestation`
package, the library verifies the self-describing `{platform, evidence}`
envelopes used by `attestation-rs` / c8s — the Go counterpart of the Rust
verifier, sharing the same `tpm_common` logic so the two agree byte-for-byte.

```go
import (
    "github.com/confidential-dot-ai/attestation-go/attestation/teeverify"
    "github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// Auto-detects the platform from the envelope and verifies offline.
res, err := teeverify.Verify(evidenceJSON, teetypes.VerifyParams{
    ExpectedReportData: nonce, // freshness; nil to skip
    AllowDebug:         false, // reject debug guests
})
// res.Claims.LaunchDigest, res.ReportDataMatch, res.Platform, ...
```

Packages: `teeverify` (dispatcher) · `snp`, `tdx` (bare-metal) · `azsnp`, `aztdx`
(Azure vTPM) · `tpmcommon` (HCL/vTPM layer) · `teetypes` (shared types) ·
`wasmverify` (the attestation-rs verifier).

On `az-snp` and `az-tdx`, `VerifyParams.ExpectedPCRs` pins vTPM PCRs (SHA-256,
by index) and sets `res.PCRsMatch`. Only a `TPM2_Quote` over one SHA-256 bank
is accepted, and a pin outside the quote's signed selection is refused.
`teeverify`, `snp` and `tdx` refuse PCR pins for a platform without a vTPM
quote.

Bare SNP reports can fetch their missing VCEK with a caller-supplied getter.
To reuse certificates across processes, opt into the disk cache with a directory
your application owns:

```go
import "github.com/confidential-dot-ai/attestation-go/attestation/snp"

getter := snp.NewCachingKDSGetter(cacheDir, snp.DefaultKDSGetter(0, 0))
opts := teeverify.Options{SNP: snp.Options{Getter: getter}}
res, err := teeverify.VerifyEnvelope(ctx, envelope, params, opts)
```

The cache stores VCEK/VLEK certificate responses by their full URL. Certificates
still undergo normal verification on every use; CRLs and certificate chains
always go through the supplied getter. An empty or unavailable directory disables
caching, and write failures leave successful fetches usable. The library chooses
no default directory or environment variable; a nil getter stays nil so an
offline configuration cannot enable network fetching implicitly.

### Kernel measurement registers (bare-metal SEV-SNP)

A guest kernel with measurement registers holds 16 SHA-384 registers and logs
every extend. It writes `REPORT_DATA = H || C`, a commitment to the event
count, the registers and the requester's 64 bytes, and the evidence carries
the log as `event_log`, in the JSON attestation-rs uses. Set
`ExpectedMeasurementRegisters` to verify it:

```go
res, err := teeverify.Verify(evidenceJSON, teetypes.VerifyParams{
    ExpectedReportData:           callerData,    // the exact 64 bytes the requester passed
    ExpectedLaunchDigest:         providerImage, // an image whose kernel provides the registers
    ExpectedMeasurementRegisters: expected,      // index order; registers past the list must be zero
})
registers, err := res.Claims.MeasurementRegisters()
```

The verifier replays the log, checks the commitment and the values, and
returns an error on any mismatch. Pin only provider images: on any other image
guest root writes `REPORT_DATA` and can forge every register. az-snp, gcp-snp
and TDX refuse the mode. In the guest, call
`snp.AttachEventLog(&evidence, snp.EventLogPath)` right after requesting the
report.

### The attestation-rs verifier in Go (`wasmverify`)

`wasmverify` runs the [attestation-rs](https://github.com/confidential-dot-ai/attestation-rs)
verifier from a pinned, embedded WebAssembly module, in pure Go. It takes the
attestation-rs evidence envelope, which differs from the `teeverify` one, with
its collateral attached, and checks it against the relying party's
[policies](https://github.com/confidential-dot-ai/attestation-rs/blob/093bea30420e3d4b6906de48ec67c324d3135838/crates/attestation/README.md#policies):

```go
verdict, err := wasmverify.Verify(ctx, envelope, policies, time.Now())
// A nil err means every rule passed; a refusal is a *wasmverify.Error with a Kind.
```

`policies` must pin report data and measurements: `{"tdx":{}}` accepts any
genuine TDX evidence. `evalTime` is the only clock the verifier reads.
`ReplayRTLog` returns the `confos-rtlog/v1` register for a list of runtime log
events.

`VerifySNPRegisters` verifies SEV-SNP evidence whose report data commits to the
caller's 64 bytes and the first `event_count` entries of its event log, with
registers 1 to 15 zero; later entries are not authenticated. Its policies must
not pin report data, host data, measurements or a minimum TCB: `floors` sets one
per processor family. Beside the verdict it returns `register_0`, the guest's
claim: compare it with `ReplayRTLog` over the events you expect.

[`THIRD_PARTY_NOTICES`](attestation/wasmverify/THIRD_PARTY_NOTICES) lists the
licences of the third-party crates in the module's build.

## Runtime measurement (`runtimemeasure`)

Launch measurement covers what booted. Runtime measurement covers what the
guest committed afterwards — the *anchor* it was launched to trust, and the
workloads it admitted. An anchor is whatever bytes distinguish one launch from
another: a public key, a policy document, a configuration digest. The package’s
binding functions hash those bytes and do not interpret them.

The two families express all this differently, and this package is the seam
that hides the difference:

| | Intel TDX | AMD SEV-SNP | SEV-SNP kernel registers |
|---|---|---|---|
| Where the binding lives | RTMR[3], hardware append-only | HOSTDATA, fixed at launch | One of 16 kernel registers, replayed from the evidence's log |
| Width | 48 bytes (SHA-384) | 32 bytes (SHA-256) | 48 bytes (SHA-384) |
| Per-workload extends | Yes | None — `ErrNoRegister` | Yes, by the kernel |
| `Backend` | `TDXRTMR3` | `SNPHostData` | `SNPKMR{Index: i}` |

Callers asking "was this guest launched with my anchor" never branch on
platform:

```go
import "github.com/confidential-dot-ai/attestation-go/runtimemeasure"

// res is a *teetypes.VerificationResult from teeverify.Verify.
// Pass nil digests for a guest that runs no workload measurer.
err := runtimemeasure.VerifyBinding(res, anchor, workloadDigests)
```

`VerifyBinding` picks the backend with `ForPlatform`, which never returns
`SNPKMR`: only a kernel with the provider has those registers, and no platform
tag says so. Select it explicitly. The register follows the TDX convention:
a `Seed` from the anchor, then one `Event` per workload. The verifier requires
every register to equal its `ExpectedMeasurementRegisters` entry, so `Expect`
computes the pin and `VerifyBindingWith` reads it back from the result. This
library has no in-guest extend for these registers; the kernel does that.

```go
kmr := runtimemeasure.SNPKMR{Index: 0}
pin, err := kmr.Expect(anchor, workloadDigests) // ExpectedMeasurementRegisters[0]
// ... verify with that pin, then:
err = runtimemeasure.VerifyBindingWith(kmr, res, anchor, workloadDigests)
```

When the expected digests are unknown, for example because the guest's
journal may run ahead of the report, pin the registers the evidence claims
instead. `snp.ReplayEventLog` replays the log up to the count the report
commits to. The verifier then proves the report commits to those values, and
`MatchBindingPrefixWith` decides whether the register it names is bound to
the anchor. Every other claimed register stays unchecked unless you compare it
yourself, and pinned alone, the claimed registers accept anything.

```go
claimed, err := snp.ReplayEventLog(ev)
params.ExpectedMeasurementRegisters = claimed.Registers
res, err := snp.VerifyEvidence(ev, params, opts)
k, err := runtimemeasure.MatchBindingPrefixWith(kmr, res, anchor, journal)
```

An in-guest measurer drives the register directly. `Open` returns
`ErrNoRegister` on SEV-SNP rather than a no-op, so a caller that must extend
fails closed:

```go
reg, err := runtimemeasure.Open(teetypes.PlatformTDX)
event := runtimemeasure.Event("sha256:...") // one workload image
err = reg.Extend(event[:])
current, err := reg.Extension()
```

Anchor bytes are hashed verbatim. Where they come from a file, pass the file
contents exactly as written — never round-tripped through a parser — or the
binding no longer matches. `ParsePublicKeyPEM` validates anchors that must be
a single ECDSA P-256 public key, without changing the input bytes; it rejects
extra PEM blocks, PEM headers, and non-whitespace after the block. Leading text
is accepted as in `pem.Decode` and remains part of the launch binding.

An in-guest daemon that must extend exactly once per workload, across its own
restarts, keeps a `Journal`: a log of digests already extended, written before
each extend and reconciled against the register on open. A crash between the
two can only under-extend, which the open repairs. A register that matches
neither fold reports `ErrRegisterDiverged` and refuses further extends.

```go
j, err := runtimemeasure.OpenJournal("/run/measured", reg)
extended, err := j.MeasureOnce("sha256:...") // false when already journaled
```

A verifier of a measuring guest needs the guest's list to interpret RTMR[3].
`ReadJournal` reads it without touching the register, and
`MatchBindingPrefix` replays it: it returns the `k` for which RTMR[3] equals
the anchor seed extended with the first `k` digests. The journal records
before it extends, so the list may run ahead of the quote; only that prefix is
proven. HOSTDATA takes no extends, so `k` is always 0 there.

```go
list, err := runtimemeasure.ReadJournal("/run/measured")
k, err := runtimemeasure.MatchBindingPrefix(res, anchor, list) // list[:k] is proven
```

`MatchLaunchFileDigestPrefix` does the same for a guest known only by its
launch file's `LaunchFileDigest`, which `ParseLaunchFileDigest` reads back from
lowercase hex.

A verifier checking a whole node pins the image with the manifest its build
published and the anchor with `VerifyBinding`. The manifest's shape names the
family, so the caller loads it without knowing which, and reads the pinned
values back through one interface. A "multi" build carries both shapes; name
the family with `LoadImageManifestFor` to pick a half:

```go
identity, err := runtimemeasure.LoadImageManifest("manifest.json") // an ImageIdentity, family detected
err = identity.Verify(res)                                        // MRTD+RTMR[1,2], or launch digest in the per-SMP set
err = runtimemeasure.VerifyBinding(res, anchor, workloadDigests)  // RTMR[3] or HOSTDATA

for _, v := range identity.LaunchDigests() { ... } // v.Label is "" on TDX, "smp4" on SNP
registers := identity.RTMRs()                      // RTMR[1] and RTMR[2] on TDX, none on SNP
```

`IdentityFromResult(res)` derives an `ImageIdentity` from a signature-verified
report: one launch digest, plus RTMR[1] and RTMR[2] on TDX. It rejects unknown
families and missing or malformed claims. An observed SNP digest is unlabelled
because the report does not establish a vCPU count. The caller must establish
freshness and trust in the verifier before using that report as a reference.

`InitDataAnchor` reads the 32-byte init-data digest back out of a verified
result — SEV-SNP HOST_DATA verbatim, TDX MRCONFIGID with its zero padding
checked — for a guest asking which document it was launched with.

## attestation-api client (`remote`)

`teeverify` verifies evidence in this process. `remote` is the alternative:
it talks to **attestation-api**, the `attestation-rs` HTTP service that both
produces evidence on a confidential host and verifies it. Use it when the
evidence has to be generated locally, or when verification should follow the
service's collateral cache rather than this process's.

### Endpoints

| Method | Endpoint | Wrapper |
|---|---|---|
| `POST` | `/attest` | `Client.Attest` — produce evidence binding a report-data value |
| `POST` | `/verify` | `Client.Verify` — parse and check evidence, returning a report; `Client.VerifyPolicies` — the service's policy contract |
| `GET` | `/health` | `Client.Health` — status, platform, collateral cache stats |

`Client.WaitHealthy(ctx, interval)` waits for `/health` to report `ok`. The
caller sets the total timeout on `ctx`; `interval` bounds each request and
the pause after a failed attempt. Cancellation interrupts either wait.

### Producing evidence

Send the bare 48-byte SHA-384 digest; the service zero-extends it into the
platform's report-data field. `PlatformAuto` asks the service which TEE it is
on, so the caller need not know:

```go
c := remote.NewClient("unix:///run/attestation/attest.sock")

resp, err := c.Attest(ctx, remote.AttestRequest{
    ReportData: digest[:], // travels as base64, per encoding/json
    Platform:   remote.PlatformAuto,
})
evidence := resp.Envelope() // teetypes.AttestationEvidence
```

`AttestResponse.Collateral` holds the collateral the service attached to the
evidence, verbatim.

### Verifying evidence

**`/verify` returns a report, not a decision.** It says what the evidence
contained — including that the signature did not check out. A caller that reads
the report without gating on it accepts anything the service could parse. Use
`VerifyEvidence`, which enforces the verdict and then your reference values:

```go
resp, err := c.VerifyEvidence(ctx, evidence, remote.Policy{
    ExpectedReportData: digest[:],         // the bytes sent to /attest, verbatim
    AllowDebug:         false,             // a debug guest's memory is host-readable
    Images:             pins,              // atomic pins: digest + registers + optional anchor
})
```

Each `ImagePin.Anchor` binds its exact bytes to that same image: TDX RTMR[3]
or SNP HOSTDATA must match the bare launch binding, without workload extends.
A matching image with another anchor cannot satisfy half of a pin. `nil`
leaves the anchor unchecked; a non-nil empty anchor is refused.
`EnforceImages` reports missing, mismatched, or unsupported anchor bindings
as `ErrAnchorNotAllowed`.
Azure SNP refuses this binding because its paravisor owns HOSTDATA.

`ImagePin.LaunchFile` pins the launch configuration file a guest was launched
with, in the same binding field, and reports every refusal as
`ErrLaunchFileNotAllowed`. The quote must carry that file alone, so a runtime
extension on top of it is refused whatever the claimed list says. A pin that
sets `LaunchFile` together with `AcceptExtension` is refused before any
evidence is matched.

`ImagePin.LaunchFileDigest` pins that file by its digest alone, so a policy
can carry it without the document.
`runtimemeasure.LaunchFileDigest(family, file)` computes it: SHA-256 on
SEV-SNP, which HOSTDATA must equal, and SHA-384 on TDX, extended into RTMR[3]
from zero. It accepts runtime extensions as
`Anchor` does, and reports refusals as `ErrLaunchFileNotAllowed`.

`ImagePin.LaunchFileInInitData` checks the file's SHA-384 against MRCONFIGID.
RTMR[3] is unchecked unless pinned separately; runtime extensions are unsupported.
Only `tdx` evidence matches. At the launch-binding check, unsupported tags
fail that image with `ErrLaunchFileNotAllowed`: provider TDX also wraps
`runtimemeasure.ErrNoRegister` (field ownership is unestablished); SEV-SNP does not.
Other images remain eligible. No matching image measurement returns `ErrMeasurementNotAllowed`.

Malformed pins reject the whole set with `ErrLaunchFileNotAllowed`: conflicting
bindings, empty files, invalid digests, or init-data pins with `AcceptExtension`
or no file/digest. Digest validation uses the verified family, always TDX for
init-data pins. Unknown platforms reject sets containing init-data pins, also
wrapping `runtimemeasure.ErrUnknownPlatform`.

A match proves the launcher's commitment, not file use or guest location.
In the same image entry, pin kernel, initrd and command-line measurements of software
that hashes the received file bytes and compares them with MRCONFIGID before use; MRTD is firmware only.

`Client.Verify` is the raw endpoint, for callers enforcing the verdict
themselves; `Client.VerifyEnforced` is the middle ground (verdict gated,
reference values not).

### Letting the service enforce measurements

`VerifyParams` can carry the expected measurements, in which case the service
refuses rather than reporting. It fails closed on both a mismatch and a pin the
evidence cannot answer — a register pin against SEV-SNP evidence, say — and
returns an `*APIError`.

The service names one concept twice, `expected_mrtd` on TDX and
`expected_launch_digest` on SEV-SNP. `SetExpectedMeasurements` picks the field
so callers do not:

```go
var params remote.VerifyParams
err := params.SetExpectedMeasurements(platform, launchMeasurement, map[int][]byte{
    1: rtmr1, // bootloader and UKI image
    2: rtmr2, // UKI sections, command line and initrd
})
```

This pins **one** measurement. To accept any of several images, send the list
with `VerifyPolicies`, or use `Policy.Measurements` or `Policy.Images` with
`VerifyEvidence`, which checks the returned report instead.

`Client.VerifyPolicies` sends the service's own policy contract: the
attestation-rs policy object as JSON, with no token requested. It is the only
way to ask for checks that `VerifyParams` cannot carry, such as SEV-SNP
measurement registers. In that contract HTTP 200 is not a verdict: an absent or
false `passed` is a `*PolicyRejectedError` carrying the service's result, and a
passing result that does not name the submitted platform is
`ErrPlatformMismatch`. A pass covers only the rules the policies state; a policy
without `report_data` binds no nonce. The service does not send `SignatureValid`
in this contract, so `EnforceVerdict`, `Result.Check` and image pins with an
`Anchor`, `LaunchFile` or `LaunchFileDigest` refuse the result; the other
`EnforcePins` pins apply.

Pass `AttestResponse.Collateral` to `VerifyPolicies` with the evidence. Without
it the service fetches the collateral from the vendors, and fails with
`collateral_unavailable` when they are unreachable.

### Pinning Azure vTPM PCRs

On an Azure confidential VM the launch measurement covers the Microsoft
paravisor image alone — the guest kernel and initrd measure into the **vTPM
PCRs**. Pinning only the launch measurement there proves the paravisor booted,
not which guest ran. `Policy.PCRs` closes that:

```go
resp, err := c.VerifyEvidence(ctx, evidence, remote.Policy{
    ExpectedReportData:   expected,
    Measurements:         launchDigests, // the paravisor
    PCRs:                 pcrPins,       // the guest OS, SHA-256
    ExpectedInitDataHash: initData,      // PCR[8] on az, HOST_DATA on snp, MRCONFIGID on tdx
})
```

PCR pins are checked alongside the launch measurement, not instead of it, so a
matching paravisor cannot excuse a wrong guest. In-process verification takes
the same pins as `teetypes.VerifyParams.ExpectedPCRs`. Read individual registers from
verified claims with `teetypes.Claims.PCR(i)`.

The AK signature covers only the registers the quote selected; the rest of the
bank the attester supplies is its own word. The in-process verifiers publish
only selected registers, and `EnforcePCRs` re-reads the selection from the
evidence, so a pin on an unselected register is refused whatever the report
carries.

Both `Policy.PCRs` and `Policy.RTMRs` refuse a pin the platform cannot answer
rather than skipping it — reference values are per-platform, so a PCR pin
reaching bare-metal SNP means the wrong policy was loaded, and silently passing
would report it as enforced.

### Choosing an address

The `/verify` verdict is not signed, so the client trusts whatever answers.
Prefer a Unix-domain socket inside the trust boundary — a routable address lets
anything that can influence name resolution or routing answer in the service's
place. Every request opens a new connection and admits it only if the kernel
reports that its peer runs as root or as this process's uid, so a socket
swapped after startup, or between the checks and the connect, fails closed. The
socket file's type, mode and owner are checked before each connect too. Linux,
macOS, FreeBSD and Solaris have a peer-credential call; elsewhere a `unix://`
address fails closed.

### Platform neutrality

Nothing here asks the caller which TEE it is on. The envelope's tag selects the
rules; tags are compared by family, so `az-*`/`gcp-*` route like their
bare-metal counterparts and an unknown tag fails closed.

`ExpectedReportData` is the value sent to `/attest`, passed verbatim: a native
verifier zero-pads it to the 64-byte hardware field, a vTPM verifier compares
it with the quote nonce as attested. There is no per-platform width to get
wrong.

A policy element the platform cannot answer is refused, never skipped, so a
policy is never reported as enforced when nothing checked it: `MinTcb` names
SEV-SNP components and fails on any other family, and register pins fail on a
platform without registers. A mixed fleet keeps one `Policy` per family.

| Platform tag | Status | Notes |
|---|---|---|
| `snp` | ✅ verify | bare-metal SEV-SNP; report sig + VCEK chain + policy via go-sev-guest |
| `az-snp` | ✅ verify | Azure vTPM: SNP report + var_data binding + TPM-quote nonce |
| `tdx` | ✅ verify | Intel TDX DCAP via go-tdx-guest |
| `az-tdx` | ✅ verify | Azure vTPM: TD quote + var_data binding + TPM-quote nonce |
| `gcp-snp`, `gcp-tdx` | ✅ verify | identical to bare-metal; platform tag is an attester claim, not proof of GCP origin |
| `dstack` | ⬜ not yet | — |

Limitations: collateral (CRL / Intel TCB status / QE identity) requires a
network `Getter` and is skipped offline (`CollateralVerified=false`). With
collateral, TDX accepts only the `UpToDate` TCB status unless
`tdx.Options.AcceptedTCBStatuses` names the statuses to accept;
guest-side generation (`attest`) for the envelope platforms is not implemented,
so these platforms verify only — launch-measurement *prediction* is
implemented, see `launchmeasure`; Turin FMC TCB and Genoa-family model `0xA0`
(Bergamo/Siena) offline root selection are gated by go-sev-guest support.

## Reference values (`refvalues`)

A verifier compares evidence against the images a deployment accepts. This
package holds that set in its three shapes — the measurements config file, the
flat digest and register lists older flags carry, and a build manifest — and
converts any of them into the `remote.Policy` the client enforces after
verification:

```go
rv, err := refvalues.Load("measurements.json") // {"schema_version":"1","tee":"tdx","measurements":[...]}
policy := rv.Policy()                            // Images pinned whole
pins, err := refvalues.FromImageManifest("build/manifest.json", "worker", teetypes.FamilyTDX)
```

`FromImageManifest` names the family because a build manifest may carry both;
it reads the pin through `runtimemeasure.LoadImageManifestFor`.

A manifest-derived image pins the SEV-SNP launch digest, one pin per vCPU
count, or the TDX MRTD with RTMR[1] and RTMR[2]. A measurements file can also
pin RTMR[3], but never RTMR[0]. The file names its family as `sev-snp` or
`tdx` (`snp` and known platform tags parse through `teetypes.ParseFamily`).

An optional `approver_key` field in each measurement entry carries the launch
approver's ECDSA P-256 public key as a PEM string. It maps to `ImagePin.Anchor`
and preserves its exact bytes, including whitespace. The programmatic anchor
accepts generic bytes; the wire format supports public-key anchors only and
refuses other values or invalid UTF-8 that JSON cannot preserve. Identical image
measurements with different anchors are distinct accepted tuples. Repeating a
complete tuple or a name is an error.

`schema_version` `"2"` adds the other launch binding: `launch_file`, a JSON
string holding the exact bytes of the launch configuration file the guest was
launched with, mapping to `ImagePin.LaunchFile`, or `launch_file_digest`, its
`runtimemeasure.LaunchFileDigest` as lowercase hex of the document family's
width, mapping to `ImagePin.LaunchFileDigest`. An entry carries at most one of
the three binding fields. Either field under `"1"` is refused, so a schema 1
reader never loads a document whose binding it would ignore.

Schema `"3"` adds [`launch_file_field: "init_data"`](#verifying-evidence).
It requires a TDX-family `tee` and a `launch_file` or `launch_file_digest`;
schemas `"1"` and `"2"` reject it. Family aliases parse, but only evidence verified
under `tdx` can match. Omit the field for the default binding.

- Kata TDX: commit SHA-384 of the exact initdata document to MRCONFIGID, not padded SHA-256.
  Set `launch_file_field: "init_data"` with its bytes in `launch_file` or their SHA-384
  in `launch_file_digest`. The document's `algorithm` field is not parsed.
- Kata SEV-SNP: set `launch_file` or `launch_file_digest` and omit `launch_file_field`
  to check HOSTDATA. Azure SNP does not support this binding.

`Format` and `Render` choose the earliest schema for the whole set: `"3"` for
init-data pins, `"2"` for other launch-file pins, and `"1"` otherwise. A schema
`"3"` document without init-data pins therefore renders as `"2"` or `"1"`.

`Parse` and `ParseRendered` reject unknown or duplicate JSON fields, trailing
data, and malformed pins. `Format` and `Render` refuse values they cannot
preserve. `Render` and `ParseRendered` additionally support empty sets for
components reporting that they pin nothing. `Diff` compares the complete
digest/register/binding tuple; diagnostic names do not affect admission.

`HasAnchors` reports whether the set pins any approver key, and
`HasLaunchBindings` whether it pins any binding kind. `Flatten` returns
`uniform=false` for a set pinning any launch binding because flat
digest/register flags cannot express it; callers requiring the complete policy
must reject that conversion. `FromFlags` gives distinct digests stable diagnostic names and
removes repeated digests. `FormatRTMRPins` renders register flags in index
order.

## ARmTLS: attestation-rooted TLS (`armtls`)

An X.509 extension, under an OID the caller assigns, that binds a TLS key to a
TEE: REPORTDATA is SHA-384 over the public key, and the evidence travels in the
certificate. Bare-metal and GCP SEV-SNP embed the raw AMD report; every other
platform embeds the JSON envelope, with the TDX event log stripped so the
certificate fits a TLS record.

```go
// Producer, with evidence from /attest bound to ReportDataForKey(pub, nil):
att, err := armtls.NewAttestation(resp.Envelope())
ext, err := att.MarshalExtension(myOID)

// Verifier, in-process or through the service:
res, err := armtls.VerifyCertOffline(cert, myOID, nonce, teetypes.VerifyParams{}, teeverify.Options{})
resp, err := armtls.VerifyCertWithService(ctx, client, cert, myOID, nonce, policy)
```

A guest that extends RTMR[3] at runtime sets `Attestation.RuntimeExtensions`
to its journal before marshaling. The list travels as an optional trailing
field, omitted when empty, so verifiers predating it decode the extension
unchanged. `VerifyWithService` replays the list against each image pin's
`Anchor` or `LaunchFileDigest` and passes only the proven prefix to
`ImagePin.AcceptExtension`, the hook for an allowlist; entries beyond the
prefix were not quoted and are not judged. A pin without `AcceptExtension`
still requires the bare seed; `func(string) error { return nil }` accepts any
list that replays. A list over 256 entries or holding a non-canonical digest is
refused. SEV-SNP has no
runtime extends here (kernel measurement registers do not travel in the
extension): marshaling omits a list there, parsing refuses one, and
`VerifyWithService` ignores one. `VerifyOffline` does not replay the list; a
caller pinning an anchor or launch file digest passes `att.RuntimeExtensions`
to `remote.EnforceImagesWithRuntimeLog`.

Certificate lifecycle — issuance, rotation, TLS configs — is the caller's.

## Launch measurement prediction (`launchmeasure/snp`, `launchmeasure/tdx`)

The producing side of the preceding reference values: what a guest image
*will* measure, computed offline from the firmware and boot artifacts.

```go
digest, err := snp.LaunchDigest(snp.Config{FirmwarePath: "OVMF.fd", VCPUs: 4, VCPUSig: sig, KernelHashes: &kh})
mrtd, err := tdx.MRTD(tdvfBytes)
```

An SNP launch digest is per guest shape (vCPU count, kernel hashes); a TDX
MRTD is per TDVF build, with the guest measuring into RTMR[0..2] instead. These
two packages pull `sev-snp-measure-go` and `gce-tcb-verifier`; nothing else in
the module depends on them.

## Test stub (`remote/mockapi`)

A stub attestation-api over HTTP or a Unix socket, driven through a real
`remote.Client`, for tests of anything that consumes the service.

## Installation

```bash
go get github.com/confidential-dot-ai/attestation-go/attestation
```

## Usage

### Go Library

```go
import "github.com/confidential-dot-ai/attestation-go/attestation"

// Generate an attestation
attestationBytes, err := attestation.Attest(opts)
if err != nil {
    log.Fatal(err)
}

// Verify an attestation
machineState, err := attestation.VerifyAttestation(
    attestationBytes,
    "binarypb",
    nonce,
    teeNonce,
)
if err != nil {
    log.Fatal(err)
}

// Process the verified machine state
fmt.Println("✅ Attestation successfully verified!")
```

To pin vTPM PCRs (SHA-256) on this path, call
`attestation.VerifyAttestationWithPCRs` with a `map[int][]byte` of pins. They
are checked against the attestation's SHA-256 quote. That quote is signed by
the AK the attestation itself carries, and nothing binds that AK to the TEE
report, so these pins do not carry the hardware guarantee the `az-*` pins do.

### Example Usage

```go
// Read base64-encoded attestation data
encodedData, err := os.ReadFile("attestation.txt")
if err != nil {
    log.Fatal(err)
}

// Decode the attestation
attestationBytes, err := base64.StdEncoding.DecodeString(string(encodedData))
if err != nil {
    log.Fatal(err)
}

// Verify with a fixed nonce
nonce := []byte("fixed-deterministic-nonce-for-server")
machineState, err := attestation.VerifyAttestation(attestationBytes, "binarypb", nonce, nil)
if err != nil {
    log.Fatal(err)
}
```

## FFI Support (Optional)

For integration with other programming languages, the library can be built as a C-compatible shared library.

### Building FFI Library

```bash
# Build the FFI shared library
make ffi

# Build to custom directory
make ffi-custom CUSTOM_BUILD_DIR=path/to/directory

# Install system-wide (may require sudo)
make install

# Clean build artifacts
make clean
```

## License

MIT
