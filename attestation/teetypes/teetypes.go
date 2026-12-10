// Package teetypes holds the platform-agnostic types shared by the TEE
// attestation verifiers (snp, tdx, az-snp, az-tdx, …). It mirrors the
// attestation-rs `types` module so the Go and Rust verifiers expose the same
// VerifyParams / VerificationResult / Claims shapes.
package teetypes

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// PlatformType identifies which TEE platform produced a piece of evidence.
//
// For the cloud-overlay platforms (GcpSnp, GcpTdx, AzSnp, AzTdx) this is an
// attester-reported claim derived from the evidence envelope, NOT a
// cryptographic proof of cloud-provider origin. Do not grant elevated trust on
// the platform tag alone — verify report fields (measurement, chip_id, TCB).
//
// Compare tags through Family/IsTDX/IsSNP rather than as strings: the cloud
// overlays share their bare-metal counterpart's hardware and code path, so a
// raw comparison lets an attester dodge a rule by picking a sibling tag.
type PlatformType string

const (
	PlatformSNP    PlatformType = "snp"
	PlatformTDX    PlatformType = "tdx"
	PlatformAzSNP  PlatformType = "az-snp"
	PlatformAzTDX  PlatformType = "az-tdx"
	PlatformGcpSNP PlatformType = "gcp-snp"
	PlatformGcpTDX PlatformType = "gcp-tdx"
	PlatformDstack PlatformType = "dstack"
)

// AttestationEvidence is the self-describing evidence envelope: a platform tag
// plus the platform-specific payload, so a verifier can auto-detect the
// platform.
type AttestationEvidence struct {
	Platform PlatformType    `json:"platform"`
	Evidence json.RawMessage `json:"evidence"`
}

// MaxEvidenceFieldSize caps a single decoded evidence field (quote, report,
// cert, event log, vTPM quote). The dispatcher already bounds the whole envelope
// (teeverify.MaxEvidenceSize), but the per-platform VerifyEvidence entry points
// are exported and may be called directly, so they bound their own fields.
// Mirrors attestation-rs's utils::MAX_EVIDENCE_FIELD_SIZE.
const MaxEvidenceFieldSize = 1 << 20 // 1 MiB

// CheckFieldSize returns an error if an evidence field exceeds
// MaxEvidenceFieldSize.
func CheckFieldSize(name string, n int) error {
	if n > MaxEvidenceFieldSize {
		return fmt.Errorf("evidence field %q too large: %d bytes (max %d)", name, n, MaxEvidenceFieldSize)
	}
	return nil
}

// VerifyParams is what the caller wants checked during verification. The zero
// value verifies the hardware signature/chain and rejects debug guests, with no
// freshness/init-data/TCB-floor checks.
type VerifyParams struct {
	// ExpectedReportData, if set, must match the report_data bound in the
	// evidence (the SNP/TDX report_data directly, or the vTPM quote nonce on
	// Azure platforms). At most 64 bytes.
	ExpectedReportData []byte
	// ExpectedInitDataHash, if set, must match the init-data binding (SNP
	// HOST_DATA / TDX MR_CONFIG_ID, or PCR[8] on Azure vTPM). At most 32 bytes.
	ExpectedInitDataHash []byte
	// AllowDebug permits guests launched with a debug policy. Default false.
	AllowDebug bool
	// MinTCB, if set, enforces a component-wise minimum SNP TCB.
	MinTCB *SnpTcb
	// ExpectedLaunchDigest, if set, must match the launch measurement (SNP
	// MEASUREMENT / TDX MR_TD). Must be 48 bytes. A mismatch is returned as an
	// error, not a false result.
	ExpectedLaunchDigest []byte
	// ExpectedRTMRs, if set, pins TDX RTMR values. Entry i (0..3) that is
	// non-nil must equal RTMR[i]; nil entries are not checked. Each non-nil
	// entry must be 48 bytes. TDX-only; ignored for SNP.
	ExpectedRTMRs [][]byte
	// ExpectedMeasurementRegisters, if non-nil, selects kernel measurement
	// register mode on bare-metal SEV-SNP (see [MeasurementRegisters]) and
	// lists the expected final values in index order: at most
	// MeasurementRegisterCount entries of 48 bytes, with every register past
	// the list expected zero, so an empty non-nil slice expects all zero.
	// REPORT_DATA must then commit to the evidence's event log and to
	// ExpectedReportData, which must be the exact 64 bytes the requester
	// passed. ExpectedLaunchDigest is required. Other platforms refuse it.
	//
	// ExpectedLaunchDigest must be an image whose kernel provides the
	// registers: on any other image guest root chooses REPORT_DATA and can
	// forge every register. A debug guest, or a host on firmware below a sound
	// MinTCB, can forge them too. Even on that image the guest kernel holds the
	// registers, so their history holds only while that kernel is
	// uncompromised; they are not equivalent to TDX RTMR[3].
	ExpectedMeasurementRegisters [][]byte
	// ExpectedPCRs, if set, pins vTPM PCR values (SHA-256, 32 bytes) by index
	// 0..PCRCount-1. A pin on a PCR outside the quote's signed selection is
	// refused, and so is any pin for a platform without a vTPM quote (see
	// PlatformType.HasVTPMQuote). A mismatch is returned as an error, not a
	// false result.
	ExpectedPCRs map[int][]byte
}

// CheckMeasurementRegisters refuses ExpectedMeasurementRegisters on any
// platform but bare-metal snp. A verifier for another platform has no
// registers to compare, and ignoring the pin would pass evidence nobody
// checked against it.
func (p VerifyParams) CheckMeasurementRegisters(platform PlatformType) error {
	if p.ExpectedMeasurementRegisters == nil || NormalizePlatform(string(platform)) == PlatformSNP {
		return nil
	}
	return fmt.Errorf("measurement registers are verified on bare-metal snp only, not %q", platform)
}

// MeasurementRegisterCount is how many kernel measurement registers a
// bare-metal SEV-SNP guest kernel holds.
const MeasurementRegisterCount = 16

// MeasurementRegisters are a bare-metal SEV-SNP guest kernel's measurement
// registers as one report commits to them: the replay of the first
// EventCount entries of the kernel's event log. Each register is a SHA-384
// chain, so Registers holds MeasurementRegisterCount values of 48 bytes. The
// JSON shape is attestation-rs's. The guest kernel holds them, so their
// history holds only while that kernel is uncompromised, unlike TDX RTMR[3].
type MeasurementRegisters struct {
	EventCount uint32   `json:"event_count"`
	Registers  [][]byte `json:"registers"`
}

// VerificationResult is the outcome of verification. The caller decides
// pass/fail from these fields.
type VerificationResult struct {
	// SignatureValid reports whether the hardware signature on the evidence was
	// valid. Always true on a non-error return (errors are returned instead).
	SignatureValid bool `json:"signature_valid"`
	// Platform that produced the evidence (attester claim for cloud overlays).
	Platform PlatformType `json:"platform"`
	// Claims are the parsed, normalized report fields.
	Claims Claims `json:"claims"`
	// ReportDataMatch is nil when no ExpectedReportData was supplied, else true
	// (a mismatch is returned as an error, not false).
	ReportDataMatch *bool `json:"report_data_match,omitempty"`
	// InitDataMatch is nil when no ExpectedInitDataHash was supplied.
	InitDataMatch *bool `json:"init_data_match,omitempty"`
	// PCRsMatch is nil when no ExpectedPCRs were supplied, else true (a
	// mismatch is returned as an error, not false).
	PCRsMatch *bool `json:"pcrs_match,omitempty"`
	// LaunchDigestMatch is nil when no ExpectedLaunchDigest was supplied, else
	// true (a mismatch is returned as an error, not false).
	LaunchDigestMatch *bool `json:"launch_digest_match,omitempty"`
	// MRTDMatch and RTMR0Match through RTMR3Match are nil when the matching
	// ExpectedMRTD or ExpectedRTMRs entry was not supplied, or when the
	// service predates them. A false is a mismatch the service chose to
	// report rather than refuse, so a caller pins through the claims, not
	// these.
	MRTDMatch  *bool `json:"mrtd_match,omitempty"`
	RTMR0Match *bool `json:"rtmr0_match,omitempty"`
	RTMR1Match *bool `json:"rtmr1_match,omitempty"`
	RTMR2Match *bool `json:"rtmr2_match,omitempty"`
	RTMR3Match *bool `json:"rtmr3_match,omitempty"`
	// CollateralVerified is true when collateral (CRL/TCB/QE identity) was
	// available and all collateral checks passed; false when skipped.
	CollateralVerified bool `json:"collateral_verified"`
	// EventlogVerified is nil when the evidence carried no event log. When
	// non-nil it is true: the CCEL replayed to the quote's RTMR[0-2], binding
	// the event log to the signed quote. A replay mismatch is returned as an
	// error, not false.
	EventlogVerified *bool `json:"eventlog_verified,omitempty"`
	// RTMR3ReplayMatch is nil when the evidence carried no event log, else
	// reports whether the replayed RTMR[3] matched the quote. False is normal
	// and not a failure: RTMR[3] is runtime-extendable and such extends are not
	// recorded in the CCEL. Pin RTMR[3] via VerifyParams.ExpectedRTMRs — that is
	// checked against the signed quote — rather than relying on this field.
	RTMR3ReplayMatch *bool `json:"rtmr3_replay_match,omitempty"`
	// MeasurementRegistersMatch is nil outside kernel measurement register
	// mode, else true (a mismatch is returned as an error, not false).
	MeasurementRegistersMatch *bool `json:"measurement_registers_match,omitempty"`
	// TCBStatus carries platform-specific collateral/TCB details (TDX DCAP).
	TCBStatus *DcapVerificationStatus `json:"tcb_status,omitempty"`
}

// Check reports whether the result may be read as a verdict at all: a nil
// result, or one whose hardware signature did not verify, is refused. Every
// claim a policy reads is host-chosen until the signature covers it, so a
// caller that skips this check is comparing values the host could have written.
//
// Verifiers return an error rather than an unsigned result, so this is the
// second line: it catches a result that reached a caller some other way — from
// a service response, a cache, a test fake — and a verifier that ever returns
// one without an error.
func (r *VerificationResult) Check() error {
	if r == nil {
		return fmt.Errorf("no verification result")
	}
	if !r.SignatureValid {
		return fmt.Errorf("verification result does not carry a valid signature, so its claims are unverified")
	}
	return nil
}

// Claims are normalized claims extracted from evidence.
type Claims struct {
	// LaunchDigest is the hex launch measurement (MR_TD for TDX, MEASUREMENT
	// for SNP).
	LaunchDigest string `json:"launch_digest"`
	// ReportData is the raw report_data field from the HW quote.
	ReportData HexBytes `json:"report_data"`
	// SignedData is the data the attester requested be signed. Equals
	// ReportData for bare-metal platforms; the TPM nonce for vTPM platforms.
	SignedData HexBytes `json:"signed_data"`
	// InitData is the init/host data from the quote (SNP HOST_DATA / TDX
	// MR_CONFIG_ID).
	InitData HexBytes `json:"init_data"`
	// TCB is the platform-specific TCB version info.
	TCB TcbInfo `json:"tcb"`
	// PlatformData carries all platform-specific claim fields.
	PlatformData map[string]any `json:"platform_data"`
}

// RTMR returns the 48-byte SHA-384 value of RTMR[i] (0..3) from the TDX
// platform-data claims. It fails for claims without RTMRs (SNP) and for a
// missing or malformed register claim, so a caller pinning a register fails
// closed. Prefer VerifyParams.ExpectedRTMRs, which the verifier checks against
// the signed quote; use this accessor to read verified claims afterwards.
func (c Claims) RTMR(i int) ([]byte, error) {
	if i < 0 || i > 3 {
		return nil, fmt.Errorf("RTMR index %d out of range 0..3", i)
	}
	key := fmt.Sprintf("rtmr_%d", i)
	v, ok := c.PlatformData[key].(string)
	if !ok || v == "" {
		return nil, fmt.Errorf("claims carry no %s", key)
	}
	b, err := ParseDigest(v, sha512.Size384)
	if err != nil {
		return nil, fmt.Errorf("%s %w", key, err)
	}
	return b, nil
}

// MeasurementRegisters returns the kernel measurement registers the claims
// report, as a verifier in measurement register mode recorded them under
// platform_data["measurement_registers"]. Absent or malformed is an error, so
// a caller pinning a register fails closed. Pin through
// VerifyParams.ExpectedMeasurementRegisters, which the verifier checks
// against the signed report; use this accessor to read claims from that
// verification. Even then the registers hold only while the guest kernel of
// the pinned image is uncompromised.
func (c Claims) MeasurementRegisters() (MeasurementRegisters, error) {
	v, ok := c.PlatformData["measurement_registers"]
	if !ok || v == nil {
		return MeasurementRegisters{}, fmt.Errorf("claims carry no measurement_registers")
	}
	// A verifier records the struct; claims that crossed the wire hold the
	// JSON tree. Re-encoding reads both through the one strict decoder.
	b, err := json.Marshal(v)
	if err != nil {
		return MeasurementRegisters{}, fmt.Errorf("measurement_registers: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var m MeasurementRegisters
	if err := dec.Decode(&m); err != nil {
		return MeasurementRegisters{}, fmt.Errorf("measurement_registers: %w", err)
	}
	if len(m.Registers) != MeasurementRegisterCount {
		return MeasurementRegisters{}, fmt.Errorf("measurement_registers holds %d registers, want %d", len(m.Registers), MeasurementRegisterCount)
	}
	for i, r := range m.Registers {
		if len(r) != sha512.Size384 {
			return MeasurementRegisters{}, fmt.Errorf("measurement register %d is %d bytes, want %d", i, len(r), sha512.Size384)
		}
	}
	return m, nil
}

// LaunchMeasurement returns the 48-byte launch digest the claims report: MR_TD
// on Intel TDX, MEASUREMENT on AMD SEV-SNP. The two are one claim here, since a
// caller pinning "which image booted" pins whichever its platform produces.
//
// The claim is a string a verifier chose the spelling of, so surrounding space
// is trimmed and ASCII case folded before parsing — unlike a reference value,
// which [ParseDigest] holds to one spelling. Absent or malformed is an error,
// so a caller comparing against a reference value fails closed.
func (c Claims) LaunchMeasurement() ([]byte, error) {
	b, err := ParseDigest(strings.ToLower(strings.TrimSpace(c.LaunchDigest)), sha512.Size384)
	if err != nil {
		return nil, fmt.Errorf("launch digest %w", err)
	}
	return b, nil
}

// CheckRTMRs requires each pinned register to byte-equal what the claims
// report, in ascending index order so the error an operator sees is stable
// across runs. Empty pins check nothing.
//
// A pinned register the claims do not carry is a refusal, not a pass: that is
// what claims from a platform without registers look like (see
// [PlatformType.HasRegisters]), and they do not say the guest is the expected
// one. Callers add their own sentinel; see remote.EnforceRTMRs.
func (c Claims) CheckRTMRs(pinned map[int][]byte) error {
	for _, idx := range slices.Sorted(maps.Keys(pinned)) {
		got, err := c.RTMR(idx)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, pinned[idx]) {
			return fmt.Errorf("RTMR[%d] does not match", idx)
		}
	}
	return nil
}

// PCRCount is the number of vTPM platform configuration registers, so a valid
// PCR index is 0 to PCRCount-1.
const PCRCount = 24

// PCR returns the 32-byte SHA-256 value of vTPM PCR[i] from the platform-data
// claims, as tpmcommon.ApplyTPMClaims recorded it.
//
// On Azure confidential VMs the launch measurement covers the Microsoft
// paravisor image alone: the guest kernel and initrd measure into these
// registers instead. A caller that pins only the launch measurement there has
// proved the paravisor booted, not which guest ran, so PCR pins are what make
// an az-snp or az-tdx guest's own OS attested.
//
// It fails for claims from a platform with no vTPM quote (see
// PlatformType.HasVTPMQuote) and for a missing or malformed register, so a
// caller pinning a register fails closed rather than treating an unreported
// value as a pass.
// Prefer VerifyParams.ExpectedPCRs, which the verifier checks against the
// signed quote; use this accessor to read verified claims afterwards.
//
// Which indices carry guest-OS identity depends on the image's measured-boot
// layout; this package does not assign meaning to an index. PCR[8] is the one
// exception worth naming: the az verifiers bind init data through it.
func (c Claims) PCR(i int) ([]byte, error) {
	if i < 0 || i >= PCRCount {
		return nil, fmt.Errorf("PCR index %d out of range 0..%d", i, PCRCount-1)
	}
	tpm, ok := c.PlatformData["tpm"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("claims carry no vTPM data, so PCR[%d] cannot be read", i)
	}
	key := fmt.Sprintf("pcr%02d", i)
	v, ok := tpm[key].(string)
	if !ok || v == "" {
		return nil, fmt.Errorf("claims carry no %s", key)
	}
	b, err := ParseDigest(v, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("%s %w", key, err)
	}
	return b, nil
}

// DebugEnabled reports whether the evidence marks the guest debuggable: the
// SNP guest policy debug bit, or the TDX TD_ATTRIBUTES debug bit. It fails
// when the claims carry neither, so a caller gating on it fails closed. The
// verifier already rejects debug guests unless VerifyParams.AllowDebug is set;
// use this accessor for reporting or an extra gate.
func (c Claims) DebugEnabled() (bool, error) {
	if policy, ok := c.PlatformData["policy"].(map[string]any); ok {
		if v, ok := policy["debug_allowed"].(bool); ok {
			return v, nil
		}
	}
	if attrs, ok := c.PlatformData["td_attributes_parsed"].(map[string]any); ok {
		if v, ok := attrs["debug"].(bool); ok {
			return v, nil
		}
	}
	return false, fmt.Errorf("claims carry no debug flag (policy.debug_allowed or td_attributes_parsed.debug)")
}

// SMTEnabled reports whether simultaneous multithreading is enabled on the SNP
// host. It fails for claims without SNP platform info (TDX).
func (c Claims) SMTEnabled() (bool, error) {
	if info, ok := c.PlatformData["platform_info"].(map[string]any); ok {
		if v, ok := info["smt_enabled"].(bool); ok {
			return v, nil
		}
	}
	return false, fmt.Errorf("claims carry no platform_info.smt_enabled")
}

// TcbInfo is the platform-specific TCB version, tagged by Type ("Snp"/"Tdx") to
// match the attestation-rs serde representation.
type TcbInfo struct {
	Type string `json:"type"`
	// SNP components (Type == "Snp").
	Bootloader *uint8 `json:"bootloader,omitempty"`
	Tee        *uint8 `json:"tee,omitempty"`
	Snp        *uint8 `json:"snp,omitempty"`
	Microcode  *uint8 `json:"microcode,omitempty"`
	// FMC is present only on Turin SNP processors.
	FMC *uint8 `json:"fmc,omitempty"`
	// TCBSvn is the raw 16-byte TDX TCB SVN (Type == "Tdx").
	TCBSvn HexBytes `json:"tcb_svn,omitempty"`
}

// SnpTcb is an SNP TCB version (used for the MinTCB floor and KDS lookups).
type SnpTcb struct {
	Bootloader uint8  `json:"bootloader"`
	Tee        uint8  `json:"tee"`
	Snp        uint8  `json:"snp"`
	Microcode  uint8  `json:"microcode"`
	FMC        *uint8 `json:"fmc,omitempty"`
}

// TdxTcbStatus is the TDX TCB status from Intel DCAP collateral evaluation.
type TdxTcbStatus string

const (
	TdxUpToDate                          TdxTcbStatus = "UpToDate"
	TdxSWHardeningNeeded                 TdxTcbStatus = "SWHardeningNeeded"
	TdxConfigurationNeeded               TdxTcbStatus = "ConfigurationNeeded"
	TdxConfigurationAndSWHardeningNeeded TdxTcbStatus = "ConfigurationAndSWHardeningNeeded"
	TdxOutOfDate                         TdxTcbStatus = "OutOfDate"
	TdxOutOfDateConfigurationNeeded      TdxTcbStatus = "OutOfDateConfigurationNeeded"
	TdxRevoked                           TdxTcbStatus = "Revoked"
)

// DcapVerificationStatus carries the Intel DCAP collateral evaluation result.
type DcapVerificationStatus struct {
	TCBStatus         TdxTcbStatus `json:"tcb_status"`
	FMSPC             string       `json:"fmspc"`
	AdvisoryIDs       []string     `json:"advisory_ids"`
	CollateralExpired bool         `json:"collateral_expired"`
}

// HexBytes is a byte slice that marshals to/from a hex string in JSON, matching
// the attestation-rs `hex_bytes` serde helper.
type HexBytes []byte

func (h HexBytes) MarshalJSON() ([]byte, error) {
	return json.Marshal(hex.EncodeToString(h))
}

func (h *HexBytes) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return fmt.Errorf("hex decode: %w", err)
	}
	*h = b
	return nil
}

// Ptr returns a pointer to v. Helper for the optional *bool / *uint8 fields.
func Ptr[T any](v T) *T { return &v }
