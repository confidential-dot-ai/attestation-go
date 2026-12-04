// Package snp verifies bare-metal AMD SEV-SNP attestation evidence. The heavy
// cryptography (ARK→ASK→VCEK chain, report signature, VCEK TCB OID
// cross-validation, optional CRL revocation, and field/policy validation) is
// delegated to go-sev-guest — the Go counterpart of the `sev` crate plus the
// hand-rolled cert/CRL logic in attestation-rs's snp module. This package maps
// teetypes.VerifyParams onto go-sev-guest's verify/validate options and
// normalizes the report into teetypes.Claims.
package snp

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/validate"
	sv "github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// ErrCollateralUnavailable marks a failed AMD KDS collateral fetch (network /
// timeout), as opposed to a verification rejection. Callers can errors.Is it to
// report "collateral unavailable" instead of "attestation invalid".
var ErrCollateralUnavailable = errors.New("snp: collateral unavailable")

// ReportSize is the byte length of an AMD SEV-SNP attestation report
// (ATTESTATION_REPORT, AMD SEV-SNP ABI Specification table 21). It is fixed:
// a report of any other length is not one.
const ReportSize = 0x4A0 // 1184 bytes

// ReportDataOffset is where the 64-byte REPORTDATA field starts within an
// ATTESTATION_REPORT. It is what binds a key or a nonce to the guest, so a
// caller reading it out of raw report bytes reads from here.
const ReportDataOffset = 0x50

// Report version bounds. Bare-metal SNP requires v3+ (CPUID fields); Azure CVMs
// emit v2 reports, so az-snp passes MinReportVersionAzure.
const (
	MinReportVersion      = 3
	MinReportVersionAzure = 2
	MaxReportVersion      = 5
)

// SnpEvidence is the bare-metal SNP evidence payload. The ASK/ARK in cert_chain
// are accepted for compatibility but ignored — trust anchors come from
// go-sev-guest's bundled AMD roots so a rogue intermediate/root can't be
// substituted.
type SnpEvidence struct {
	AttestationReport string        `json:"attestation_report"` // base64 (std) of the 1184-byte report
	CertChain         *SnpCertChain `json:"cert_chain,omitempty"`
	// EventLog is the guest kernel's measurement register event log (raw
	// 49-byte entries, base64 std), read after the report; see
	// AttachEventLog. Only measurement register mode reads it.
	EventLog string `json:"event_log,omitempty"`
}

// SnpCertChain carries the VCEK/VLEK (the only field used) plus the ignored
// ASK/ARK.
type SnpCertChain struct {
	Vcek string `json:"vcek"` // base64 (std) DER
	Ask  string `json:"ask,omitempty"`
	Ark  string `json:"ark,omitempty"`
}

// Options tunes hardware verification.
type Options struct {
	// CheckRevocations fetches the AMD CRL through Getter and checks the ASK
	// for revocation. Without a Getter, verification fails with
	// go-sev-guest's verify.ErrNoGetter. Off by default → offline verification.
	CheckRevocations bool
	// Getter fetches collateral: the VCEK for a bare report (see fetchVCEK) and
	// CRLs. Defaults to none → fully offline, VCEK must be supplied inline.
	// NewCachingKDSGetter adds an optional disk cache to a supplied getter.
	Getter trust.HTTPSGetter
	// Now is the time the ARK→ASK→VCEK (or VLEK) chain's validity is judged
	// at. Zero → time.Now(). Pin it to verify a captured report against
	// collateral prepared at that time. With CheckRevocations, the CRL is
	// fetched on every call and its validity window is not judged at Now.
	Now time.Time
}

// VerifyEvidence verifies a bare-metal SNP evidence envelope with a background
// context; see VerifyEvidenceContext for what the envelope must carry.
func VerifyEvidence(ev SnpEvidence, params teetypes.VerifyParams, opts Options) (*teetypes.VerificationResult, error) {
	return VerifyEvidenceContext(context.Background(), ev, params, opts)
}

// VerifyEvidenceContext verifies a bare-metal SNP evidence envelope and returns
// normalized claims.
//
// An inline cert_chain.vcek is the offline path: the endorsement key arrives
// with the report and nothing is fetched. Evidence that omits it — a bare
// ARmTLS serving cert carries the report alone — needs opts.Getter, and the
// VCEK is then fetched from AMD KDS within ctx. Without a Getter, a missing
// VCEK is an error: offline verification never reaches the network on its
// own.
func VerifyEvidenceContext(ctx context.Context, ev SnpEvidence, params teetypes.VerifyParams, opts Options) (*teetypes.VerificationResult, error) {
	inlineVCEK := ev.CertChain != nil && ev.CertChain.Vcek != ""
	if !inlineVCEK && opts.Getter == nil {
		return nil, fmt.Errorf("snp: evidence is missing cert_chain.vcek and no Getter is set (offline verification requires the VCEK inline)")
	}
	reportBytes, err := base64.StdEncoding.DecodeString(ev.AttestationReport)
	if err != nil {
		return nil, fmt.Errorf("snp: decoding attestation_report: %w", err)
	}
	var vcekDER []byte
	if inlineVCEK {
		if vcekDER, err = base64.StdEncoding.DecodeString(ev.CertChain.Vcek); err != nil {
			return nil, fmt.Errorf("snp: decoding vcek: %w", err)
		}
	}
	return verifyReport(ctx, reportBytes, vcekDER, ev.EventLog, params, teetypes.PlatformSNP, MinReportVersion, opts)
}

// KDS fetch defaults, applied by DefaultKDSGetter to a non-positive argument.
// AMD KDS rate-limits (HTTP 429), so a getter that stops at the first failure
// turns a routine throttle into an unverifiable guest.
const (
	DefaultKDSMaxFetch      = 2 * time.Minute
	DefaultKDSMaxRetryDelay = 8 * time.Second
)

// DefaultKDSGetter returns the collateral getter to put in Options.Getter: an
// HTTPS client wrapped in go-sev-guest's retry policy.
//
// maxFetch bounds the whole fetch including retries, and maxRetryDelay caps the
// backoff between attempts. A non-positive value takes the corresponding
// Default constant, because a zero MaxRetryDelay makes go-sev-guest retry in a
// tight loop. The context passed to VerifyReportContext also bounds the fetch;
// the earlier deadline wins.
func DefaultKDSGetter(maxFetch, maxRetryDelay time.Duration) trust.HTTPSGetter {
	if maxFetch <= 0 {
		maxFetch = DefaultKDSMaxFetch
	}
	if maxRetryDelay <= 0 {
		maxRetryDelay = DefaultKDSMaxRetryDelay
	}
	return &trust.RetryHTTPSGetter{
		Timeout:       maxFetch,
		MaxRetryDelay: maxRetryDelay,
		Getter:        &trust.SimpleHTTPSGetter{},
	}
}

// VerifyReport verifies a raw 1184-byte SNP report against the given VCEK DER:
// signature + chain (go-sev-guest verify) and field/policy validation
// (go-sev-guest validate), then extracts claims. minVersion lets az-snp accept
// v2 reports while bare-metal requires v3. Shared by the snp and azsnp packages.
func VerifyReport(reportBytes, vcekDER []byte, params teetypes.VerifyParams, platform teetypes.PlatformType, minVersion uint32, opts Options) (*teetypes.VerificationResult, error) {
	return VerifyReportContext(context.Background(), reportBytes, vcekDER, params, platform, minVersion, opts)
}

// VerifyReportContext behaves like VerifyReport and additionally: when vcekDER
// is empty, the report is VCEK-signed, and opts.Getter is set, it fetches the
// VCEK from AMD KDS itself — resolving the product line from the report's CPUID
// including Zen4c (Bergamo/Siena), which go-sev-guest maps to "Unknown" (see
// kdsProductLine). ctx bounds the fetch; chain verification itself is always
// offline against bundled AMD roots.
//
// A bare report carries no event log, so in measurement register mode it
// verifies only a commitment to zero events.
func VerifyReportContext(ctx context.Context, reportBytes, vcekDER []byte, params teetypes.VerifyParams, platform teetypes.PlatformType, minVersion uint32, opts Options) (*teetypes.VerificationResult, error) {
	return verifyReport(ctx, reportBytes, vcekDER, "", params, platform, minVersion, opts)
}

// verifyReport is VerifyReportContext with the evidence's base64 event log,
// which measurement register mode replays.
func verifyReport(ctx context.Context, reportBytes, vcekDER []byte, eventLog string, params teetypes.VerifyParams, platform teetypes.PlatformType, minVersion uint32, opts Options) (*teetypes.VerificationResult, error) {
	if err := checkKMRParams(params, platform); err != nil {
		return nil, err
	}
	// az-snp checks its pins on the vTPM quote and passes none down.
	if len(params.ExpectedPCRs) > 0 {
		return nil, fmt.Errorf("snp: %d PCR pin(s) set but an SNP report carries no vTPM PCRs", len(params.ExpectedPCRs))
	}
	report, err := abi.ReportToProto(reportBytes)
	if err != nil {
		return nil, fmt.Errorf("snp: parsing report: %w", err)
	}
	if v := report.GetVersion(); v < minVersion || v > MaxReportVersion {
		return nil, fmt.Errorf("snp: unsupported report version %d (want %d..%d)", v, minVersion, MaxReportVersion)
	}
	if abi.SevProductFromCpuid1Eax(report.GetCpuid1EaxFms()).GetName() == spb.SevProduct_SEV_PRODUCT_TURIN {
		// go-sev-guest rejects a Turin VCEK's FMC SPL extension and 8-byte
		// HWID, and validates every TCB in the Milan/Genoa layout.
		return nil, fmt.Errorf("snp: Turin reports are not verifiable: go-sev-guest cannot parse Turin VCEKs")
	}

	// Route the supplied endorsement cert (cert_chain.vcek) to the field that
	// matches how the report was signed: VCEK (per-chip) or VLEK (per-CSP,
	// ARK→ASVK→VLEK). Previously only VcekCert was populated, so any VLEK-signed
	// report failed with ErrMissingVlek; this brings az-snp/snp to parity with
	// attestation-rs, which detects the VLEK by its cert CN.
	signer, err := abi.ParseSignerInfo(report.GetSignerInfo())
	if err != nil {
		return nil, fmt.Errorf("snp: parsing signer info: %w", err)
	}
	if len(vcekDER) == 0 && signer.SigningKey == abi.VcekReportSigner && opts.Getter != nil {
		if vcekDER, err = fetchVCEK(ctx, report, opts.Getter); err != nil {
			return nil, err
		}
	}
	certChain := &spb.CertificateChain{}
	switch signer.SigningKey {
	case abi.VcekReportSigner:
		certChain.VcekCert = vcekDER
	case abi.VlekReportSigner:
		certChain.VlekCert = vcekDER
	default:
		return nil, fmt.Errorf("snp: unsupported report signing key %v (want VCEK or VLEK)", signer.SigningKey)
	}
	attestation := &spb.Attestation{
		Report:           report,
		CertificateChain: certChain,
	}

	// Hardware verification: report signature + ARK→ASK→VCEK (or ARK→ASVK→VLEK)
	// chain + VEK TCB OID cross-validation, against go-sev-guest's bundled AMD
	// roots. The product (Milan/Genoa) selects which embedded roots to use;
	// we resolve it from the report. Chain verification is always offline
	// (DisableCertFetching): go-sev-guest's own KDS path derives the product line
	// from CPUID alone and hangs on parts it cannot classify (Zen4c → "Unknown"
	// URLs); the VCEK is already in hand (inline or fetchVCEK) and ASK/ARK come
	// from bundled roots. The Getter is kept for CRL fetching only.
	// Built field by field: sv.DefaultOptions installs a network getter.
	verifyOpts := &sv.Options{
		CheckRevocations:    opts.CheckRevocations,
		DisableCertFetching: true,
		Getter:              opts.Getter,
		Now:                 opts.Now,
	}
	if verifyOpts.Now.IsZero() {
		verifyOpts.Now = time.Now()
	}
	// v2 reports (az-snp) carry no CPUID: leave Product nil (no constraint) so
	// go-sev-guest derives the line from the V[CL]EK cert and still anchors to
	// its bundled AMD roots; a forced UNKNOWN product fails its cert check.
	if fms := report.GetCpuid1EaxFms(); fms != 0 {
		verifyOpts.Product = abi.SevProductFromCpuid1Eax(fms)
	}
	// go-sev-guest selects its bundled AMD roots by the product line it derives
	// from the report's CPUID. For parts its table doesn't know — notably Zen4c
	// (Bergamo/Siena), family 0x19 model 0xA0 — that yields "Unknown" and offline
	// root selection fails; back-fill the roots from the VCEK certificate instead.
	// The back-fill reads VCEK-specific extensions, so it only applies to
	// VCEK-signed reports; VLEK roots (ASVK) are selected by go-sev-guest.
	if signer.SigningKey == abi.VcekReportSigner {
		roots, err := vcekProductRoots(report, vcekDER)
		if err != nil {
			return nil, err
		}
		if roots != nil {
			verifyOpts.TrustedRoots = roots
		}
	}
	if err := sv.SnpAttestationContext(ctx, attestation, verifyOpts); err != nil {
		return nil, fmt.Errorf("snp: hardware verification failed: %w", err)
	}

	// In measurement register mode REPORT_DATA is the kernel's commitment, and
	// checkMeasurementRegisters binds the caller's bytes inside it.
	validateParams := params
	if params.ExpectedMeasurementRegisters != nil {
		validateParams.ExpectedReportData = nil
	}
	if err := validateAttestation(attestation, validateParams); err != nil {
		return nil, err
	}

	res := &teetypes.VerificationResult{
		SignatureValid:     true,
		Platform:           platform,
		Claims:             extractClaims(report),
		CollateralVerified: opts.CheckRevocations,
	}
	if params.ExpectedReportData != nil {
		res.ReportDataMatch = teetypes.Ptr(true) // enforced above or by checkMeasurementRegisters below
	}
	if params.ExpectedInitDataHash != nil {
		res.InitDataMatch = teetypes.Ptr(true)
	}
	if params.ExpectedLaunchDigest != nil {
		res.LaunchDigestMatch = teetypes.Ptr(true)
	}
	if expected := params.ExpectedMeasurementRegisters; expected != nil {
		registers, err := checkMeasurementRegisters(report.GetReportData(), eventLog, params.ExpectedReportData, expected)
		if err != nil {
			return nil, err
		}
		res.Claims.PlatformData["measurement_registers"] = *registers
		res.MeasurementRegistersMatch = teetypes.Ptr(true)
	}
	return res, nil
}

// validateAttestation checks the report's fields against params: go-sev-guest's
// validation (VMPL, guest policy, report_data, host_data, measurement, TCB
// relations and the reported and launch TCB floors), then the committed TCB
// floor, which validate.Options cannot express. attestation-rs floors all three.
func validateAttestation(attestation *spb.Attestation, params teetypes.VerifyParams) error {
	vOpts, err := validateOptions(params)
	if err != nil {
		return err
	}
	if err := validate.SnpAttestation(attestation, vOpts); err != nil {
		return fmt.Errorf("snp: policy validation failed: %w", err)
	}
	if floor := vOpts.MinimumTCB; floor != nil {
		committed := kds.DecomposeTCBVersionV0(attestation.GetReport().GetCommittedTcb())
		if !floor.LE(committed) {
			return fmt.Errorf("snp: policy validation failed: the report's COMMITTED_TCB %s is below the policy minimum TCB %s in at least one component", committed, floor)
		}
	}
	return nil
}

// validateOptions maps VerifyParams onto go-sev-guest validate.Options. The
// guest policy allows SMT, gates Debug on AllowDebug and refuses a migration
// agent; VMPL is pinned to 0. All three match attestation-rs.
func validateOptions(params teetypes.VerifyParams) (*validate.Options, error) {
	vmpl0 := 0
	opts := &validate.Options{
		GuestPolicy: abi.SnpPolicy{
			SMT:   true,
			Debug: params.AllowDebug,
		},
		// Match attestation-rs, which has no committed==current requirement:
		// hosts routinely run not-yet-committed firmware (committed < current).
		// Committed ≤ current is still enforced; MinTCB is the policy floor.
		PermitProvisionalFirmware: true,
		VMPL:                      &vmpl0,
	}
	if d := params.ExpectedReportData; d != nil {
		if len(d) > 64 {
			return nil, fmt.Errorf("snp: expected_report_data is %d bytes (max 64)", len(d))
		}
		opts.ReportData = pad(d, 64)
	}
	if d := params.ExpectedInitDataHash; d != nil {
		if len(d) > 32 {
			return nil, fmt.Errorf("snp: expected_init_data_hash is %d bytes (max 32)", len(d))
		}
		opts.HostData = pad(d, 32)
	}
	if d := params.ExpectedLaunchDigest; d != nil {
		if len(d) != 48 {
			return nil, fmt.Errorf("snp: expected_launch_digest is %d bytes (want 48)", len(d))
		}
		opts.Measurement = d
	}
	if t := params.MinTCB; t != nil {
		// Only Turin reports carry an FMC SPL, and Turin is not verifiable, so
		// an FMC floor is never met. attestation-rs likewise fails a floor
		// naming FMC against a report without one.
		if t.FMC != nil {
			return nil, fmt.Errorf("snp: MinTCB.FMC floors the Turin FMC SPL, which Milan and Genoa reports do not carry")
		}
		floor := kds.TCBVersionV0{
			BlSpl:    t.Bootloader,
			TeeSpl:   t.Tee,
			SnpSpl:   t.Snp,
			UcodeSpl: t.Microcode,
		}
		opts.MinimumTCB = floor
		opts.MinimumLaunchTCB = floor
	}
	return opts, nil
}

func pad(b []byte, n int) []byte {
	out := make([]byte, n)
	copy(out, b)
	return out
}

// kdsProductLine maps a v3+ report's CPUID_1_EAX to the AMD KDS product line
// its collateral is served under. go-sev-guest's own table covers Milan, Genoa,
// and Turin; Zen4c (Bergamo/Siena, family 0x19 models 0xA0–0xAF) it maps to
// "Unknown", but KDS serves those parts' collateral under Genoa.
func kdsProductLine(fms uint32) (string, error) {
	if abi.SevProductFromCpuid1Eax(fms).GetName() != spb.SevProduct_SEV_PRODUCT_UNKNOWN {
		return kds.ProductLineFromFms(fms), nil
	}
	family, model, _ := abi.FmsFromCpuid1Eax(fms)
	if family == 0x19 && model >= 0xA0 && model <= 0xAF {
		return "Genoa", nil
	}
	return "", fmt.Errorf("snp: no KDS product line known for CPUID family %#x model %#x", family, model)
}

// fetchVCEK downloads a VCEK-signed report's VCEK from AMD KDS via getter,
// bounded by ctx and the getter's own retry policy. Network failures wrap
// ErrCollateralUnavailable; a report whose VCEK URL cannot be derived (no
// CPUID, zeroed CHIP_ID) is a plain error — refetching cannot help.
func fetchVCEK(ctx context.Context, report *spb.Report, getter trust.HTTPSGetter) ([]byte, error) {
	fms := report.GetCpuid1EaxFms()
	if fms == 0 {
		return nil, fmt.Errorf("snp: report carries no CPUID product info; cannot derive its KDS VCEK URL (supply the VCEK inline)")
	}
	productLine, err := kdsProductLine(fms)
	if err != nil {
		return nil, err
	}
	if len(bytes.Trim(report.GetChipId(), "\x00")) == 0 {
		return nil, fmt.Errorf("snp: report has an all-zero CHIP_ID (MaskChipKey?); cannot derive its KDS VCEK URL (supply the VCEK inline)")
	}
	url := kds.VCEKCertURL(productLine, report.GetChipId(), kds.DecomposeTCBVersionV0(report.GetReportedTcb()))
	der, err := trust.GetWith(ctx, getter, url)
	if err != nil {
		return nil, fmt.Errorf("%w: GET %s: %w", ErrCollateralUnavailable, url, err)
	}
	return der, nil
}

// vcekProductRoots back-fills trusted roots for parts go-sev-guest cannot
// classify from a v3 report's CPUID (so it would fail offline anchoring under
// product line "Unknown") — notably Zen4c (Bergamo/Siena), whose VCEKs chain to
// the Genoa roots. It reads the authoritative product line from the VCEK
// certificate (the same source go-sev-guest uses for v2 reports) and supplies the
// matching bundled roots, keyed under the line go-sev-guest derives for the
// report.
//
// It returns (nil, nil) — leaving go-sev-guest's own root selection untouched —
// when there is no VCEK, the report is v2 (product already comes from the VCEK),
// go-sev-guest can classify the CPUID itself, or the VCEK's product line is also
// unknown to go-sev-guest (that part genuinely needs upstream support).
func vcekProductRoots(report *spb.Report, vcekDER []byte) (map[string][]*trust.AMDRootCerts, error) {
	fms := report.GetCpuid1EaxFms()
	if fms == 0 || len(vcekDER) == 0 {
		return nil, nil // v2 report or no VCEK: nothing to back-fill.
	}
	reportLine := kds.ProductLineFromFms(fms)
	if _, err := trust.GetDefaultRootCerts(reportLine); err == nil {
		return nil, nil // go-sev-guest can anchor this part itself.
	}
	cert, err := x509.ParseCertificate(vcekDER)
	if err != nil {
		return nil, fmt.Errorf("snp: parsing VCEK for product fallback: %w", err)
	}
	exts, err := kds.VcekCertificateExtensions(cert)
	if err != nil {
		return nil, fmt.Errorf("snp: reading VCEK product extension: %w", err)
	}
	root, err := trust.GetDefaultRootCerts(kds.ProductLineOfProductName(exts.ProductName))
	if err != nil {
		return nil, nil // VCEK's product line is also unknown to go-sev-guest.
	}
	// Hand go-sev-guest the bundled roots under the line it derives for this report.
	return map[string][]*trust.AMDRootCerts{reportLine: {root}}, nil
}

// extractClaims normalizes an SNP report into teetypes.Claims (mirrors
// attestation-rs snp::claims::extract_claims).
func extractClaims(report *spb.Report) teetypes.Claims {
	policy, _ := abi.ParseSnpPolicy(report.GetPolicy())
	plat, _ := abi.ParseSnpPlatformInfo(report.GetPlatformInfo())
	tcb := kds.DecomposeTCBVersionV0(report.GetReportedTcb())

	platformData := map[string]any{
		"policy": map[string]any{
			"abi_major":     policy.ABIMajor,
			"abi_minor":     policy.ABIMinor,
			"smt_allowed":   policy.SMT,
			"migrate_ma":    policy.MigrateMA,
			"debug_allowed": policy.Debug,
			"single_socket": policy.SingleSocket,
		},
		"platform_info": map[string]any{
			"tsme_enabled": plat.TSMEEnabled,
			"smt_enabled":  plat.SMTEnabled,
		},
		"vmpl":            report.GetVmpl(),
		"chip_id":         hex.EncodeToString(report.GetChipId()),
		"current_build":   report.GetCurrentBuild(),
		"current_minor":   report.GetCurrentMinor(),
		"current_major":   report.GetCurrentMajor(),
		"committed_build": report.GetCommittedBuild(),
		"committed_minor": report.GetCommittedMinor(),
		"committed_major": report.GetCommittedMajor(),
		"guest_svn":       report.GetGuestSvn(),
		"signature_algo":  report.GetSignatureAlgo(),
		"committed_tcb":   snpTCB(report.GetCommittedTcb()),
		"launch_tcb":      snpTCB(report.GetLaunchTcb()),
	}

	bl, tee, snp, uc := tcb.BlSpl, tcb.TeeSpl, tcb.SnpSpl, tcb.UcodeSpl
	return teetypes.Claims{
		LaunchDigest: hex.EncodeToString(report.GetMeasurement()),
		ReportData:   report.GetReportData(),
		SignedData:   stripTrailingNulls(report.GetReportData()),
		InitData:     report.GetHostData(),
		TCB: teetypes.TcbInfo{
			Type:       "Snp",
			Bootloader: &bl,
			Tee:        &tee,
			Snp:        &snp,
			Microcode:  &uc,
		},
		PlatformData: platformData,
	}
}

// snpTCB is a Milan or Genoa TCB_VERSION's components.
func snpTCB(version uint64) teetypes.SnpTcb {
	parts := kds.DecomposeTCBVersionV0(version)
	return teetypes.SnpTcb{
		Bootloader: parts.BlSpl,
		Tee:        parts.TeeSpl,
		Snp:        parts.SnpSpl,
		Microcode:  parts.UcodeSpl,
	}
}

func stripTrailingNulls(b []byte) []byte {
	end := len(b)
	for end > 0 && b[end-1] == 0 {
		end--
	}
	return b[:end]
}
