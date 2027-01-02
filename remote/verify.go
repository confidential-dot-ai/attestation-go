package remote

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/attestation/tpmcommon"
)

// Sentinel errors for the enforced verification paths, matchable with
// [errors.Is]. Transport and service failures keep their own typed errors
// ([RequestError], [APIError], [UnexpectedError]).
var (
	// ErrSignatureInvalid: the service reported the hardware signature chain
	// does not verify.
	ErrSignatureInvalid = errors.New("remote: attestation signature invalid")

	// ErrReportDataMismatch: the evidence does not bind the expected
	// report data (absent or false verdict).
	ErrReportDataMismatch = errors.New("remote: report data mismatch in attestation evidence")

	// ErrMeasurementNotAllowed: the verified launch measurement is absent or
	// matches none of the caller's reference values while some are pinned.
	ErrMeasurementNotAllowed = errors.New("remote: launch measurement not allowed")

	// ErrInvalidLaunchDigest: the response carried a launch digest that is not
	// hex or not measurement-sized — malformed, distinct from a policy miss.
	ErrInvalidLaunchDigest = errors.New("remote: launch digest malformed")

	// ErrRegistersNotAllowed: a pinned runtime measurement register is absent,
	// malformed, or does not match what the policy pins.
	ErrRegistersNotAllowed = errors.New("remote: register not allowed")

	// ErrAnchorNotAllowed: a matched image does not bind its pinned launch
	// anchor, or the verified platform cannot carry that binding.
	ErrAnchorNotAllowed = errors.New("remote: launch anchor not allowed")

	// ErrLaunchFileNotAllowed: a matched image does not bind its pinned launch
	// file or launch file digest, the verified platform cannot carry that
	// binding, or the pin states more than one launch binding.
	ErrLaunchFileNotAllowed = errors.New("remote: launch file not allowed")

	// ErrPlatformMismatch: the verifier attested a platform other than the one
	// the evidence was submitted for, so every claim read from the result
	// answers a different question than the policy asked.
	ErrPlatformMismatch = errors.New("remote: verified platform does not match the evidence")

	// ErrMinTcbNotAllowed: the policy floors the SEV-SNP TCB but the evidence
	// is from another family, where the floor pins nothing.
	ErrMinTcbNotAllowed = errors.New("remote: TCB floor not allowed")

	// ErrPCRNotAllowed: a pinned vTPM platform configuration register is
	// absent, malformed, not covered by the quote's signed selection, or does
	// not match what the policy pins.
	ErrPCRNotAllowed = errors.New("remote: vTPM PCR not allowed")

	// ErrInitDataMismatch: the request pinned an init-data hash and the
	// verdict is absent or false.
	ErrInitDataMismatch = errors.New("remote: init data mismatch in attestation evidence")

	// ErrUnsupportedPlatform: the envelope names a platform with no
	// verification rules here, so verification fails closed.
	ErrUnsupportedPlatform = errors.New("remote: unsupported platform for evidence verification")
)

// PolicyRejectedError is a policies-contract /verify answer whose evidence did
// not pass. Result is the service's unsigned result verbatim, with each rule's
// outcome; it is empty when the answer carried none.
type PolicyRejectedError struct {
	Result json.RawMessage
}

func (e *PolicyRejectedError) Error() string {
	return "attestation-api: the evidence did not pass the policies"
}

// policiesAnswer is a 200 answer to a policies-contract /verify request.
type policiesAnswer struct {
	Result json.RawMessage `json:"result"`
	Passed *bool           `json:"passed"`
}

// Policy is what [Client.VerifyEvidence] enforces on top of the service's
// verdict. The zero value checks only the verdict: any attested guest passes,
// which is a development posture, not a deployment one.
type Policy struct {
	// ExpectedReportData is the value the evidence must bind: the same bytes
	// that were sent to /attest, typically a 48-byte SHA-384 digest. It is
	// sent verbatim. A native platform zero-pads it to the 64-byte hardware
	// field before comparing; a vTPM platform compares it byte for byte with
	// the quote nonce, which is what /attest received. Empty leaves the
	// binding unchecked.
	ExpectedReportData []byte

	// AllowDebug accepts guests whose debug bit is set. A debug guest's memory
	// is readable by the host, so leaving this false is what makes the rest of
	// the policy mean anything.
	AllowDebug bool

	// MinTcb, when set, floors the SEV-SNP TCB. It names SNP components, so
	// evidence from any other family is refused with [ErrMinTcbNotAllowed]
	// rather than verified under no floor; a mixed fleet needs one Policy per
	// family. The service ignores FMC.
	MinTcb *teetypes.SnpTcb

	// Images pins whole images: launch digest, registers from the same build,
	// and an optional launch binding matched on that same entry. When set it
	// replaces Measurements and Registers; none of these pins match independently.
	Images []ImagePin

	// Measurements is the set of acceptable launch measurements; empty accepts
	// any. The service normalizes both the SEV-SNP launch digest and the TDX
	// MRTD into one claim, so one set covers both.
	Measurements [][]byte

	// Registers pins runtime measurement registers by index, and is what makes a
	// TDX guest's own bytes attested rather than just its firmware's: MRTD
	// covers TDVF alone, which measures the guest kernel into RTMR[1] and the
	// command line — carrying the dm-verity root hash — into RTMR[2]. Without
	// these a host can boot a different guest image under the pinned MRTD.
	//
	// A pin against a platform without registers is refused with
	// [ErrRegistersNotAllowed], never skipped. Absent indices are unpinned;
	// RTMR[0] should stay that way, as it carries the TD HOB and so
	// varies with the guest's vCPU and memory shape. RTMR[3] is extended by
	// in-guest software and cannot speak to guest identity on its own — a
	// substituted guest extends it with whatever it likes.
	Registers map[int][]byte

	// PCRs pins vTPM platform configuration registers by index, and is what
	// makes an Azure guest's OS attested rather than just Microsoft's
	// paravisor: on an Azure confidential VM the launch measurement covers the
	// paravisor image, while the guest kernel and initrd measure here.
	//
	// Values are SHA-256, 32 bytes. Pins apply only where the platform carries
	// a vTPM quote (teetypes.PlatformType.HasVTPMQuote); elsewhere there is
	// nothing for them to narrow, so a mixed fleet keeps working. Which
	// indices carry guest-OS identity depends on the image's measured-boot
	// layout.
	PCRs map[int][]byte

	// ExpectedInitDataHash, when set, is sent as expected_init_data_hash and
	// the verdict must come back affirmatively true. The platform decides what
	// backs it: SEV-SNP HOST_DATA, TDX MRCONFIGID zero-padded, or vTPM PCR[8]
	// on the Azure overlays.
	ExpectedInitDataHash []byte
}

// VerifyEnforced posts req to /verify and fails closed on the verdict
// ([EnforceVerdict]). Every caller that trusts a response must gate on the
// verdict fields; doing it here keeps the nil-tolerant fail-open out of call
// sites.
func (c Client) VerifyEnforced(ctx context.Context, req VerifyRequest) (VerifyResponse, error) {
	resp, err := c.Verify(ctx, req)
	if err != nil {
		return VerifyResponse{}, err
	}
	if err := EnforceVerdict(req, resp); err != nil {
		return VerifyResponse{}, err
	}
	return resp, nil
}

// EnforceVerdict fails closed on a /verify response: the hardware signature
// must be valid, where req asked for a report-data or init-data match the
// verdict must be affirmatively true, and every expected measurement req
// carried must equal the claim the service returned. For callers holding a
// response from a fakeable interface; callers with a concrete [Client] use
// [Client.VerifyEnforced].
//
// Measurements are re-checked here rather than trusted to the service's
// verdict: a service predating those request fields ignores them and returns
// a clean report, so the only evidence that a pin was enforced is the claim
// itself.
func EnforceVerdict(req VerifyRequest, resp VerifyResponse) error {
	if err := resp.Result.Check(); err != nil {
		return ErrSignatureInvalid
	}
	if req.Params == nil {
		return nil
	}
	if len(req.Params.ExpectedReportData) > 0 {
		if resp.Result.ReportDataMatch == nil || !*resp.Result.ReportDataMatch {
			return ErrReportDataMismatch
		}
	}
	if len(req.Params.ExpectedInitDataHash) > 0 {
		if resp.Result.InitDataMatch == nil || !*resp.Result.InitDataMatch {
			return ErrInitDataMismatch
		}
	}
	return enforceExpectedMeasurements(*req.Params, resp)
}

// enforceExpectedMeasurements compares the request's expected measurements
// with the returned claims. Both launch fields compare against the one
// normalized launch digest, since the service maps MRTD and the SNP launch
// measurement onto it.
func enforceExpectedMeasurements(params VerifyParams, resp VerifyResponse) error {
	var allowed [][]byte
	for _, m := range [][]byte{params.ExpectedLaunchDigest, params.ExpectedMRTD} {
		if len(m) > 0 {
			allowed = append(allowed, m)
		}
	}
	if len(allowed) > 0 {
		if err := EnforceLaunchMeasurement(resp, allowed); err != nil {
			return err
		}
	}
	pinned := map[int][]byte{}
	for idx, m := range [][]byte{params.ExpectedRTMR0, params.ExpectedRTMR1, params.ExpectedRTMR2, params.ExpectedRTMR3} {
		if len(m) > 0 {
			pinned[idx] = m
		}
	}
	return EnforceRTMRs(resp, pinned)
}

// VerifyEvidence verifies an evidence envelope against policy, enforcing the
// verdict and then the caller's reference values.
//
// The caller does not say which TEE produced the evidence: the envelope's tag
// selects the rules, and a tag with no rules here fails closed with
// [ErrUnsupportedPlatform] rather than being approved under another platform's.
func (c Client) VerifyEvidence(ctx context.Context, evidence teetypes.AttestationEvidence, policy Policy) (VerifyResponse, error) {
	return c.VerifyEvidenceWithRuntimeLog(ctx, evidence, policy, nil)
}

// VerifyEvidenceWithRuntimeLog is [Client.VerifyEvidence] for a peer that
// claims a runtime extension list; see [EnforcePinsWithRuntimeLog].
func (c Client) VerifyEvidenceWithRuntimeLog(ctx context.Context, evidence teetypes.AttestationEvidence, policy Policy, claimed []string) (VerifyResponse, error) {
	family := evidence.Platform.Family()
	if family == teetypes.FamilyUnknown {
		return VerifyResponse{}, fmt.Errorf("%w: %q", ErrUnsupportedPlatform, evidence.Platform)
	}

	// MinTcb is SEV-SNP's alone. Dropping it for another family would verify
	// under no floor while the caller believes one was applied.
	if policy.MinTcb != nil && family != teetypes.FamilySNP {
		return VerifyResponse{}, fmt.Errorf("%w: platform %q has no SEV-SNP TCB", ErrMinTcbNotAllowed, evidence.Platform)
	}

	resp, err := c.VerifyEnforced(ctx, NewVerifyRequestNoToken(evidence, &VerifyParams{
		ExpectedReportData:   policy.ExpectedReportData,
		ExpectedInitDataHash: policy.ExpectedInitDataHash,
		AllowDebug:           teetypes.Ptr(policy.AllowDebug),
		MinTcb:               policy.MinTcb,
	}))
	if err != nil {
		return VerifyResponse{}, err
	}
	if err := EnforcePinsWithRuntimeLog(resp, policy, evidence, claimed); err != nil {
		return VerifyResponse{}, err
	}
	return resp, nil
}

// VerifyPolicies posts evidence to /verify under policies, the service's
// policy object as JSON, and asks for no token. In this contract HTTP 200 is
// not a verdict: an absent or false passed is a [*PolicyRejectedError], and a
// passing result must name the submitted platform ([ErrPlatformMismatch]).
// A pass covers only the rules policies states; a policy without report_data
// binds no nonce.
//
// collateral is the vendor collateral /attest attached
// ([AttestResponse.Collateral]); its JSON value is sent unchanged. Without it
// the service fetches the collateral from the vendors, and fails when they are
// unreachable.
//
// The result decodes into [teetypes.VerificationResult]. The service does not
// send the params contract's SignatureValid, so [EnforceVerdict], Result.Check
// and image pins with an Anchor, LaunchFile or LaunchFileDigest refuse it; the
// other pins of [EnforcePins] apply.
func (c Client) VerifyPolicies(
	ctx context.Context,
	evidence teetypes.AttestationEvidence,
	collateral json.RawMessage,
	policies json.RawMessage,
) (VerifyResponse, error) {
	var answer policiesAnswer
	request := newVerifyPoliciesRequest(evidence, collateral, policies)
	if err := c.postJSON(ctx, "/verify", request, &answer); err != nil {
		return VerifyResponse{}, err
	}
	if !hasPassed(answer) {
		return VerifyResponse{}, &PolicyRejectedError{Result: answer.Result}
	}
	var resp VerifyResponse
	if err := json.Unmarshal(answer.Result, &resp.Result); err != nil {
		return VerifyResponse{}, fmt.Errorf("decode the passing /verify result: %w", err)
	}
	if err := requireSubmittedPlatform(resp, evidence.Platform); err != nil {
		return VerifyResponse{}, err
	}
	return resp, nil
}

func hasPassed(answer policiesAnswer) bool {
	return answer.Passed != nil && *answer.Passed
}

// requireSubmittedPlatform refuses a result that names no platform or another
// platform than the one submitted.
func requireSubmittedPlatform(resp VerifyResponse, platform teetypes.PlatformType) error {
	if resp.Result.Platform == "" {
		return fmt.Errorf("%w: the passing result names no platform", ErrPlatformMismatch)
	}
	return checkVerifiedPlatform(resp, platform)
}

// EnforcePins applies whichever pin form policy configured, against a response
// the caller already verified. Exported for issuance gates that reach /verify
// through [Client.VerifyEnforced] rather than [Client.VerifyEvidence].
//
// Images are matched whole; the flat measurement/RTMR pair keeps its own path,
// so an operator who set only that sees exactly the decisions it always made.
func EnforcePins(resp VerifyResponse, policy Policy, evidence teetypes.AttestationEvidence) error {
	return EnforcePinsWithRuntimeLog(resp, policy, evidence, nil)
}

// EnforcePinsWithRuntimeLog is [EnforcePins] for a peer that claims a runtime
// extension list. Only image pins with an anchor read claimed, through
// [EnforceImagesWithRuntimeLog]; the flat measurement and register pins ignore
// it. The list is per-peer evidence, not policy, so it is a parameter rather
// than a [Policy] field.
func EnforcePinsWithRuntimeLog(resp VerifyResponse, policy Policy, evidence teetypes.AttestationEvidence, claimed []string) error {
	platform := evidence.Platform
	if err := checkVerifiedPlatform(resp, platform); err != nil {
		return err
	}
	// PCR pins are orthogonal to the launch measurement: on an Azure guest the
	// launch measurement identifies the paravisor and the PCRs identify the
	// guest OS, so both forms apply to the same evidence.
	if err := EnforcePCRs(evidence, resp.Result.Claims, policy.PCRs); err != nil {
		return err
	}
	if len(policy.Images) > 0 {
		return EnforceImagesWithRuntimeLog(resp, policy.Images, platform, claimed)
	}
	if err := EnforceLaunchMeasurement(resp, policy.Measurements); err != nil {
		return err
	}
	// Registers exist only where the platform has them; pinning them elsewhere
	// is a policy error the caller should have caught, not a silent pass.
	if platform.HasRegisters() {
		return EnforceRTMRs(resp, policy.Registers)
	}
	if len(policy.Registers) > 0 {
		return fmt.Errorf("%w: %d register(s) pinned but platform %q has none",
			ErrRegistersNotAllowed, len(policy.Registers), platform)
	}
	return nil
}

// checkVerifiedPlatform requires the platform the verifier attested to be the
// one the evidence was submitted for. Every pin reads claims out of the
// verified result and judges them against the submitted platform, so claims
// attested for another one answer a different question than the pin asked.
//
// A result that names no platform states nothing to contradict; the pin forms
// already refuse the claims such a response fails to carry.
func checkVerifiedPlatform(resp VerifyResponse, platform teetypes.PlatformType) error {
	verified := resp.Result.Platform
	if verified == "" ||
		teetypes.NormalizePlatform(string(platform)) == teetypes.NormalizePlatform(string(verified)) {
		return nil
	}
	return fmt.Errorf("%w: verified %q, evidence submitted for %q", ErrPlatformMismatch, verified, platform)
}

// EnforcePCRs requires each pinned vTPM register to byte-equal what the
// verifier reported, and to be covered by the quote's signed PCR selection.
//
// The attester supplies the whole PCR bank alongside the quote, but the AK
// signature covers only the registers the quote selected. A verifier that
// publishes the bank verbatim therefore reports attester-chosen values for the
// rest, and a guest could quote a selection that excludes the register a policy
// pins and supply the pinned value for it. The selection is re-read here from
// the evidence the service verified, so a pin outside it is a refusal
// regardless of what the report carries.
//
// A pinned register the evidence does not carry is a refusal, not a pass. So is
// a pin against a platform with no vTPM quote: the policy asked for a check
// that could never run, which is a policy error rather than something to skip
// quietly. Reference values are per-platform, so a pin reaching the wrong
// platform means the wrong policy was loaded.
func EnforcePCRs(evidence teetypes.AttestationEvidence, claims teetypes.Claims, pinned map[int][]byte) error {
	if len(pinned) == 0 {
		return nil
	}
	if !evidence.Platform.HasVTPMQuote() {
		return fmt.Errorf("%w: %d register(s) pinned but platform %q carries no vTPM quote",
			ErrPCRNotAllowed, len(pinned), evidence.Platform)
	}
	signed, err := signedPCRSelection(evidence.Evidence)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPCRNotAllowed, err)
	}
	if err := tpmcommon.CheckPCRPins(signed, claims.PCR, pinned); err != nil {
		return fmt.Errorf("%w: %w", ErrPCRNotAllowed, err)
	}
	return nil
}

// signedPCRSelection reads the quote's PCR selection from the tpm_quote the
// Azure evidence carries. The service verified the AK signature over these
// same bytes, which is what makes the selection authoritative.
//
// The service reads tpm_quote and message by exact key and ignores unknown
// members, while encoding/json folds case and keeps the last match. Each
// member is therefore read by exact key and refused if it is repeated in any
// case, so both sides read the same quote.
func signedPCRSelection(evidence json.RawMessage) ([]int, error) {
	quote, err := soleMember(evidence, "tpm_quote")
	if err != nil {
		return nil, fmt.Errorf("evidence: %w", err)
	}
	raw, err := soleMember(quote, "message")
	if err != nil {
		return nil, fmt.Errorf("tpm_quote: %w", err)
	}
	var hexMessage string
	if err := json.Unmarshal(raw, &hexMessage); err != nil {
		return nil, fmt.Errorf("tpm_quote.message: %w", err)
	}
	message, err := hex.DecodeString(hexMessage)
	if err != nil {
		return nil, fmt.Errorf("tpm_quote.message hex: %w", err)
	}
	return tpmcommon.SignedPCRSelection(message)
}

// soleMember returns the value of the member of the JSON object spelled
// exactly name. It refuses an object with no such member, or with more than
// one member whose key equals name under case folding.
func soleMember(object json.RawMessage, name string) (json.RawMessage, error) {
	// Refuses truncated input and trailing data, which the walk below does not.
	if !json.Valid(object) {
		return nil, errors.New("invalid JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(object))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	var value json.RawMessage
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string)
		var member json.RawMessage
		if err := dec.Decode(&member); err != nil {
			return nil, err
		}
		if !bytes.EqualFold([]byte(key), []byte(name)) {
			continue
		}
		if key != name || value != nil {
			return nil, fmt.Errorf("%q must appear once, spelled exactly; got %q", name, key)
		}
		value = member
	}
	if value == nil {
		return nil, fmt.Errorf("no %q member", name)
	}
	return value, nil
}

// EnforceRTMRs requires each pinned register to byte-equal what the service
// reported. A pinned register the evidence does not carry is a refusal, not a
// pass: that is what evidence from a platform without registers looks like, and
// it does not say the guest is the expected one.
func EnforceRTMRs(resp VerifyResponse, pinned map[int][]byte) error {
	if len(pinned) == 0 {
		return nil
	}
	return enforceRTMRsAgainst(resp.Result.Claims, pinned)
}

// enforceRTMRsAgainst adds this package's sentinel to the comparison
// teetypes.Claims.CheckRTMRs performs, which validates index, presence,
// encoding and width in one place rather than per caller.
func enforceRTMRsAgainst(claims teetypes.Claims, pinned map[int][]byte) error {
	if err := claims.CheckRTMRs(pinned); err != nil {
		return fmt.Errorf("%w: %w", ErrRegistersNotAllowed, err)
	}
	return nil
}

// EnforceLaunchMeasurement validates the normalized launch digest and, when
// allowed is non-empty, requires it to match one reference value. The digest is
// the SEV-SNP launch measurement or the TDX MRTD; both are SHA-384.
func EnforceLaunchMeasurement(resp VerifyResponse, allowed [][]byte) error {
	if resp.Result.Claims.LaunchDigest == "" {
		if len(allowed) > 0 {
			return fmt.Errorf("%w: launch measurement missing", ErrMeasurementNotAllowed)
		}
		return nil
	}
	measurement, err := launchDigest(resp)
	if err != nil {
		return err
	}
	if len(allowed) > 0 && !MeasurementAllowed(measurement, allowed) {
		return fmt.Errorf("%w: launch measurement does not match any reference value", ErrMeasurementNotAllowed)
	}
	return nil
}

// MeasurementAllowed reports whether measurement equals one of the reference
// launch digests. An empty set means "no pin" and is the caller's to handle.
func MeasurementAllowed(measurement []byte, allowed [][]byte) bool {
	return slices.ContainsFunc(allowed, func(m []byte) bool { return bytes.Equal(measurement, m) })
}
