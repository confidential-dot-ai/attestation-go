package wasmverify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Digests of the whole answers the same pinned module gives a Node host.
const (
	nodeAcceptedAnswerSHA256 = "cb22ead19b886de8a7e9d332fac97cf9596ceddd952dc5daa12163ed7fe42450"
	nodeExpiredAnswerSHA256  = "8b684b37e9b8deb7887f8ffb51ac40f99505abf907ffaf0f106f675b7d657740"
	nodeReplayAnswerSHA256   = "8e3041dfcf242580f01ea37034c4d69d24e62df03eb77b6538f4854ce3917dd4"
)

// Digests of the Genoa kernel envelope and of the Node answer refusing it, as raw.test.mjs of attestation-rs 093bea3 calls it.
const (
	nodeKernelEnvelopeSHA256      = "69e4aa4f28cb14742abb3133ee4be22f74e4df34e8d3ad40df29abaf6dc2b28a"
	nodeKernelRefusalAnswerSHA256 = "0815d177230fc0bb665df358d5b2d25a47c25069ee969ee10e7c420d5e6af1fb"
)

// Case rtlog-generic-utf8 of github.com/confidential-dot-ai/attestation-spec test-vectors/rtlog.json at 1d476b6e.
const (
	specUTF8Events   = `[{"kind":"app","value":"café <>&"}]`
	specUTF8Register = "a3504066c7dbc10cd2f4cebb3825f41834a05ecd676ceea43b533a504dc244230086ac3e816628ee814913a00e8c36dd"
)

var (
	tdxPolicies       = []byte(`{"tdx":{}}`)
	collateralCurrent = time.Date(2026, 10, 16, 0, 0, 0, 0, time.UTC)
	pckCRLNextUpdate  = time.Date(2026, 11, 13, 22, 31, 40, 0, time.UTC)
	pckCRLExpired     = pckCRLNextUpdate.Add(time.Second)
	snpPolicies       = []byte(`{"snp":{}}`)
	genoaAnyTCBFloors = []byte(`{"genoa":{"bootloader":0,"tee":0,"snp":0,"microcode":0}}`)
	genoaCRLCurrent   = time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)
)

// tdxEnvelope is tdxEnvelope() of attestation-rs 093bea3 crates/attestation-wasm/tests/fixtures.mjs.
func tdxEnvelope(t *testing.T) []byte {
	t.Helper()
	envelope, err := os.ReadFile("testdata/tdx-envelope.json")
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func tdxPoliciesPinningReportData(reportData []byte) []byte {
	return fmt.Appendf(nil, `{"tdx":{"report_data":%q}}`, base64.StdEncoding.EncodeToString(reportData))
}

func requireNodeAnswer(t *testing.T, answer []byte, err error, nodeSHA256 string) {
	t.Helper()
	if err != nil {
		t.Fatalf("call failed: %v", err)
	}
	digest := sha256.Sum256(answer)
	if hex.EncodeToString(digest[:]) != nodeSHA256 {
		t.Fatal("answer differs from the Node answer")
	}
}

func verdictPassed(t *testing.T, verdict json.RawMessage) bool {
	t.Helper()
	var decoded struct {
		Passed bool `json:"passed"`
	}
	if err := json.Unmarshal(verdict, &decoded); err != nil {
		t.Fatalf("decode the verdict: %v", err)
	}
	return decoded.Passed
}

func TestVerifyAcceptsGenuineTDXEvidenceWithAttachedCollateral(t *testing.T) {
	envelope := tdxEnvelope(t)
	verdict, err := Verify(t.Context(), envelope, tdxPolicies, collateralCurrent)
	if err != nil || !verdictPassed(t, verdict) {
		t.Fatalf("want a passed verdict, got error %v", err)
	}
	answer, err := verifyAnswer(t.Context(), envelope, tdxPolicies, collateralCurrent)
	requireNodeAnswer(t, answer, err, nodeAcceptedAnswerSHA256)
}

func TestVerifyRefusesTDXEvidenceOnceThePCKCRLExpires(t *testing.T) {
	envelope := tdxEnvelope(t)
	_, err := Verify(t.Context(), envelope, tdxPolicies, pckCRLExpired)
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Kind != "collateral_outside_validity" {
		t.Fatalf("want a collateral_outside_validity refusal, got %v", err)
	}
	answer, err := verifyAnswer(t.Context(), envelope, tdxPolicies, pckCRLExpired)
	requireNodeAnswer(t, answer, err, nodeExpiredAnswerSHA256)
}

func TestVerifyRefusesGenuineTDXEvidenceThatBreaksAPolicyWithTheFailedVerdict(t *testing.T) {
	policies := tdxPoliciesPinningReportData(bytes.Repeat([]byte{7}, 64))
	verdict, err := Verify(t.Context(), tdxEnvelope(t), policies, collateralCurrent)
	var refusal *Error
	if verdict != nil || !errors.As(err, &refusal) || refusal.Kind != "policy_rejected" {
		t.Fatalf("want only a policy_rejected refusal, got %v", err)
	}
	if !slices.Equal(refusal.Failures, []string{"report_data_match"}) {
		t.Fatalf("want the report_data_match rule broken, got %d rules", len(refusal.Failures))
	}
	if verdictPassed(t, refusal.Result) {
		t.Fatal("the refusal carries a passed verdict")
	}
}

func TestReplayRTLogMatchesTheSpecRegister(t *testing.T) {
	register, err := ReplayRTLog(t.Context(), []byte(specUTF8Events))
	if err != nil || register != specUTF8Register {
		t.Fatalf("register differs from the spec (error %v)", err)
	}
	answer, err := replayAnswer(t.Context(), []byte(specUTF8Events))
	requireNodeAnswer(t, answer, err, nodeReplayAnswerSHA256)
}

func TestModuleWithAFlippedByteIsRefusedBeforeCompiling(t *testing.T) {
	flipped := []byte(pinnedModule)
	flipped[len(flipped)-1] ^= 1
	v, err := compileIfPinned(string(flipped))
	if !errors.Is(err, errModuleNotPinned) || v != nil {
		t.Fatalf("want errModuleNotPinned and no verifier, got %v", err)
	}
}

func TestVerifyRefusesBadRequestsBeforeCallingTheVerifier(t *testing.T) {
	envelope := tdxEnvelope(t)
	cases := []struct {
		name     string
		policies []byte
		evalTime time.Time
		message  string
	}{
		{"empty policies", nil, collateralCurrent, emptyOrOversizedArgument},
		{"zero evalTime", tdxPolicies, time.Time{}, evalTimeBeforeEpoch},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Verify(t.Context(), envelope, c.policies, c.evalTime)
			var refusal *Error
			if !errors.As(err, &refusal) || refusal.Kind != "bad_request" || refusal.Message != c.message {
				t.Fatalf("want the Go-side bad_request, got %v", err)
			}
		})
	}
}

func TestVerifyStopsWhenItsContextIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := Verify(ctx, tdxEnvelope(t), tdxPolicies, collateralCurrent)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}

func TestAnAnswerWithoutExactlyOneOfOKAndErrorIsMalformed(t *testing.T) {
	cases := []struct {
		name   string
		answer string
	}{
		{"both", `{"ok":{"passed":true},"error":{"kind":"internal","message":"m"}}`},
		{"neither", `{}`},
		{"null ok", `{"ok":null}`},
		{"unknown top-level field", `{"ok":{"passed":true},"extra":1}`},
		{"unknown error field", `{"error":{"kind":"internal","message":"m","extra":1}}`},
		{"trailing value", `{"ok":{"passed":true}} {"ok":{"passed":false}}`},
		{"trailing brace", `{"ok":{"passed":true}}}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			verdict, err := decodeAnswer([]byte(c.answer))
			if verdict != nil || !errors.Is(err, errMalformedAnswer) {
				t.Fatalf("want errMalformedAnswer and no verdict, got %v", err)
			}
		})
	}
}

func TestAnAnswerFollowedByWhitespaceIsAccepted(t *testing.T) {
	verdict, err := decodeAnswer([]byte("{\"ok\":{\"passed\":true}}\n \t"))
	if err != nil || string(verdict) != `{"passed":true}` {
		t.Fatalf("decodeAnswer = %s, %v; want the ok value", verdict, err)
	}
}

func TestConcurrentVerifyCallsEachGiveTheNodeAnswer(t *testing.T) {
	envelope := tdxEnvelope(t)
	answers := make([][]byte, 4)
	errs := make([]error, 4)
	var wg sync.WaitGroup
	for i := range answers {
		wg.Go(func() {
			answers[i], errs[i] = verifyAnswer(t.Context(), envelope, tdxPolicies, collateralCurrent)
		})
	}
	wg.Wait()
	for i := range answers {
		requireNodeAnswer(t, answers[i], errs[i], nodeAcceptedAnswerSHA256)
	}
}

func readTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// kernelEnvelope is kernelEnvelope() of attestation-rs 093bea3 crates/attestation-wasm/tests/fixtures.mjs.
func kernelEnvelope(t *testing.T) []byte {
	t.Helper()
	b64 := func(path string) string { return base64.StdEncoding.EncodeToString(readTestFile(t, path)) }
	envelope := fmt.Appendf(nil, `{"platform":"snp","evidence":{"attestation_report":%q,"cert_chain":{"vcek":%q},`+
		`"event_log":%q},"collateral":[{"url":"https://kdsintf.amd.com/vcek/v1/Genoa/crl","body":%q}]}`,
		b64("../snp/testdata/kmr/kmr-full-report.bin"),
		b64("../snp/testdata/kmr/kmr-vcek.der"),
		b64("../snp/testdata/kmr/kmr-full-event-log.bin"),
		b64("testdata/amd_crl_genoa.der"),
	)
	digest := sha256.Sum256(envelope)
	if hex.EncodeToString(digest[:]) != nodeKernelEnvelopeSHA256 {
		t.Fatal("the kernel envelope differs from the Node one")
	}
	return envelope
}

func kernelCallerData(t *testing.T) [64]byte {
	t.Helper()
	return [64]byte(readTestFile(t, "../snp/testdata/kmr/kmr-full-caller-data.bin"))
}

func requireRefusalCarriesNoRegisters(t *testing.T, verdict json.RawMessage) {
	t.Helper()
	var decoded struct {
		Passed               bool            `json:"passed"`
		MeasurementRegisters json.RawMessage `json:"measurement_registers"`
	}
	if err := json.Unmarshal(verdict, &decoded); err != nil {
		t.Fatalf("decode the verdict: %v", err)
	}
	if decoded.Passed || string(decoded.MeasurementRegisters) != "null" {
		t.Fatal("want a failed verdict with null measurement registers")
	}
}

func TestVerifySNPRegistersRefusesTheKernelFixtureOnReportDataAsNodeDoes(t *testing.T) {
	envelope, callerData := kernelEnvelope(t), kernelCallerData(t)
	verdict, err := VerifySNPRegisters(t.Context(), envelope, snpPolicies, genoaAnyTCBFloors, callerData, genoaCRLCurrent)
	var refusal *Error
	if verdict != nil || !errors.As(err, &refusal) || refusal.Kind != "policy_rejected" {
		t.Fatalf("want only a policy_rejected refusal, got %v", err)
	}
	if !slices.Equal(refusal.Failures, []string{"report_data_match"}) {
		t.Fatalf("want only report_data_match broken, got %v", refusal.Failures)
	}
	requireRefusalCarriesNoRegisters(t, refusal.Result)
	answer, err := snpRegistersAnswer(t.Context(), envelope, snpPolicies, genoaAnyTCBFloors, callerData, genoaCRLCurrent)
	requireNodeAnswer(t, answer, err, nodeKernelRefusalAnswerSHA256)
}

func TestAnAcceptedRegistersAnswerKeepsTheRegistersBesideTheVerdict(t *testing.T) {
	zeros := strings.Repeat("0", 96)
	registers := `"ungrounded_registers":{"event_count":1,"register_0":"` + zeros + `"}`
	verdict, err := decodeSNPRegistersVerdict([]byte(`{"ok":{"result":{"passed":true},` + registers + `}}`))
	if err != nil {
		t.Fatalf("want the accepted answer decoded, got %v", err)
	}
	want := UngroundedRegisters{EventCount: 1, Register0: zeros}
	if string(verdict.Result) != `{"passed":true}` || verdict.UngroundedRegisters != want {
		t.Fatal("want the verdict alone in Result and the registers beside it")
	}
	malformed := []struct {
		name   string
		answer string
	}{
		{"unknown field beside the verdict", `{"ok":{"result":{"passed":true},` + registers + `,"extra":1}}`},
		{"unknown register field", `{"ok":{"result":{"passed":true},"ungrounded_registers":{"event_count":1,"register_0":"` + zeros + `","extra":1}}}`},
		{"registers missing", `{"ok":{"result":{"passed":true}}}`},
		{"null registers", `{"ok":{"result":{"passed":true},"ungrounded_registers":null}}`},
		{"event count missing", `{"ok":{"result":{"passed":true},"ungrounded_registers":{"register_0":"` + zeros + `"}}}`},
		{"null register 0", `{"ok":{"result":{"passed":true},"ungrounded_registers":{"event_count":1,"register_0":null}}}`},
		{"result missing", `{"ok":{` + registers + `}}`},
		{"null result", `{"ok":{"result":null,` + registers + `}}`},
	}
	for _, c := range malformed {
		t.Run(c.name, func(t *testing.T) {
			verdict, err := decodeSNPRegistersVerdict([]byte(c.answer))
			if verdict != nil || !errors.Is(err, errMalformedAnswer) {
				t.Fatalf("want errMalformedAnswer and no result, got %v", err)
			}
		})
	}
}

func TestVerifySNPRegistersRefusesAnEvalTimeBeforeTheEpochBeforeCallingTheVerifier(t *testing.T) {
	beforeEpoch := time.Unix(-1, 0)
	verdict, err := VerifySNPRegisters(t.Context(), kernelEnvelope(t), snpPolicies, genoaAnyTCBFloors, kernelCallerData(t), beforeEpoch)
	var refusal *Error
	if verdict != nil || !errors.As(err, &refusal) || refusal.Kind != "bad_request" || refusal.Message != evalTimeBeforeEpoch {
		t.Fatalf("want only the Go-side bad_request, got %v", err)
	}
}
