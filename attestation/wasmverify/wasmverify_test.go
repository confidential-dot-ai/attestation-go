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
