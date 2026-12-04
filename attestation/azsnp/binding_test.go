package azsnp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/internal/hcltest"
	"github.com/confidential-dot-ai/attestation-go/attestation/snp"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

func fixtureInner(t *testing.T) json.RawMessage {
	t.Helper()
	var env struct {
		Evidence json.RawMessage `json:"evidence"`
	}
	if err := json.Unmarshal(attestationFixture, &env); err != nil {
		t.Fatal(err)
	}
	return env.Evidence
}

// TestVerifyEvidence_SubstitutedAK swaps in an attacker AK that validly signs
// the vTPM quote; only the hardware report's var_data binding can refuse it.
func TestVerifyEvidence_SubstitutedAK(t *testing.T) {
	forged := hcltest.SubstituteAK(t, fixtureInner(t))
	_, err := VerifyEvidence(forged, teetypes.VerifyParams{}, snp.Options{})
	if err == nil || !strings.Contains(err.Error(), "var_data binding failed") {
		t.Fatalf("VerifyEvidence(substituted AK) = %v, want var_data binding failure", err)
	}
}
