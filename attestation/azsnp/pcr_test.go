package azsnp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/snp"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

func fixturePCR(t *testing.T, inner json.RawMessage, i int) []byte {
	t.Helper()
	var ev struct {
		TPMQuote struct {
			PCRs []string `json:"pcrs"`
		} `json:"tpm_quote"`
	}
	if err := json.Unmarshal(inner, &ev); err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(ev.TPMQuote.PCRs[i])
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyEvidence_PCRPins(t *testing.T) {
	inner := fixtureInner(t)
	pcr4, pcr7 := fixturePCR(t, inner, 4), fixturePCR(t, inner, 7)
	flipped := bytes.Clone(pcr4)
	flipped[0] ^= 0xFF

	rejects := []struct {
		name string
		pins map[int][]byte
	}{
		{"mismatch", map[int][]byte{4: flipped}},
		{"one of two mismatches", map[int][]byte{4: flipped, 7: pcr7}},
		{"index out of range", map[int][]byte{24: pcr4}},
		{"negative index", map[int][]byte{-1: pcr4}},
		{"short pin", map[int][]byte{4: pcr4[:31]}},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := VerifyEvidence(inner, teetypes.VerifyParams{ExpectedPCRs: tc.pins}, snp.Options{}); err == nil {
				t.Fatalf("VerifyEvidence(ExpectedPCRs %v) = nil error, want rejection", tc.pins)
			}
		})
	}

	res, err := VerifyEvidence(inner, teetypes.VerifyParams{ExpectedPCRs: map[int][]byte{4: pcr4, 7: pcr7}}, snp.Options{})
	if err != nil {
		t.Fatalf("VerifyEvidence(own PCR values) = %v, want nil", err)
	}
	if res.PCRsMatch == nil || !*res.PCRsMatch {
		t.Fatalf("PCRsMatch = %v, want true", res.PCRsMatch)
	}

	res, err = VerifyEvidence(inner, teetypes.VerifyParams{}, snp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.PCRsMatch != nil {
		t.Fatalf("PCRsMatch without pins = %v, want nil", *res.PCRsMatch)
	}
}
