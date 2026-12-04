package aztdx

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/internal/hcltest"
	"github.com/confidential-dot-ai/attestation-go/attestation/tdx"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/attestation/tpmcommon"
)

const teeReportDataOffset = 128 // TDREPORT REPORTMACSTRUCT.REPORTDATA

func fixtureInner(t *testing.T) json.RawMessage {
	t.Helper()
	var env struct {
		Evidence json.RawMessage `json:"evidence"`
	}
	if err := json.Unmarshal(azTdxFixture, &env); err != nil {
		t.Fatal(err)
	}
	return env.Evidence
}

// TestVerifyEvidence_SubstitutedAK swaps in an attacker AK that validly signs
// the vTPM quote; only the hardware report's var_data binding can refuse it.
func TestVerifyEvidence_SubstitutedAK(t *testing.T) {
	forged := hcltest.SubstituteAK(t, fixtureInner(t), nil)
	_, err := VerifyEvidence(forged, teetypes.VerifyParams{}, tdx.Options{})
	if err == nil || !strings.Contains(err.Error(), "var_data binding failed") {
		t.Fatalf("VerifyEvidence(substituted AK) = %v, want var_data binding failure", err)
	}
}

// TestVerifyEvidence_QuoteShape re-signs a reshaped fixture quote under a
// substituted AK. The shape checks run before the var_data binding, so each
// case must fail with its own error.
func TestVerifyEvidence_QuoteShape(t *testing.T) {
	const sha1, sha384 = 0x0004, 0x000C
	tests := []struct {
		name   string
		mutate func([]byte) []byte
		want   string
	}{
		{"certify type", hcltest.SetAttestType(0x8017), "not TPM_ST_ATTEST_QUOTE"},
		{"SHA-1 bank", hcltest.SetBank(sha1), "want SHA-256"},
		{"SHA-384 bank", hcltest.SetBank(sha384), "want SHA-256"},
		{"extra SHA-1 bank", hcltest.AddBank(sha1), "2 PCR selections"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			forged := hcltest.SubstituteAK(t, fixtureInner(t), tc.mutate)
			_, err := VerifyEvidence(forged, teetypes.VerifyParams{}, tdx.Options{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("VerifyEvidence(%s) = %v, want error containing %q", tc.name, err, tc.want)
			}
		})
	}
}

// TestVerifyHCLVarDataBinding_Fixture runs every branch of the binding check
// on the fixture's own var_data and hardware report_data.
func TestVerifyHCLVarDataBinding_Fixture(t *testing.T) {
	var ev azTdxEvidence
	if err := json.Unmarshal(fixtureInner(t), &ev); err != nil {
		t.Fatal(err)
	}
	hclBytes, err := tpmcommon.DecodeBase64URL(ev.HCLReport)
	if err != nil {
		t.Fatal(err)
	}
	hcl, err := tpmcommon.ParseHCLReport(hclBytes)
	if err != nil {
		t.Fatal(err)
	}
	reportData := hcl.TEEReport[teeReportDataOffset : teeReportDataOffset+64]
	otherVarData := bytes.Clone(hcl.VarData)
	otherVarData[len(otherVarData)-1] ^= 1

	tests := []struct {
		name       string
		reportData []byte
		varData    []byte
		want       string
	}{
		{"empty report_data", nil, hcl.VarData, "shorter than 32 bytes"},
		{"31-byte report_data", reportData[:31], hcl.VarData, "shorter than 32 bytes"},
		{"other var_data", reportData, otherVarData, "var_data binding failed"},
		{"fixture", reportData, hcl.VarData, ""},
		{"fixture, first 32 bytes", reportData[:32], hcl.VarData, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tpmcommon.VerifyHCLVarDataBinding(tc.reportData, tc.varData)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("VerifyHCLVarDataBinding(%s) = %v, want nil", tc.name, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("VerifyHCLVarDataBinding(%s) = %v, want error containing %q", tc.name, err, tc.want)
			}
		})
	}
}
