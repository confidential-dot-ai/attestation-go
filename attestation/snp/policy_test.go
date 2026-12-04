package snp

import (
	"errors"
	"testing"

	test "github.com/google/go-sev-guest/testing"
	sv "github.com/google/go-sev-guest/verify"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// TestVerifyReport_RevocationNeedsAGetter pins offline-by-default: asking for
// revocation checks without a Getter, or with one that cannot serve the CRL,
// rejects instead of verifying unchecked.
func TestVerifyReport_RevocationNeedsAGetter(t *testing.T) {
	for _, tc := range []struct {
		name   string
		opts   Options
		wantIs error
	}{
		{"no getter", Options{CheckRevocations: true}, sv.ErrNoGetter},
		{"getter without the CRL", Options{CheckRevocations: true, Getter: test.SimpleGetter(nil)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifyReport(milanReport, milanVcek, teetypes.VerifyParams{}, teetypes.PlatformSNP, MinReportVersionAzure, tc.opts)
			if err == nil {
				t.Fatal("VerifyReport() = nil, want a revocation-check failure")
			}
			if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
				t.Fatalf("VerifyReport() = %v, want %v", err, tc.wantIs)
			}
		})
	}
}
