package snp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	test "github.com/google/go-sev-guest/testing"
	sv "github.com/google/go-sev-guest/verify"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// TestVerifyReport_RejectsTurin pins the explicit refusal: go-sev-guest cannot
// verify a Turin report, so one must not reach it.
func TestVerifyReport_RejectsTurin(t *testing.T) {
	report, vcek := genoaFixture(t)
	rp, err := abi.ReportToProto(report)
	if err != nil {
		t.Fatal(err)
	}
	rp.Cpuid1EaxFms = abi.FmsToCpuid1Eax(0x1A, 0x02, 0)
	turin, err := abi.ReportToAbiBytes(rp)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyReport(turin, vcek, teetypes.VerifyParams{}, teetypes.PlatformSNP, MinReportVersion, Options{})
	if err == nil || !strings.Contains(err.Error(), "Turin") {
		t.Fatalf("VerifyReport(Turin report) = %v, want a Turin refusal", err)
	}
}

// TestGoSevGuestCannotParseTurinVCEK records why Turin is refused. When this
// test fails, go-sev-guest parses Turin VCEKs and the refusal can be revisited.
func TestGoSevGuestCannotParseTurinVCEK(t *testing.T) {
	oidFmcSpl := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 9}
	fmcSpl, err := asn1.Marshal(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		hwid  []byte
		extra []pkix.Extension
	}{
		{"FMC SPL extension", make([]byte, abi.ChipIDSize), []pkix.Extension{{Id: oidFmcSpl, Value: fmcSpl}}},
		{"8-byte HWID", make([]byte, 8), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exts := append(test.CustomExtensionsV0(kds.TCBVersionV0{}, tc.hwid, "", "Turin-B0"), tc.extra...)
			key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{SerialNumber: big.NewInt(1), ExtraExtensions: exts}
			der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := kds.VcekCertificateExtensions(cert); err == nil {
				t.Fatal("kds.VcekCertificateExtensions parsed a Turin-shaped VCEK; revisit the Turin refusal in VerifyReportContext")
			}
		})
	}
}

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
