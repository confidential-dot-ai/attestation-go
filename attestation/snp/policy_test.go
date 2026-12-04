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
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	test "github.com/google/go-sev-guest/testing"
	sv "github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

var (
	tcbLow  = kds.TCBVersionV0{BlSpl: 1, TeeSpl: 1, SnpSpl: 1, UcodeSpl: 1}
	tcbHigh = kds.TCBVersionV0{BlSpl: 2, TeeSpl: 2, SnpSpl: 2, UcodeSpl: 2}
)

// syntheticAttestation pairs an unsigned Genoa report with a test-only VCEK
// certified for the report's REPORTED_TCB. validate.SnpAttestation checks
// fields only, so neither needs to chain to AMD.
func syntheticAttestation(t *testing.T, report *spb.Report) *spb.Attestation {
	t.Helper()
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	builder := &test.AmdSignerBuilder{
		ProductName:      "Genoa-B1",
		ArkCreationTime:  created,
		AskCreationTime:  created,
		AsvkCreationTime: created,
		VcekCreationTime: created,
		VlekCreationTime: created,
		VcekCustom: test.CertOverride{Extensions: test.CustomExtensionsV0(
			kds.DecomposeTCBVersionV0(report.GetReportedTcb()), make([]byte, abi.ChipIDSize), "", "Genoa-B1")},
	}
	signer, err := builder.TestOnlyCertChain()
	if err != nil {
		t.Fatalf("TestOnlyCertChain: %v", err)
	}
	return &spb.Attestation{Report: report, CertificateChain: &spb.CertificateChain{VcekCert: signer.Vcek.Raw}}
}

func TestValidateAttestation(t *testing.T) {
	fmc := uint8(0)
	for _, tc := range []struct {
		name    string
		policy  abi.SnpPolicy
		vmpl    uint32
		current kds.TCBVersionV0
		// reported is also the VCEK's TCB.
		reported, committed, launch kds.TCBVersionV0
		params                      teetypes.VerifyParams
		wantErr                     string // "" accepts
	}{
		{
			name:     "migration agent rejected",
			policy:   abi.SnpPolicy{SMT: true, MigrateMA: true},
			current:  tcbHigh,
			reported: tcbHigh, committed: tcbHigh, launch: tcbHigh,
			wantErr: "migration agent",
		},
		{
			name:     "debug rejected without AllowDebug",
			policy:   abi.SnpPolicy{SMT: true, Debug: true},
			current:  tcbHigh,
			reported: tcbHigh, committed: tcbHigh, launch: tcbHigh,
			wantErr: "debug",
		},
		{
			name:     "VMPL 1 rejected",
			policy:   abi.SnpPolicy{SMT: true},
			vmpl:     1,
			current:  tcbHigh,
			reported: tcbHigh, committed: tcbHigh, launch: tcbHigh,
			wantErr: "VMPL",
		},
		{
			name:     "reported TCB below floor",
			policy:   abi.SnpPolicy{SMT: true},
			current:  tcbHigh,
			reported: tcbLow, committed: tcbHigh, launch: tcbHigh,
			params:  teetypes.VerifyParams{MinTCB: &teetypes.SnpTcb{Bootloader: 2, Tee: 2, Snp: 2, Microcode: 2}},
			wantErr: "REPORTED_TCB",
		},
		{
			name:     "committed TCB below floor",
			policy:   abi.SnpPolicy{SMT: true},
			current:  tcbHigh,
			reported: tcbHigh, committed: tcbLow, launch: tcbHigh,
			params:  teetypes.VerifyParams{MinTCB: &teetypes.SnpTcb{Bootloader: 2, Tee: 2, Snp: 2, Microcode: 2}},
			wantErr: "COMMITTED_TCB",
		},
		{
			name:     "launch TCB below floor",
			policy:   abi.SnpPolicy{SMT: true},
			current:  tcbHigh,
			reported: tcbHigh, committed: tcbHigh, launch: tcbLow,
			params:  teetypes.VerifyParams{MinTCB: &teetypes.SnpTcb{Bootloader: 2, Tee: 2, Snp: 2, Microcode: 2}},
			wantErr: "LAUNCH_TCB",
		},
		{
			name:     "FMC floor on a report without FMC",
			policy:   abi.SnpPolicy{SMT: true},
			current:  tcbHigh,
			reported: tcbHigh, committed: tcbHigh, launch: tcbHigh,
			params:  teetypes.VerifyParams{MinTCB: &teetypes.SnpTcb{FMC: &fmc}},
			wantErr: "FMC",
		},
		{
			name:     "floor met by all three TCBs",
			policy:   abi.SnpPolicy{SMT: true},
			current:  tcbHigh,
			reported: tcbHigh, committed: tcbHigh, launch: tcbHigh,
			params: teetypes.VerifyParams{MinTCB: &teetypes.SnpTcb{Bootloader: 2, Tee: 2, Snp: 2, Microcode: 2}},
		},
		{
			name:     "committed below floor accepted without a floor",
			policy:   abi.SnpPolicy{SMT: true},
			current:  tcbHigh,
			reported: tcbHigh, committed: tcbLow, launch: tcbLow,
		},
		{
			name:     "debug accepted with AllowDebug",
			policy:   abi.SnpPolicy{SMT: true, Debug: true},
			current:  tcbHigh,
			reported: tcbHigh, committed: tcbHigh, launch: tcbHigh,
			params: teetypes.VerifyParams{AllowDebug: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attestation := syntheticAttestation(t, &spb.Report{
				Version:      3,
				Policy:       abi.SnpPolicyToBytes(tc.policy),
				Vmpl:         tc.vmpl,
				CurrentTcb:   tc.current.Uint64(),
				ReportedTcb:  tc.reported.Uint64(),
				CommittedTcb: tc.committed.Uint64(),
				LaunchTcb:    tc.launch.Uint64(),
			})
			err := validateAttestation(attestation, tc.params)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("validateAttestation() = %v, want nil", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("validateAttestation() = %v, want an error mentioning %q", err, tc.wantErr)
			}
		})
	}
}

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
	if err == nil || !strings.Contains(err.Error(), "Turin reports are not verifiable") {
		t.Fatalf("VerifyReport(Turin report) = %v, want a Turin refusal", err)
	}
}

// TestGoSevGuestCannotParseTurinVCEK records why Turin is refused. When a
// Turin-shaped case parses, go-sev-guest supports Turin VCEKs and the refusal
// can be revisited.
func TestGoSevGuestCannotParseTurinVCEK(t *testing.T) {
	oidFmcSpl := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 9}
	fmcSpl, err := asn1.Marshal(0)
	if err != nil {
		t.Fatal(err)
	}
	fmcExt := []pkix.Extension{{Id: oidFmcSpl, Value: fmcSpl}}
	for _, tc := range []struct {
		name      string
		hwid      []byte
		extra     []pkix.Extension
		wantParse bool
	}{
		{"Turin: FMC SPL and 8-byte HWID", make([]byte, 8), fmcExt, false},
		{"FMC SPL alone", make([]byte, abi.ChipIDSize), fmcExt, false},
		{"8-byte HWID alone", make([]byte, 8), nil, false},
		{"control: Milan/Genoa shape", make([]byte, abi.ChipIDSize), nil, true},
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
			_, err = kds.VcekCertificateExtensions(cert)
			switch {
			case tc.wantParse && err != nil:
				t.Fatalf("kds.VcekCertificateExtensions() = %v, want nil", err)
			case !tc.wantParse && err == nil:
				t.Fatal("kds.VcekCertificateExtensions parsed a Turin-shaped VCEK; revisit the Turin refusal in " +
					"VerifyReportContext, which keys on CPUID and so does not cover CPUID-less v2 reports")
			}
		})
	}
}

// TestVerifyReport_RevocationNeedsAGetter pins offline-by-default: asking for
// revocation checks without a Getter, or with one that cannot serve the CRL,
// rejects instead of verifying unchecked.
func TestVerifyReport_RevocationNeedsAGetter(t *testing.T) {
	vcek, err := x509.ParseCertificate(milanVcek)
	if err != nil {
		t.Fatal(err)
	}
	now := vcek.NotBefore.Add(24 * time.Hour)
	for _, tc := range []struct {
		name   string
		getter trust.HTTPSGetter
		want   func(error) bool
	}{
		{"no getter", nil, func(err error) bool { return errors.Is(err, sv.ErrNoGetter) }},
		{"getter without the CRL", test.SimpleGetter(nil), func(err error) bool {
			var unavailable sv.CRLUnavailableErr
			return errors.As(err, &unavailable)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{CheckRevocations: true, Getter: tc.getter, Now: now}
			_, err := VerifyReport(milanReport, milanVcek, teetypes.VerifyParams{}, teetypes.PlatformSNP, MinReportVersionAzure, opts)
			if !tc.want(err) {
				t.Fatalf("VerifyReport() = %v, want a revocation-check failure", err)
			}
		})
	}
}
