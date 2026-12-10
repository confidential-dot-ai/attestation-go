package runtimemeasure

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"

	"github.com/confidential-dot-ai/attestation-go/attestation/snp"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// kmrResult builds a verified-result stand-in whose kernel measurement
// registers are zero except register index, which holds reg.
func kmrResult(p teetypes.PlatformType, index int, reg []byte) *teetypes.VerificationResult {
	registers := make([][]byte, teetypes.MeasurementRegisterCount)
	for i := range registers {
		registers[i] = make([]byte, Size)
	}
	registers[index] = reg
	return &teetypes.VerificationResult{
		SignatureValid: true,
		Platform:       p,
		Claims: teetypes.Claims{PlatformData: map[string]any{
			"measurement_registers": teetypes.MeasurementRegisters{EventCount: 1, Registers: registers},
		}},
		LaunchDigestMatch:         teetypes.Ptr(true),
		MeasurementRegistersMatch: teetypes.Ptr(true),
	}
}

func TestForPlatform(t *testing.T) {
	for _, tc := range []struct {
		platform teetypes.PlatformType
		want     Backend
		errIs    error
	}{
		{teetypes.PlatformTDX, TDXRTMR3{}, nil},
		{teetypes.PlatformAzTDX, TDXRTMR3{}, nil},
		{teetypes.PlatformGcpTDX, TDXRTMR3{}, nil},
		{teetypes.PlatformSNP, SNPHostData{}, nil},
		{teetypes.PlatformGcpSNP, SNPHostData{}, nil},
		{teetypes.PlatformAzSNP, nil, ErrNoRegister},
		{"nonsense", nil, ErrUnknownPlatform},
	} {
		t.Run(string(tc.platform), func(t *testing.T) {
			got, err := ForPlatform(tc.platform)
			if !errors.Is(err, tc.errIs) || got != tc.want {
				t.Fatalf("ForPlatform(%q) = %v, %v, want %v, %v", tc.platform, got, err, tc.want, tc.errIs)
			}
		})
	}
}

func TestBackendCapabilities(t *testing.T) {
	for _, tc := range []struct {
		backend Backend
		want    Capability
		name    string
	}{
		{TDXRTMR3{}, Capability{Registers: 1, Holder: HolderPlatform}, "RTMR[3]"},
		{SNPHostData{}, Capability{Holder: HolderLaunch}, "HOSTDATA"},
		{SNPKMR{Index: 7}, Capability{Registers: 16, EvidenceLog: true, Holder: HolderGuestKernel}, "KMR[7]"},
	} {
		if got := tc.backend.Capability(); got != tc.want {
			t.Errorf("%v.Capability() = %+v, want %+v", tc.backend, got, tc.want)
		}
		if got := tc.backend.String(); got != tc.name {
			t.Errorf("String() = %q, want %q", got, tc.name)
		}
	}
}

func TestBackendBindingRefusals(t *testing.T) {
	seed := Seed(anchor)
	hostData := HostData(anchor)
	unsigned := kmrResult(teetypes.PlatformSNP, 0, seed[:])
	unsigned.SignatureValid = false
	for _, tc := range []struct {
		name    string
		backend Backend
		result  *teetypes.VerificationResult
		wantErr string
		errIs   error
	}{
		{"rtmr3 of nothing", TDXRTMR3{}, nil, "no verification result", nil},
		{"rtmr3 of an snp result", TDXRTMR3{}, snpResult(teetypes.PlatformSNP, hostData[:]), "not tdx", nil},
		{"rtmr3 of an unknown tag", TDXRTMR3{}, tdxResult("nonsense", seed[:]), "", ErrUnknownPlatform},
		{"hostdata of a tdx result", SNPHostData{}, tdxResult(teetypes.PlatformTDX, seed[:]), "not sev-snp", nil},
		{"hostdata of az-snp", SNPHostData{}, snpResult(teetypes.PlatformAzSNP, hostData[:]), "paravisor", ErrNoRegister},
		{"kmr unsigned", SNPKMR{}, unsigned, "valid signature", nil},
		{"kmr of gcp-snp", SNPKMR{}, kmrResult(teetypes.PlatformGcpSNP, 0, seed[:]), "bare-metal", ErrNoRegister},
		{"kmr of az-snp", SNPKMR{}, kmrResult(teetypes.PlatformAzSNP, 0, seed[:]), "bare-metal", ErrNoRegister},
		{"kmr of tdx", SNPKMR{}, tdxResult(teetypes.PlatformTDX, seed[:]), "bare-metal", ErrNoRegister},
		{"kmr of an unknown tag", SNPKMR{}, kmrResult("nonsense", 0, seed[:]), "", ErrUnknownPlatform},
		{"kmr without registers", SNPKMR{}, snpResult(teetypes.PlatformSNP, hostData[:]), "no measurement_registers", nil},
		{"kmr index -1", SNPKMR{Index: -1}, kmrResult(teetypes.PlatformSNP, 0, seed[:]), "out of range", nil},
		{"kmr index 16", SNPKMR{Index: 16}, kmrResult(teetypes.PlatformSNP, 0, seed[:]), "out of range", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.backend.Binding(tc.result)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || (tc.errIs != nil && !errors.Is(err, tc.errIs)) {
				t.Fatalf("Binding() = %x, %v, want an error containing %q matching %v", got, err, tc.wantErr, tc.errIs)
			}
			if errors.Is(err, ErrNoRegister) && errors.Is(err, ErrUnknownPlatform) {
				t.Fatalf("Binding() = %v, matching both ErrNoRegister and ErrUnknownPlatform", err)
			}
		})
	}
}

func TestBackendExpectRefusals(t *testing.T) {
	digests := []string{"sha256:" + strings.Repeat("ab", 32)}
	for _, tc := range []struct {
		name    string
		backend Backend
		anchor  []byte
		extends []string
		wantErr string
	}{
		{"rtmr3 empty anchor", TDXRTMR3{}, nil, nil, "anchor is empty"},
		{"hostdata empty anchor", SNPHostData{}, []byte{}, nil, "anchor is empty"},
		{"hostdata extends", SNPHostData{}, anchor, digests, ErrNoRegister.Error()},
		{"kmr empty anchor", SNPKMR{Index: 2}, nil, digests, "anchor is empty"},
		{"kmr index 16", SNPKMR{Index: 16}, anchor, nil, "out of range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.backend.Expect(tc.anchor, tc.extends)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Expect() = %x, %v, want an error containing %q", got, err, tc.wantErr)
			}
		})
	}
}

// A KMR register under the TDX convention folds exactly as RTMR[3] does, so
// one journal list replays on both.
func TestSNPKMRFollowsTheTDXConvention(t *testing.T) {
	d := func(b string) string { return "sha256:" + strings.Repeat(b, 32) }
	claimed := []string{d("01"), d("02"), d("03")}
	tdx, err := TDXRTMR3{}.Expect(anchor, claimed)
	if err != nil {
		t.Fatal(err)
	}
	kmr, err := SNPKMR{Index: 5}.Expect(anchor, claimed)
	if err != nil {
		t.Fatal(err)
	}
	want := FromDigestsSeeded(Seed(anchor), claimed)
	if !bytes.Equal(kmr, tdx) || !bytes.Equal(kmr, want[:]) {
		t.Fatalf("SNPKMR.Expect() = %x, want %x", kmr, want)
	}

	atTwo := FromDigestsSeeded(Seed(anchor), claimed[:2])
	r := kmrResult(teetypes.PlatformSNP, 5, atTwo[:])
	if err := VerifyBindingWith(SNPKMR{Index: 5}, r, anchor, claimed[:2]); err != nil {
		t.Errorf("VerifyBindingWith(KMR[5]) = %v", err)
	}
	for _, tc := range []struct {
		name    string
		backend Backend
		anchor  []byte
		extends []string
		wantErr string
	}{
		{"another register", SNPKMR{Index: 4}, anchor, claimed[:2], "KMR[4] carries"},
		{"another anchor", SNPKMR{Index: 5}, []byte("other"), claimed[:2], "KMR[5] carries"},
		{"the journal ahead of the register", SNPKMR{Index: 5}, anchor, claimed, "KMR[5] carries"},
		{"hostdata of the same result", SNPHostData{}, anchor, nil, "HOSTDATA claim is 0 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyBindingWith(tc.backend, r, tc.anchor, tc.extends); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("VerifyBindingWith() = %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}

	if k, err := MatchBindingPrefixWith(SNPKMR{Index: 5}, r, anchor, claimed); err != nil || k != 2 {
		t.Errorf("MatchBindingPrefixWith(KMR[5]) = %d, %v, want 2", k, err)
	}
	if k, err := MatchBindingPrefixWith(SNPKMR{Index: 5}, r, anchor, []string{claimed[1]}); err == nil {
		t.Errorf("MatchBindingPrefixWith(wrong list) = %d, nil, want an error", k)
	}
}

// narrowRegister is a caller's Backend with an extendable register narrower
// than Size, which the prefix walk cannot fold.
type narrowRegister struct{}

func (narrowRegister) Capability() Capability { return Capability{Registers: 1} }
func (narrowRegister) String() string         { return "narrow" }
func (narrowRegister) Binding(*teetypes.VerificationResult) ([]byte, error) {
	return make([]byte, 32), nil
}
func (narrowRegister) Expect([]byte, []string) ([]byte, error) {
	return bytes.Repeat([]byte{1}, 32), nil
}

func TestHolder(t *testing.T) {
	for _, tc := range []struct {
		holder Holder
		want   string
	}{
		{HolderLaunch, "launch"},
		{HolderPlatform, "platform"},
		{HolderGuestKernel, "guest kernel"},
		{0, "unspecified"},
		{HolderGuestKernel + 1, "unspecified"},
	} {
		if got := tc.holder.String(); got != tc.want {
			t.Errorf("Holder(%d).String() = %q, want %q", int(tc.holder), got, tc.want)
		}
	}
	// A caller's backend that sets no holder must not pass for RTMR[3].
	if h := (narrowRegister{}).Capability().Holder; h == HolderPlatform {
		t.Errorf("narrowRegister{}.Capability().Holder = %v, want not %v", h, HolderPlatform)
	}
}

func TestMatchBindingPrefixWithRefusesANarrowRegister(t *testing.T) {
	claimed := []string{"sha256:" + strings.Repeat("ab", 32)}
	k, err := MatchBindingPrefixWith(narrowRegister{}, nil, anchor, claimed)
	if err == nil || !strings.Contains(err.Error(), "narrow carries") {
		t.Fatalf("MatchBindingPrefixWith(narrow) = %d, %v, want a mismatch error", k, err)
	}
}

// SNPKMR reads the registers the SEV-SNP verifier replayed from a real
// provider kernel's report and log.
func TestSNPKMRReadsAVerifiedReport(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "attestation", "snp", "testdata", "kmr", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	report, log := read("kmr-full-report.bin"), read("kmr-full-event-log.bin")
	registers := make([][]byte, teetypes.MeasurementRegisterCount)
	for i := range registers {
		registers[i] = make([]byte, Size)
	}
	for at := 0; at < len(log); at += 1 + Size {
		reg := Extend([Size]byte(registers[log[at]]), [Size]byte(log[at+1:at+1+Size]))
		registers[log[at]] = reg[:]
	}
	rp, err := abi.ReportToProto(report)
	if err != nil {
		t.Fatal(err)
	}
	ev := snp.SnpEvidence{
		AttestationReport: base64.StdEncoding.EncodeToString(report),
		CertChain:         &snp.SnpCertChain{Vcek: base64.StdEncoding.EncodeToString(read("kmr-vcek.der"))},
		EventLog:          base64.StdEncoding.EncodeToString(log),
	}
	claimed, err := snp.ReplayEventLog(ev)
	if err != nil {
		t.Fatal(err)
	}
	for i := range registers {
		if !bytes.Equal(claimed.Registers[i], registers[i]) {
			t.Fatalf("snp.ReplayEventLog() register %d = %x, want %x", i, claimed.Registers[i], registers[i])
		}
	}
	params := teetypes.VerifyParams{
		ExpectedReportData:           read("kmr-full-caller-data.bin"),
		ExpectedLaunchDigest:         rp.GetMeasurement(),
		ExpectedMeasurementRegisters: claimed.Registers,
	}
	res, err := snp.VerifyEvidence(ev, params, snp.Options{Now: time.Unix(1_792_454_400, 0)})
	if err != nil {
		t.Fatalf("snp.VerifyEvidence: %v", err)
	}
	for _, i := range []int{0, 15} {
		if got, err := (SNPKMR{Index: i}).Binding(res); err != nil || !bytes.Equal(got, registers[i]) {
			t.Errorf("SNPKMR{%d}.Binding() = %x, %v, want %x", i, got, err, registers[i])
		}
	}
}

// A KMR binding must come from a result verified in measurement register mode
// against a pinned launch digest; registers alone in the claims prove nothing.
func TestSNPKMRBindingRequiresAVerifiedPin(t *testing.T) {
	seed := Seed(anchor)
	unpinned := kmrResult(teetypes.PlatformSNP, 0, seed[:])
	unpinned.LaunchDigestMatch = nil
	mismatched := kmrResult(teetypes.PlatformSNP, 0, seed[:])
	mismatched.LaunchDigestMatch = teetypes.Ptr(false)
	unreplayed := kmrResult(teetypes.PlatformSNP, 0, seed[:])
	unreplayed.MeasurementRegistersMatch = nil
	registersMismatched := kmrResult(teetypes.PlatformSNP, 0, seed[:])
	registersMismatched.MeasurementRegistersMatch = teetypes.Ptr(false)
	claimsOnly := kmrResult(teetypes.PlatformSNP, 0, seed[:])
	claimsOnly.LaunchDigestMatch, claimsOnly.MeasurementRegistersMatch = nil, nil
	for _, tc := range []struct {
		name   string
		result *teetypes.VerificationResult
	}{
		{"launch digest not pinned", unpinned},
		{"launch digest mismatched", mismatched},
		{"registers not verified", unreplayed},
		{"registers mismatched", registersMismatched},
		{"wire claims without match flags", roundTrip(t, claimsOnly)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := (SNPKMR{}).Binding(tc.result); err == nil {
				t.Fatalf("SNPKMR.Binding() = %x, nil, want an error", got)
			}
		})
	}
	if _, err := (SNPKMR{}).Binding(kmrResult(teetypes.PlatformSNP, 0, seed[:])); err != nil {
		t.Fatalf("SNPKMR.Binding(verified) = %v", err)
	}
	// Binding cannot authenticate the flags: a decoded result that claims
	// them binds, as the SNPKMR doc states.
	if _, err := (SNPKMR{}).Binding(roundTrip(t, kmrResult(teetypes.PlatformSNP, 0, seed[:]))); err != nil {
		t.Fatalf("SNPKMR.Binding(decoded with flags) = %v", err)
	}
}

func roundTrip(t *testing.T, r *teetypes.VerificationResult) *teetypes.VerificationResult {
	t.Helper()
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var decoded teetypes.VerificationResult
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatal(err)
	}
	return &decoded
}
