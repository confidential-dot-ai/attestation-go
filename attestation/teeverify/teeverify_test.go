package teeverify

import (
	"context"
	"crypto/sha512"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	test "github.com/google/go-sev-guest/testing"
	"github.com/google/go-sev-guest/verify/trust"

	"github.com/confidential-dot-ai/attestation-go/attestation/azsnp"
	"github.com/confidential-dot-ai/attestation-go/attestation/aztdx"
	"github.com/confidential-dot-ai/attestation-go/attestation/snp"
	"github.com/confidential-dot-ai/attestation-go/attestation/tdx"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// Real envelope fixtures embedded so the dispatcher test is self-contained (no
// fragile cross-package paths).
var (
	//go:embed testdata/az-snp.json
	azSnpEnvelope []byte
	//go:embed testdata/az-tdx.json
	azTdxEnvelope []byte
	//go:embed testdata/tdx-quote.dat
	tdxQuote []byte
	//go:embed testdata/snp-genoa.json
	snpEnvelope []byte
)

// TestVerify_Dispatch drives the unified entry point across platforms, confirming
// auto-detection routes to the right verifier and tags the result platform.
func TestVerify_Dispatch(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
		want teetypes.PlatformType
	}{
		{"az-snp", azSnpEnvelope, teetypes.PlatformAzSNP},
		{"az-tdx", azTdxEnvelope, teetypes.PlatformAzTDX},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Verify(tc.raw, teetypes.VerifyParams{})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if res.Platform != tc.want {
				t.Fatalf("platform = %s, want %s", res.Platform, tc.want)
			}
			if res.Claims.LaunchDigest == "" {
				t.Fatal("expected a launch digest")
			}
		})
	}
}

// TestVerify_TDXEnvelope dispatches a bare-metal TDX envelope (synthesized from a
// real DCAP quote) and a gcp-tdx re-tag of the same evidence.
func TestVerify_TDXEnvelope(t *testing.T) {
	mkEnvelope := func(platform teetypes.PlatformType) []byte {
		inner, _ := json.Marshal(map[string]string{"quote": base64.StdEncoding.EncodeToString(tdxQuote)})
		env, _ := json.Marshal(teetypes.AttestationEvidence{Platform: platform, Evidence: inner})
		return env
	}

	res, err := Verify(mkEnvelope(teetypes.PlatformTDX), teetypes.VerifyParams{AllowDebug: true})
	if err != nil {
		t.Fatalf("tdx Verify: %v", err)
	}
	if res.Platform != teetypes.PlatformTDX || res.Claims.TCB.Type != "Tdx" {
		t.Fatalf("unexpected tdx result: %+v", res)
	}

	gcp, err := Verify(mkEnvelope(teetypes.PlatformGcpTDX), teetypes.VerifyParams{AllowDebug: true})
	if err != nil {
		t.Fatalf("gcp-tdx Verify: %v", err)
	}
	if gcp.Platform != teetypes.PlatformGcpTDX {
		t.Fatalf("platform = %s, want gcp-tdx", gcp.Platform)
	}
}

func TestVerify_UnsupportedPlatform(t *testing.T) {
	if _, err := Verify([]byte(`{"platform":"dstack","evidence":{}}`), teetypes.VerifyParams{}); err == nil {
		t.Fatal("unsupported platform should error")
	}
	if _, err := Verify([]byte(`{"platform":"snp"`), teetypes.VerifyParams{}); err == nil {
		t.Fatal("malformed JSON should error")
	}
	big := make([]byte, MaxEvidenceSize+1)
	if _, err := Verify(big, teetypes.VerifyParams{}); err == nil {
		t.Fatal("oversized evidence should error")
	}
}

// TestDispatchMatchesFamily keeps the dispatcher and teetypes.Family in
// lockstep. Downstream consumers gate hardware-specific policy (TDX RTMR pins,
// SNP TCB floors) on Family, so a tag this package routes but Family calls
// FamilyUnknown would be verified with that policy silently dropped — and a tag
// Family claims but this package rejects would let a policy report itself as
// enforceable against evidence no verifier accepts.
func TestDispatchMatchesFamily(t *testing.T) {
	for _, p := range []teetypes.PlatformType{
		teetypes.PlatformSNP, teetypes.PlatformTDX,
		teetypes.PlatformAzSNP, teetypes.PlatformAzTDX,
		teetypes.PlatformGcpSNP, teetypes.PlatformGcpTDX,
		teetypes.PlatformDstack,
		" AZ-TDX ", "nitro", "",
	} {
		env, err := json.Marshal(teetypes.AttestationEvidence{Platform: p, Evidence: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatalf("marshal envelope for %q: %v", p, err)
		}
		// Empty inner evidence never verifies; what matters is whether the
		// dispatcher recognized the tag at all, which precedes any parsing.
		_, err = Verify(env, teetypes.VerifyParams{})
		if err == nil {
			t.Fatalf("platform %q: empty evidence unexpectedly verified", p)
		}
		routed := !strings.Contains(err.Error(), "unsupported platform")
		if want := p.Family() != teetypes.FamilyUnknown; routed != want {
			t.Errorf("platform %q: dispatcher routed = %v, Family()=%q implies %v (err: %v)",
				p, routed, p.Family(), want, err)
		}
	}
}

// TestVerifyWithOptionsContext_SNPKDSFallback drives the dispatcher's snp arm
// with the VCEK stripped from the envelope — the shape a bare ARmTLS serving
// cert produces. The dispatcher must refuse it offline and accept it once a
// Getter can supply the VCEK, so callers stop reaching past this package to
// snp.VerifyReportContext for that one case.
func TestVerifyWithOptionsContext_SNPKDSFallback(t *testing.T) {
	report, vcek := snpGenoaFixture(t)
	inner, err := json.Marshal(snp.SnpEvidence{AttestationReport: base64.StdEncoding.EncodeToString(report)})
	if err != nil {
		t.Fatal(err)
	}

	for _, platform := range []teetypes.PlatformType{teetypes.PlatformSNP, teetypes.PlatformGcpSNP} {
		t.Run(string(platform), func(t *testing.T) {
			env, err := json.Marshal(teetypes.AttestationEvidence{Platform: platform, Evidence: inner})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(env, teetypes.VerifyParams{}); err == nil {
				t.Fatal("a VCEK-less envelope must not verify offline")
			}

			rp, err := abi.ReportToProto(report)
			if err != nil {
				t.Fatal(err)
			}
			url := kds.VCEKCertURL("Genoa", rp.GetChipId(), kds.DecomposeTCBVersionV0(rp.GetReportedTcb()))
			opts := Options{SNP: snp.Options{Getter: test.SimpleGetter(map[string][]byte{url: vcek})}}

			res, err := VerifyWithOptionsContext(context.Background(), env, teetypes.VerifyParams{}, opts)
			if err != nil {
				t.Fatalf("VerifyWithOptionsContext with a KDS getter: %v", err)
			}
			if res.Platform != platform || !res.SignatureValid {
				t.Fatalf("unexpected result: %+v", res)
			}
		})
	}
}

// TestVerifyWithOptionsContext_CancelledContextBoundsTheFetch: the ctx must
// reach the KDS fetch, or a caller's deadline buys nothing.
func TestVerifyWithOptionsContext_CancelledContextBoundsTheFetch(t *testing.T) {
	report, _ := snpGenoaFixture(t)
	inner, _ := json.Marshal(snp.SnpEvidence{AttestationReport: base64.StdEncoding.EncodeToString(report)})
	env, _ := json.Marshal(teetypes.AttestationEvidence{Platform: teetypes.PlatformSNP, Evidence: inner})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	opts := Options{SNP: snp.Options{Getter: &trust.RetryHTTPSGetter{
		MaxRetryDelay: time.Minute,
		Getter:        test.SimpleGetter(nil),
	}}}
	start := time.Now()
	_, err := VerifyWithOptionsContext(ctx, env, teetypes.VerifyParams{}, opts)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("cancelled ctx took %v, want prompt return", elapsed)
	}
	if !errors.Is(err, snp.ErrCollateralUnavailable) {
		t.Fatalf("err = %v, want ErrCollateralUnavailable", err)
	}
}

// snpGenoaFixture returns the raw report and paired VCEK from the bare-metal
// SNP envelope fixture.
func snpGenoaFixture(t *testing.T) (report, vcek []byte) {
	t.Helper()
	var env struct {
		Evidence json.RawMessage `json:"evidence"`
	}
	if err := json.Unmarshal(snpEnvelope, &env); err != nil {
		t.Fatal(err)
	}
	var ev snp.SnpEvidence
	if err := json.Unmarshal(env.Evidence, &ev); err != nil {
		t.Fatal(err)
	}
	report, err := base64.StdEncoding.DecodeString(ev.AttestationReport)
	if err != nil {
		t.Fatal(err)
	}
	if vcek, err = base64.StdEncoding.DecodeString(ev.CertChain.Vcek); err != nil {
		t.Fatal(err)
	}
	return report, vcek
}

// A bare-metal envelope in the JSON attestation-rs reads and writes verifies
// in measurement register mode; the cloud tags refuse the mode.
func TestVerifyWithOptions_MeasurementRegisters(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "snp", "testdata", "kmr", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	report, log := read("kmr-full-report.bin"), read("kmr-full-event-log.bin")
	inner := fmt.Sprintf(`{"attestation_report":%q,"cert_chain":{"vcek":%q},"event_log":%q}`,
		base64.StdEncoding.EncodeToString(report),
		base64.StdEncoding.EncodeToString(read("kmr-vcek.der")),
		base64.StdEncoding.EncodeToString(log))
	rp, err := abi.ReportToProto(report)
	if err != nil {
		t.Fatal(err)
	}
	registers := make([][]byte, teetypes.MeasurementRegisterCount)
	for i := range registers {
		registers[i] = make([]byte, sha512.Size384)
	}
	for at := 0; at < len(log); at += 49 {
		h := sha512.New384()
		h.Write(registers[log[at]])
		h.Write(log[at+1 : at+49])
		registers[log[at]] = h.Sum(nil)
	}
	params := teetypes.VerifyParams{
		ExpectedReportData:           read("kmr-full-caller-data.bin"),
		ExpectedLaunchDigest:         rp.GetMeasurement(),
		ExpectedMeasurementRegisters: registers,
	}
	opts := Options{SNP: snp.Options{Now: time.Unix(1_792_454_400, 0)}}

	env := []byte(`{"platform":"snp","evidence":` + inner + `}`)
	res, err := VerifyWithOptions(env, params, opts)
	if err != nil {
		t.Fatalf("VerifyWithOptions(snp) = %v", err)
	}
	if got, err := res.Claims.MeasurementRegisters(); err != nil || got.EventCount != 4096 {
		t.Fatalf("MeasurementRegisters() = %v, %v, want 4096 events", got, err)
	}
	// Outside the mode, REPORT_DATA is the commitment, not the caller's bytes.
	plain := teetypes.VerifyParams{ExpectedReportData: params.ExpectedReportData, ExpectedLaunchDigest: params.ExpectedLaunchDigest}
	if _, err := VerifyWithOptions(env, plain, opts); err == nil {
		t.Fatal("the caller's bytes matched REPORT_DATA outside measurement register mode")
	}

	for _, tc := range []struct {
		name string
		env  []byte
	}{
		{"gcp-snp", []byte(`{"platform":"gcp-snp","evidence":` + inner + `}`)},
		{"az-snp", azSnpEnvelope},
		{"az-tdx", azTdxEnvelope},
		{"tdx", []byte(`{"platform":"tdx","evidence":{"quote":""}}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := VerifyWithOptions(tc.env, params, opts); err == nil || !strings.Contains(err.Error(), "bare-metal") {
				t.Fatalf("VerifyWithOptions(%s) = %v, want a bare-metal-only refusal", tc.name, err)
			}
		})
	}

	// The per-platform entry points are exported, so each refuses on its own.
	for name, verify := range map[string]func() error{
		"azsnp": func() error { _, err := azsnp.VerifyEvidence(nil, params, snp.Options{}); return err },
		"aztdx": func() error { _, err := aztdx.VerifyEvidence(nil, params, tdx.Options{}); return err },
		"tdx":   func() error { _, err := tdx.VerifyEvidence(tdx.TdxEvidence{}, params, tdx.Options{}); return err },
		"tdx quote tagged snp": func() error {
			_, err := tdx.VerifyQuoteBytes(tdxQuote, params, teetypes.PlatformSNP, tdx.Options{})
			return err
		},
	} {
		if err := verify(); err == nil || !strings.Contains(err.Error(), "bare-metal") {
			t.Errorf("%s.VerifyEvidence() = %v, want a bare-metal-only refusal", name, err)
		}
	}
}

// TestVerify_PCRPinsNeedVTPMQuote refuses a PCR pin on a platform whose
// evidence carries no vTPM quote: the check cannot run, so it must not pass.
func TestVerify_PCRPinsNeedVTPMQuote(t *testing.T) {
	pins := map[int][]byte{4: make([]byte, 32)}
	inner, _ := json.Marshal(map[string]string{"quote": base64.StdEncoding.EncodeToString(tdxQuote)})
	for _, platform := range []teetypes.PlatformType{
		teetypes.PlatformSNP, teetypes.PlatformGcpSNP, teetypes.PlatformTDX, teetypes.PlatformGcpTDX, "TDX",
	} {
		env, _ := json.Marshal(teetypes.AttestationEvidence{Platform: platform, Evidence: inner})
		if _, err := Verify(env, teetypes.VerifyParams{AllowDebug: true, ExpectedPCRs: pins}); err == nil || !strings.Contains(err.Error(), "PCR pin") {
			t.Errorf("Verify(%q with PCR pins) = %v, want PCR pin refusal", platform, err)
		}
	}

	var az struct {
		Evidence struct {
			TPMQuote struct {
				PCRs []string `json:"pcrs"`
			} `json:"tpm_quote"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(azTdxEnvelope, &az); err != nil {
		t.Fatal(err)
	}
	pcr4, err := hex.DecodeString(az.Evidence.TPMQuote.PCRs[4])
	if err != nil {
		t.Fatal(err)
	}
	res, err := Verify(azTdxEnvelope, teetypes.VerifyParams{ExpectedPCRs: map[int][]byte{4: pcr4}})
	if err != nil || res.PCRsMatch == nil || !*res.PCRsMatch {
		t.Fatalf("Verify(az-tdx, own PCR[4]) = %v, %v, want PCRsMatch true", res, err)
	}
}
