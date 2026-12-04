package teetypes

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func tdxClaims() Claims {
	return Claims{
		PlatformData: map[string]any{
			"rtmr_0":               strings.Repeat("aa", 48),
			"rtmr_1":               strings.Repeat("bb", 48),
			"rtmr_2":               strings.Repeat("cc", 48),
			"rtmr_3":               strings.Repeat("dd", 48),
			"td_attributes_parsed": map[string]any{"debug": true},
		},
	}
}

func snpClaims() Claims {
	return Claims{
		PlatformData: map[string]any{
			"policy":        map[string]any{"debug_allowed": false},
			"platform_info": map[string]any{"smt_enabled": true},
		},
	}
}

// jsonRoundTrip re-encodes claims the way a caller receiving a serialized
// VerificationResult sees them, so the accessors must work on both shapes.
func jsonRoundTrip(t *testing.T, c Claims) Claims {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var out Claims
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestClaimsRTMR(t *testing.T) {
	for name, claims := range map[string]Claims{"in-process": tdxClaims(), "json round-trip": jsonRoundTrip(t, tdxClaims())} {
		t.Run(name, func(t *testing.T) {
			got, err := claims.RTMR(2)
			if err != nil {
				t.Fatalf("RTMR(2): %v", err)
			}
			if want := bytes.Repeat([]byte{0xcc}, 48); !bytes.Equal(got, want) {
				t.Fatalf("RTMR(2) = %x, want %x", got, want)
			}
		})
	}

	t.Run("SNP claims fail closed", func(t *testing.T) {
		if _, err := snpClaims().RTMR(0); err == nil || !strings.Contains(err.Error(), "no rtmr_0") {
			t.Fatalf("RTMR(0) on SNP claims = %v, want a no-claim error", err)
		}
	})

	for name, claims := range map[string]Claims{
		"index out of range": tdxClaims(),
		"not hex":            {PlatformData: map[string]any{"rtmr_1": "zz"}},
		"wrong length":       {PlatformData: map[string]any{"rtmr_1": "aabb"}},
		"wrong type":         {PlatformData: map[string]any{"rtmr_1": 7}},
	} {
		t.Run(name, func(t *testing.T) {
			idx := 1
			if name == "index out of range" {
				idx = 4
			}
			if _, err := claims.RTMR(idx); err == nil {
				t.Fatalf("RTMR(%d) accepted %s", idx, name)
			}
		})
	}
}

func TestClaimsDebugEnabled(t *testing.T) {
	tests := []struct {
		name   string
		claims Claims
		want   bool
	}{
		{"SNP policy bit", snpClaims(), false},
		{"TDX attribute bit", tdxClaims(), true},
		{"SNP after JSON round-trip", jsonRoundTrip(t, snpClaims()), false},
		{"TDX after JSON round-trip", jsonRoundTrip(t, tdxClaims()), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.claims.DebugEnabled()
			if err != nil || got != tc.want {
				t.Fatalf("DebugEnabled() = %v, %v, want %v, nil", got, err, tc.want)
			}
		})
	}

	t.Run("no flag fails closed", func(t *testing.T) {
		if _, err := (Claims{}).DebugEnabled(); err == nil {
			t.Fatal("DebugEnabled() on empty claims accepted, want error")
		}
	})
}

func TestClaimsSMTEnabled(t *testing.T) {
	got, err := snpClaims().SMTEnabled()
	if err != nil || !got {
		t.Fatalf("SMTEnabled() = %v, %v, want true, nil", got, err)
	}
	if _, err := tdxClaims().SMTEnabled(); err == nil {
		t.Fatal("SMTEnabled() on TDX claims accepted, want error")
	}
}

func TestClaimsMeasurementRegisters(t *testing.T) {
	registers := make([][]byte, MeasurementRegisterCount)
	for i := range registers {
		registers[i] = bytes.Repeat([]byte{byte(i)}, 48)
	}
	native := MeasurementRegisters{EventCount: 3, Registers: registers}
	wire, err := json.Marshal(native)
	if err != nil {
		t.Fatal(err)
	}
	var tree any
	if err := json.Unmarshal(wire, &tree); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		value any
	}{
		{"recorded by a verifier", native},
		{"read off the wire", tree},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Claims{PlatformData: map[string]any{"measurement_registers": tc.value}}
			got, err := c.MeasurementRegisters()
			if err != nil {
				t.Fatalf("MeasurementRegisters() = _, %v", err)
			}
			if got.EventCount != 3 || !bytes.Equal(got.Registers[15], registers[15]) {
				t.Errorf("MeasurementRegisters() = %+v, want %+v", got, native)
			}
		})
	}

	withRegisters := func(registers [][]byte) MeasurementRegisters {
		return MeasurementRegisters{EventCount: 1, Registers: registers}
	}
	short := bytes.Clone(registers[3])[:47]
	for _, tc := range []struct {
		name  string
		data  map[string]any
		wantE string
	}{
		{"absent", map[string]any{}, "no measurement_registers"},
		{"null", map[string]any{"measurement_registers": nil}, "no measurement_registers"},
		{"15 registers", map[string]any{"measurement_registers": withRegisters(registers[:15])}, "holds 15"},
		{"a 47-byte register", map[string]any{"measurement_registers": withRegisters(append(append([][]byte{}, registers[:3]...), append([][]byte{short}, registers[4:]...)...))}, "register 3 is 47 bytes"},
		{"an unknown field", map[string]any{"measurement_registers": map[string]any{"event_count": 1, "registers": []string{}, "extra": true}}, "unknown field"},
		{"not an object", map[string]any{"measurement_registers": "ab"}, "measurement_registers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Claims{PlatformData: tc.data}.MeasurementRegisters()
			if err == nil || !strings.Contains(err.Error(), tc.wantE) {
				t.Errorf("MeasurementRegisters() = %+v, %v, want an error containing %q", got, err, tc.wantE)
			}
		})
	}
}

func TestVerifyParamsCheckMeasurementRegisters(t *testing.T) {
	pinned := VerifyParams{ExpectedMeasurementRegisters: [][]byte{}}
	for _, tc := range []struct {
		name     string
		params   VerifyParams
		platform PlatformType
		wantErr  bool
	}{
		{"unpinned on tdx", VerifyParams{}, PlatformTDX, false},
		{"pinned on snp", pinned, PlatformSNP, false},
		{"pinned on a spelling of snp", pinned, " SNP ", false},
		{"pinned on gcp-snp", pinned, PlatformGcpSNP, true},
		{"pinned on az-snp", pinned, PlatformAzSNP, true},
		{"pinned on tdx", pinned, PlatformTDX, true},
		{"pinned on an unknown tag", pinned, "nonsense", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.params.CheckMeasurementRegisters(tc.platform); (err != nil) != tc.wantErr {
				t.Errorf("CheckMeasurementRegisters(%q) = %v, wantErr %v", tc.platform, err, tc.wantErr)
			}
		})
	}
}
