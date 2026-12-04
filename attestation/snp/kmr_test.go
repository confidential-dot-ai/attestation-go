package snp

import (
	"bytes"
	"context"
	"crypto/sha512"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// The kmr fixtures are attestation-rs crates/attestation/test_data/snp/kmr-*,
// byte for byte, and these tests expect the outcomes its
// measurement_registers tests do.
var (
	//go:embed testdata/kmr/kmr-vcek.der
	kmrVCEK []byte // the Genoa chip every kernel fixture ran on, issued 2026-10-19
	//go:embed testdata/kmr/kmr-full-report.bin
	kmrReport []byte // provider kernel (launch digest 5d931eed…) after a full log of 4096 events
	//go:embed testdata/kmr/kmr-full-event-log.bin
	kmrEventLog []byte
	//go:embed testdata/kmr/kmr-full-caller-data.bin
	kmrCallerData []byte
)

// kmrAt is 2026-10-20, inside the fixtures' VCEK validity.
var kmrAt = time.Unix(1_792_454_400, 0)

func kmrEntry(index, fill byte) []byte {
	return append([]byte{index}, bytes.Repeat([]byte{fill}, kmrRegisterSize)...)
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type kmrVector struct {
	callerData [64]byte
	log        []byte
	reportData [64]byte
}

// prefixVector has four events in registers 0, 1, 0 and 15, and a fifth entry
// past the count. The expected values are attestation-rs's, from Python
// hashlib.
func prefixVector(t *testing.T) kmrVector {
	var v kmrVector
	for i := range v.callerData {
		v.callerData[i] = 7
	}
	v.log = bytes.Join([][]byte{kmrEntry(0, 1), kmrEntry(1, 2), kmrEntry(0, 3), kmrEntry(15, 4), kmrEntry(4, 5)}, nil)
	v.reportData = [64]byte(mustHex(t, "0400000000000000000000000000000099bc02ea57ae232704f512bcc942c10c023dd6bc7efedde64bb6fc4f0b8ed443b6e6183e3db85da964f4768e0129b6f1"))
	return v
}

func TestVerifyKMRKnownAnswers(t *testing.T) {
	var caller [64]byte
	for i := range caller {
		caller[i] = byte(i)
	}
	genesis := [64]byte(mustHex(t, "00000000000000000000000000000000d48e8448c5430f57994fb15caa1855aa3fa0f03b6e4c91511aa3f83b363ad4474bb701d740aac53b0cfabba7c2ffa6a7"))
	got, err := verifyKMR(genesis, nil, caller)
	if err != nil || got == nil {
		t.Fatalf("verifyKMR(genesis) = %v, %v, want registers", got, err)
	}
	if got.EventCount != 0 {
		t.Errorf("genesis event count = %d, want 0", got.EventCount)
	}
	for i, r := range got.Registers {
		if !bytes.Equal(r, make([]byte, kmrRegisterSize)) {
			t.Errorf("genesis register %d = %x, want zero", i, r)
		}
	}

	v := prefixVector(t)
	want := make([][]byte, teetypes.MeasurementRegisterCount)
	for i := range want {
		want[i] = make([]byte, kmrRegisterSize)
	}
	want[0] = mustHex(t, "6198ab2caaa45d0bcc5d1f27e7c4a763f5518d272c0d74c2166aec2c5d280418d9d341caf10434d4f87a4921778d2d6a")
	want[1] = mustHex(t, "66f60db53f35b91eb7f71aad347e076712169849778651cebd1b6f3c3b5eb756820617468d20330a8ea9913f60c1cc55")
	want[15] = mustHex(t, "273130d1fd0a53dad497ed8fc5c79d3c9f3c16963ff6cfac62b5890eeea1fc9bef91b9fefb568e5cdf375bcdbdcc817b")
	got, err = verifyKMR(v.reportData, v.log, v.callerData)
	if err != nil || got == nil {
		t.Fatalf("verifyKMR(prefix vector) = %v, %v, want registers", got, err)
	}
	if got.EventCount != 4 {
		t.Errorf("event count = %d, want 4", got.EventCount)
	}
	for i := range want {
		if !bytes.Equal(got.Registers[i], want[i]) {
			t.Errorf("register %d = %x, want %x", i, got.Registers[i], want[i])
		}
	}
}

func TestVerifyKMRRejects(t *testing.T) {
	v := prefixVector(t)
	four := v.log[:4*kmrEntrySize]
	with := func(log []byte, at int, value byte) []byte {
		log = bytes.Clone(log)
		log[at] = value
		return log
	}
	padding := v.reportData
	padding[15] = 1
	otherCaller := v.callerData
	otherCaller[63] ^= 1
	lowerCount := v.reportData
	lowerCount[0] = 3
	otherRegisters, _, err := replayKMR(v.log, 4)
	if err != nil {
		t.Fatal(err)
	}
	otherRegisters[1][0] ^= 1
	overOtherRegisters := kmrReportData(4, otherRegisters, v.callerData)
	reordered := bytes.Join([][]byte{four[2*kmrEntrySize : 3*kmrEntrySize], four[kmrEntrySize : 2*kmrEntrySize], four[:kmrEntrySize], four[3*kmrEntrySize:]}, nil)

	for _, tc := range []struct {
		name string
		log  []byte
	}{
		{"index above 15", with(four, 3*kmrEntrySize, 16)},
		{"index above 15 past the count", with(v.log, 4*kmrEntrySize, 16)},
		{"trailing partial entry", append(bytes.Clone(four), 0)},
	} {
		t.Run("malformed/"+tc.name, func(t *testing.T) {
			if got, err := verifyKMR(v.reportData, tc.log, v.callerData); err == nil {
				t.Errorf("verifyKMR() = %v, nil, want a malformed-log error", got)
			}
		})
	}
	for _, tc := range []struct {
		name       string
		log        []byte
		reportData [64]byte
		callerData [64]byte
	}{
		{"log shorter than the count", four[:3*kmrEntrySize], v.reportData, v.callerData},
		{"nonzero header padding", four, padding, v.callerData},
		{"reordered within a register", reordered, v.reportData, v.callerData},
		{"other caller data", four, v.reportData, otherCaller},
		{"an entry moved to another register", with(four, 0, 2), v.reportData, v.callerData},
		{"a lower event count", four, lowerCount, v.callerData},
		{"a commitment over other registers", four, overOtherRegisters, v.callerData},
	} {
		t.Run("mismatch/"+tc.name, func(t *testing.T) {
			if got, err := verifyKMR(tc.reportData, tc.log, tc.callerData); got != nil || err != nil {
				t.Errorf("verifyKMR() = %v, %v, want nil, nil", got, err)
			}
		})
	}
	if got, err := verifyKMR(v.reportData, v.log, v.callerData); got == nil || err != nil {
		t.Errorf("verifyKMR(unchanged) = %v, %v, want registers", got, err)
	}
}

// rng is a seeded xorshift64* generator, so property cases are reproducible.
type rng uint64

func (r *rng) next() uint64 {
	*r ^= *r >> 12
	*r ^= *r << 25
	*r ^= *r >> 27
	return uint64(*r) * 0x2545_F491_4F6C_DD1D
}

func (r *rng) below(n int) int { return int(r.next() % uint64(n)) }

func (r *rng) fill(b []byte) {
	for i := range b {
		b[i] = byte(r.next())
	}
}

func (r *rng) log(entries int) []byte {
	log := make([]byte, entries*kmrEntrySize)
	for at := 0; at < len(log); at += kmrEntrySize {
		log[at] = byte(r.below(teetypes.MeasurementRegisterCount))
		r.fill(log[at+1 : at+kmrEntrySize])
	}
	return log
}

func (r *rng) flipBit(b []byte) {
	bit := r.below(len(b) * 8)
	b[bit/8] ^= 1 << (bit % 8)
}

func TestVerifyKMRAnyFlipInACommitmentIsRejected(t *testing.T) {
	r := rng(0x5eed_6b6d_7231)
	for c := range 10_000 {
		entries := r.below(41)
		log := r.log(entries)
		eventCount := uint32(r.below(entries + 1))
		var caller [64]byte
		r.fill(caller[:])
		registers, ok, err := replayKMR(log, eventCount)
		if err != nil || !ok {
			t.Fatalf("case %d: replayKMR = %v, %v", c, ok, err)
		}
		reported := kmrReportData(eventCount, registers, caller)
		verified, err := verifyKMR(reported, log, caller)
		if err != nil || verified == nil || verified.EventCount != eventCount {
			t.Fatalf("case %d: verifyKMR(own commitment) = %v, %v", c, verified, err)
		}

		committed := int(eventCount) * kmrEntrySize
		log2, caller2, reported2 := bytes.Clone(log), caller, reported
		pastCount := false
		switch pick := r.below(4); {
		case pick == 0 && committed > 0:
			r.flipBit(log2[:committed])
		case pick == 1:
			r.flipBit(caller2[:])
		case pick == 2 && committed < len(log):
			r.flipBit(log2[committed:])
			pastCount = true
		default:
			r.flipBit(reported2[:])
		}
		got, err := verifyKMR(reported2, log2, caller2)
		if pastCount {
			// An entry past the count is not attested: only a flip that makes
			// it name a register above 15 changes the answer, into an error.
			if err == nil && (got == nil || !equalRegisters(got, verified)) {
				t.Fatalf("case %d: a flip past the count changed the answer", c)
			}
			continue
		}
		if err == nil && got != nil {
			t.Fatalf("case %d: a flipped commitment still verified", c)
		}
	}
}

func equalRegisters(a, b *teetypes.MeasurementRegisters) bool {
	if a.EventCount != b.EventCount || len(a.Registers) != len(b.Registers) {
		return false
	}
	for i := range a.Registers {
		if !bytes.Equal(a.Registers[i], b.Registers[i]) {
			return false
		}
	}
	return true
}

// Arbitrary bytes get an error exactly when the log is malformed, and
// otherwise no registers.
func TestVerifyKMRArbitraryBytesFollowTheErrorContract(t *testing.T) {
	r := rng(0x0dd_b17e5)
	for c := range 10_000 {
		var reported, caller [64]byte
		r.fill(reported[:])
		if r.below(2) == 0 {
			reported[0], reported[1], reported[2], reported[3] = byte(r.below(8)), 0, 0, 0
		}
		log := r.log(r.below(8))
		switch r.below(3) {
		case 0:
			junk := make([]byte, r.below(kmrEntrySize))
			r.fill(junk)
			log = append(log, junk...)
		case 1:
			if len(log) > 0 {
				log[r.below(len(log)/kmrEntrySize)*kmrEntrySize] = byte(r.next())
			}
		}
		malformed := len(log)%kmrEntrySize != 0
		for at := 0; !malformed && at < len(log); at += kmrEntrySize {
			malformed = log[at] > 15
		}
		r.fill(caller[:])
		got, err := verifyKMR(reported, log, caller)
		if (err != nil) != malformed || got != nil {
			t.Fatalf("case %d: verifyKMR() = %v, %v, malformed %v", c, got, err, malformed)
		}
	}
}

// kmrRegistersFromLog replays the whole full-log fixture with SHA-384
// directly rather than through replayKMR.
func kmrRegistersFromLog(t *testing.T) [][]byte {
	t.Helper()
	registers := make([][]byte, teetypes.MeasurementRegisterCount)
	for i := range registers {
		registers[i] = make([]byte, kmrRegisterSize)
	}
	for at := 0; at < len(kmrEventLog); at += kmrEntrySize {
		i := kmrEventLog[at]
		h := sha512.New384()
		h.Write(registers[i])
		h.Write(kmrEventLog[at+1 : at+kmrEntrySize])
		registers[i] = h.Sum(nil)
	}
	return registers
}

func launchDigest(t *testing.T, report []byte) []byte {
	t.Helper()
	p, err := abi.ReportToProto(report)
	if err != nil {
		t.Fatal(err)
	}
	return p.GetMeasurement()
}

func kmrParams(t *testing.T) teetypes.VerifyParams {
	return teetypes.VerifyParams{
		ExpectedReportData:           bytes.Clone(kmrCallerData),
		ExpectedLaunchDigest:         launchDigest(t, kmrReport),
		ExpectedMeasurementRegisters: kmrRegistersFromLog(t),
	}
}

func kmrEvidence(report, log []byte) SnpEvidence {
	return SnpEvidence{
		AttestationReport: base64.StdEncoding.EncodeToString(report),
		CertChain:         &SnpCertChain{Vcek: base64.StdEncoding.EncodeToString(kmrVCEK)},
		EventLog:          base64.StdEncoding.EncodeToString(log),
	}
}

func verifyKMRFixture(report, log []byte, params teetypes.VerifyParams) (*teetypes.VerificationResult, error) {
	return VerifyEvidence(kmrEvidence(report, log), params, Options{Now: kmrAt})
}

func TestVerifyEvidence_KMRReportVerifiesWithItsRegisters(t *testing.T) {
	if len(kmrEventLog) != 4096*kmrEntrySize {
		t.Fatalf("full log is %d bytes, want 4096 entries", len(kmrEventLog))
	}
	res, err := verifyKMRFixture(kmrReport, kmrEventLog, kmrParams(t))
	if err != nil {
		t.Fatalf("VerifyEvidence: %v", err)
	}
	if res.MeasurementRegistersMatch == nil || !*res.MeasurementRegistersMatch || res.ReportDataMatch == nil || !*res.ReportDataMatch {
		t.Errorf("match flags = %v, %v, want true, true", res.MeasurementRegistersMatch, res.ReportDataMatch)
	}
	got, err := res.Claims.MeasurementRegisters()
	if err != nil {
		t.Fatalf("Claims.MeasurementRegisters: %v", err)
	}
	if got.EventCount != 4096 {
		t.Errorf("event count = %d, want 4096", got.EventCount)
	}
	want := kmrRegistersFromLog(t)
	for i := range want {
		if !bytes.Equal(got.Registers[i], want[i]) || bytes.Equal(want[i], make([]byte, kmrRegisterSize)) {
			t.Errorf("register %d = %x, want nonzero %x", i, got.Registers[i], want[i])
		}
	}

	// The claims carry attestation-rs's JSON shape, and read back after a
	// round trip.
	b, err := json.Marshal(res.Claims)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		PlatformData struct {
			MeasurementRegisters struct {
				EventCount uint32   `json:"event_count"`
				Registers  []string `json:"registers"`
			} `json:"measurement_registers"`
		} `json:"platform_data"`
	}
	if err := json.Unmarshal(b, &wire); err != nil {
		t.Fatal(err)
	}
	if m := wire.PlatformData.MeasurementRegisters; m.EventCount != 4096 || len(m.Registers) != 16 || m.Registers[0] != base64.StdEncoding.EncodeToString(want[0]) {
		t.Errorf("claims JSON measurement_registers = %+v", m)
	}
	var back teetypes.Claims
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if again, err := back.MeasurementRegisters(); err != nil || !equalRegisters(&again, &got) {
		t.Errorf("round-tripped MeasurementRegisters() = %v, %v", again, err)
	}
}

func TestVerifyEvidence_KMRRejects(t *testing.T) {
	flipped := func(b []byte, at int) []byte {
		b = bytes.Clone(b)
		b[at] ^= 1
		return b
	}
	otherCaller := kmrParams(t)
	otherCaller.ExpectedReportData[0] ^= 1
	otherValue := kmrParams(t)
	otherValue.ExpectedMeasurementRegisters[15][47] ^= 1
	shorterList := kmrParams(t)
	shorterList.ExpectedMeasurementRegisters = shorterList.ExpectedMeasurementRegisters[:15]
	otherImage := kmrParams(t)
	otherImage.ExpectedLaunchDigest = flipped(otherImage.ExpectedLaunchDigest, 0)

	for _, tc := range []struct {
		name    string
		log     []byte
		params  teetypes.VerifyParams
		wantErr string
	}{
		{"other caller data", kmrEventLog, otherCaller, "does not commit"},
		{"a flipped log entry", flipped(kmrEventLog, 60), kmrParams(t), "does not commit"},
		{"log shorter than the count", kmrEventLog[:4095*kmrEntrySize], kmrParams(t), "does not commit"},
		{"no log", nil, kmrParams(t), "does not commit"},
		{"1 trailing byte", append(bytes.Clone(kmrEventLog), 0), kmrParams(t), "not whole entries"},
		{"48 trailing bytes", append(bytes.Clone(kmrEventLog), make([]byte, 48)...), kmrParams(t), "not whole entries"},
		{"another value", kmrEventLog, otherValue, "register 15 does not match"},
		{"a shorter list", kmrEventLog, shorterList, "register 15 does not match"},
		{"another image", kmrEventLog, otherImage, "policy validation failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := verifyKMRFixture(kmrReport, tc.log, tc.params)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("VerifyEvidence() = %v, %v, want an error containing %q", res, err, tc.wantErr)
			}
		})
	}
}

func TestVerifyEvidence_KMREventLogMustBeStrictBase64(t *testing.T) {
	for _, tc := range []struct{ name, log string }{
		{"not base64", "!!!!"},
		{"nonzero trailing bits", "AB=="},
		{"missing padding", "AA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := kmrEvidence(kmrReport, nil)
			ev.EventLog = tc.log
			res, err := VerifyEvidence(ev, kmrParams(t), Options{Now: kmrAt})
			if err == nil || !strings.Contains(err.Error(), "decoding event_log") {
				t.Fatalf("VerifyEvidence() = %v, %v, want a decoding error", res, err)
			}
		})
	}
}

func TestVerifyEvidence_KMREntryPastTheCountChangesNothing(t *testing.T) {
	longer := append(bytes.Clone(kmrEventLog), kmrEntry(3, 9)...)
	res, err := verifyKMRFixture(kmrReport, longer, kmrParams(t))
	if err != nil {
		t.Fatalf("VerifyEvidence: %v", err)
	}
	if got, err := res.Claims.MeasurementRegisters(); err != nil || got.EventCount != 4096 {
		t.Errorf("MeasurementRegisters() = %v, %v, want 4096 events", got, err)
	}
}

func TestVerifyEvidence_KMREventLogAboveTheFieldLimit(t *testing.T) {
	// Whole zero entries just over the 1 MiB base64 limit: without the limit
	// this decodes to a well-formed log that is only a mismatch.
	log := make([]byte, 147*5350)
	ev := kmrEvidence(kmrReport, log)
	if len(ev.EventLog) <= teetypes.MaxEvidenceFieldSize {
		t.Fatalf("event log is %d base64 bytes, want above the limit", len(ev.EventLog))
	}
	_, err := VerifyEvidence(ev, kmrParams(t), Options{Now: kmrAt})
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("VerifyEvidence() = %v, want a field size error", err)
	}
}

func TestReplayEventLogRejects(t *testing.T) {
	full := kmrEvidence(kmrReport, kmrEventLog)
	with := func(report, log string) SnpEvidence {
		ev := full
		if report != "" {
			ev.AttestationReport = report
		}
		ev.EventLog = log
		return ev
	}
	b64 := base64.StdEncoding.EncodeToString
	shortLog := kmrEventLog[:len(kmrEventLog)-kmrEntrySize]
	badIndex := append(bytes.Clone(kmrEventLog), kmrEntry(16, 1)...)
	for _, tc := range []struct {
		name    string
		ev      SnpEvidence
		wantErr string
	}{
		{"report above the field limit", with(strings.Repeat("A", teetypes.MaxEvidenceFieldSize+4), full.EventLog), `"attestation_report" too large`},
		{"report not base64", with("!!!!", full.EventLog), "decoding attestation_report"},
		{"report too short", with(b64(kmrReport[:100]), full.EventLog), "parsing report"},
		{"log above the field limit", with("", strings.Repeat("A", teetypes.MaxEvidenceFieldSize+4)), `"event_log" too large`},
		{"log not strict base64", with("", "AA"), "decoding event_log"},
		{"log not whole entries", with("", b64(kmrEventLog[:len(kmrEventLog)-1])), "not whole entries"},
		{"log names register 16", with("", b64(badIndex)), "names register 16"},
		{"log shorter than the count", with("", b64(shortLog)), "fewer than the 4096"},
		{"no log", with("", ""), "fewer than the 4096"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ReplayEventLog(tc.ev)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ReplayEventLog() = %v, %v, want an error containing %q", got, err, tc.wantErr)
			}
		})
	}
}

// The registers a log claims are what the verifier accepts as a pin, and an
// entry past the report's count changes nothing.
func TestReplayEventLogClaimsTheCommittedPrefix(t *testing.T) {
	want := kmrRegistersFromLog(t)
	longer := append(bytes.Clone(kmrEventLog), kmrEntry(3, 9)...)
	for _, log := range [][]byte{kmrEventLog, longer} {
		ev := kmrEvidence(kmrReport, log)
		got, err := ReplayEventLog(ev)
		if err != nil {
			t.Fatalf("ReplayEventLog: %v", err)
		}
		if !equalRegisters(got, &teetypes.MeasurementRegisters{EventCount: 4096, Registers: want}) {
			t.Fatalf("ReplayEventLog() = %v, want the 4096-event replay", got)
		}
		params := kmrParams(t)
		params.ExpectedMeasurementRegisters = got.Registers
		if _, err := VerifyEvidence(ev, params, Options{Now: kmrAt}); err != nil {
			t.Fatalf("VerifyEvidence(claimed registers) = %v", err)
		}
	}
}

// failingGetter fails the test if anything is fetched.
type failingGetter struct{ t *testing.T }

func (g failingGetter) Get(url string) ([]byte, error) {
	g.t.Errorf("fetched %s before refusing the params", url)
	return nil, errors.New("no fetch expected")
}

func TestVerifyEvidence_KMRParamsAreCheckedBeforeAnyFetch(t *testing.T) {
	ok := kmrParams(t)
	with := func(change func(*teetypes.VerifyParams)) teetypes.VerifyParams {
		p := kmrParams(t)
		change(&p)
		return p
	}
	if err := checkKMRParams(ok, teetypes.PlatformSNP); err != nil {
		t.Fatalf("checkKMRParams(ok) = %v", err)
	}
	for _, tc := range []struct {
		name string
		p    teetypes.VerifyParams
	}{
		{"debug allowed", with(func(p *teetypes.VerifyParams) { p.AllowDebug = true })},
		{"all zero", with(func(p *teetypes.VerifyParams) { p.ExpectedMeasurementRegisters = [][]byte{} })},
	} {
		if err := checkKMRParams(tc.p, teetypes.PlatformSNP); err != nil {
			t.Errorf("checkKMRParams(%s) = %v, want nil", tc.name, err)
		}
	}

	bare := SnpEvidence{AttestationReport: base64.StdEncoding.EncodeToString(kmrReport)}
	for _, tc := range []struct {
		name     string
		p        teetypes.VerifyParams
		platform teetypes.PlatformType
	}{
		{"63-byte report data", with(func(p *teetypes.VerifyParams) { p.ExpectedReportData = p.ExpectedReportData[:63] }), teetypes.PlatformSNP},
		{"no report data", with(func(p *teetypes.VerifyParams) { p.ExpectedReportData = nil }), teetypes.PlatformSNP},
		{"no launch digest", with(func(p *teetypes.VerifyParams) { p.ExpectedLaunchDigest = nil }), teetypes.PlatformSNP},
		{"17 values", with(func(p *teetypes.VerifyParams) {
			p.ExpectedMeasurementRegisters = append(p.ExpectedMeasurementRegisters, make([]byte, 48))
		}), teetypes.PlatformSNP},
		{"a 47-byte value", with(func(p *teetypes.VerifyParams) { p.ExpectedMeasurementRegisters[3] = make([]byte, 47) }), teetypes.PlatformSNP},
		{"az-snp", ok, teetypes.PlatformAzSNP},
		{"gcp-snp", ok, teetypes.PlatformGcpSNP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkKMRParams(tc.p, tc.platform); err == nil {
				t.Fatal("checkKMRParams() = nil, want an error")
			}
			if tc.platform != teetypes.PlatformSNP {
				_, err := VerifyReport(kmrReport, kmrVCEK, tc.p, tc.platform, MinReportVersionAzure, Options{Now: kmrAt})
				if err == nil || !strings.Contains(err.Error(), "bare-metal") {
					t.Fatalf("VerifyReport(%s) = %v, want a bare-metal-only error", tc.platform, err)
				}
				return
			}
			_, err := VerifyEvidenceContext(context.Background(), bare, tc.p, Options{Getter: failingGetter{t}, Now: kmrAt})
			if err == nil || !strings.Contains(err.Error(), "measurement register") {
				t.Fatalf("VerifyEvidenceContext() = %v, want a params error", err)
			}
		})
	}
}

// An image without the provider passes the caller's bytes through as
// REPORT_DATA and carries no event log, so it fails even on those bytes.
func TestVerifyEvidence_KMRWithoutAnEventLogFailsOnTheCallersBytes(t *testing.T) {
	report, vcek := genoaFixture(t)
	p, err := abi.ReportToProto(report)
	if err != nil {
		t.Fatal(err)
	}
	ev := SnpEvidence{
		AttestationReport: base64.StdEncoding.EncodeToString(report),
		CertChain:         &SnpCertChain{Vcek: base64.StdEncoding.EncodeToString(vcek)},
	}
	plain := teetypes.VerifyParams{ExpectedReportData: p.GetReportData(), ExpectedLaunchDigest: p.GetMeasurement()}
	if _, err := VerifyEvidence(ev, plain, Options{}); err != nil {
		t.Fatalf("VerifyEvidence(plain) = %v", err)
	}
	plain.ExpectedMeasurementRegisters = [][]byte{}
	if res, err := VerifyEvidence(ev, plain, Options{}); err == nil || !strings.Contains(err.Error(), "does not commit") {
		t.Fatalf("VerifyEvidence(measurement registers) = %v, %v, want a commitment error", res, err)
	}
}

// SNP_GET_REPORT with req.vmpl = 1 from a provider kernel (launch digest
// d6c2c431…), committing to the first 6 entries of its log; 2026-10-20. Only
// the VMPL fails it.
func TestVerifyEvidence_KMRReportAboveVMPL0Fails(t *testing.T) {
	report := readKMR(t, "kmr-vmpl/vmpl1.report.bin")
	log := readKMR(t, "kmr-vmpl/event-log.bin")
	caller := readKMR(t, "kmr-vmpl/caller-data.bin")
	p, err := abi.ReportToProto(report)
	if err != nil {
		t.Fatal(err)
	}
	if p.GetVmpl() != 1 {
		t.Fatalf("fixture VMPL = %d, want 1", p.GetVmpl())
	}
	committed, err := verifyKMR([64]byte(p.GetReportData()), log, [64]byte(caller))
	if err != nil || committed == nil || committed.EventCount != 6 {
		t.Fatalf("verifyKMR(vmpl1 report) = %v, %v, want a 6-event commitment", committed, err)
	}
	params := teetypes.VerifyParams{
		ExpectedReportData:           caller,
		ExpectedLaunchDigest:         p.GetMeasurement(),
		ExpectedMeasurementRegisters: committed.Registers,
	}
	if _, err := verifyKMRFixture(report, log, params); err == nil || !strings.Contains(strings.ToLower(err.Error()), "vmpl") {
		t.Fatalf("VerifyEvidence(vmpl1) = %v, want a VMPL error", err)
	}
}

// Guest root on an image without the provider (launch digest d294414b…, same
// chip and TCB, 2026-10-20) asked for a report whose user data is an H || C
// computed off-guest over a forged log. Only the launch digest pin tells it
// apart.
func TestVerifyEvidence_KMRForgedCommitmentPassesOnlyWhereItsImageIsPinned(t *testing.T) {
	report := readKMR(t, "kmr-forge/report.bin")
	log := readKMR(t, "kmr-forge/event-log.bin")
	caller := readKMR(t, "kmr-forge/caller-data.bin")
	forged := [][]byte{
		make([]byte, 48),
		mustHex(t, "faef475db093da0bf48d02e58db273cf2efd9cc33fea6f75c86b094c9f2352b73c7021e4629e7f784f97893febebfc0d"),
		make([]byte, 48),
		make([]byte, 48),
		mustHex(t, "9447d432169ab5914449fe9c0cc297b1ed8fca7b9a934151a81d174ab72df392fdd6e0305ff7c1587254f511381d9efa"),
	}
	params := func(launch []byte) teetypes.VerifyParams {
		return teetypes.VerifyParams{ExpectedReportData: caller, ExpectedLaunchDigest: launch, ExpectedMeasurementRegisters: forged}
	}

	if _, err := verifyKMRFixture(report, log, params(launchDigest(t, kmrReport))); err == nil {
		t.Fatal("a forged commitment verified against the provider image")
	}
	res, err := verifyKMRFixture(report, log, params(launchDigest(t, report)))
	if err != nil {
		t.Fatalf("VerifyEvidence(forging image pinned) = %v", err)
	}
	got, err := res.Claims.MeasurementRegisters()
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range forged {
		if !bytes.Equal(got.Registers[i], want) {
			t.Errorf("register %d = %x, want the forged %x", i, got.Registers[i], want)
		}
	}
}

func readKMR(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "kmr", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Verifiers that predate event_log refuse unknown fields, so evidence from a
// kernel without the provider must not name it.
func TestSnpEvidence_EventLogIsOmittedWhenEmpty(t *testing.T) {
	plain := SnpEvidence{AttestationReport: "AA=="}
	b, err := json.Marshal(plain)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "event_log") {
		t.Errorf("evidence without a log = %s, want no event_log", b)
	}
	plain.EventLog = base64.StdEncoding.EncodeToString(kmrEntry(0, 1))
	if b, _ = json.Marshal(plain); !strings.Contains(string(b), `"event_log"`) {
		t.Errorf("evidence with a log = %s, want event_log", b)
	}
}

func TestAttachEventLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "event_log")

	var ev SnpEvidence
	if err := AttachEventLog(&ev, path); err != nil || ev.EventLog != "" {
		t.Fatalf("AttachEventLog(missing) = %v, log %q, want nil and no log", err, ev.EventLog)
	}
	if err := os.WriteFile(path, kmrEntry(2, 3), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AttachEventLog(&ev, path); err != nil || ev.EventLog != base64.StdEncoding.EncodeToString(kmrEntry(2, 3)) {
		t.Fatalf("AttachEventLog(present) = %v, log %q", err, ev.EventLog)
	}

	for _, tc := range []struct {
		name string
		path string
		size int
	}{
		{"unreadable path", filepath.Join(path, "child"), 0},
		{"a log above the field limit", filepath.Join(dir, "big"), maxEventLogSize + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.size > 0 {
				if err := os.WriteFile(tc.path, make([]byte, tc.size), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var ev SnpEvidence
			if err := AttachEventLog(&ev, tc.path); err == nil || ev.EventLog != "" {
				t.Fatalf("AttachEventLog() = %v, log of %d chars, want an error and no log", err, len(ev.EventLog))
			}
		})
	}
	// The largest log attached is one a verifier accepts.
	if got := base64.StdEncoding.EncodedLen(maxEventLogSize); got > teetypes.MaxEvidenceFieldSize {
		t.Errorf("a %d-byte log encodes to %d chars, above the field limit", maxEventLogSize, got)
	}
}
