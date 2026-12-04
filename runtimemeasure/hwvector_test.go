package runtimemeasure

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/tdx"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/attestation/teeverify"
)

// hwVector is testdata/tdx-rtmr3-hw: a TDX guest that seeded RTMR[3] from
// anchor.pem, measured digests.txt through a Journal, quoted, then measured
// once more, so journal.txt runs one entry ahead of the quote. The same files
// are attestation-rs crates/attestation/test_data/tdx-rtmr3-hw.
const hwVector = "testdata/tdx-rtmr3-hw"

type hwManifest struct {
	CapturedUTC     time.Time `json:"captured_utc"`
	ExpectedRTMR3   string    `json:"expected_rtmr3_hex"`
	SeedHex         string    `json:"seed_hex"`
	AnchorSHA384    string    `json:"anchor_sha384_hex"`
	RTMR3AfterQuote string    `json:"rtmr3_after_quote_hex"`
	ExpectedPrefix  int       `json:"expected_match_binding_prefix"`
	TCBStatus       string    `json:"tcb_status"`
	Files           []struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
}

func readHW(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(hwVector, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// recordedPCS serves the Intel PCS responses recorded at capture time and
// refuses anything else, so the test never reaches the network.
type recordedPCS map[string]struct {
	Header map[string][]string `json:"header"`
	Body   []byte              `json:"body"`
}

func (r recordedPCS) Get(url string) (map[string][]string, []byte, error) {
	resp, ok := r[url]
	if !ok {
		return nil, nil, fmt.Errorf("%s was not recorded", url)
	}
	return resp.Header, resp.Body, nil
}

// verifyHWVector verifies the captured quote with its recorded collateral at
// the capture time.
func verifyHWVector(t *testing.T) (*teetypes.VerificationResult, hwManifest) {
	t.Helper()
	var m hwManifest
	if err := json.Unmarshal(readHW(t, "manifest.json"), &m); err != nil {
		t.Fatal(err)
	}
	if m.CapturedUTC.IsZero() || len(m.Files) == 0 {
		t.Fatal("manifest names no capture time or files")
	}
	for _, f := range m.Files {
		if sum := sha256.Sum256(readHW(t, f.Path)); hex.EncodeToString(sum[:]) != f.SHA256 {
			t.Fatalf("%s does not match its manifest digest", f.Path)
		}
	}
	var pcs recordedPCS
	if err := json.Unmarshal(readHW(t, "collateral/go-pcs.json"), &pcs); err != nil {
		t.Fatal(err)
	}
	opts := teeverify.Options{TDX: tdx.Options{
		CheckRevocations:    true,
		GetCollateral:       true,
		Getter:              pcs,
		Now:                 m.CapturedUTC,
		AcceptedTCBStatuses: []teetypes.TdxTcbStatus{teetypes.TdxUpToDate},
	}}
	res, err := teeverify.VerifyWithOptions(readHW(t, "evidence.json"), teetypes.VerifyParams{ExpectedReportData: readHW(t, "nonce.bin")}, opts)
	if err != nil {
		t.Fatalf("verify the captured quote at %s: %v", m.CapturedUTC, err)
	}
	if res.TCBStatus == nil || string(res.TCBStatus.TCBStatus) != m.TCBStatus {
		t.Fatalf("TCB status = %+v, want %s", res.TCBStatus, m.TCBStatus)
	}
	// The CCEL replays RTMR[0-2]; RTMR[3] holds runtime extends it never logs.
	if res.EventlogVerified == nil || !*res.EventlogVerified || res.RTMR3ReplayMatch == nil || *res.RTMR3ReplayMatch {
		t.Fatalf("CCEL replay = %v, RTMR[3] replay match %v, want true, false", res.EventlogVerified, res.RTMR3ReplayMatch)
	}
	return res, m
}

func lines(b []byte) []string {
	return strings.Fields(string(b))
}

func TestTDXHardwareVector(t *testing.T) {
	res, m := verifyHWVector(t)
	anchor := readHW(t, "anchor.pem")
	digests := lines(readHW(t, "digests.txt"))
	journal, err := ReadJournal(filepath.Join(hwVector, "journal.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(digests) != 4 || len(journal) != 5 || !slices.Equal(journal[:4], digests) {
		t.Fatalf("vector holds %d digests and a %d-entry journal, want 4 and 5 sharing a prefix", len(digests), len(journal))
	}

	rtmr3, err := res.Claims.RTMR(3)
	if err != nil {
		t.Fatal(err)
	}
	anchorDigest := sha512.Sum384(anchor)
	seed := Seed(anchor)
	quoted := FromDigestsSeeded(seed, digests)
	after := FromDigestsSeeded(seed, journal)
	for _, tc := range []struct {
		name string
		got  []byte
		want string
	}{
		{"quoted RTMR[3]", rtmr3, m.ExpectedRTMR3},
		{"FromDigestsSeeded(Seed(anchor), digests)", quoted[:], m.ExpectedRTMR3},
		{"Seed(anchor)", seed[:], m.SeedHex},
		{"SHA384(anchor)", anchorDigest[:], m.AnchorSHA384},
		{"the register after the journal", after[:], m.RTMR3AfterQuote},
	} {
		if hex.EncodeToString(tc.got) != tc.want {
			t.Errorf("%s = %x, want %s", tc.name, tc.got, tc.want)
		}
	}

	if err := VerifyBinding(res, anchor, digests); err != nil {
		t.Errorf("VerifyBinding(anchor, 4 digests) = %v", err)
	}
	if k, err := MatchBindingPrefix(res, anchor, journal); err != nil || k != m.ExpectedPrefix {
		t.Errorf("MatchBindingPrefix(journal) = %d, %v, want %d", k, err, m.ExpectedPrefix)
	}
	for _, tc := range []struct {
		name    string
		anchor  []byte
		digests []string
	}{
		{"the journal running ahead", anchor, journal},
		{"no digests", anchor, nil},
		{"the last digest missing", anchor, digests[:3]},
		{"another anchor", []byte("wrong anchor"), digests},
		{"the anchor without its newline", bytes.TrimSuffix(anchor, []byte("\n")), digests},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyBinding(res, tc.anchor, tc.digests); err == nil {
				t.Fatal("VerifyBinding() = nil, want a mismatch")
			}
		})
	}
	if k, err := MatchBindingPrefix(res, []byte("wrong anchor"), journal); err == nil {
		t.Errorf("MatchBindingPrefix(wrong anchor) = %d, nil, want an error", k)
	}
}
