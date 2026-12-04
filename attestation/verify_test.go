package attestation_test

import (
	"bytes"
	"encoding/base64"
	"os"
	"strings"
	"testing"

	pb "github.com/google/go-tpm-tools/proto/attest"
	tpmpb "github.com/google/go-tpm-tools/proto/tpm"
	"google.golang.org/protobuf/proto"

	"github.com/confidential-dot-ai/attestation-go/attestation"
)

var gceNonce = []byte("fixed-deterministic-nonce-for-server")

func gceFixture(t *testing.T) *pb.Attestation {
	t.Helper()
	enc, err := os.ReadFile("testdata/attestation.txt")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(string(enc))
	if err != nil {
		t.Fatal(err)
	}
	var a pb.Attestation
	if err := proto.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	return &a
}

func sha256Quote(t *testing.T, a *pb.Attestation) *tpmpb.Quote {
	t.Helper()
	for _, q := range a.GetQuotes() {
		if q.GetPcrs().GetHash() == tpmpb.HashAlgo_SHA256 {
			return q
		}
	}
	t.Fatal("fixture has no SHA-256 quote")
	return nil
}

func marshal(t *testing.T, a *pb.Attestation) []byte {
	t.Helper()
	b, err := proto.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyAttestationWithPCRs(t *testing.T) {
	a := gceFixture(t)
	pcr4 := bytes.Clone(sha256Quote(t, a).GetPcrs().GetPcrs()[4])
	flipped := bytes.Clone(pcr4)
	flipped[0] ^= 0xFF

	// The SHA-256 bank carries the pinned value but its quote no longer
	// verifies; the SHA-384 quote still lets go-tpm-tools accept the whole.
	forgedBank := proto.Clone(a).(*pb.Attestation)
	sha256Quote(t, forgedBank).GetPcrs().GetPcrs()[4] = flipped

	// Same concatenation, so the same signed digest, but PCR[4] now reads as
	// the bank's PCR[5].
	resplit := proto.Clone(a).(*pb.Attestation)
	bank := sha256Quote(t, resplit).GetPcrs().GetPcrs()
	pcr5 := bytes.Clone(bank[5])
	bank[3], bank[4], bank[5] = append(bytes.Clone(bank[3]), pcr4...), pcr5, nil

	noSHA256 := proto.Clone(a).(*pb.Attestation)
	var kept []*tpmpb.Quote
	for _, q := range noSHA256.GetQuotes() {
		if q.GetPcrs().GetHash() != tpmpb.HashAlgo_SHA256 {
			kept = append(kept, q)
		}
	}
	noSHA256.Quotes = kept

	rejects := []struct {
		name        string
		attestation *pb.Attestation
		pins        map[int][]byte
	}{
		{"mismatch", a, map[int][]byte{4: flipped}},
		{"index out of range", a, map[int][]byte{24: pcr4}},
		{"short pin", a, map[int][]byte{4: pcr4[:31]}},
		{"forged SHA-256 bank", forgedBank, map[int][]byte{4: flipped}},
		{"re-split SHA-256 bank", resplit, map[int][]byte{4: pcr5}},
		{"no SHA-256 quote", noSHA256, map[int][]byte{4: pcr4}},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			_, err := attestation.VerifyAttestationWithPCRs(marshal(t, tc.attestation), "binarypb", gceNonce, nil, tc.pins)
			if err == nil || !strings.Contains(err.Error(), "PCR pins") {
				t.Fatalf("VerifyAttestationWithPCRs(pins %v) = %v, want PCR pin rejection", tc.pins, err)
			}
		})
	}

	if _, err := attestation.VerifyAttestationWithPCRs(marshal(t, a), "binarypb", gceNonce, nil, map[int][]byte{4: pcr4}); err != nil {
		t.Fatalf("VerifyAttestationWithPCRs(own PCR[4]) = %v, want nil", err)
	}
}
