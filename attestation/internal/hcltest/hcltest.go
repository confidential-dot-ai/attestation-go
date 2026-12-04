// Package hcltest forges Azure HCL evidence for tests of the az-snp and az-tdx
// verifiers.
package hcltest

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

const (
	varDataHeader = 0x20 + 1184 // HCL header + TEE report
	contentStart  = varDataHeader + 20
)

// SubstituteAK returns inner az evidence whose HCL var_data carries a fresh
// vTPM AK that re-signs the TPM quote message, first rewritten by mutate when
// non-nil. The hardware report is left untouched, so only the report_data ==
// SHA-256(var_data) binding can catch the substitution; a mutated message lets
// a test reach the quote-shape checks that run before it.
func SubstituteAK(t *testing.T, inner []byte, mutate func([]byte) []byte) []byte {
	t.Helper()
	var ev map[string]any
	if err := json.Unmarshal(inner, &ev); err != nil {
		t.Fatal(err)
	}
	hcl, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(ev["hcl_report"].(string), "="))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	contentLen := binary.LittleEndian.Uint32(hcl[varDataHeader+16 : varDataHeader+20])
	var doc map[string]any
	if err := json.Unmarshal(trimNulls(hcl[contentStart:contentStart+int(contentLen)]), &doc); err != nil {
		t.Fatal(err)
	}
	for _, k := range doc["keys"].([]any) {
		if jwk := k.(map[string]any); jwk["kid"] == "HCLAkPub" {
			jwk["n"] = base64.RawURLEncoding.EncodeToString(key.N.Bytes())
			jwk["e"] = base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())
		}
	}
	varData, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if contentStart+len(varData) > len(hcl) {
		t.Fatalf("forged var_data is %d bytes, HCL report has room for %d", len(varData), len(hcl)-contentStart)
	}
	binary.LittleEndian.PutUint32(hcl[varDataHeader+16:varDataHeader+20], uint32(len(varData)))
	clear(hcl[contentStart:])
	copy(hcl[contentStart:], varData)
	ev["hcl_report"] = base64.RawURLEncoding.EncodeToString(hcl)

	quote := ev["tpm_quote"].(map[string]any)
	message, err := hex.DecodeString(quote["message"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		message = mutate(message)
		quote["message"] = hex.EncodeToString(message)
	}
	digest := sha256.Sum256(message)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	quote["signature"] = hex.EncodeToString(sig)

	out, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// SetAttestType returns a mutate func for SubstituteAK that rewrites the
// TPMS_ATTEST type field.
func SetAttestType(typ uint16) func([]byte) []byte {
	return func(msg []byte) []byte {
		binary.BigEndian.PutUint16(msg[4:6], typ)
		return msg
	}
}

// SetBank returns a mutate func for SubstituteAK that relabels the quote's
// single PCR selection with hash algorithm alg.
func SetBank(alg uint16) func([]byte) []byte {
	return func(msg []byte) []byte {
		off := selectionOffset(msg)
		binary.BigEndian.PutUint16(msg[off+4:off+6], alg)
		return msg
	}
}

// AddBank returns a mutate func for SubstituteAK that appends a copy of the
// quote's single PCR selection under hash algorithm alg.
func AddBank(alg uint16) func([]byte) []byte {
	return func(msg []byte) []byte {
		off := selectionOffset(msg)
		first := msg[off+4 : off+7+int(msg[off+6])]
		extra := binary.BigEndian.AppendUint16(nil, alg)
		extra = append(extra, first[2:]...)
		end := off + 4 + len(first)
		out := append(bytes.Clone(msg[:end]), extra...)
		out = append(out, msg[end:]...)
		binary.BigEndian.PutUint32(out[off:off+4], 2)
		return out
	}
}

// selectionOffset is the offset of TPML_PCR_SELECTION.count in a TPMS_ATTEST:
// after magic, type, qualifiedSigner, extraData, clockInfo (17 bytes) and
// firmwareVersion (8 bytes).
func selectionOffset(msg []byte) int {
	off := 6
	off += 2 + int(binary.BigEndian.Uint16(msg[off:]))
	off += 2 + int(binary.BigEndian.Uint16(msg[off:]))
	return off + 17 + 8
}

func trimNulls(b []byte) []byte {
	end := len(b)
	for end > 0 && b[end-1] == 0 {
		end--
	}
	return b[:end]
}
