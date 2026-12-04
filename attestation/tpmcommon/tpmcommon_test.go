package tpmcommon

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"slices"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

//go:embed testdata/hcl-report.bin
var hclReportFixture []byte

func buildTPMSAttest(nonce, pcrSelect, pcrDigest []byte) []byte {
	return buildAttest(tpmSTAttestQuote, []uint16{tpmAlgSHA256}, nonce, pcrSelect, pcrDigest)
}

// buildAttest builds a TPMS_ATTEST with one PCR selection per bank, each using
// pcrSelect (size byte then bitmap).
func buildAttest(attestType uint16, banks []uint16, nonce, pcrSelect, pcrDigest []byte) []byte {
	msg := binary.BigEndian.AppendUint32(nil, tpmAttestMagic)
	msg = binary.BigEndian.AppendUint16(msg, attestType)
	msg = append(msg, 0x00, 0x00) // qualifiedSigner size 0
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(nonce)))
	msg = append(msg, nonce...)
	msg = append(msg, make([]byte, 17)...) // clockInfo
	msg = append(msg, make([]byte, 8)...)  // firmwareVersion
	msg = binary.BigEndian.AppendUint32(msg, uint32(len(banks)))
	for _, alg := range banks {
		msg = binary.BigEndian.AppendUint16(msg, alg)
		msg = append(msg, pcrSelect...)
	}
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(pcrDigest)))
	return append(msg, pcrDigest...)
}

func jwkVarData(t *testing.T, pub *rsa.PublicKey) []byte {
	t.Helper()
	eBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(eBytes, uint32(pub.E))
	i := 0
	for i < len(eBytes)-1 && eBytes[i] == 0 {
		i++
	}
	doc := map[string]any{"keys": []any{map[string]any{
		"kid": "HCLAkPub", "kty": "RSA",
		"e": base64.RawURLEncoding.EncodeToString(eBytes[i:]),
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
	}}}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func signTPM(t *testing.T, key *rsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	d := sha256.Sum256(msg)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func zeroPCRs() [][]byte {
	p := make([][]byte, 24)
	for i := range p {
		p[i] = make([]byte, 32)
	}
	return p
}

func TestVerifyTPMSignatureAndNonce(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	varData := jwkVarData(t, &key.PublicKey)
	nonce := []byte("hello world test nonce")
	msg := buildTPMSAttest(nonce, []byte{3, 0xFF, 0xFF, 0xFF}, make([]byte, 32))
	sig := signTPM(t, key, msg)

	if err := VerifyTPMSignature(sig, msg, varData); err != nil {
		t.Fatalf("signature should verify: %v", err)
	}
	if err := VerifyTPMNonce(msg, nonce); err != nil {
		t.Fatalf("nonce should match: %v", err)
	}
	if err := VerifyTPMNonce(msg, []byte("different nonce value!")); err == nil {
		t.Fatal("wrong nonce should fail")
	}
	// Tampered message breaks the signature.
	bad := append([]byte(nil), msg...)
	bad[6] ^= 0xFF
	if err := VerifyTPMSignature(sig, bad, varData); err == nil {
		t.Fatal("tampered message should fail signature")
	}
}

func TestVerifyTPMPCRs(t *testing.T) {
	pcrs := zeroPCRs()
	var concat []byte
	for i := 0; i < 8; i++ {
		concat = append(concat, pcrs[i]...)
	}
	good := sha256.Sum256(concat)
	if err := VerifyTPMPCRs(buildTPMSAttest(make([]byte, 32), []byte{3, 0xFF, 0x00, 0x00}, good[:]), pcrs); err != nil {
		t.Fatalf("valid PCR digest should verify: %v", err)
	}
	wrong := make([]byte, 32)
	for i := range wrong {
		wrong[i] = 0xAA
	}
	if err := VerifyTPMPCRs(buildTPMSAttest(make([]byte, 32), []byte{3, 0xFF, 0x00, 0x00}, wrong), pcrs); err == nil {
		t.Fatal("wrong PCR digest should fail")
	}
}

func TestCheckReportDataAndInitData(t *testing.T) {
	nonce := []byte("nonce-value")
	msg := buildTPMSAttest(nonce, []byte{3, 0xFF, 0xFF, 0xFF}, make([]byte, 32))
	if m, err := CheckReportData(msg, nil); err != nil || m != nil {
		t.Fatalf("nil expected → nil match, no error; got %v %v", m, err)
	}
	if m, err := CheckReportData(msg, nonce); err != nil || m == nil || !*m {
		t.Fatalf("matching nonce → true; got %v %v", m, err)
	}
	// PCR[8] init-data extend. The message must select PCR 8 (bitmap byte 1,
	// bit 0), else CheckInitData rejects it as unauthenticated (see below).
	pcrs := zeroPCRs()
	hash := make([]byte, 32)
	for i := range hash {
		hash[i] = 0xAB
	}
	h := sha256.New()
	h.Write(make([]byte, 32))
	h.Write(hash)
	pcrs[8] = h.Sum(nil)
	sel8 := []byte{3, 0xFF, 0xFF, 0xFF} // PCRs 0-23 selected → index 8 covered
	msg8 := buildTPMSAttest(nonce, sel8, make([]byte, 32))
	if m, err := CheckInitData(msg8, pcrs, hash); err != nil || m == nil || !*m {
		t.Fatalf("init-data extend should match: %v %v", m, err)
	}
	if _, err := CheckInitData(msg8, pcrs, make([]byte, 32)); err == nil {
		t.Fatal("wrong init-data should fail")
	}
}

// TestCheckInitData_RejectsUnselectedPCR8 is a regression PoC: a quote whose
// signed PCR selection EXCLUDES index 8, plus a forged pcrs[8], must be rejected.
// Before the fix, CheckInitData read pcrs[8] unconditionally, so an attacker on a
// genuine CVM could issue a real AK-signed quote selecting only PCRs 0-7 and
// append pcrs[8] = SHA-256(0^32 || attacker_init_data) to spoof InitDataMatch.
func TestCheckInitData_RejectsUnselectedPCR8(t *testing.T) {
	nonce := []byte("nonce-value")
	attackerInitData := make([]byte, 32)
	for i := range attackerInitData {
		attackerInitData[i] = 0xCC
	}
	// Forge pcrs[8] to the value the attacker wants matched.
	pcrs := zeroPCRs()
	h := sha256.New()
	h.Write(make([]byte, 32))
	h.Write(attackerInitData)
	pcrs[8] = h.Sum(nil)

	// Selection covers only PCRs 0-7 (byte 1 = 0xFF, byte 2/3 = 0x00) — index 8
	// is NOT in the signed selection, so pcrs[8] is unauthenticated.
	selNo8 := []byte{3, 0xFF, 0x00, 0x00}
	msgNo8 := buildTPMSAttest(nonce, selNo8, make([]byte, 32))

	if _, err := CheckInitData(msgNo8, pcrs, attackerInitData); err == nil {
		t.Fatal("forged pcrs[8] with PCR 8 outside the signed selection must be rejected")
	}
}

func TestExtractAKPub_TPM2BPublic(t *testing.T) {
	modulus := make([]byte, 256)
	for i := range modulus {
		modulus[i] = 0xAB
	}
	var c []byte
	c = append(c, 0x00, 0x01, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x10, 0x08, 0x00, 0, 0, 0, 0)
	var ml [2]byte
	binary.BigEndian.PutUint16(ml[:], uint16(len(modulus)))
	c = append(c, ml[:]...)
	c = append(c, modulus...)
	var sz [2]byte
	binary.BigEndian.PutUint16(sz[:], uint16(len(c)))
	varData := append(sz[:], c...)
	pub, err := ExtractAKPub(varData)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if pub.E != 65537 || len(pub.N.Bytes()) != 256 {
		t.Fatalf("unexpected key E=%d N=%d", pub.E, len(pub.N.Bytes()))
	}
}

// TestParseHCLReport_Fixture exercises the HCL parser + AK extraction + var_data
// binding against the real CoCo az-snp HCL report fixture.
func TestParseHCLReport_Fixture(t *testing.T) {
	hcl, err := ParseHCLReport(hclReportFixture)
	if err != nil {
		t.Fatalf("ParseHCLReport: %v", err)
	}
	if hcl.ReportType != HCLReportTypeSNP {
		t.Fatalf("report_type = %d, want %d (SNP)", hcl.ReportType, HCLReportTypeSNP)
	}
	if len(hcl.TEEReport) != 1184 {
		t.Fatalf("tee_report = %d bytes, want 1184", len(hcl.TEEReport))
	}
	pub, err := ExtractAKPub(hcl.VarData)
	if err != nil {
		t.Fatalf("ExtractAKPub: %v", err)
	}
	if len(pub.N.Bytes()) != 256 {
		t.Fatalf("AK modulus = %d bytes, want 256", len(pub.N.Bytes()))
	}
	// report_data lives at offset 0x50 of the SNP report and binds SHA-256(var_data).
	reportData := hcl.TEEReport[0x50 : 0x50+64]
	if err := VerifyHCLVarDataBinding(reportData, hcl.VarData); err != nil {
		t.Fatalf("var_data binding should hold on real evidence: %v", err)
	}
}

// The attester supplies every PCR, but the AK signature covers only the
// quote's selection. An unselected value is attester-chosen and must not
// surface as a verified claim.
func TestApplyTPMClaimsPublishesOnlySignedPCRs(t *testing.T) {
	pcrs := zeroPCRs()
	pcrs[4] = bytes.Repeat([]byte{4}, 32)
	pcrs[8] = bytes.Repeat([]byte{8}, 32)
	// Selection bitmap: PCR 0 and PCR 8 (bit 0 of byte 0, bit 0 of byte 1).
	digest := sha256.Sum256(append(append([]byte{}, pcrs[0]...), pcrs[8]...))
	msg := buildTPMSAttest([]byte("nonce"), []byte{0x03, 0x01, 0x01, 0x00}, digest[:])
	if err := VerifyTPMPCRs(msg, pcrs); err != nil {
		t.Fatalf("VerifyTPMPCRs: %v", err)
	}

	var claims teetypes.Claims
	ApplyTPMClaims(&claims, pcrs, msg)
	tpm := claims.PlatformData["tpm"].(map[string]any)
	if _, ok := tpm["pcr08"]; !ok {
		t.Error("selected pcr08 not published")
	}
	if _, ok := tpm["pcr00"]; !ok {
		t.Error("selected pcr00 not published")
	}
	if v, ok := tpm["pcr04"]; ok {
		t.Errorf("unselected pcr04 published as %v", v)
	}
	if _, err := claims.PCR(4); err == nil {
		t.Error("Claims.PCR(4) read an unsigned register")
	}
	if got, err := claims.PCR(8); err != nil || !bytes.Equal(got, pcrs[8]) {
		t.Errorf("Claims.PCR(8) = %x, %v, want %x", got, err, pcrs[8])
	}

	sel, err := SignedPCRSelection(msg)
	if err != nil || !slices.Equal(sel, []int{0, 8}) {
		t.Errorf("SignedPCRSelection() = %v, %v, want [0 8]", sel, err)
	}
}

// TestQuoteShapeRejected pins the quote shapes the PCR checks refuse: the
// signature covers whatever TPMS_ATTEST the AK signed, so a certify or a
// non-SHA-256 bank must not be read as a SHA-256 quote.
func TestQuoteShapeRejected(t *testing.T) {
	pcrs := zeroPCRs()
	sel := []byte{3, 0xFF, 0x00, 0x00} // PCRs 0-7
	digest := sha256.Sum256(make([]byte, 8*32))
	notMagic := buildTPMSAttest(nil, sel, digest[:])
	notMagic[0] = 0
	tests := []struct {
		name string
		msg  []byte
	}{
		{"bad magic", notMagic},
		{"certify type", buildAttest(0x8017, []uint16{tpmAlgSHA256}, nil, sel, digest[:])},
		{"SHA-1 bank", buildAttest(tpmSTAttestQuote, []uint16{0x0004}, nil, sel, digest[:])},
		{"SHA-384 bank", buildAttest(tpmSTAttestQuote, []uint16{0x000C}, nil, sel, digest[:])},
		{"no bank", buildAttest(tpmSTAttestQuote, nil, nil, sel, digest[:])},
		{"two SHA-256 banks", buildAttest(tpmSTAttestQuote, []uint16{tpmAlgSHA256, tpmAlgSHA256}, nil, sel, digest[:])},
		{"SHA-1 then SHA-256", buildAttest(tpmSTAttestQuote, []uint16{0x0004, tpmAlgSHA256}, nil, sel, digest[:])},
		{"truncated", buildTPMSAttest(nil, sel, digest[:])[:40]},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyTPMPCRs(tc.msg, pcrs); err == nil {
				t.Error("VerifyTPMPCRs() = nil, want error")
			}
			if sel, err := SignedPCRSelection(tc.msg); err == nil {
				t.Errorf("SignedPCRSelection() = %v, want error", sel)
			}
			if _, err := CheckPCRs(tc.msg, pcrs, map[int][]byte{0: pcrs[0]}); err == nil {
				t.Error("CheckPCRs() = nil error, want error")
			}
		})
	}
	if err := VerifyTPMPCRs(buildTPMSAttest(nil, sel, digest[:]), pcrs); err != nil {
		t.Fatalf("VerifyTPMPCRs(SHA-256 quote) = %v, want nil", err)
	}
}

func TestCheckPCRs(t *testing.T) {
	pcrs := make([][]byte, 24)
	for i := range pcrs {
		pcrs[i] = bytes.Repeat([]byte{byte(i)}, 32)
	}
	msg := buildTPMSAttest(nil, []byte{3, 0xFF, 0x00, 0x00}, make([]byte, 32)) // PCRs 0-7
	rejects := []struct {
		name string
		pcrs [][]byte
		pins map[int][]byte
	}{
		{"mismatch", pcrs, map[int][]byte{4: pcrs[5]}},
		{"outside signed selection", pcrs, map[int][]byte{8: pcrs[8]}},
		{"one inside one outside", pcrs, map[int][]byte{4: pcrs[4], 9: pcrs[9]}},
		{"index out of range", pcrs, map[int][]byte{24: pcrs[0]}},
		{"negative index", pcrs, map[int][]byte{-1: pcrs[0]}},
		{"short pin", pcrs, map[int][]byte{4: pcrs[4][:31]}},
		{"long pin", pcrs, map[int][]byte{4: append(bytes.Clone(pcrs[4]), 0)}},
		{"selected PCR not supplied", pcrs[:4], map[int][]byte{6: pcrs[6]}},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			if m, err := CheckPCRs(msg, tc.pcrs, tc.pins); err == nil {
				t.Fatalf("CheckPCRs(pins %v) = %v, nil, want error", tc.pins, m)
			}
		})
	}

	if m, err := CheckPCRs(msg, pcrs, nil); m != nil || err != nil {
		t.Fatalf("CheckPCRs(no pins) = %v, %v, want nil, nil", m, err)
	}
	m, err := CheckPCRs(msg, pcrs, map[int][]byte{0: pcrs[0], 7: pcrs[7]})
	if err != nil || m == nil || !*m {
		t.Fatalf("CheckPCRs(matching pins) = %v, %v, want true, nil", m, err)
	}
}

func TestVerifyHCLVarDataBinding(t *testing.T) {
	varData := []byte(`{"keys":[]}`)
	sum := sha256.Sum256(varData)
	bound := append(sum[:], make([]byte, 32)...)
	wrong := bytes.Clone(bound)
	wrong[0] ^= 0xFF
	tests := []struct {
		name       string
		reportData []byte
		wantErr    bool
	}{
		{"bound", bound, false},
		{"exactly 32 bytes", sum[:], false},
		{"other var_data", wrong, true},
		{"report_data shorter than 32 bytes", sum[:31], true},
		{"empty report_data", nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyHCLVarDataBinding(tc.reportData, varData)
			if (err != nil) != tc.wantErr {
				t.Fatalf("VerifyHCLVarDataBinding() = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
