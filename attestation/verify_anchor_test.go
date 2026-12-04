package attestation

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	pb "github.com/google/go-tpm-tools/proto/attest"
	tpmpb "github.com/google/go-tpm-tools/proto/tpm"
	"github.com/google/go-tpm-tools/server"
	"github.com/google/go-tpm/legacy/tpm2"
	"google.golang.org/protobuf/proto"
)

var fixtureNonce = []byte("fixed-deterministic-nonce-for-server")

func loadFixture(t *testing.T) *pb.Attestation {
	t.Helper()
	encoded, err := os.ReadFile("testdata/attestation.txt")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(string(encoded))
	if err != nil {
		t.Fatal(err)
	}
	att := &pb.Attestation{}
	if err := proto.Unmarshal(raw, att); err != nil {
		t.Fatal(err)
	}
	return att
}

// forge re-signs every quote of the fixture with a fresh software key and
// replaces AkPub with it. The TDX report stays, since it binds only the nonce.
func forge(t *testing.T) (*pb.Attestation, *rsa.PrivateKey) {
	t.Helper()
	key := newRSAKey(t)
	att := loadFixture(t)
	att.AkPub = akPublicArea(t, key)
	for _, q := range att.GetQuotes() {
		resign(t, q, key)
	}
	return att, key
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// akPublicArea encodes key as the TPMT_PUBLIC of a restricted signing AK.
func akPublicArea(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	akPub, err := tpm2.Public{
		Type:       tpm2.AlgRSA,
		NameAlg:    tpm2.AlgSHA256,
		Attributes: tpm2.FlagSign | tpm2.FlagFixedTPM | tpm2.FlagFixedParent | tpm2.FlagSensitiveDataOrigin | tpm2.FlagUserWithAuth | tpm2.FlagRestricted,
		RSAParameters: &tpm2.RSAParams{
			Sign:       &tpm2.SigScheme{Alg: tpm2.AlgRSASSA, Hash: tpm2.AlgSHA256},
			KeyBits:    2048,
			ModulusRaw: key.N.Bytes(),
		},
	}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return akPub
}

// resign replaces the signature over q's TPMS_ATTEST with one by key.
func resign(t *testing.T, q *tpmpb.Quote, key *rsa.PrivateKey) {
	t.Helper()
	digest := sha256.Sum256(q.GetQuote())
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	q.RawSig, err = tpm2.Signature{
		Alg: tpm2.AlgRSASSA,
		RSA: &tpm2.SignatureRSA{HashAlg: tpm2.AlgSHA256, Signature: sig},
	}.Encode()
	if err != nil {
		t.Fatal(err)
	}
}

func loadFixtureAK(t *testing.T) crypto.PublicKey {
	t.Helper()
	data, err := os.ReadFile("testdata/ak_pub.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("testdata/ak_pub.pem: no PEM block")
	}
	ak, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return ak
}

// mintCert issues a certificate for pub. A nil parent makes it self-signed.
func mintCert(t *testing.T, pub crypto.PublicKey, signer crypto.Signer, parent *x509.Certificate, isCA bool, exts ...pkix.Extension) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		ExtraExtensions:       exts,
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: fmt.Sprintf("test %d", time.Now().UnixNano())},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newCA(t *testing.T, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		return mintCert(t, &key.PublicKey, key, nil, true), key
	}
	return mintCert(t, &key.PublicKey, parentKey, parent, true), key
}

func TestVerifyAttestationWithOptionsAnchor(t *testing.T) {
	genuine, err := proto.Marshal(loadFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	forgedAtt, forgedKey := forge(t)
	forged, err := proto.Marshal(forgedAtt)
	if err != nil {
		t.Fatal(err)
	}
	unrelated, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	fixtureAK := loadFixtureAK(t)

	// Forged evidence that also carries an AK certificate under its own CA
	// chain: root, intermediate, AK.
	root, rootKey := newCA(t, nil, nil)
	intermediate, intermediateKey := newCA(t, root, rootKey)
	certifiedAtt, certifiedKey := forge(t)
	certifiedAtt.AkCert = mintCert(t, &certifiedKey.PublicKey, intermediateKey, intermediate, false).Raw
	certified, err := proto.Marshal(certifiedAtt)
	if err != nil {
		t.Fatal(err)
	}
	otherRoot, _ := newCA(t, nil, nil)

	// A genuine AK certificate attached to quotes signed by another key.
	borrowedAtt, _ := forge(t)
	borrowedAtt.AkCert = certifiedAtt.AkCert
	borrowed := marshal(t, borrowedAtt)

	tests := []struct {
		name     string
		evidence []byte
		opts     VerifyOptions
		wantErr  string // empty means success
	}{
		{
			name:     "genuine evidence, enrolled AK pinned",
			evidence: genuine,
			opts:     VerifyOptions{TrustedAKs: []crypto.PublicKey{fixtureAK}},
		},
		{
			name:     "forged evidence, forged AK pinned",
			evidence: forged,
			opts:     VerifyOptions{TrustedAKs: []crypto.PublicKey{&forgedKey.PublicKey}},
		},
		{
			name:     "forged evidence, enrolled AK pinned",
			evidence: forged,
			opts:     VerifyOptions{TrustedAKs: []crypto.PublicKey{fixtureAK}},
			wantErr:  "key not trusted",
		},
		{
			name:     "forged evidence, GCE roots",
			evidence: forged,
			opts:     VerifyOptions{TrustedAKRoots: server.GceEKRoots},
			wantErr:  "key not trusted",
		},
		{
			name:     "genuine evidence, unrelated AK pinned",
			evidence: genuine,
			opts:     VerifyOptions{TrustedAKs: []crypto.PublicKey{&unrelated.PublicKey}},
			wantErr:  "key not trusted",
		},
		{
			name:     "genuine evidence without AK certificate, GCE roots",
			evidence: genuine,
			opts:     VerifyOptions{TrustedAKRoots: server.GceEKRoots},
			wantErr:  "key not trusted",
		},
		{
			name:     "certified evidence, its root and intermediate",
			evidence: certified,
			opts:     VerifyOptions{TrustedAKRoots: []*x509.Certificate{root}, AKIntermediates: []*x509.Certificate{intermediate}},
		},
		{
			name:     "certified evidence, its root without the intermediate",
			evidence: certified,
			opts:     VerifyOptions{TrustedAKRoots: []*x509.Certificate{root}},
			wantErr:  "did not chain to a trusted root",
		},
		{
			name:     "certified evidence, unrelated root",
			evidence: certified,
			opts:     VerifyOptions{TrustedAKRoots: []*x509.Certificate{otherRoot}, AKIntermediates: []*x509.Certificate{intermediate}},
			wantErr:  "did not chain to a trusted root",
		},
		{
			name:     "AK certificate for another key, its root and intermediate",
			evidence: borrowed,
			opts:     VerifyOptions{TrustedAKRoots: []*x509.Certificate{root}, AKIntermediates: []*x509.Certificate{intermediate}},
			wantErr:  "failed to verify quote",
		},
		{
			name:     "certified evidence, enrolled AK pinned",
			evidence: certified,
			opts:     VerifyOptions{TrustedAKs: []crypto.PublicKey{fixtureAK}},
			wantErr:  "key not trusted",
		},
		{
			name:     "no anchor",
			evidence: genuine,
			wantErr:  "no trust mechanism",
		},
		{
			name:     "both anchors",
			evidence: genuine,
			opts: VerifyOptions{
				TrustedAKs:     []crypto.PublicKey{fixtureAK},
				TrustedAKRoots: server.GceEKRoots,
			},
			wantErr: "multiple trust mechanisms",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.opts.Nonce = fixtureNonce
			_, err := VerifyAttestationWithOptions(tt.evidence, "binarypb", tt.opts)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("VerifyAttestationWithOptions() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("VerifyAttestationWithOptions() = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestVerifyGceTechnologyNoTEE(t *testing.T) {
	att := &pb.Attestation{}
	if err := verifyGceTechnology(att, fixtureNonce, nil, false); err == nil {
		t.Error("verifyGceTechnology(no TEE report, allowNoTEE=false) = nil, want error")
	}
	if err := verifyGceTechnology(att, fixtureNonce, nil, true); err != nil {
		t.Errorf("verifyGceTechnology(no TEE report, allowNoTEE=true) = %v, want nil", err)
	}
}

func TestParseTEEAttestationDeclaredTEEWithoutReport(t *testing.T) {
	att := loadFixture(t)
	att.TeeAttestation = nil
	for _, tech := range []pb.GCEConfidentialTechnology{pb.GCEConfidentialTechnology_INTEL_TDX, pb.GCEConfidentialTechnology_AMD_SEV_SNP} {
		if _, err := parseTEEAttestation(att, tech, true); err == nil {
			t.Errorf("parseTEEAttestation(%v, no report, allowNoTEE=true) = nil error, want error", tech)
		}
	}
}

func TestParseTEEAttestationNoTEETechnology(t *testing.T) {
	att := loadFixture(t)
	for _, tech := range []pb.GCEConfidentialTechnology{pb.GCEConfidentialTechnology_NONE, pb.GCEConfidentialTechnology_AMD_SEV} {
		if _, err := parseTEEAttestation(att, tech, false); err == nil {
			t.Errorf("parseTEEAttestation(%v, allowNoTEE=false) = nil error, want error", tech)
		}
		if _, err := parseTEEAttestation(att, tech, true); err != nil {
			t.Errorf("parseTEEAttestation(%v, allowNoTEE=true) = %v, want nil", tech, err)
		}
	}
}

// gceInstanceExtension builds the GCE instance identity extension that
// go-tpm-tools reads from a verified AK certificate into
// MachineState.Platform.InstanceInfo.
func gceInstanceExtension(t *testing.T) pkix.Extension {
	t.Helper()
	type securityProperties struct {
		SecurityVersion int64 `asn1:"explicit,tag:0,optional"`
		IsProduction    bool  `asn1:"explicit,tag:1,optional"`
	}
	value, err := asn1.Marshal(struct {
		Zone               string `asn1:"utf8"`
		ProjectNumber      int64
		ProjectID          string `asn1:"utf8"`
		InstanceID         int64
		InstanceName       string             `asn1:"utf8"`
		SecurityProperties securityProperties `asn1:"explicit,optional"`
	}{"zone", 1, "project", 2, "instance", securityProperties{IsProduction: true}})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 21}, Value: value}
}

func TestVerifyAttestationExpectedPCRsAnchor(t *testing.T) {
	genuine := loadFixture(t)
	fixtureAK := loadFixtureAK(t)
	signed := sha256Quote(t, genuine).GetPcrs().GetPcrs()
	pins := map[int][]byte{0: signed[0], 4: signed[4]}

	forged, _ := forge(t)

	root, rootKey := newCA(t, nil, nil)
	certified, certifiedKey := forge(t)
	certified.AkCert = mintCert(t, &certifiedKey.PublicKey, rootKey, root, false).Raw

	// Roots mode: the other banks verify under the certified AK, but the
	// SHA-256 quote is signed by a second key that AkPub names.
	other := newRSAKey(t)
	splitAkPub := proto.Clone(certified).(*pb.Attestation)
	splitAkPub.AkPub = akPublicArea(t, other)
	resign(t, sha256Quote(t, splitAkPub), other)

	// Pinned mode: the other banks verify under the pinned AkPub, but the
	// SHA-256 quote is signed by a second key that AkCert names.
	splitAkCert := loadFixture(t)
	splitAkCert.AkCert = mintCert(t, &other.PublicKey, rootKey, root, false).Raw
	resign(t, sha256Quote(t, splitAkCert), other)

	tests := []struct {
		name        string
		attestation *pb.Attestation
		opts        VerifyOptions
		wantErr     string // empty means success
	}{
		{
			name:        "genuine evidence, enrolled AK pinned",
			attestation: genuine,
			opts:        VerifyOptions{TrustedAKs: []crypto.PublicKey{fixtureAK}},
		},
		{
			name:        "forged AK, enrolled AK pinned",
			attestation: forged,
			opts:        VerifyOptions{TrustedAKs: []crypto.PublicKey{fixtureAK}},
			wantErr:     "key not trusted",
		},
		{
			name:        "forged AK, GCE roots",
			attestation: forged,
			opts:        VerifyOptions{TrustedAKRoots: server.GceEKRoots},
			wantErr:     "key not trusted",
		},
		{
			name:        "certified AK, its root",
			attestation: certified,
			opts:        VerifyOptions{TrustedAKRoots: []*x509.Certificate{root}},
		},
		{
			name:        "SHA-256 quote under AkPub, roots mode",
			attestation: splitAkPub,
			opts:        VerifyOptions{TrustedAKRoots: []*x509.Certificate{root}},
			wantErr:     "PCR pins",
		},
		{
			name:        "SHA-256 quote under AkCert, pinned mode",
			attestation: splitAkCert,
			opts:        VerifyOptions{TrustedAKs: []crypto.PublicKey{fixtureAK}},
			wantErr:     "PCR pins",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.opts.Nonce = fixtureNonce
			tt.opts.ExpectedPCRs = pins
			_, err := VerifyAttestationWithOptions(marshal(t, tt.attestation), "binarypb", tt.opts)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("VerifyAttestationWithOptions() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("VerifyAttestationWithOptions() = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestVerifyAttestationPinnedAKIgnoresAKCertificate(t *testing.T) {
	root, rootKey := newCA(t, nil, nil)
	att, key := forge(t)
	att.AkCert = mintCert(t, &key.PublicKey, rootKey, root, false, gceInstanceExtension(t)).Raw
	evidence := marshal(t, att)

	ms, err := VerifyAttestationWithOptions(evidence, "binarypb", VerifyOptions{
		Nonce:          fixtureNonce,
		TrustedAKRoots: []*x509.Certificate{root},
	})
	if err != nil {
		t.Fatalf("VerifyAttestationWithOptions(roots) = %v, want nil", err)
	}
	if ms.GetPlatform().GetInstanceInfo() == nil {
		t.Fatal("VerifyAttestationWithOptions(roots): no InstanceInfo, want the AK certificate's")
	}

	ms, err = VerifyAttestationWithOptions(evidence, "binarypb", VerifyOptions{
		Nonce:      fixtureNonce,
		TrustedAKs: []crypto.PublicKey{&key.PublicKey},
	})
	if err != nil {
		t.Fatalf("VerifyAttestationWithOptions(pinned AK) = %v, want nil", err)
	}
	if info := ms.GetPlatform().GetInstanceInfo(); info != nil {
		t.Fatalf("VerifyAttestationWithOptions(pinned AK): InstanceInfo = %v, want nil", info)
	}
}
