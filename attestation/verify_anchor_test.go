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
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	pb "github.com/google/go-tpm-tools/proto/attest"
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
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	att := loadFixture(t)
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
	att.AkPub = akPub
	for _, q := range att.GetQuotes() {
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
	return att, key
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
func mintCert(t *testing.T, pub crypto.PublicKey, signer crypto.Signer, parent *x509.Certificate, isCA bool) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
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
