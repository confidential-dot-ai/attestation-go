package snp

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-sev-guest/verify/trust"
)

// TestTurinRootsMatchAttestationRS checks that the Turin ARK, ASK and ASVK
// attestation-rs bundles (certs/amd/turin, copied verbatim into
// testdata/turin) are the ones go-sev-guest bundles, and that each chains to
// the ARK. Only root parsing is exercised: no Turin report is verified.
func TestTurinRootsMatchAttestationRS(t *testing.T) {
	vcekRoots, err := trust.GetDefaultRootCerts("Turin")
	if err != nil {
		t.Fatalf("GetDefaultRootCerts(Turin): %v", err)
	}
	// kds.ParseProductCertChain rejects this bundle's trailing newlines, so
	// decode the PEM blocks directly.
	asvk, arkForVlek := parsePEMChain(t, trust.AskArkTurinVlekBytes)
	ark := readTurinCert(t, "ark.der")
	if err := ark.CheckSignatureFrom(ark); err != nil {
		t.Fatalf("Turin ARK is not self-signed: %v", err)
	}
	for _, tc := range []struct {
		name    string
		file    string
		bundled *x509.Certificate
	}{
		{"VCEK bundle ARK", "ark.der", vcekRoots.ProductCerts.Ark},
		{"ASK", "ask.der", vcekRoots.ProductCerts.Ask},
		{"VLEK bundle ARK", "ark.der", arkForVlek},
		{"ASVK", "asvk.der", asvk},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := readTurinCert(t, tc.file)
			if tc.bundled == nil || !cert.Equal(tc.bundled) {
				t.Fatalf("attestation-rs %s differs from go-sev-guest's bundled Turin certificate", tc.file)
			}
			if err := cert.CheckSignatureFrom(ark); err != nil {
				t.Fatalf("%s.CheckSignatureFrom(ARK) = %v, want nil", tc.file, err)
			}
		})
	}
}

// parsePEMChain returns the AS[V]K and ARK of a KDS cert_chain bundle.
func parsePEMChain(t *testing.T, data []byte) (intermediate, root *x509.Certificate) {
	t.Helper()
	var certs []*x509.Certificate
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, cert)
	}
	if len(certs) != 2 {
		t.Fatalf("KDS bundle has %d certificates, want 2", len(certs))
	}
	return certs[0], certs[1]
}

func readTurinCert(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	der, err := os.ReadFile(filepath.Join("testdata", "turin", name))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing %s: %v", name, err)
	}
	return cert
}
