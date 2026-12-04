package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestParseAnchor(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))

	tests := []struct {
		name      string
		anchor    string
		wantAKs   int
		wantRoots int
		wantErr   string
	}{
		{name: "pinned AK", anchor: pubPEM, wantAKs: 1},
		{name: "roots", anchor: certPEM + certPEM + "\n", wantRoots: 2},
		{name: "empty", anchor: "", wantErr: "no AK trust anchor"},
		{name: "trailing data", anchor: pubPEM + "garbage", wantErr: "not PEM"},
		{name: "raw DER", anchor: string(pubDER), wantErr: "not PEM"},
		{name: "leading data", anchor: "garbage\n" + pubPEM, wantErr: "not PEM"},
		{name: "malformed block before a valid one", anchor: "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n" + certPEM, wantErr: "malformed PEM block"},
		{name: "unterminated block", anchor: "-----BEGIN PUBLIC KEY-----\nAAAA\n", wantErr: "malformed PEM block"},
		{name: "unknown block", anchor: string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte{1}})), wantErr: "unexpected PEM block"},
		{name: "malformed key", anchor: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1}})), wantErr: "parsing pinned AK"},
		{name: "malformed certificate", anchor: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}})), wantErr: "parsing AK root"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts, err := parseAnchor([]byte(tt.anchor))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseAnchor() = %v, want error containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseAnchor() = %v, want nil", err)
			}
			if len(opts.TrustedAKs) != tt.wantAKs || len(opts.TrustedAKRoots) != tt.wantRoots {
				t.Errorf("parseAnchor() = %d AKs, %d roots, want %d, %d", len(opts.TrustedAKs), len(opts.TrustedAKRoots), tt.wantAKs, tt.wantRoots)
			}
		})
	}
}
