package attestation_test

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"os"

	pb "github.com/google/go-tpm-tools/proto/attest"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/confidential-dot-ai/attestation-go/attestation"
)

func ExampleVerifyAttestationWithOptions() {
	// Define command-line flags
	inputFile := flag.String("file", "testdata/attestation.txt", "Path to the base64-encoded attestation file")
	verbose := flag.Bool("verbose", false, "Print verbose output")
	flag.Parse()

	// Read the base64-encoded attestation file
	encodedData, err := os.ReadFile(*inputFile)
	if err != nil {
		log.Fatalf("Failed to read attestation file: %v", err)
	}

	// Decode the base64 data
	attestationBytes, err := base64.StdEncoding.DecodeString(string(encodedData))
	if err != nil {
		log.Fatalf("Failed to decode base64 data: %v", err)
	}

	fmt.Printf("Successfully decoded %d bytes of attestation data\n", len(attestationBytes))

	// Use the same nonce that was used to generate the attestation
	nonce := []byte("fixed-deterministic-nonce-for-server")
	fmt.Printf("Using nonce from server: %s\n", string(nonce))

	// Pin the AK enrolled out of band for this machine, never the one in the evidence.
	akPEM, err := os.ReadFile("testdata/ak_pub.pem")
	if err != nil {
		log.Fatalf("Failed to read AK: %v", err)
	}
	block, _ := pem.Decode(akPEM)
	if block == nil {
		log.Fatal("No PEM block in AK file")
	}
	ak, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		log.Fatalf("Failed to parse AK: %v", err)
	}

	// With no TEENonce, the TDX report must carry the main nonce.
	machineState, err := attestation.VerifyAttestationWithOptions(attestationBytes, "binarypb", attestation.VerifyOptions{
		Nonce:      nonce,
		TrustedAKs: []crypto.PublicKey{ak},
	})
	if err != nil {
		log.Fatalf("Attestation verification failed: %v", err)
	}

	fmt.Println("✅ Attestation successfully verified!")

	// Print basic information about the machine state
	if *verbose {
		printMachineState(machineState)
	}
	// Output:
	// Successfully decoded 45983 bytes of attestation data
	// Using nonce from server: fixed-deterministic-nonce-for-server
	// ✅ Attestation successfully verified!
}

func printMachineState(machineState *pb.MachineState) {
	// Option 1: Using the protojson package (recommended)
	marshaler := protojson.MarshalOptions{
		Indent:    "  ", // Use 2 spaces for indentation
		Multiline: true,
	}

	jsonBytes, err := marshaler.Marshal(machineState)
	if err != nil {
		fmt.Printf("Error marshaling to JSON: %v\n", err)
		return
	}

	fmt.Println("\n=== Machine State JSON ===")
	fmt.Println(string(jsonBytes))
}
