package main

// #include <stdlib.h>
import "C"
import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"unsafe"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/confidential-dot-ai/attestation-go/attestation"
)

//export VerifyAttestationAnchoredFFI
func VerifyAttestationAnchoredFFI(attestationData *C.char, attestationLen C.int,
	formatStr *C.char,
	nonce *C.char, nonceLen C.int,
	teeNonce *C.char, teeNonceLen C.int,
	anchorPEM *C.char, anchorPEMLen C.int) (*C.char, C.int) {
	// Convert C data to Go data
	attestationBytes := C.GoBytes(unsafe.Pointer(attestationData), attestationLen)
	format := C.GoString(formatStr)
	nonceBytes := C.GoBytes(unsafe.Pointer(nonce), nonceLen)
	teeNonceBytes := C.GoBytes(unsafe.Pointer(teeNonce), teeNonceLen)
	anchorBytes := C.GoBytes(unsafe.Pointer(anchorPEM), anchorPEMLen)

	opts, err := parseAnchor(anchorBytes)
	if err != nil {
		return errorResult(err)
	}
	opts.Nonce = nonceBytes
	opts.TEENonce = teeNonceBytes

	machineState, err := attestation.VerifyAttestationWithOptions(attestationBytes, format, opts)
	if err != nil {
		return errorResult(err)
	}

	// Convert protobuf to JSON
	jsonBytes, err := protojson.Marshal(machineState)
	if err != nil {
		// Fallback: try standard JSON marshaling if protojson fails
		// This assumes your machineState struct has proper JSON tags
		jsonBytes2, err2 := json.Marshal(machineState)
		if err2 != nil {
			errorResponse := map[string]interface{}{
				"error":   fmt.Sprintf("Error serializing result: protojson: %v, json: %v", err, err2),
				"success": false,
			}
			jsonBytes, _ := json.Marshal(errorResponse)
			return C.CString(string(jsonBytes)), C.int(-1)
		}
		jsonBytes = jsonBytes2
	}

	return C.CString(string(jsonBytes)), C.int(len(jsonBytes))
}

var pemBegin = []byte("-----BEGIN ")

// parseAnchor reads the AK trust anchor: PEM CERTIFICATE blocks become AK
// roots, PUBLIC KEY blocks become pinned AKs. Anything else is an error.
func parseAnchor(data []byte) (attestation.VerifyOptions, error) {
	var opts attestation.VerifyOptions
	for {
		data = bytes.TrimLeft(data, " \t\r\n")
		if len(data) == 0 {
			break
		}
		// pem.Decode skips non-PEM text and malformed blocks, so require the
		// input to start with a block and the decoded span to hold only it.
		if !bytes.HasPrefix(data, pemBegin) {
			return opts, errors.New("AK trust anchor has data that is not PEM")
		}
		block, rest := pem.Decode(data)
		if block == nil || bytes.Count(data[:len(data)-len(rest)], pemBegin) != 1 {
			return opts, errors.New("AK trust anchor has a malformed PEM block")
		}
		data = rest
		switch block.Type {
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return opts, fmt.Errorf("parsing AK root: %w", err)
			}
			opts.TrustedAKRoots = append(opts.TrustedAKRoots, cert)
		case "PUBLIC KEY":
			key, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				return opts, fmt.Errorf("parsing pinned AK: %w", err)
			}
			opts.TrustedAKs = append(opts.TrustedAKs, key)
		default:
			return opts, fmt.Errorf("unexpected PEM block %q in AK trust anchor", block.Type)
		}
	}
	if len(opts.TrustedAKs) == 0 && len(opts.TrustedAKRoots) == 0 {
		return opts, errors.New("no AK trust anchor supplied")
	}
	return opts, nil
}

func errorResult(err error) (*C.char, C.int) {
	errorResponse := map[string]interface{}{
		"error":   err.Error(),
		"success": false,
	}
	jsonBytes, _ := json.Marshal(errorResponse)
	return C.CString(string(jsonBytes)), C.int(-1)
}

//export FreeString
func FreeString(str *C.char) {
	C.free(unsafe.Pointer(str))
}

func main() {}
