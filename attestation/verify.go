package attestation

import (
	"crypto"
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"

	"github.com/google/go-sev-guest/proto/sevsnp"
	sv "github.com/google/go-sev-guest/verify"
	"github.com/google/go-tdx-guest/proto/tdx"
	tv "github.com/google/go-tdx-guest/verify"
	pb "github.com/google/go-tpm-tools/proto/attest"
	tpmquote "github.com/google/go-tpm-tools/quote"
	"github.com/google/go-tpm-tools/server"
	"github.com/google/go-tpm/legacy/tpm2"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	"github.com/confidential-dot-ai/attestation-go/attestation/internal/tdxtrust"
	"github.com/confidential-dot-ai/attestation-go/attestation/tpmcommon"
)

var (
	unmarshalOptions = prototext.UnmarshalOptions{DiscardUnknown: true}
)

// VerifyAttestation verifies a remote attestation report.
// It takes the attestation bytes, format (binarypb or textproto), nonce and teeNonce.
// Returns the verified machine state or an error if verification fails.
func VerifyAttestation(attestationBytes []byte, format string, nonce []byte, teeNonce []byte) (*pb.MachineState, error) {
	return VerifyAttestationWithPCRs(attestationBytes, format, nonce, teeNonce, nil)
}

// VerifyAttestationWithPCRs is VerifyAttestation that also pins vTPM PCR
// values (SHA-256, 32 bytes) by index. The pins are checked against the
// attestation's SHA-256 quote after its AK signature, nonce and PCR digest
// verify; a pin outside that quote's signed selection, or an attestation with
// no SHA-256 quote, is refused. Nil or empty pins check nothing.
//
// The quote is trusted under the AK the attestation carries, which neither
// this path nor the TEE report binds to hardware, so the pins say what that
// AK signed, not what the TEE measured.
func VerifyAttestationWithPCRs(attestationBytes []byte, format string, nonce, teeNonce []byte, pinned map[int][]byte) (*pb.MachineState, error) {
	attestation := &pb.Attestation{}

	switch format {
	case "binarypb":
		err := proto.Unmarshal(attestationBytes, attestation)
		if err != nil {
			return nil, fmt.Errorf("fail to unmarshal attestation report: %v", err)
		}
	case "textproto":
		err := unmarshalOptions.Unmarshal(attestationBytes, attestation)
		if err != nil {
			return nil, fmt.Errorf("fail to unmarshal attestation report: %v", err)
		}
	default:
		return nil, fmt.Errorf("format should be either binarypb or textproto")
	}

	pub, err := tpm2.DecodePublic(attestation.GetAkPub())
	if err != nil {
		return nil, err
	}
	cryptoPub, err := pub.Key()
	if err != nil {
		return nil, err
	}

	ms, err := server.VerifyAttestation(attestation, server.VerifyOpts{Nonce: nonce, TrustedAKs: []crypto.PublicKey{cryptoPub}})
	if err != nil {
		return nil, fmt.Errorf("verifying TPM attestation: %w", err)
	}
	if err := checkPCRPins(attestation, cryptoPub, nonce, pinned); err != nil {
		return nil, fmt.Errorf("verifying TPM PCR pins: %w", err)
	}

	err = verifyGceTechnology(attestation, nonce, teeNonce)
	if err != nil {
		return nil, fmt.Errorf("verifying TEE attestation: %w", err)
	}

	teeMS, err := parseTEEAttestation(attestation, ms.GetPlatform().Technology)
	if err != nil {
		return nil, fmt.Errorf("failed to parse machineState from TEE attestation: %w", err)
	}
	ms.TeeAttestation = teeMS.TeeAttestation

	return ms, nil
}

// checkPCRPins re-verifies the attestation's SHA-256 quote and checks pinned
// against the PCR values it signs. server.VerifyAttestation does not say which
// quote it accepted, so the one the pins are read from is verified here.
func checkPCRPins(attestation *pb.Attestation, akPub crypto.PublicKey, nonce []byte, pinned map[int][]byte) error {
	if len(pinned) == 0 {
		return nil
	}
	for _, q := range attestation.GetQuotes() {
		if tpm2.Algorithm(q.GetPcrs().GetHash()) != tpm2.AlgSHA256 {
			continue
		}
		if err := tpmquote.Verify(q, akPub, nonce); err != nil {
			return fmt.Errorf("SHA-256 quote: %w", err)
		}
		// tpmquote.Verify requires the PCR map to hold exactly the signed
		// selection, so its keys are that selection. It hashes the values
		// concatenated, so a value of any other width could re-split the bank
		// across indices under the same digest.
		signed := make(map[int][]byte, len(q.GetPcrs().GetPcrs()))
		for idx, v := range q.GetPcrs().GetPcrs() {
			if len(v) != sha256.Size {
				return fmt.Errorf("SHA-256 quote PCR[%d] is %d bytes, want %d", idx, len(v), sha256.Size)
			}
			signed[int(idx)] = v
		}
		selected := slices.Sorted(maps.Keys(signed))
		return tpmcommon.CheckPCRPins(selected, func(i int) ([]byte, error) { return signed[i], nil }, pinned)
	}
	return fmt.Errorf("attestation carries no SHA-256 quote")
}

// parseTEEAttestation parses a machineState from TeeAttestation.
// For now it simply populates the machineState TeeAttestation field with the verified TDX/SNP data.
// In long term, it should parse a full machineState from TeeAttestation.
func parseTEEAttestation(attestation *pb.Attestation, tech pb.GCEConfidentialTechnology) (*pb.MachineState, error) {
	switch tech {
	case pb.GCEConfidentialTechnology_AMD_SEV_SNP:
		tee, ok := attestation.TeeAttestation.(*pb.Attestation_SevSnpAttestation)
		if !ok {
			return nil, fmt.Errorf("TEE attestation is %T, expected a SevSnpAttestation", attestation.GetTeeAttestation())
		}
		return &pb.MachineState{
			TeeAttestation: &pb.MachineState_SevSnpAttestation{
				SevSnpAttestation: proto.Clone(tee.SevSnpAttestation).(*sevsnp.Attestation),
			}}, nil
	case pb.GCEConfidentialTechnology_INTEL_TDX:
		tee, ok := attestation.TeeAttestation.(*pb.Attestation_TdxAttestation)
		if !ok {
			return nil, fmt.Errorf("TEE attestation is %T, expected a TdxAttestation", attestation.GetTeeAttestation())
		}
		return &pb.MachineState{
			TeeAttestation: &pb.MachineState_TdxAttestation{
				TdxAttestation: proto.Clone(tee.TdxAttestation).(*tdx.QuoteV4),
			}}, nil
	default:
		return &pb.MachineState{}, nil
	}
}

func verifyGceTechnology(attestation *pb.Attestation, nonce []byte, teeNonce []byte) error {
	if attestation.GetTeeAttestation() == nil {
		return nil
	}

	switch attestation.GetTeeAttestation().(type) {
	case *pb.Attestation_TdxAttestation:
		trustedRoots, err := tdxtrust.IntelSGXRootCAPool()
		if err != nil {
			return fmt.Errorf("initialize Intel TDX trust root: %w", err)
		}
		verification := tv.DefaultOptions()
		verification.TrustedRoots = trustedRoots
		var tdxOpts *verifyTdxOpts
		if len(teeNonce) != 0 {
			tdxOpts = &verifyTdxOpts{
				Validation:   tdxDefaultValidateOpts(teeNonce),
				Verification: verification,
			}
		} else {
			tdxOpts = &verifyTdxOpts{
				Validation:   tdxDefaultValidateOpts(nonce),
				Verification: verification,
			}
		}
		tee, ok := attestation.TeeAttestation.(*pb.Attestation_TdxAttestation)
		if !ok {
			return fmt.Errorf("TEE attestation is %T, expected a TdxAttestation", attestation.GetTeeAttestation())
		}
		return verifyTdxAttestation(tee.TdxAttestation, tdxOpts)

	case *pb.Attestation_SevSnpAttestation:
		var snpOpts *verifySnpOpts
		if len(teeNonce) != 0 {
			snpOpts = &verifySnpOpts{
				Validation:   sevSnpDefaultValidateOpts(teeNonce),
				Verification: &sv.Options{},
			}
		} else {
			snpOpts = &verifySnpOpts{
				Validation:   sevSnpDefaultValidateOpts(nonce),
				Verification: &sv.Options{},
			}
		}
		tee, ok := attestation.TeeAttestation.(*pb.Attestation_SevSnpAttestation)
		if !ok {
			return fmt.Errorf("TEE attestation is %T, expected a SevSnpAttestation", attestation.GetTeeAttestation())
		}
		return verifySevSnpAttestation(tee.SevSnpAttestation, snpOpts)

	default:
		return fmt.Errorf("unknown attestation type: %T", attestation.GetTeeAttestation())
	}
}
