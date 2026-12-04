package attestation

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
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

// VerifyOptions configures VerifyAttestationWithOptions.
type VerifyOptions struct {
	// Nonce is the nonce the TPM quotes must carry.
	Nonce []byte
	// TEENonce is the report data the TEE report must carry. If empty, Nonce is used.
	TEENonce []byte
	// TrustedAKs pins the attestation keys to accept, typically enrolled out of
	// band. Never derive them from the evidence being verified.
	TrustedAKs []crypto.PublicKey
	// TrustedAKRoots are CA roots that must sign the AK certificate in the
	// evidence, for example server.GceEKRoots. Exactly one of TrustedAKs and
	// TrustedAKRoots must be set.
	TrustedAKRoots []*x509.Certificate
	// AKIntermediates are extra intermediates for the AK certificate chain, for
	// example server.GceEKIntermediates.
	AKIntermediates []*x509.Certificate
	// AllowNoTEE accepts evidence whose event log declares neither SEV-SNP nor
	// TDX and that carries no TEE report. Evidence from an SEV-SNP or TDX
	// machine still needs its report.
	AllowNoTEE bool
	// ExpectedPCRs pins vTPM PCR values (SHA-256, 32 bytes) by index. They are
	// checked against the SHA-256 quote, verified under the anchored AK; a pin
	// outside that quote's signed selection, or evidence with no SHA-256
	// quote, is refused. Nil or empty pins check nothing.
	ExpectedPCRs map[int][]byte
}

// VerifyAttestationWithOptions verifies a go-tpm-tools attestation, in binarypb
// or textproto format, and returns the verified machine state. The attestation
// key must match opts.TrustedAKs or chain to opts.TrustedAKRoots; the AkPub
// carried in the evidence is never trusted on its own.
func VerifyAttestationWithOptions(attestationBytes []byte, format string, opts VerifyOptions) (*pb.MachineState, error) {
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

	ms, err := server.VerifyAttestation(attestation, server.VerifyOpts{
		Nonce:             opts.Nonce,
		TrustedAKs:        opts.TrustedAKs,
		TrustedRootCerts:  opts.TrustedAKRoots,
		IntermediateCerts: opts.AKIntermediates,
	})
	if err != nil {
		return nil, fmt.Errorf("verifying TPM attestation: %w", err)
	}
	if len(opts.ExpectedPCRs) > 0 {
		ak, err := anchoredAK(attestation, opts)
		if err != nil {
			return nil, fmt.Errorf("verifying TPM PCR pins: %w", err)
		}
		if err := checkPCRPins(attestation, ak, opts.Nonce, opts.ExpectedPCRs); err != nil {
			return nil, fmt.Errorf("verifying TPM PCR pins: %w", err)
		}
	}

	err = verifyGceTechnology(attestation, opts.Nonce, opts.TEENonce, opts.AllowNoTEE)
	if err != nil {
		return nil, fmt.Errorf("verifying TEE attestation: %w", err)
	}

	teeMS, err := parseTEEAttestation(attestation, ms.GetPlatform().GetTechnology(), opts.AllowNoTEE)
	if err != nil {
		return nil, fmt.Errorf("failed to parse machineState from TEE attestation: %w", err)
	}
	ms.TeeAttestation = teeMS.TeeAttestation

	return ms, nil
}

// anchoredAK returns the key server.VerifyAttestation checked the quotes
// under, once it has accepted the attestation. As upstream does, it picks the
// key by trust mode, not by what the evidence carries: with roots, the AK
// certificate's key (AkPub is ignored); with pinned AKs, AkPub (any AK
// certificate is ignored).
func anchoredAK(attestation *pb.Attestation, opts VerifyOptions) (crypto.PublicKey, error) {
	if len(opts.TrustedAKRoots) > 0 {
		cert, err := x509.ParseCertificate(attestation.GetAkCert())
		if err != nil {
			return nil, fmt.Errorf("parsing AK certificate: %w", err)
		}
		return cert.PublicKey, nil
	}
	pub, err := tpm2.DecodePublic(attestation.GetAkPub())
	if err != nil {
		return nil, fmt.Errorf("decoding AK public area: %w", err)
	}
	return pub.Key()
}

// checkPCRPins re-verifies the attestation's SHA-256 quote under ak and checks
// pinned against the PCR values it signs. server.VerifyAttestation does not say
// which quote it accepted, so the one the pins are read from is verified here.
func checkPCRPins(attestation *pb.Attestation, ak crypto.PublicKey, nonce []byte, pinned map[int][]byte) error {
	for _, q := range attestation.GetQuotes() {
		if tpm2.Algorithm(q.GetPcrs().GetHash()) != tpm2.AlgSHA256 {
			continue
		}
		if err := tpmquote.Verify(q, ak, nonce); err != nil {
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
func parseTEEAttestation(attestation *pb.Attestation, tech pb.GCEConfidentialTechnology, allowNoTEE bool) (*pb.MachineState, error) {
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
		if !allowNoTEE {
			return nil, fmt.Errorf("event log declares confidential technology %v, want AMD_SEV_SNP or INTEL_TDX", tech)
		}
		return &pb.MachineState{}, nil
	}
}

func verifyGceTechnology(attestation *pb.Attestation, nonce []byte, teeNonce []byte, allowNoTEE bool) error {
	if attestation.GetTeeAttestation() == nil {
		if allowNoTEE {
			return nil
		}
		return errors.New("no TEE report in evidence")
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
