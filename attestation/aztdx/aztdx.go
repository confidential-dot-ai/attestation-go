// Package aztdx verifies Azure TDX ("az-tdx") attestation evidence: an HCL
// envelope wrapping a TD report plus a separate Intel DCAP TD quote and a vTPM
// quote. It mirrors attestation-rs's az_tdx verifier — the TDX DCAP layer is
// delegated to the tdx package, and the Azure vTPM freshness chain (where the
// per-request nonce lives, since the TD report_data binds the vTPM AK) is
// handled by tpmcommon:
//
//	TD quote (Intel-signed) -> report_data == SHA-256(var_data)
//	    -> AK pub (from var_data) -> TPM quote signature
//	        -> quote extraData == nonce
package aztdx

import (
	"encoding/json"
	"fmt"

	"github.com/confidential-dot-ai/attestation-go/attestation/tdx"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/attestation/tpmcommon"
)

// azTdxEvidence is the inner az-tdx evidence payload.
type azTdxEvidence struct {
	HCLReport string                 `json:"hcl_report"`
	TDQuote   string                 `json:"td_quote"`
	Version   int                    `json:"version"`
	TPMQuote  *tpmcommon.RawTPMQuote `json:"tpm_quote"`
}

// checkFieldSizes bounds each evidence field. The dispatcher already caps the
// whole envelope, but VerifyEvidence is exported and may be called directly.
// Mirrors attestation-rs's check_field_size calls in az_tdx::verify.
func checkFieldSizes(ev azTdxEvidence) error {
	if err := teetypes.CheckFieldSize("hcl_report", len(ev.HCLReport)); err != nil {
		return fmt.Errorf("az-tdx: %w", err)
	}
	if err := teetypes.CheckFieldSize("td_quote", len(ev.TDQuote)); err != nil {
		return fmt.Errorf("az-tdx: %w", err)
	}
	if ev.TPMQuote != nil {
		if err := teetypes.CheckFieldSize("tpm_quote.message", len(ev.TPMQuote.Message)); err != nil {
			return fmt.Errorf("az-tdx: %w", err)
		}
		if err := teetypes.CheckFieldSize("tpm_quote.signature", len(ev.TPMQuote.Signature)); err != nil {
			return fmt.Errorf("az-tdx: %w", err)
		}
	}
	return nil
}

// decode pulls the HCL report, raw TD quote bytes, and decoded vTPM quote out of
// an az-tdx evidence payload, enforcing the required tpm_quote and TDX report
// type.
func decode(ev azTdxEvidence) (*tpmcommon.HCLReport, []byte, *tpmcommon.TPMQuote, error) {
	if ev.TPMQuote == nil {
		return nil, nil, nil, fmt.Errorf("az-tdx evidence is missing the required tpm_quote")
	}
	hclBytes, err := tpmcommon.DecodeBase64URL(ev.HCLReport)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decoding hcl_report: %w", err)
	}
	hcl, err := tpmcommon.ParseHCLReport(hclBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	if hcl.ReportType != tpmcommon.HCLReportTypeTDX {
		return nil, nil, nil, fmt.Errorf("HCL report_type is %d (expected %d for TDX)", hcl.ReportType, tpmcommon.HCLReportTypeTDX)
	}
	tdQuoteBytes, err := tpmcommon.DecodeBase64URL(ev.TDQuote)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decoding td_quote: %w", err)
	}
	quote, err := tpmcommon.DecodeTPMQuote(ev.TPMQuote)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decoding tpm_quote: %w", err)
	}
	return hcl, tdQuoteBytes, quote, nil
}

// VerifyEvidence verifies the inner az-tdx evidence payload end to end against
// params: the vTPM trust chain, the Intel TDX DCAP quote, the var_data binding,
// and (when requested) nonce freshness and init-data. opts tunes the DCAP layer
// (collateral, verification time). Mirrors attestation-rs
// az_tdx::verify::verify_evidence.
func VerifyEvidence(inner []byte, params teetypes.VerifyParams, opts tdx.Options) (*teetypes.VerificationResult, error) {
	if err := params.CheckMeasurementRegisters(teetypes.PlatformAzTDX); err != nil {
		return nil, fmt.Errorf("az-tdx: %w", err)
	}
	var ev azTdxEvidence
	if err := json.Unmarshal(inner, &ev); err != nil {
		return nil, fmt.Errorf("parsing az-tdx evidence: %w", err)
	}
	if ev.Version != 1 {
		return nil, fmt.Errorf("unsupported az-tdx evidence version: %d", ev.Version)
	}
	if err := checkFieldSizes(ev); err != nil {
		return nil, err
	}

	hcl, tdQuoteBytes, quote, err := decode(ev)
	if err != nil {
		return nil, err
	}

	// TPM layer: the AK (from var_data) signs the quote; the quote's nonce and
	// PCR digest are checked. The AK binds to the TD report below.
	if err := tpmcommon.VerifyTPMSignature(quote.Signature, quote.Message, hcl.VarData); err != nil {
		return nil, fmt.Errorf("az-tdx vTPM: %w", err)
	}
	reportDataMatch, err := tpmcommon.CheckReportData(quote.Message, params.ExpectedReportData)
	if err != nil {
		return nil, fmt.Errorf("az-tdx vTPM: %w", err)
	}
	if err := tpmcommon.VerifyTPMPCRs(quote.Message, quote.PCRs); err != nil {
		return nil, fmt.Errorf("az-tdx vTPM: %w", err)
	}

	// TDX DCAP layer: verify the TD quote. Forward every param to the HW layer
	// EXCEPT the three that bind at the vTPM layer rather than the TD report: the
	// nonce (ExpectedReportData, checked against the TPM quote's extraData above),
	// init-data (ExpectedInitDataHash, checked against PCR[8]) and the PCR pins.
	// Deriving from params and nulling only those is fail-safe — a future
	// HW-property field (e.g. the launch measurement MR_TD and RTMRs, which live
	// in the TD report) flows through by default instead of being silently
	// dropped.
	hwParams := params
	hwParams.ExpectedReportData = nil
	hwParams.ExpectedInitDataHash = nil
	hwParams.ExpectedPCRs = nil
	hw, err := tdx.VerifyQuoteBytes(tdQuoteBytes, hwParams, teetypes.PlatformAzTDX, opts)
	if err != nil {
		return nil, err
	}

	// Bind the vTPM AK material into the TD report (report_data[:32] == SHA-256).
	if err := tpmcommon.VerifyHCLVarDataBinding(hw.Claims.ReportData, hcl.VarData); err != nil {
		return nil, err
	}
	initDataMatch, err := tpmcommon.CheckInitData(quote.Message, quote.PCRs, params.ExpectedInitDataHash)
	if err != nil {
		return nil, err
	}
	pcrsMatch, err := tpmcommon.CheckPCRs(quote.Message, quote.PCRs, params.ExpectedPCRs)
	if err != nil {
		return nil, err
	}

	tpmcommon.ApplyTPMClaims(&hw.Claims, quote.PCRs, quote.Message)
	hw.ReportDataMatch = reportDataMatch
	hw.InitDataMatch = initDataMatch
	hw.PCRsMatch = pcrsMatch
	return hw, nil
}
