package wasmverify

// The pinned module against the attestation-spec test vectors it can run. testdata/spec holds copies of the
// test-vectors/ files of github.com/confidential-dot-ai/attestation-spec at 1d476b6e4e7368f4cedc8a2f4cfa79b08b0fab75.
// Not copied: hardware.json (61 cases) feeds single predicates with no evidence, turin.json (1) has a VCEK but
// no report, and kmr.json (15) decides fields of the c8s cluster policy (role, allowlist and transcript).

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// To bump: copy these files from attestation-spec test-vectors/ at the new commit, then change the header and these.
var specVectorSHA256 = map[string]string{
	"rtlog":           "3d8ba83f78bdb5acc173cdbbb1fc1de8782e327630ef914aaa0625268b29021b",
	"tdx-quotes":      "1b8bf4f8e3c415db43889fbc46c3ecde7dff440f1297a72c6ee02013faaf11a6",
	"snp-reports":     "4de1d6c6bb0b81ced2e2bb09e772fe719b4f33fa374df66d6fa22efa94099bc2",
	"vendor-evidence": "d60e7c905073cec5685bd4089272f442928dcf1a19fcb10f283e7a5cab9815fa",
}

// outcomeAccepted is the outcome of a case the verifier accepts; any other outcome is the kind of its refusal.
const outcomeAccepted = "accepted"

// nodeBadRTLogAnswerSHA256 is Node's answer to both rtlogs with a NUL byte; the refusal does not echo the log.
const nodeBadRTLogAnswerSHA256 = "005580b98f179b121d7248bdd2f55a4281c10bbb212a1a0c9b8ddcc08d2bbcbb"

// conformanceCases are the cases the module runs, with their outcome and the SHA-256 of the raw answer Node gets
// for them from module pinnedModuleSHA256. To bump with the module: rerun each case under Node, copy the digests.
var conformanceCases = []struct {
	file             string
	name             string
	outcome          string
	nodeAnswerSHA256 string
}{
	{"rtlog", "rtlog-generic-utf8", outcomeAccepted, "8e3041dfcf242580f01ea37034c4d69d24e62df03eb77b6538f4854ce3917dd4"},
	{"rtlog", "rtlog-exact", outcomeAccepted, "09b8ab9a01bd135148c7bbd1a0928ec96f628efaf6359e4144dbd13a820e8413"},
	{"rtlog", "rtlog-kind-nul", "bad_request", nodeBadRTLogAnswerSHA256},
	{"rtlog", "rtlog-value-nul", "bad_request", nodeBadRTLogAnswerSHA256},
	{"tdx-quotes", "tdx_v4_up_to_date", outcomeAccepted, "cb22ead19b886de8a7e9d332fac97cf9596ceddd952dc5daa12163ed7fe42450"},
	{"tdx-quotes", "tdx_v4_debug_out_of_date", "policy_rejected", "8d9c22e66213305d883c88ab2616bc7d506c9a18b29b4ba99ccf36618d91e9ae"},
	{"tdx-quotes", "tdx_v5_no_matching_level", "policy_rejected", "099119c127d6f05db0c421f7845d1045dc08d436dd2af030c9cd002edd621bcf"},
	{"snp-reports", "milan_v3", outcomeAccepted, "ad49bb18e78fad49588ff62f64b8da71bf1c16d43247218f31eb68cf9b1e41bc"},
	{"snp-reports", "genoa_v5", "policy_rejected", "3d5b90ab00c6e12a5849a54450934236be13cd92741cdd5bc3100af3d581b98e"},
	{"snp-reports", "genoa_kmr_full", "policy_rejected", "0d3f3013bbe092abcf3238bd1da81f540235f4eb18801e8566126771b5b8c543"},
	{"snp-reports", "genoa_kmr_vmpl1", "policy_rejected", "8fd884f6d7ae8e1786ec46b033b4b5a2e1f701f35ac318179d70de74fefad681"},
	{"snp-reports", "genoa_kmr_forge", "policy_rejected", "dfeb36ef6b58815975a2f5914c948a0d1533826a17b78032b946623e63a29c2d"},
	{"snp-reports", "turin_v5", "policy_rejected", "5efad6512bbe4af17c309bb3d4ee19cd19cc8d24046b2b3e11a7630248e94e45"},
	{"snp-reports", "milan_v2_legacy", "verification_failed", "9db2ded6dec9294499999830f19317d4f165c92a47ead21ff15327b3b2c31ab9"},
}

type specCase struct {
	Name     string          `json:"name"`
	Input    json.RawMessage `json:"input"`
	Expected map[string]any  `json:"expected"`
}

type specVectors map[string][]specCase

// specFile is a file embedded in a case, checked against its own sha256 field.
type specFile struct {
	BodyB64 string `json:"body_b64"`
	SHA256  string `json:"sha256"`
}

func TestTheModuleMeetsTheSpecSubsetAndAnswersAsNodeDoes(t *testing.T) {
	vectors := loadSpecVectors(t)
	for _, c := range conformanceCases {
		t.Run(c.name, func(t *testing.T) {
			answer, callErr, refusal := runSpecCase(t, vectors, c.file, vectors.find(t, c.file, c.name))
			requireOutcome(t, refusal, c.outcome)
			requireNodeAnswer(t, answer, callErr, c.nodeAnswerSHA256)
		})
	}
}

// runSpecCase checks a case's spec fields through the public API; it returns the raw answer and the API's refusal.
func runSpecCase(t *testing.T, vectors specVectors, file string, c specCase) (answer []byte, callErr, refusal error) {
	switch file {
	case "rtlog":
		return runRTLogCase(t, c)
	case "tdx-quotes":
		return runTDXCase(t, c)
	case "snp-reports":
		return runSNPCase(t, vectors, c)
	}
	t.Fatalf("no runner for %s", file)
	return nil, nil, nil
}

func TestEverySpecCaseOutsideTheSubsetHasASkipReason(t *testing.T) {
	inSubset := map[string]bool{}
	for _, c := range conformanceCases {
		inSubset[c.file+"/"+c.name] = true
	}
	skipped := map[string]int{}
	for file, cases := range loadSpecVectors(t) {
		for _, c := range cases {
			if inSubset[file+"/"+c.Name] {
				continue
			}
			if skipReason(t, file, c) == "" {
				t.Errorf("%s case %s runs nowhere and has no skip reason", file, c.Name)
			}
			skipped[file]++
		}
	}
	if want := map[string]int{"rtlog": 14, "vendor-evidence": 4}; !maps.Equal(skipped, want) {
		t.Fatalf("want %v vendored cases skipped, got %v", want, skipped)
	}
}

func skipReason(t *testing.T, file string, c specCase) string {
	var input struct {
		Role            json.RawMessage `json:"role"`
		RepeatAllowlist json.RawMessage `json:"repeat_allowlist"`
	}
	decodeJSON(t, c.Input, &input)
	if file == "rtlog" && (input.Role != nil || input.RepeatAllowlist != nil) {
		return "decides a field of the c8s cluster policy (role or allowlist)"
	}
	if file == "vendor-evidence" {
		return "the module exports no call for a lone CRL; the SNP cases use these CRLs"
	}
	return ""
}

func loadSpecVectors(t *testing.T) specVectors {
	t.Helper()
	vectors := specVectors{}
	for file, want := range specVectorSHA256 {
		data := readTestFile(t, "testdata/spec/"+file+".json")
		if sha256Hex(data) != want {
			t.Fatalf("testdata/spec/%s.json differs from its pinned SHA-256", file)
		}
		var decoded struct{ Cases []specCase }
		decodeJSON(t, data, &decoded)
		vectors[file] = decoded.Cases
	}
	return vectors
}

func (v specVectors) find(t *testing.T, file, name string) specCase {
	t.Helper()
	named := func(c specCase) bool { return c.Name == name }
	i := slices.IndexFunc(v[file], named)
	if i < 0 || slices.ContainsFunc(v[file][i+1:], named) {
		t.Fatalf("%s has no single case %s", file, name)
	}
	return v[file][i]
}

func (f specFile) bytes(t *testing.T) []byte {
	t.Helper()
	body, err := base64.StdEncoding.DecodeString(f.BodyB64)
	if err != nil || "sha256:"+sha256Hex(body) != f.SHA256 {
		t.Fatalf("a spec file differs from its sha256 field %s", f.SHA256)
	}
	return body
}

func requireOutcome(t *testing.T, refusal error, outcome string) {
	t.Helper()
	var verifierRefusal *Error
	if outcome == outcomeAccepted && refusal != nil {
		t.Fatalf("want the case accepted, got %v", refusal)
	}
	if outcome != outcomeAccepted && (!errors.As(refusal, &verifierRefusal) || verifierRefusal.Kind != outcome) {
		t.Fatalf("want a %s refusal, got %v", outcome, refusal)
	}
}

type rtlogInput struct {
	RTLog struct {
		Events []json.RawMessage `json:"events"`
	} `json:"rtlog"`
}

type rtlogExpected struct {
	Steps []struct {
		Register string `json:"register"`
	} `json:"steps"`
}

func runRTLogCase(t *testing.T, c specCase) (answer []byte, callErr, refusal error) {
	var input rtlogInput
	decodeJSON(t, c.Input, &input)
	var expected rtlogExpected
	decodeJSON(t, encodeJSON(t, c.Expected), &expected)
	_, specRefuses := c.Expected["error"]
	if !specRefuses && len(expected.Steps) != len(input.RTLog.Events) {
		t.Fatalf("the spec has %d steps for %d events", len(expected.Steps), len(input.RTLog.Events))
	}
	for i, step := range expected.Steps {
		register, err := ReplayRTLog(t.Context(), encodeJSON(t, input.RTLog.Events[:i+1]))
		if err != nil || register != step.Register {
			t.Fatalf("step %d differs from the spec register (error %v)", i, err)
		}
	}
	events := encodeJSON(t, input.RTLog.Events)
	_, refusal = ReplayRTLog(t.Context(), events)
	if specRefuses != (refusal != nil) {
		t.Fatalf("the spec and the replay disagree on refusing the log (error %v)", refusal)
	}
	answer, callErr = replayAnswer(t.Context(), events)
	return answer, callErr, refusal
}

type tdxInput struct {
	Quote               string          `json:"quote"`
	AttachedCollateral  json.RawMessage `json:"attached_collateral"`
	AcceptedTCBStatuses json.RawMessage `json:"tdx_tcb_statuses"`
	EvalTime            int64           `json:"eval_time"`
}

var tdxFields = []specField{
	{"crl_ok", at("crl_ok")},
	{"debug", at("debug")},
	{"migratable", at("migratable")},
	{"tcb_status_accepted", at("tcb_status_accepted")},
	{"launch_tcb_status", at("tcb_status.tcb_status")},
	{"current_tcb_status", at("tcb_status.current_tcb_status")},
	{"module_tcb_status", at("tcb_status.module_tcb_status")},
	{"qe_tcb_status", at("tcb_status.qe_tcb_status")},
	{"collateral_current", everyCollateralCurrent},
	{"earliest_next_update", earliestNextUpdate},
	{"quote_version", quoteVersion},
}

func runTDXCase(t *testing.T, c specCase) (answer []byte, callErr, refusal error) {
	var input tdxInput
	decodeJSON(t, c.Input, &input)
	evidence := map[string]string{"quote": input.Quote}
	envelope := encodeJSON(t, map[string]any{"platform": "tdx", "evidence": evidence, "collateral": input.AttachedCollateral})
	policies := encodeJSON(t, map[string]any{"tdx": map[string]any{"accepted_tcb_statuses": input.AcceptedTCBStatuses}})
	evalTime := time.Unix(input.EvalTime, 0)
	verdict, refusal := Verify(t.Context(), envelope, policies, evalTime)
	requireSpecFields(t, c.Expected, decodeVerdict(t, verdictOf(verdict, refusal)), tdxFields)
	answer, callErr = verifyAnswer(t.Context(), envelope, policies, evalTime)
	return answer, callErr, refusal
}

type snpInput struct {
	Report     specFile        `json:"report"`
	VCEK       specFile        `json:"vcek"`
	EventLog   *specFile       `json:"event_log"`
	CallerData specFile        `json:"caller_data"`
	MinTCB     json.RawMessage `json:"min_tcb"`
	EvalTime   int64           `json:"eval_time"`
	VendorCase string          `json:"vendor_case"`
	vendor     vendorInput
}

type vendorInput struct {
	Product string   `json:"product"`
	CRL     specFile `json:"crl"`
}

var snpFields = []specField{
	{"debug", at("debug")},
	{"migrate_ma", at("migrate_ma")},
	{"min_tcb_met", at("min_tcb_met")},
	{"vmpl", at("vmpl")},
	{"reported_tcb", at("reported_tcb")},
	{"crl_current", everyCollateralCurrent},
	{"host_data_zero", hostDataZero},
}

func runSNPCase(t *testing.T, vectors specVectors, c specCase) (answer []byte, callErr, refusal error) {
	var input snpInput
	decodeJSON(t, c.Input, &input)
	decodeJSON(t, vectors.find(t, "vendor-evidence", input.VendorCase).Input, &input.vendor)
	if checksRegisters(input) {
		return runSNPRegistersCase(t, c, input)
	}
	envelope := snpEnvelopeOf(t, input)
	policies := encodeJSON(t, map[string]any{"snp": map[string]any{"min_tcb": input.MinTCB}})
	evalTime := time.Unix(input.EvalTime, 0)
	verdict, refusal := Verify(t.Context(), envelope, policies, evalTime)
	requireSNPSpecFields(t, c.Expected, input, verdictOf(verdict, refusal))
	answer, callErr = verifyAnswer(t.Context(), envelope, policies, evalTime)
	return answer, callErr, refusal
}

func checksRegisters(input snpInput) bool { return input.EventLog != nil }

func runSNPRegistersCase(t *testing.T, c specCase, input snpInput) (answer []byte, callErr, refusal error) {
	envelope := snpEnvelopeOf(t, input)
	floors := encodeJSON(t, map[string]json.RawMessage{input.vendor.Product: input.MinTCB})
	callerData := [64]byte(input.CallerData.bytes(t))
	evalTime := time.Unix(input.EvalTime, 0)
	verdict, refusal := VerifySNPRegisters(t.Context(), envelope, snpPolicies, floors, callerData, evalTime)
	var result json.RawMessage
	if verdict != nil {
		result = verdict.Result
	}
	requireSNPSpecFields(t, c.Expected, input, verdictOf(result, refusal))
	requireKMRConjunction(t, c.Expected, decodeVerdict(t, verdictOf(result, refusal)))
	answer, callErr = snpRegistersAnswer(t.Context(), envelope, snpPolicies, floors, callerData, evalTime)
	return answer, callErr, refusal
}

func snpEnvelopeOf(t *testing.T, input snpInput) []byte {
	t.Helper()
	evidence := map[string]any{
		"attestation_report": input.Report.bytes(t),
		"cert_chain":         map[string][]byte{"vcek": vcekDER(t, input.VCEK.bytes(t))},
	}
	if checksRegisters(input) {
		evidence["event_log"] = input.EventLog.bytes(t)
	}
	crl := map[string]any{"url": amdCRLURL(input.vendor.Product), "body": input.vendor.CRL.bytes(t)}
	return encodeJSON(t, map[string]any{"platform": "snp", "evidence": evidence, "collateral": []any{crl}})
}

// amdCRLURL is the AMD KDS URL of a product's CRL, under the capitalized family name such as Genoa.
func amdCRLURL(product string) string {
	return "https://kdsintf.amd.com/vcek/v1/" + strings.ToUpper(product[:1]) + product[1:] + "/crl"
}

// vcekDER takes a DER VCEK as it is, and a PEM one only as exactly one CERTIFICATE block.
func vcekDER(t *testing.T, vcek []byte) []byte {
	t.Helper()
	if !bytes.HasPrefix(vcek, []byte("-----BEGIN ")) {
		return vcek
	}
	block, rest := pem.Decode(vcek)
	if bytes.Count(vcek, []byte("-----BEGIN ")) != 1 || block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Fatal("the PEM VCEK is not exactly one CERTIFICATE block")
	}
	return block.Bytes
}

// requireSNPSpecFields requires a pre-v3 report refused without a verdict, and a newer one to match the spec.
func requireSNPSpecFields(t *testing.T, expected map[string]any, input snpInput, verdict json.RawMessage) {
	t.Helper()
	if version := reportVersion(input.Report.bytes(t)); version < 3 {
		if verdict != nil || expected["version"] != float64(version) {
			t.Fatalf("want the version %d report refused without a verdict", version)
		}
		return
	}
	requireSpecFields(t, expected, decodeVerdict(t, verdict), snpFields)
}

// reportVersion reads VERSION, the first field of an SNP report.
func reportVersion(report []byte) uint32 { return binary.LittleEndian.Uint32(report[:4]) }

// requireKMRConjunction requires report_data_match exactly when the commitment matches and registers 1 to 15 are zero.
func requireKMRConjunction(t *testing.T, expected, verdict map[string]any) {
	t.Helper()
	var kmr struct {
		CommitmentMatches *bool  `json:"commitment_matches"`
		NonzeroRegisters  *[]int `json:"nonzero_registers"`
	}
	decodeJSON(t, encodeJSON(t, expected["kmr"]), &kmr)
	if kmr.CommitmentMatches == nil || kmr.NonzeroRegisters == nil {
		t.Fatal("the spec has no kmr commitment_matches or nonzero_registers")
	}
	onlyRegister0 := !slices.ContainsFunc(*kmr.NonzeroRegisters, func(i int) bool { return i != 0 })
	if verdict["report_data_match"] != (*kmr.CommitmentMatches && onlyRegister0) {
		t.Fatal("report_data_match differs from the spec's commitment and nonzero registers")
	}
}

type specField struct {
	name string
	read func(verdict map[string]any) any
}

func requireSpecFields(t *testing.T, expected, verdict map[string]any, fields []specField) {
	t.Helper()
	for _, field := range fields {
		if want, ok := expected[field.name]; !ok || !reflect.DeepEqual(field.read(verdict), want) {
			t.Errorf("%s is missing from the spec or differs from it", field.name)
		}
	}
}

// at reads a dotted path; an absent field reads as JSON null.
func at(path string) func(map[string]any) any {
	return func(verdict map[string]any) any {
		var value any = verdict
		for _, key := range strings.Split(path, ".") {
			object, _ := value.(map[string]any)
			value = object[key]
		}
		return value
	}
}

func everyCollateralCurrent(verdict map[string]any) any {
	pieces := collateralOf(verdict)
	for _, piece := range pieces {
		if piece["current"] != true {
			return false
		}
	}
	return len(pieces) > 0
}

func earliestNextUpdate(verdict map[string]any) any {
	var nextUpdates []float64
	for _, piece := range collateralOf(verdict) {
		next, ok := piece["next_update"].(float64)
		if !ok {
			return nil
		}
		nextUpdates = append(nextUpdates, next)
	}
	if len(nextUpdates) == 0 {
		return nil
	}
	return slices.Min(nextUpdates)
}

func collateralOf(verdict map[string]any) []map[string]any {
	list, _ := verdict["collateral"].([]any)
	var pieces []map[string]any
	for _, piece := range list {
		object, _ := piece.(map[string]any)
		pieces = append(pieces, object)
	}
	return pieces
}

// hostDataZero reads SNP HOST_DATA, which the verifier reports as claims.init_data in hex.
func hostDataZero(verdict map[string]any) any {
	hexHostData, _ := at("claims.init_data")(verdict).(string)
	hostData, err := hex.DecodeString(hexHostData)
	if err != nil || len(hostData) != 32 {
		return nil
	}
	return bytes.Equal(hostData, make([]byte, 32))
}

var quoteVersions = map[string]any{"V4": 4.0, "V5Tdx10": 5.0, "V5Tdx15": 5.0}

func quoteVersion(verdict map[string]any) any {
	label, _ := at("claims.platform_data.quote_version")(verdict).(string)
	return quoteVersions[label]
}

// verdictOf returns the failed verdict a refusal carries, or else the verdict.
func verdictOf(verdict json.RawMessage, refusal error) json.RawMessage {
	var verifierRefusal *Error
	if errors.As(refusal, &verifierRefusal) {
		return verifierRefusal.Result
	}
	return verdict
}

func decodeVerdict(t *testing.T, verdict json.RawMessage) map[string]any {
	t.Helper()
	if verdict == nil {
		t.Fatal("want a verdict, got a refusal without one")
	}
	var decoded map[string]any
	decodeJSON(t, verdict, &decoded)
	return decoded
}

func decodeJSON(t *testing.T, data []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

func encodeJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func sha256Hex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}
