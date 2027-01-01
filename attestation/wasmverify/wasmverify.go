// Package wasmverify verifies TEE evidence with the attestation-rs verifier,
// run in pure Go from a pinned WebAssembly module that imports nothing.
//
// The module is a reproducible build of attestation-rs 093bea3 with rustc 1.95.0, in crates/attestation-wasm:
// RUSTFLAGS="--remap-path-prefix=$HOME/.cargo=/cargo --remap-path-prefix=<attestation-rs checkout>=/src"
// cargo build --locked --release --target wasm32-unknown-unknown --no-default-features --features raw.
package wasmverify

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

//go:embed attestation_wasm_raw.wasm
var pinnedModule string

// To bump: rebuild as in the package doc, copy target/wasm32-unknown-unknown/release/attestation_wasm.wasm
// here as attestation_wasm_raw.wasm, regenerate THIRD_PARTY_NOTICES for it, and change this digest with it.
const pinnedModuleSHA256 = "48d65f2a2678636907d9207b93f722fb64fdbed3f07f35dfa5d59de5c50db755"

// attestation_alloc returns this for an empty length or one over the verifier's 10 MiB limit.
const refusedAllocation = 0

const (
	evalTimeBeforeEpoch      = "evalTime is before the Unix epoch"
	emptyOrOversizedArgument = "an argument is empty or larger than 10 MiB"
)

var (
	errModuleNotPinned = errors.New("wasmverify: the embedded module does not match its pinned digest")
	errMalformedAnswer = errors.New("wasmverify: the verifier's answer is malformed")
)

// Error is a refusal from the verifier. Kind is open: callers must not treat an unknown kind as a known one.
// A policy_rejected refusal lists the broken rules in Failures and carries the failed verdict in Result.
type Error struct {
	Kind     string          `json:"kind"`
	Message  string          `json:"message"`
	Failures []string        `json:"failures,omitempty"`
	Result   json.RawMessage `json:"result,omitempty"`
}

func (e *Error) Error() string {
	return e.Kind + ": " + e.Message
}

// Verify checks TEE evidence with its attached collateral against the relying party's policies
// at evalTime, the only clock the verifier reads. Both inputs are JSON in the attestation-rs schema.
// A nil error means the evidence passed every rule of policies, and the verdict is the verifier's JSON.
// A refusal is an *Error. Cancelling ctx stops a running call.
func Verify(ctx context.Context, envelope, policies []byte, evalTime time.Time) (json.RawMessage, error) {
	answer, err := verifyAnswer(ctx, envelope, policies, evalTime)
	if err != nil {
		return nil, err
	}
	return decodeAnswer(answer)
}

// ReplayRTLog replays a JSON array of confos-rtlog/v1 {kind, value} events, as attestation-spec
// defines them, and returns the resulting register in hex.
func ReplayRTLog(ctx context.Context, events []byte) (string, error) {
	answer, err := replayAnswer(ctx, events)
	if err != nil {
		return "", err
	}
	register, err := decodeAnswer(answer)
	if err != nil {
		return "", err
	}
	var hexRegister string
	if err := json.Unmarshal(register, &hexRegister); err != nil {
		return "", fmt.Errorf("%w: the replayed register is not a string: %w", errMalformedAnswer, err)
	}
	return hexRegister, nil
}

// VerifySNPRegisters verifies SEV-SNP evidence whose REPORT_DATA commits to callerData and the first
// UngroundedRegisters.EventCount entries of its event log, with registers 1 to 15 zero; later entries are
// not authenticated. It checks the evidence at evalTime against policies, which must not pin what this mode
// decides, and floors, a minimum TCB per processor family, both JSON as attestation-rs
// verify_attached_current_snp_registers defines them. A refusal is an *Error, as in Verify.
func VerifySNPRegisters(
	ctx context.Context,
	envelope []byte,
	policies []byte,
	floors []byte,
	callerData [64]byte,
	evalTime time.Time,
) (*SNPRegistersVerdict, error) {
	answer, err := snpRegistersAnswer(ctx, envelope, policies, floors, callerData, evalTime)
	if err != nil {
		return nil, err
	}
	return decodeSNPRegistersVerdict(answer)
}

// SNPRegistersVerdict is an accepted verdict and, beside it, the guest's claimed registers, which no measurement grounds.
type SNPRegistersVerdict struct {
	Result              json.RawMessage     `json:"result"`
	UngroundedRegisters UngroundedRegisters `json:"ungrounded_registers"`
}

// UngroundedRegisters is the guest's claim: compare Register0 with ReplayRTLog over the events you expect.
type UngroundedRegisters struct {
	EventCount uint32 `json:"event_count"`
	Register0  string `json:"register_0"`
}

func verifyAnswer(ctx context.Context, envelope, policies []byte, evalTime time.Time) ([]byte, error) {
	if evalTime.Unix() < 0 {
		return nil, badRequest(evalTimeBeforeEpoch)
	}
	instance, err := newInstance(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = instance.Close(ctx) }()
	params, err := writeArguments(ctx, instance, envelope, policies)
	if err != nil {
		return nil, err
	}
	params = append(params, uint64(evalTime.Unix()))
	return invoke(ctx, instance, "attestation_verify_attached_current", params...)
}

func replayAnswer(ctx context.Context, events []byte) ([]byte, error) {
	instance, err := newInstance(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = instance.Close(ctx) }()
	params, err := writeArguments(ctx, instance, events)
	if err != nil {
		return nil, err
	}
	return invoke(ctx, instance, "attestation_replay_rtlog", params...)
}

func snpRegistersAnswer(
	ctx context.Context,
	envelope []byte,
	policies []byte,
	floors []byte,
	callerData [64]byte,
	evalTime time.Time,
) ([]byte, error) {
	if evalTime.Unix() < 0 {
		return nil, badRequest(evalTimeBeforeEpoch)
	}
	instance, err := newInstance(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = instance.Close(ctx) }()
	params, err := writeArguments(ctx, instance, envelope, policies, floors)
	if err != nil {
		return nil, err
	}
	callerDataPtr, err := writeArgument(ctx, instance, callerData[:])
	if err != nil {
		return nil, err
	}
	params = append(params, uint64(callerDataPtr), uint64(evalTime.Unix()))
	return invoke(ctx, instance, "attestation_verify_attached_current_snp_registers", params...)
}

type verifier struct {
	runtime wazero.Runtime
	module  wazero.CompiledModule
}

var compilePinnedModuleOnce = sync.OnceValues(func() (*verifier, error) {
	return compileIfPinned(pinnedModule)
})

func compileIfPinned(module string) (*verifier, error) {
	if err := checkPin(module); err != nil {
		return nil, err
	}
	ctx := context.Background()
	runtime := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithCloseOnContextDone(true))
	compiled, err := runtime.CompileModule(ctx, []byte(module))
	if err != nil {
		_ = runtime.Close(ctx)
		return nil, fmt.Errorf("wasmverify: compile the pinned module: %w", err)
	}
	return &verifier{
		runtime: runtime,
		module:  compiled,
	}, nil
}

func checkPin(module string) error {
	digest := sha256.Sum256([]byte(module))
	if hex.EncodeToString(digest[:]) != pinnedModuleSHA256 {
		return errModuleNotPinned
	}
	return nil
}

// newInstance returns a fresh instance; closing it discards all its memory, so no buffer is freed.
func newInstance(ctx context.Context) (api.Module, error) {
	v, err := compilePinnedModuleOnce()
	if err != nil {
		return nil, err
	}
	// INVARIANT: instances are anonymous; wazero refuses a second live instance with the same name.
	instance, err := v.runtime.InstantiateModule(ctx, v.module, wazero.NewModuleConfig().WithName(""))
	if err != nil {
		return nil, fmt.Errorf("wasmverify: instantiate the module: %w", err)
	}
	return instance, nil
}

// writeArguments copies each input into its own module buffer and returns the pointer and length of each.
func writeArguments(ctx context.Context, instance api.Module, inputs ...[]byte) ([]uint64, error) {
	var params []uint64
	for _, input := range inputs {
		ptr, err := writeArgument(ctx, instance, input)
		if err != nil {
			return nil, err
		}
		params = append(params, uint64(ptr), uint64(len(input)))
	}
	return params, nil
}

func writeArgument(ctx context.Context, instance api.Module, input []byte) (uint32, error) {
	results, err := instance.ExportedFunction("attestation_alloc").Call(ctx, uint64(len(input)))
	if err != nil {
		return 0, fmt.Errorf("wasmverify: attestation_alloc: %w", err)
	}
	ptr := uint32(results[0])
	if ptr == refusedAllocation {
		return 0, badRequest(emptyOrOversizedArgument)
	}
	if !instance.Memory().Write(ptr, input) {
		return 0, errors.New("wasmverify: an argument buffer lies outside the module's memory")
	}
	return ptr, nil
}

// invoke copies the answer out: Memory().Read returns a view that Close invalidates.
func invoke(ctx context.Context, instance api.Module, export string, params ...uint64) ([]byte, error) {
	results, err := instance.ExportedFunction(export).Call(ctx, params...)
	if err != nil {
		return nil, fmt.Errorf("wasmverify: %s: %w", export, err)
	}
	ptr, length := unpackAnswer(results[0])
	view, ok := instance.Memory().Read(ptr, length)
	if !ok {
		return nil, errors.New("wasmverify: the answer lies outside the module's memory")
	}
	return bytes.Clone(view), nil
}

// unpackAnswer splits an export's result into the answer's pointer (high half) and length (low half).
func unpackAnswer(packed uint64) (ptr, length uint32) {
	return uint32(packed >> 32), uint32(packed)
}

type answerJSON struct {
	OK    json.RawMessage `json:"ok"`
	Error *Error          `json:"error"`
}

// decodeAnswer returns the ok value of an answer, or its error as an *Error.
func decodeAnswer(answer []byte) (json.RawMessage, error) {
	decoded, err := parseAnswer(answer)
	if err != nil {
		return nil, err
	}
	if isAccepted(decoded) {
		return decoded.OK, nil
	}
	if isRefused(decoded) {
		return nil, decoded.Error
	}
	return nil, fmt.Errorf("%w: it does not hold exactly one of ok and error", errMalformedAnswer)
}

func parseAnswer(answer []byte) (answerJSON, error) {
	var decoded answerJSON
	decoder := json.NewDecoder(bytes.NewReader(answer))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return answerJSON{}, fmt.Errorf("%w: %w", errMalformedAnswer, err)
	}
	if dataFollows(decoder) {
		return answerJSON{}, fmt.Errorf("%w: data follows the answer", errMalformedAnswer)
	}
	return decoded, nil
}

// dataFollows reports whether anything but JSON whitespace is left to decode.
func dataFollows(decoder *json.Decoder) bool {
	_, err := decoder.Token()
	return !errors.Is(err, io.EOF)
}

func isAccepted(decoded answerJSON) bool {
	return hasOKValue(decoded) && decoded.Error == nil
}

func isRefused(decoded answerJSON) bool {
	return decoded.Error != nil && !hasOKValue(decoded)
}

// hasOKValue treats "ok": null as absent: json.RawMessage keeps a JSON null as the bytes "null".
func hasOKValue(decoded answerJSON) bool {
	return decoded.OK != nil && string(decoded.OK) != "null"
}

type snpRegistersVerdictJSON struct {
	Result              json.RawMessage          `json:"result"`
	UngroundedRegisters *ungroundedRegistersJSON `json:"ungrounded_registers"`
}

type ungroundedRegistersJSON struct {
	EventCount *uint32 `json:"event_count"`
	Register0  *string `json:"register_0"`
}

func decodeSNPRegistersVerdict(answer []byte) (*SNPRegistersVerdict, error) {
	accepted, err := decodeAnswer(answer)
	if err != nil {
		return nil, err
	}
	var decoded snpRegistersVerdictJSON
	decoder := json.NewDecoder(bytes.NewReader(accepted))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return nil, fmt.Errorf("%w: %w", errMalformedAnswer, err)
	}
	if !holdsResultAndRegisters(decoded) {
		return nil, fmt.Errorf("%w: it does not hold both a result and the registers", errMalformedAnswer)
	}
	return &SNPRegistersVerdict{
		Result: decoded.Result,
		UngroundedRegisters: UngroundedRegisters{
			EventCount: *decoded.UngroundedRegisters.EventCount,
			Register0:  *decoded.UngroundedRegisters.Register0,
		},
	}, nil
}

func holdsResultAndRegisters(decoded snpRegistersVerdictJSON) bool {
	return decoded.Result != nil && string(decoded.Result) != "null" && holdsBothRegisterFields(decoded.UngroundedRegisters)
}

func holdsBothRegisterFields(registers *ungroundedRegistersJSON) bool {
	return registers != nil && registers.EventCount != nil && registers.Register0 != nil
}

func badRequest(message string) *Error {
	return &Error{
		Kind:    "bad_request",
		Message: message,
	}
}
