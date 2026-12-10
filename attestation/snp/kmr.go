package snp

// Kernel measurement registers, ported from attestation-rs
// snp::measurement_registers. A guest kernel with the provider holds 16
// SHA-384 registers and a log of every extend, and writes H || C into the
// REPORT_DATA of every report it requests:
//
//	H = event_count (u32 LE) || 12 zero bytes
//	C = SHA-384("snp-kmr-v1" || H || R[0] || ... || R[15] || caller_data)
//
// caller_data is the 64 bytes the requester asked for. Registers start at
// zero, an extend with digest d is R[i] = SHA-384(R[i] || d), and each log
// entry is i (one byte) || d (48 bytes).
//
// The kernel, not the platform, holds the registers: code running in it can
// reset them and rewrite the log. Their history holds only while the guest
// kernel of the pinned image is uncompromised, unlike TDX RTMR[3].

import (
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/google/go-sev-guest/abi"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// EventLogPath is where a guest kernel with measurement registers exposes its
// event log. Kernels without the provider have no such file.
const EventLogPath = "/sys/class/misc/sev-guest/event_log"

const (
	kmrRegisterSize = sha512.Size384
	kmrEntrySize    = 1 + kmrRegisterSize
	kmrTag          = "snp-kmr-v1"
)

// maxEventLogSize is the longest raw log whose base64 fits
// teetypes.MaxEvidenceFieldSize, so a log a verifier would refuse is never
// attached.
const maxEventLogSize = teetypes.MaxEvidenceFieldSize / 4 * 3

type kmrRegisters [teetypes.MeasurementRegisterCount][kmrRegisterSize]byte

// AttachEventLog reads the guest kernel's measurement register event log from
// path (EventLogPath outside tests) into ev. Call it right after requesting
// the report: the log only grows, so one read afterwards holds the prefix the
// report commits to. A missing file is a kernel without the provider and
// leaves ev unchanged; any other read error is returned.
func AttachEventLog(ev *SnpEvidence, path string) error {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("snp: read event log: %w", err)
	}
	defer func() { _ = f.Close() }() // read-only: a close error loses nothing
	log, err := io.ReadAll(io.LimitReader(f, maxEventLogSize+1))
	if err != nil {
		return fmt.Errorf("snp: read event log %s: %w", path, err)
	}
	if len(log) > maxEventLogSize {
		return fmt.Errorf("snp: event log %s exceeds %d bytes", path, maxEventLogSize)
	}
	ev.EventLog = base64.StdEncoding.EncodeToString(log)
	return nil
}

// checkKMRParams refuses measurement register params that cannot be applied,
// before any collateral is fetched. VMPL 0, which attestation-rs also
// requires here, is enforced on every report.
func checkKMRParams(params teetypes.VerifyParams, platform teetypes.PlatformType) error {
	expected := params.ExpectedMeasurementRegisters
	if expected == nil {
		return nil
	}
	if err := params.CheckMeasurementRegisters(platform); err != nil {
		return fmt.Errorf("snp: %w", err)
	}
	if len(expected) > teetypes.MeasurementRegisterCount || len(params.ExpectedReportData) != 64 || params.ExpectedLaunchDigest == nil {
		return fmt.Errorf("snp: measurement registers need at most %d values, a 64-byte expected report data and an expected launch digest", teetypes.MeasurementRegisterCount)
	}
	for i, r := range expected {
		if len(r) != kmrRegisterSize {
			return fmt.Errorf("snp: expected measurement register %d is %d bytes, want %d", i, len(r), kmrRegisterSize)
		}
	}
	return nil
}

// ReplayEventLog returns the registers ev claims: its event log replayed up
// to the event count its report's REPORT_DATA names. Nothing here is
// verified. It exists for a caller that checks a register through
// runtimemeasure (a journal that may run ahead of the report) rather than by
// value: pass these as VerifyParams.ExpectedMeasurementRegisters, so the
// verifier checks the signed report commits to them, then decide with
// runtimemeasure.VerifyBindingWith or MatchBindingPrefixWith. Those decide
// one register; the others, and all of them when pinned alone, accept
// whatever the guest measured. Even verified, they hold only while the guest
// kernel is uncompromised.
func ReplayEventLog(ev SnpEvidence) (*teetypes.MeasurementRegisters, error) {
	if err := teetypes.CheckFieldSize("attestation_report", len(ev.AttestationReport)); err != nil {
		return nil, fmt.Errorf("snp: %w", err)
	}
	reportBytes, err := base64.StdEncoding.DecodeString(ev.AttestationReport)
	if err != nil {
		return nil, fmt.Errorf("snp: decoding attestation_report: %w", err)
	}
	report, err := abi.ReportToProto(reportBytes)
	if err != nil {
		return nil, fmt.Errorf("snp: parsing report: %w", err)
	}
	log, err := decodeEventLog(ev.EventLog)
	if err != nil {
		return nil, err
	}
	eventCount := binary.LittleEndian.Uint32(report.GetReportData()[:4])
	registers, ok, err := replayKMR(log, eventCount)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("snp: event log holds %d entries, fewer than the %d the report names", len(log)/kmrEntrySize, eventCount)
	}
	return registers.claims(eventCount), nil
}

func decodeEventLog(eventLog string) ([]byte, error) {
	if err := teetypes.CheckFieldSize("event_log", len(eventLog)); err != nil {
		return nil, fmt.Errorf("snp: %w", err)
	}
	log, err := base64.StdEncoding.Strict().DecodeString(eventLog)
	if err != nil {
		return nil, fmt.Errorf("snp: decoding event_log: %w", err)
	}
	return log, nil
}

// checkMeasurementRegisters requires reportData to commit to the base64
// eventLog and callerData, and the replayed registers to equal expected.
func checkMeasurementRegisters(reportData []byte, eventLog string, callerData []byte, expected [][]byte) (*teetypes.MeasurementRegisters, error) {
	log, err := decodeEventLog(eventLog)
	if err != nil {
		return nil, err
	}
	registers, err := verifyKMR([64]byte(reportData), log, [64]byte(callerData))
	if err != nil {
		return nil, err
	}
	if registers == nil {
		return nil, errors.New("snp: REPORT_DATA does not commit to the event log and the expected report data")
	}
	var zero [kmrRegisterSize]byte
	for i, got := range registers.Registers {
		want := zero[:]
		if i < len(expected) {
			want = expected[i]
		}
		if subtle.ConstantTimeCompare(got, want) != 1 {
			return nil, fmt.Errorf("snp: measurement register %d does not match", i)
		}
	}
	return registers, nil
}

// kmrReportData is the REPORT_DATA a kernel with eventCount events, these
// registers and callerData writes.
func kmrReportData(eventCount uint32, registers *kmrRegisters, callerData [64]byte) [64]byte {
	var out [64]byte
	binary.LittleEndian.PutUint32(out[:4], eventCount)
	c := sha512.New384()
	c.Write([]byte(kmrTag))
	c.Write(out[:16])
	for _, r := range registers {
		c.Write(r[:])
	}
	c.Write(callerData[:])
	c.Sum(out[16:16])
	return out
}

// replayKMR replays the first eventCount entries of log from zero registers;
// ok is false when the log has fewer entries. A log that is not whole entries
// naming registers 0 to 15 is malformed, whatever the count.
func replayKMR(log []byte, eventCount uint32) (registers *kmrRegisters, ok bool, err error) {
	if len(log)%kmrEntrySize != 0 {
		return nil, false, fmt.Errorf("snp: event log length %d is not whole entries", len(log))
	}
	for at := 0; at < len(log); at += kmrEntrySize {
		if int(log[at]) >= teetypes.MeasurementRegisterCount {
			return nil, false, fmt.Errorf("snp: event log names register %d, above %d", log[at], teetypes.MeasurementRegisterCount-1)
		}
	}
	if uint64(len(log)/kmrEntrySize) < uint64(eventCount) {
		return nil, false, nil
	}
	registers = new(kmrRegisters)
	h := sha512.New384()
	for at := 0; at < int(eventCount)*kmrEntrySize; at += kmrEntrySize {
		r := &registers[log[at]]
		h.Reset()
		h.Write(r[:])
		h.Write(log[at+1 : at+kmrEntrySize])
		h.Sum(r[:0])
	}
	return registers, true, nil
}

// verifyKMR returns the registers reportData commits to with callerData,
// replayed from log; nil when reportData is not that commitment. The error is
// only for a malformed log.
func verifyKMR(reportData [64]byte, log []byte, callerData [64]byte) (*teetypes.MeasurementRegisters, error) {
	eventCount := binary.LittleEndian.Uint32(reportData[:4])
	registers, ok, err := replayKMR(log, eventCount)
	if err != nil || !ok {
		return nil, err
	}
	expected := kmrReportData(eventCount, registers, callerData)
	if subtle.ConstantTimeCompare(reportData[:], expected[:]) != 1 {
		return nil, nil
	}
	return registers.claims(eventCount), nil
}

func (r *kmrRegisters) claims(eventCount uint32) *teetypes.MeasurementRegisters {
	out := &teetypes.MeasurementRegisters{EventCount: eventCount, Registers: make([][]byte, len(r))}
	for i := range r {
		out.Registers[i] = r[i][:]
	}
	return out
}
