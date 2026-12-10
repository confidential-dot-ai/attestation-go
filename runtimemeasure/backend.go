package runtimemeasure

import (
	"bytes"
	"fmt"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// Capability describes what a [Backend] offers, so a caller branches on it
// rather than on the platform tag.
type Capability struct {
	// Registers is how many registers a guest extends after launch: 1 on TDX
	// (RTMR[3]), 16 with kernel measurement registers, 0 where the binding is
	// fixed at launch (HOSTDATA).
	Registers int
	// EvidenceLog is true when the evidence carries a log of every extend,
	// which the verifier replays before [Backend.Binding] can read a result.
	EvidenceLog bool
	// Holder is who holds the binding and so whether it can be reset. Select
	// on it, not on Registers, when history must survive a guest-kernel
	// compromise.
	Holder Holder
}

// Holder is who holds a backend's binding, and so what an attacker must
// compromise to reset it. The zero value is none of the named holders, so a [Backend] that sets
// nothing never reads as [HolderPlatform].
type Holder int

const (
	// HolderLaunch: the value is fixed at launch and nothing extends it.
	HolderLaunch Holder = iota + 1
	// HolderPlatform: the TEE platform holds the register outside the guest,
	// which can only extend it, so its history survives a guest-kernel
	// compromise.
	HolderPlatform
	// HolderGuestKernel: the guest kernel holds the register, so its history
	// holds only while that kernel is uncompromised.
	HolderGuestKernel
)

// String returns "launch", "platform" or "guest kernel", and "unspecified"
// for any other value.
func (h Holder) String() string {
	switch h {
	case HolderLaunch:
		return "launch"
	case HolderPlatform:
		return "platform"
	case HolderGuestKernel:
		return "guest kernel"
	}
	return "unspecified"
}

// Backend is one way a guest commits its anchor and workloads where a remote
// verifier can read them: [TDXRTMR3], [SNPHostData] or [SNPKMR].
//
// Binding reads the value a signature-verified result carries. Expect
// computes the value it must equal for a guest launched with anchor that
// measured the canonical digests extends, in order. Widths differ per
// backend, so compare through [VerifyBindingWith] rather than by hand.
// String names where the binding lives, for error messages.
type Backend interface {
	Capability() Capability
	Binding(r *teetypes.VerificationResult) ([]byte, error)
	Expect(anchor []byte, extends []string) ([]byte, error)
	String() string
}

// launchFileBackend is a Backend [ForPlatform] returns, which a launch file
// digest also pins.
type launchFileBackend interface {
	Backend
	fromDigest(digest []byte, extends []string) ([]byte, error)
}

// ForPlatform returns the backend [VerifyBinding] uses for p: [TDXRTMR3] on
// every TDX tag, [SNPHostData] on snp and gcp-snp. az-snp is refused with
// [ErrNoRegister] because its paravisor owns HOSTDATA, an unknown tag with
// [ErrUnknownPlatform].
//
// [SNPKMR] is never chosen here: only a guest kernel with the provider has
// those registers, which no platform tag says, so a caller selects it.
func ForPlatform(p teetypes.PlatformType) (Backend, error) {
	return forPlatform(p)
}

func forPlatform(p teetypes.PlatformType) (launchFileBackend, error) {
	if err := checkBindingPlatform(p); err != nil {
		return nil, err
	}
	if p.Family() == teetypes.FamilyTDX {
		return TDXRTMR3{}, nil
	}
	return SNPHostData{}, nil
}

// TDXRTMR3 is the Intel TDX backend: RTMR[3], seeded with [Seed] and extended
// per workload with [Event].
type TDXRTMR3 struct{}

// Capability reports one extendable register, held by the TDX module, and no
// evidence log.
func (TDXRTMR3) Capability() Capability {
	return Capability{Registers: 1, Holder: HolderPlatform}
}

// String names the register.
func (TDXRTMR3) String() string { return "RTMR[3]" }

// Binding returns RTMR[3] from a verified TDX result.
func (TDXRTMR3) Binding(r *teetypes.VerificationResult) ([]byte, error) {
	if err := checkResult(r, teetypes.FamilyTDX); err != nil {
		return nil, err
	}
	return r.Claims.RTMR(3)
}

// Expect returns FromDigestsSeeded(Seed(anchor), extends). An empty anchor is
// refused: its digest is a public constant.
func (b TDXRTMR3) Expect(anchor []byte, extends []string) ([]byte, error) {
	digest, err := anchorDigest(teetypes.FamilyTDX, anchor)
	if err != nil {
		return nil, err
	}
	return b.fromDigest(digest, extends)
}

func (TDXRTMR3) fromDigest(digest []byte, extends []string) ([]byte, error) {
	return seededRegister(digest, extends)
}

// SNPHostData is the AMD SEV-SNP launch-time backend: HOSTDATA = [HostData],
// committed by the launcher and never extended.
type SNPHostData struct{}

// Capability reports no extendable register: HOSTDATA is fixed at launch.
func (SNPHostData) Capability() Capability { return Capability{Holder: HolderLaunch} }

// String names the field.
func (SNPHostData) String() string { return "HOSTDATA" }

// Binding returns HOSTDATA from a verified snp or gcp-snp result; az-snp is
// refused because its paravisor owns the field.
func (SNPHostData) Binding(r *teetypes.VerificationResult) ([]byte, error) {
	if err := checkResult(r, teetypes.FamilySNP); err != nil {
		return nil, err
	}
	// On TDX the same claim is MR_CONFIG_ID at 48 bytes; refuse it by width
	// rather than truncate.
	if n := len(r.Claims.InitData); n != HostDataSize {
		return nil, fmt.Errorf("HOSTDATA claim is %d bytes, want %d", n, HostDataSize)
	}
	return r.Claims.InitData, nil
}

// Expect returns HostData(anchor). HOSTDATA takes no runtime extends, so a
// non-empty extends is an error wrapping [ErrNoRegister].
func (b SNPHostData) Expect(anchor []byte, extends []string) ([]byte, error) {
	digest, err := anchorDigest(teetypes.FamilySNP, anchor)
	if err != nil {
		return nil, err
	}
	return b.fromDigest(digest, extends)
}

func (SNPHostData) fromDigest(digest []byte, extends []string) ([]byte, error) {
	if err := CheckLaunchFileDigest(teetypes.FamilySNP, digest); err != nil {
		return nil, fmt.Errorf("launch file digest %w", err)
	}
	if len(extends) > 0 {
		return nil, fmt.Errorf("HOSTDATA takes no runtime extends, so %d workload digest(s) cannot be measured into it: %w", len(extends), ErrNoRegister)
	}
	return bytes.Clone(digest), nil
}

// SNPKMR is one of a bare-metal SEV-SNP guest kernel's measurement registers,
// used with the TDX convention: the guest seeds register Index with
// SHA384(anchor), as [Seed] does, then extends one [Event] per workload.
// [ForPlatform] never picks it, so the caller names the register; the zero
// value is register 0.
//
// The guest kernel holds these registers ([HolderGuestKernel]): code running
// in it can reset them and rewrite the log, and still get genuine reports.
// Their history holds only while the guest kernel of the pinned image is
// uncompromised, so a KMR binding is not equivalent to RTMR[3].
//
// Binding reads registers the SEV-SNP verifier replayed from the evidence's
// event log, and refuses a result that does not report both
// LaunchDigestMatch and MeasurementRegistersMatch as true. It cannot tell who
// set those flags, so the caller must trust the result's source and must have
// pinned, through [teetypes.VerifyParams.ExpectedLaunchDigest], an image
// whose kernel provides the registers; the caveats documented at
// [teetypes.VerifyParams.ExpectedMeasurementRegisters] apply. To pin the
// registers the log claims and decide here instead, take them from
// snp.ReplayEventLog.
type SNPKMR struct {
	// Index is the register, 0 to 15.
	Index int
}

// Capability reports 16 registers held by the guest kernel and an evidence
// log.
func (SNPKMR) Capability() Capability {
	return Capability{Registers: teetypes.MeasurementRegisterCount, EvidenceLog: true, Holder: HolderGuestKernel}
}

// String names the register.
func (k SNPKMR) String() string { return fmt.Sprintf("KMR[%d]", k.Index) }

// Binding returns register Index from a verified bare-metal snp result.
func (k SNPKMR) Binding(r *teetypes.VerificationResult) ([]byte, error) {
	if err := k.checkIndex(); err != nil {
		return nil, err
	}
	if err := r.Check(); err != nil {
		return nil, err
	}
	if r.Platform.Family() == teetypes.FamilyUnknown {
		return nil, fmt.Errorf("%w %q", ErrUnknownPlatform, r.Platform)
	}
	if p := teetypes.NormalizePlatform(string(r.Platform)); p != teetypes.PlatformSNP {
		return nil, fmt.Errorf("platform %q: kernel measurement registers are verified on bare-metal snp only: %w", r.Platform, ErrNoRegister)
	}
	registers, err := r.Claims.MeasurementRegisters()
	if err != nil {
		return nil, err
	}
	// Registers in claims prove nothing unless the verifier checked them
	// against the signed report of a pinned image.
	if !isTrue(r.LaunchDigestMatch) || !isTrue(r.MeasurementRegistersMatch) {
		return nil, fmt.Errorf("result does not report a matched launch digest and measurement registers, so its kernel measurement registers are unverified")
	}
	return registers.Registers[k.Index], nil
}

// Expect returns FromDigestsSeeded(Seed(anchor), extends), the value register
// Index holds under the TDX convention. An empty anchor is refused.
func (k SNPKMR) Expect(anchor []byte, extends []string) ([]byte, error) {
	if err := k.checkIndex(); err != nil {
		return nil, err
	}
	digest, err := anchorDigest(teetypes.FamilyTDX, anchor)
	if err != nil {
		return nil, err
	}
	return seededRegister(digest, extends)
}

func (k SNPKMR) checkIndex() error {
	if k.Index < 0 || k.Index >= teetypes.MeasurementRegisterCount {
		return fmt.Errorf("kernel measurement register index %d out of range 0..%d", k.Index, teetypes.MeasurementRegisterCount-1)
	}
	return nil
}

// checkResult refuses a result that is unsigned, of another family, or from a
// platform whose evidence carries no launcher binding.
func checkResult(r *teetypes.VerificationResult, f teetypes.Family) error {
	if err := r.Check(); err != nil {
		return err
	}
	if err := checkBindingPlatform(r.Platform); err != nil {
		return err
	}
	if got := r.Platform.Family(); got != f {
		return fmt.Errorf("platform %q is %s, not %s", r.Platform, got, f)
	}
	return nil
}

// anchorDigest hashes anchor as family f's launch binding commits it. An
// empty anchor is refused: its digest is a public constant, so a guest
// launched with an empty anchor file would verify as bound to nothing in
// particular.
func anchorDigest(f teetypes.Family, anchor []byte) ([]byte, error) {
	if len(anchor) == 0 {
		return nil, fmt.Errorf("anchor is empty; a binding to no anchor proves nothing")
	}
	return LaunchFileDigest(f, anchor)
}

// seededRegister is a SHA-384 register extended from zero with digest, as
// [Seed] does, then with each workload.
func seededRegister(digest []byte, extends []string) ([]byte, error) {
	if err := CheckLaunchFileDigest(teetypes.FamilyTDX, digest); err != nil {
		return nil, fmt.Errorf("launch file digest %w", err)
	}
	reg := FromDigestsSeeded(Extend(Zero, [Size]byte(digest)), extends)
	return reg[:], nil
}

func isTrue(b *bool) bool { return b != nil && *b }
