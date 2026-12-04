package runtimemeasure

import (
	"bytes"
	"encoding/hex"
	"fmt"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// Binding returns the post-launch binding a verified result carries: RTMR[3]
// on Intel TDX (Size bytes), HOSTDATA on AMD SEV-SNP (HostDataSize bytes). It
// is ForPlatform(r.Platform).Binding(r).
//
// It takes a whole VerificationResult, not bare Claims, because the value is
// only meaningful once the hardware signature over it has been checked: the
// same field read off an unverified self-report is host-chosen on both sides.
//
// The two widths are never interchangeable. A caller comparing them by hand
// risks matching a 48-byte TDX value against a 32-byte SNP one; use
// [VerifyBinding] rather than comparing what this returns.
func Binding(r *teetypes.VerificationResult) ([]byte, error) {
	b, err := resultBackend(r)
	if err != nil {
		return nil, err
	}
	return b.Binding(r)
}

// checkBindingPlatform refuses platforms whose evidence carries no
// launcher-chosen binding. On az-snp the Azure paravisor owns HOSTDATA, so the
// field says nothing about the anchor; the az verifiers bind init data through
// vTPM PCR[8] instead, which this package does not read.
func checkBindingPlatform(p teetypes.PlatformType) error {
	switch p.Family() {
	case teetypes.FamilyTDX, teetypes.FamilySNP:
	default:
		return fmt.Errorf("%w %q", ErrUnknownPlatform, p)
	}
	if teetypes.NormalizePlatform(string(p)) == teetypes.PlatformAzSNP {
		return fmt.Errorf("platform %q: HOSTDATA is set by the Azure paravisor, not the launcher, so it carries no anchor binding: %w", p, ErrNoRegister)
	}
	return nil
}

// expectedBinding returns the value [Binding] must equal for a guest launched
// with anchor, having measured workloadDigests in that order; see
// [Backend.Expect].
func expectedBinding(p teetypes.PlatformType, anchor []byte, workloadDigests []string) ([]byte, error) {
	b, err := forPlatform(p)
	if err != nil {
		return nil, err
	}
	return b.Expect(anchor, workloadDigests)
}

// VerifyBinding reports whether the guest that produced r was launched with
// anchor, having measured workloadDigests. It resolves the whole TDX-versus-SNP
// difference — which field carries the binding, how wide it is, and how the
// anchor digest folds into it — so callers never branch on platform.
//
// Pass a nil workloadDigests for a guest that runs no workload measurer, which
// is the case an in-guest service checking its own staged anchor wants: the
// register must then equal the bare seed exactly, and any extension beyond it
// means an unexpected measurer ran or the value was tampered with. A verifier
// checking a guest that does measure workloads passes the digests it expects.
//
// A mismatch is an error naming both values. They are digests, not the anchor
// itself, so the comparison is a plain one and the error may be logged.
func VerifyBinding(r *teetypes.VerificationResult, anchor []byte, workloadDigests []string) error {
	b, err := resultBackend(r)
	if err != nil {
		return err
	}
	return VerifyBindingWith(b, r, anchor, workloadDigests)
}

// VerifyBindingWith is [VerifyBinding] through backend b, which is how a
// caller verifies a binding [ForPlatform] never picks, such as [SNPKMR].
func VerifyBindingWith(b Backend, r *teetypes.VerificationResult, anchor []byte, workloadDigests []string) error {
	got, err := b.Binding(r)
	if err != nil {
		return err
	}
	want, err := b.Expect(anchor, workloadDigests)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return bindingMismatch(b, got, want)
	}
	return nil
}

// resultBackend is the backend for a verified result's platform.
func resultBackend(r *teetypes.VerificationResult) (launchFileBackend, error) {
	if err := r.Check(); err != nil {
		return nil, err
	}
	return forPlatform(r.Platform)
}

// bindingMismatch names both values of a failed comparison and the field
// they live in, so an operator knows where to look. They are digests, not the
// anchor itself, so the error may be logged.
func bindingMismatch(b Backend, got, want []byte) error {
	return fmt.Errorf(
		"guest is not bound to the expected launch binding: %s carries %s, expected %s",
		b, hex.EncodeToString(got), hex.EncodeToString(want))
}

// MatchBindingPrefix returns the k for which the binding r carries equals the
// anchor's seed extended with claimed[:k], or an error when no prefix matches.
//
// claimed is the guest's own account of what it extended, in order. A
// [Journal] records before it extends and may be read after the quote, so the
// list can run ahead of the register; only claimed[:k] is proven, and entries
// past k prove nothing. Every entry must be canonical ([CanonicalDigest]): the
// guest never extends anything else, so one that is not fails the whole list.
//
// On SEV-SNP the binding is HOSTDATA, which no runtime extend reaches, so a
// well-formed list yields k = 0; a non-canonical entry still fails. az-snp is
// refused as by [VerifyBinding].
//
// The cost is one SHA-384 per entry, and the list usually comes from the peer,
// so bound it before calling; armtls caps it at 256.
func MatchBindingPrefix(r *teetypes.VerificationResult, anchor []byte, claimed []string) (int, error) {
	b, err := resultBackend(r)
	if err != nil {
		return 0, err
	}
	return MatchBindingPrefixWith(b, r, anchor, claimed)
}

// MatchBindingPrefixWith is [MatchBindingPrefix] through backend b.
func MatchBindingPrefixWith(b Backend, r *teetypes.VerificationResult, anchor []byte, claimed []string) (int, error) {
	return matchBindingPrefix(b, r, claimed, func() ([]byte, error) {
		return b.Expect(anchor, nil)
	})
}

// MatchLaunchFileDigestPrefix is [MatchBindingPrefix] for a guest pinned by
// its launch file's [LaunchFileDigest] rather than the file. digest must be of
// the width r's family commits, so one family's digest never matches the
// other's evidence. An all-zero digest, or the empty file's, is refused.
func MatchLaunchFileDigestPrefix(r *teetypes.VerificationResult, digest []byte, claimed []string) (int, error) {
	b, err := resultBackend(r)
	if err != nil {
		return 0, err
	}
	return matchBindingPrefix(b, r, claimed, func() ([]byte, error) {
		return b.fromDigest(digest, nil)
	})
}

// matchBindingPrefix returns the k for which the binding b reads from r
// equals seed() extended with claimed[:k].
func matchBindingPrefix(b Backend, r *teetypes.VerificationResult, claimed []string, seed func() ([]byte, error)) (int, error) {
	for i, d := range claimed {
		if c, err := CanonicalDigest(d); err != nil || c != d {
			return 0, fmt.Errorf("claimed extension %d (%q) is not a canonical sha256 digest", i, d)
		}
	}
	got, err := b.Binding(r)
	if err != nil {
		return 0, err
	}
	want, err := seed()
	if err != nil {
		return 0, err
	}
	if bytes.Equal(got, want) {
		return 0, nil
	}
	if b.Capability().Registers == 0 || len(claimed) == 0 || len(want) != Size {
		return 0, bindingMismatch(b, got, want)
	}
	// SHA-384 chaining makes every prefix fold to a distinct value, so at most
	// one prefix matches and the first hit is the only one.
	reg := [Size]byte(want)
	for i, d := range claimed {
		reg = Extend(reg, Event(d))
		if bytes.Equal(got, reg[:]) {
			return i + 1, nil
		}
	}
	return 0, fmt.Errorf("guest is not bound to the expected launch binding: %s carries %s, which is neither the expected seed %s nor that seed extended with a prefix of the %d claimed digest(s)",
		b, hex.EncodeToString(got), hex.EncodeToString(want), len(claimed))
}
