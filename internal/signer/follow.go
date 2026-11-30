package signer

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
)

var (
	// ErrFollowUnsupported is a signer that keeps no baseline to follow: a helper that answered `unknown command` to
	// `follow`, or a signer that is not an exec helper. Nothing was sent, and the caller goes on to the batch.
	ErrFollowUnsupported = errors.New("signer: the signer keeps no baseline to follow")
	// ErrFollowRefused is a helper that refused `follow`, with `refusing to follow` and a reason. What it stored before
	// the refusal stays stored, and the caller stops, signs nothing and may retry once the coordination service serves
	// what the helper asked for. A refusal as an unconfirmed recovery is [ErrRecoveryNotOnChain] instead.
	ErrFollowRefused = errors.New("signer: the helper refused to follow the chain")
	// ErrOffChain is a helper whose baseline or anchor is not on the chain that this device follows, or that refused a
	// document this device verified and sent as a fork. A fork at the version the helper's answer named, when 2 or above,
	// comes in a [HeldError], since the helper's `forget-first-publish` may clear it. Otherwise the key is removed with
	// `tilism key revoke` and the device invited again.
	ErrOffChain = errors.New("signer: the helper's baseline is not on your account's chain")
	// ErrRecoveryNotOnChain is a helper whose baseline is an unmatched recovery publish that the chain does not hold. It
	// wraps neither [ErrFollowRefused] nor [ErrOffChain], so no caller retries it as a plain refusal or treats it as final.
	// [FollowChain] returns it in a [HeldError].
	ErrRecoveryNotOnChain = errors.New("signer: the helper's recovery baseline is not on your account's chain")
	// ErrServedOffChain is a document that the coordination service served for the walk and that is not the one that this
	// device verified. The service is at fault and not the helper, so nothing was signed, and a rerun can help.
	ErrServedOffChain = errors.New("signer: the coordination service serves a policy that is not on the chain that this device verified")
	// ErrCannotVerifyChain is a policy that the helper has to cross whose signatures this device could not check to a
	// verdict ([sshsig.ErrCannotVerify], which it wraps). Nothing was sent or signed, and a rerun can help.
	ErrCannotVerifyChain = errors.New("signer: this device could not check the signatures of a policy that the helper has to cross")
	// ErrHelperAhead is a helper whose baseline, or anchor, is above the head that this device followed. Nothing was
	// signed, and a baseline comes in a [HeldError] so that the caller words what the owner does.
	ErrHelperAhead = errors.New("signer: the helper has followed the chain further than this device")
)

const (
	followCmd     = "follow"
	followRefused = "refusing to follow"
	// followFork starts the 1 refusal that names a fork, which the version of the refused entry follows.
	followFork = followRefused + ": fork at "
	// followUnconfirmed starts the 1 refusal of an unmatched recovery baseline, which the baseline's version follows.
	followUnconfirmed = followRefused + ": unconfirmed recovery at "
	// MaxFollowPolicies and MaxFollowGrants are the most policy and grants entries that 1 `follow` request holds, and
	// MaxFollowBytes the most bytes of entries, each chunk with its 4-byte length, that a helper must take.
	MaxFollowPolicies = 64
	MaxFollowGrants   = 1024
	MaxFollowBytes    = 16_777_216
	maxFollowSigs     = 16
	maxFollowSig      = 16_384
)

// Entry is a signed document as `follow` and `sign-publish` carry it: the document's bytes exactly as they were signed, and
// its armored SSHSIG signatures.
type Entry struct {
	Doc  []byte
	Sigs [][]byte
}

func (e Entry) framedSize() int {
	n := 4 + len(e.Doc) + 4
	for _, s := range e.Sigs {
		n += 4 + len(s)
	}
	return n
}

// check holds e to what a helper takes of an entry: 1 to 16 signatures of 1 to 16,384 bytes each.
func (e Entry) check() error {
	if len(e.Sigs) == 0 || len(e.Sigs) > maxFollowSigs {
		return fmt.Errorf("%w: a follow entry has %d signatures, and a helper takes 1 to %d", ErrShape, len(e.Sigs), maxFollowSigs)
	}
	for _, s := range e.Sigs {
		if len(s) == 0 || len(s) > maxFollowSig {
			return fmt.Errorf("%w: a follow entry has a signature of %d bytes, and a helper takes 1 to %d", ErrShape, len(s), maxFollowSig)
		}
	}
	return nil
}

// FollowRequest is the entries of 1 `follow` call: the policies, oldest first, and then the grants documents, by server,
// with each server's oldest first.
type FollowRequest struct {
	Policies, Grants []Entry
}

// Stdin is the stdin that [Follow] writes to the helper for r: each entry as its document chunk and then 1 chunk that
// holds its signatures as chunks, policies first.
func (r FollowRequest) Stdin() []byte {
	var chunks [][]byte
	for _, e := range append(append([]Entry{}, r.Policies...), r.Grants...) {
		chunks = append(chunks, e.Doc, frameChunks(e.Sigs))
	}
	return frameChunks(chunks)
}

// check holds r to the caps of 1 request, which [FollowChain] splits a walk by, so that a helper never answers
// `bad follow framing` to a request that tilism should not have sent.
func (r FollowRequest) check() error {
	if len(r.Policies) > MaxFollowPolicies || len(r.Grants) > MaxFollowGrants {
		return fmt.Errorf("%w: a follow request of %d policies and %d grants documents, and a helper takes %d and %d", ErrShape, len(r.Policies), len(r.Grants), MaxFollowPolicies, MaxFollowGrants)
	}
	size := 0
	for _, e := range append(append([]Entry{}, r.Policies...), r.Grants...) {
		if err := e.check(); err != nil {
			return err
		}
		size += e.framedSize()
	}
	if size > MaxFollowBytes {
		return fmt.Errorf("%w: a follow request of %s bytes, and a helper takes %s", ErrShape, withCommas(size), withCommas(MaxFollowBytes))
	}
	return nil
}

// Held is what a helper's answer to `follow` says it holds after the call: a baseline, a recovery baseline that no entry
// has matched yet, an anchor that no baseline has taken yet, or none of them. Version and Hash are empty for none, and
// Anchor and Recovery are never both true.
type Held struct {
	Anchor   bool
	Recovery bool
	Version  uint64
	Hash     string
}

func (h Held) None() bool { return h.Version == 0 }

// isPolicy reports whether the helper holds the policy at version with hash as a baseline that is not an unmatched
// recovery baseline.
func (h Held) isPolicy(version uint64, hash string) bool {
	return !h.Anchor && !h.Recovery && h.Version == version && h.Hash == hash
}

// HeldError is a stop of [FollowChain] or [FollowFrom] whose way out depends on the helper's first answer, which the
// caller words from Held: the version and hash that the owner gives the helper's `forget-first-publish`. It carries
// [ErrRecoveryNotOnChain], [ErrHelperAhead] or [ErrOffChain] and unwraps to it.
type HeldError struct {
	Held Held
	err  error
}

func (e *HeldError) Error() string { return e.err.Error() }

func (e *HeldError) Unwrap() error { return e.err }

// KeepsBaseline is whether the signer s keeps a baseline, by the helper's own answer to an empty `follow`, and a helper that
// answers `unknown command` keeps none. A helper that fails or answers what cannot be read counts as keeping one, because the
// caller drops a signed pair on the strength of a no, and a pair that a baseline helper signed cannot be signed again.
func KeepsBaseline(s ssh.Signer) bool {
	if !IsExecHelper(s) {
		return false
	}
	held, err := Follow(s, FollowRequest{})
	if errors.Is(err, ErrFollowUnsupported) {
		return false
	}
	if err != nil {
		return true
	}
	return !held.None()
}

func (h Held) String() string {
	switch {
	case h.None():
		return "no baseline"
	case h.Anchor:
		return fmt.Sprintf("an anchor at version %d", h.Version)
	case h.Recovery:
		return fmt.Sprintf("an unconfirmed recovery publish at version %d", h.Version)
	}
	return fmt.Sprintf("a baseline at version %d", h.Version)
}

// parseHeld reads the 1 line of a `follow` answer: `policy none`, or `policy`, `recovery` or `anchor`, a decimal version
// with no sign and no leading zero, and a hash as policydoc writes a `previous`, with single spaces.
func parseHeld(line string) (Held, error) {
	if line == "policy none" {
		return Held{}, nil
	}
	f := strings.Split(line, " ")
	if len(f) != 3 || (f[0] != "policy" && f[0] != "recovery" && f[0] != "anchor") || !names.ValidPreviousHash(f[2]) {
		return Held{}, fmt.Errorf("%w: follow answered %s", ErrHelperOutput, strconv.Quote(line))
	}
	v, err := strconv.ParseUint(f[1], 10, 64)
	if err != nil || v == 0 || strconv.FormatUint(v, 10) != f[1] {
		return Held{}, fmt.Errorf("%w: follow answered the version %s", ErrHelperOutput, strconv.Quote(f[1]))
	}
	return Held{Anchor: f[0] == "anchor", Recovery: f[0] == "recovery", Version: v, Hash: f[2]}, nil
}

// forkError is a refusal that names a fork at version, which [FollowChain] makes final only at a version that it verified
// and sent. It wraps the [ErrFollowRefused] that every refusal is.
type forkError struct {
	version uint64
	err     error
}

func (e forkError) Error() string { return e.err.Error() }

func (e forkError) Unwrap() error { return e.err }

// ForkAt is the version at which err, an [ErrOffChain] of [FollowChain] or [FollowFrom], names the helper's fork. It is
// false for an err that names no fork and for any err that is not an [ErrOffChain], because a fork outside what was sent is
// no evidence of where the 2 chains part.
func ForkAt(err error) (uint64, bool) {
	var fork forkError
	if !errors.Is(err, ErrOffChain) || !errors.As(err, &fork) {
		return 0, false
	}
	return fork.version, true
}

func refusalVersion(err error, prefix string) (uint64, bool) {
	var he *helperError
	if !errors.As(err, &he) {
		return 0, false
	}
	rest, ok := strings.CutPrefix(he.stderr.text(), prefix)
	digits := rest[:len(rest)-len(strings.TrimLeft(rest, "0123456789"))]
	v, perr := strconv.ParseUint(digits, 10, 64)
	if !ok || perr != nil || v == 0 || strconv.FormatUint(v, 10) != digits {
		return 0, false
	}
	return v, true
}

// refusalError is the error of the helper's refusal err of `follow`: [ErrRecoveryNotOnChain] for an unconfirmed recovery, a
// [forkError] for a fork, and [ErrFollowRefused] for any other.
func refusalError(err error) error {
	if _, ok := refusalVersion(err, followUnconfirmed); ok {
		return fmt.Errorf("%w: %w", ErrRecoveryNotOnChain, err)
	}
	refusal := fmt.Errorf("%w: %w", ErrFollowRefused, err)
	if v, ok := refusalVersion(err, followFork); ok {
		return forkError{version: v, err: refusal}
	}
	return refusal
}

// Follow sends r to the helper behind s and returns what the helper holds after the call. An r over a cap of 1 request,
// or with entry signatures a helper does not take, is [ErrShape] before the helper runs. `unknown command` or a non-exec
// signer is [ErrFollowUnsupported], a refusal is [ErrFollowRefused] or, as an unconfirmed recovery,
// [ErrRecoveryNotOnChain], and any other failure wraps [ErrHelper] or [ErrHelperOutput].
func Follow(s ssh.Signer, r FollowRequest) (Held, error) {
	e, err := execOf(s, ErrFollowUnsupported, "follows a chain")
	if err != nil {
		return Held{}, err
	}
	if err := r.check(); err != nil {
		return Held{}, err
	}
	line, err := e.run(r.Stdin(), followCmd)
	switch helperAnswer(err, unknownCommand, followRefused) {
	case unknownCommand:
		return Held{}, fmt.Errorf("%w: %w", ErrFollowUnsupported, err)
	case followRefused:
		return Held{}, refusalError(err)
	}
	if err != nil {
		return Held{}, err
	}
	return parseHeld(line)
}
