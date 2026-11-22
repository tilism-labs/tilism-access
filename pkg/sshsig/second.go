package sshsig

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"
)

// SecondCheck is a second check of 1 signature that is not ssh-keygen, which only the iPhone app has. Check returns
// [VerdictGood], [VerdictRefused] for a check that ran to its end and refused, or [VerdictNone] for anything else; any
// other verdict, and a panic, is VerdictNone.
type SecondCheck interface {
	Check(ctx context.Context, key ssh.PublicKey, namespace string, message, armored []byte) Verdict
}

// NewVerifierWithSecondCheck returns a verifier that asks check in place of ssh-keygen, for the iPhone app only,
// because it cannot run a process; everything else calls [NewOpenSSHVerifier]. A check that fails the probe is
// [ErrOpenSSHUnsupported], a nil check is [ErrOpenSSHMissing], and [VerdictNone] or a verdict after ctx ends is
// [ErrCannotVerify], never a bad signature.
func NewVerifierWithSecondCheck(ctx context.Context, check SecondCheck) (*OpenSSHVerifier, error) {
	if check == nil {
		return nil, fmt.Errorf("%w: no second check was given", ErrOpenSSHMissing)
	}
	return newVerifier(ctx, verdictCheck{c: check, timeout: verifyTimeout})
}

// verdictCheck gives each check timeout on top of the caller's deadline, as a run of ssh-keygen has, because a caller's
// ctx may carry no deadline and a callback that never answered counts as NoVerdict.
type verdictCheck struct {
	c       SecondCheck
	timeout time.Duration
}

func (verdictCheck) String() string { return "the second check" }

// check stops waiting when ctx ends and drops a later answer, so a check that never returns can't hold the verifier.
// The check's goroutine keeps running, so a caller whose check must not outlive it waits for the check itself.
func (v verdictCheck) check(ctx context.Context, pk ssh.PublicKey, namespace string, msg, armored []byte) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %s was not asked: %w", ErrCannotVerify, v, err)
	}
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	// The copies are made here and not in the goroutine, which may still read them after check has returned.
	msg, armored = bytes.Clone(msg), bytes.Clone(armored)
	answer := make(chan Verdict, 1) // buffered, so that an answer after the deadline never blocks its goroutine
	go func() { answer <- v.verdict(ctx, pk, namespace, msg, armored) }()
	var verdict Verdict
	select {
	case verdict = <-answer:
	case <-ctx.Done():
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %s gave no verdict before the deadline: %w", ErrCannotVerify, v, err)
	}
	switch verdict {
	case VerdictGood:
		return nil
	case VerdictRefused:
		return fmt.Errorf("%w: %s refused it", ErrOpenSSHRefused, v)
	case VerdictNone:
	}
	return fmt.Errorf("%w: %s gave no verdict", ErrCannotVerify, v)
}

// verdict is the check's answer, and [VerdictNone] when it panics. msg and armored are the check's own copies, so a
// check that writes to its inputs can't change the message that a [Verified] holds.
func (v verdictCheck) verdict(ctx context.Context, pk ssh.PublicKey, namespace string, msg, armored []byte) (verdict Verdict) {
	defer func() {
		if recover() != nil {
			verdict = VerdictNone
		}
	}()
	return v.c.Check(ctx, pk, namespace, msg, armored)
}
