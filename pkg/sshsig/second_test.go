package sshsig

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/testvectors"
)

type checkFunc func(ctx context.Context, key ssh.PublicKey, namespace string, message, armored []byte) Verdict

func (f checkFunc) Check(ctx context.Context, key ssh.PublicKey, namespace string, message, armored []byte) Verdict {
	return f(ctx, key, namespace, message, armored)
}

func judgeCheck(_ context.Context, key ssh.PublicKey, namespace string, message, armored []byte) Verdict {
	v, _ := Judge(armored, message, namespace, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))))
	return v
}

func probedThen(then checkFunc) checkFunc {
	return func(ctx context.Context, key ssh.PublicKey, namespace string, message, armored []byte) Verdict {
		if namespace == probeNamespace {
			return judgeCheck(ctx, key, namespace, message, armored)
		}
		return then(ctx, key, namespace, message, armored)
	}
}

func verifierWith(t *testing.T, check SecondCheck) *OpenSSHVerifier {
	t.Helper()
	v, err := NewVerifierWithSecondCheck(t.Context(), check)
	if err != nil {
		t.Fatalf("NewVerifierWithSecondCheck: %v", err)
	}
	return v
}

func TestTheSecondCheckCombinesWithTheFirst(t *testing.T) {
	signer, msg := ed25519Signer(t), []byte("second check")
	sig := mustSign(t, signer, msg)
	keys := []ssh.PublicKey{signer.PublicKey()}
	gives := func(v Verdict) checkFunc {
		return func(context.Context, ssh.PublicKey, string, []byte, []byte) Verdict { return v }
	}
	for _, row := range []struct {
		name   string
		msg    []byte
		check  checkFunc
		want   error
		asked  bool
		cancel bool
	}{
		{name: "both Good", msg: msg, check: gives(VerdictGood), asked: true},
		{name: "the first refuses", msg: []byte("another message"), check: gives(VerdictGood), want: ErrBadSignature},
		{name: "the second Refused", msg: msg, check: gives(VerdictRefused), want: ErrOpenSSHRefused, asked: true},
		{name: "the second NoVerdict", msg: msg, check: gives(VerdictNone), want: ErrCannotVerify, asked: true},
		{name: "a verdict out of range", msg: msg, check: gives(Verdict(7)), want: ErrCannotVerify, asked: true},
		{name: "a panic", msg: msg, check: func(context.Context, ssh.PublicKey, string, []byte, []byte) Verdict { panic("boom") }, want: ErrCannotVerify, asked: true},
		{name: "a Good after the deadline", msg: msg, check: gives(VerdictGood), want: ErrCannotVerify, asked: true, cancel: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			asked := false
			v := verifierWith(t, probedThen(func(ctx context.Context, key ssh.PublicKey, namespace string, message, armored []byte) Verdict {
				asked = true
				if row.cancel {
					cancel()
				}
				return row.check(ctx, key, namespace, message, armored)
			}))
			got, err := v.Verify(ctx, keys, testNamespace, row.msg, sig)
			if !errors.Is(err, row.want) || (row.want == nil) != got.ok || asked != row.asked {
				t.Errorf("Verify: got %v (verified %v, second asked %v), want %v (asked %v)", err, got.ok, asked, row.want, row.asked)
			}
			if errors.Is(err, ErrCannotVerify) && errors.Is(err, ErrOpenSSHRefused) {
				t.Errorf("Verify: %v is both a refusal and no verdict", err)
			}
		})
	}
}

func TestASecondCheckThatNeverAnswersIsCannotVerifyAtItsBound(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	v, err := newVerifier(t.Context(), verdictCheck{timeout: 50 * time.Millisecond, c: probedThen(func(context.Context, ssh.PublicKey, string, []byte, []byte) Verdict {
		<-release
		return VerdictGood
	})})
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	signer, msg := ed25519Signer(t), []byte("never answers")
	_, err = v.Verify(t.Context(), []ssh.PublicKey{signer.PublicKey()}, testNamespace, msg, mustSign(t, signer, msg))
	if !errors.Is(err, ErrCannotVerify) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Verify: got %v, want CannotVerify at the second check's bound", err)
	}
}

func TestTheZeroVerifierIsCannotVerify(t *testing.T) {
	var v OpenSSHVerifier
	signer, msg := ed25519Signer(t), []byte("zero verifier")
	_, err := v.Verify(t.Context(), []ssh.PublicKey{signer.PublicKey()}, testNamespace, msg, mustSign(t, signer, msg))
	if probeErr := v.probe(t.Context()); !errors.Is(err, ErrCannotVerify) || !errors.Is(probeErr, ErrCannotVerify) {
		t.Errorf("Verify: got %v, and the probe %v, want CannotVerify from both", err, probeErr)
	}
}

func TestAListTakesTheFirstChecksRefusalBeforeAnySecondCheck(t *testing.T) {
	one, two, msg := ed25519Signer(t), ed25519Signer(t), []byte("list")
	sigs := [][]byte{mustSign(t, one, msg), mustSign(t, two, []byte("another message"))}
	v := verifierWith(t, probedThen(func(context.Context, ssh.PublicKey, string, []byte, []byte) Verdict { return VerdictRefused }))
	_, err := v.VerifyAll(t.Context(), []ssh.PublicKey{one.PublicKey(), two.PublicKey()}, testNamespace, msg, sigs, 2)
	if !errors.Is(err, ErrBadSignature) || errors.Is(err, ErrOpenSSHRefused) || !strings.Contains(err.Error(), "signature 2") {
		t.Errorf("VerifyAll: got %v, want signature 2's BadSignature", err)
	}
}

func TestNewVerifierWithSecondCheckProbesTheCheck(t *testing.T) {
	changed := func(message []byte) bool { return string(message) != probeMessage }
	for _, row := range []struct {
		name  string
		check SecondCheck
		want  error
	}{
		{name: "a check that accepts the changed message", want: ErrOpenSSHUnsupported, check: checkFunc(func(context.Context, ssh.PublicKey, string, []byte, []byte) Verdict {
			return VerdictGood
		})},
		{name: "a check that refuses the probe signature", want: ErrOpenSSHUnsupported, check: checkFunc(func(_ context.Context, _ ssh.PublicKey, _ string, message, _ []byte) Verdict {
			if changed(message) {
				return VerdictGood
			}
			return VerdictRefused
		})},
		{name: "no check", want: ErrOpenSSHMissing},
	} {
		t.Run(row.name, func(t *testing.T) {
			if v, err := NewVerifierWithSecondCheck(t.Context(), row.check); !errors.Is(err, row.want) || v != nil {
				t.Errorf("NewVerifierWithSecondCheck: got %v, want %v", err, row.want)
			}
		})
	}
}

func TestTheCorpusThroughTheSecondCheck(t *testing.T) {
	v := verifierWith(t, checkFunc(judgeCheck))
	for _, c := range corpusCases(t) {
		t.Run(c.ID, func(t *testing.T) {
			keys, err := ParseKeys([]string{string(c.File("pub"))})
			if err != nil {
				t.Fatal(err)
			}
			want := reasonErrors[c.Reason]
			if (c.Want == testvectors.Refuse) != (want != nil) {
				t.Fatalf("case wants %s with the reason %q, which has no sentinel here", c.Want, c.Reason)
			}
			got, err := v.Verify(t.Context(), keys, c.Namespace, c.File("msg"), c.File("sig"))
			if !errors.Is(err, want) || (want == nil) != got.ok {
				t.Errorf("Verify: got %v (verified %v), want %v", err, got.ok, want)
			}
		})
	}
}
