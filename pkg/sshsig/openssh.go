package sshsig

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/capped"
)

const (
	// verifyTimeout bounds one ssh-keygen run, on top of any deadline the caller's context carries. It is 30 seconds
	// and not less, because a timeout that fires on a slow run on a loaded host refuses an object that would have
	// verified.
	verifyTimeout = 30 * time.Second
	// waitDelay bounds how long a run waits for ssh-keygen's output after the timeout has killed it, so that a
	// wrapper whose child keeps the pipes open cannot hold the caller past the timeout.
	waitDelay = time.Second
	// outputCap is how much of each of ssh-keygen's output streams a run keeps. The text goes into errors.
	outputCap = 1024
	// opensshRefusal is the exit status of ssh-keygen -Y verify for a signature it does not accept, and
	// opensshRefusalLine is what it prints then. Every fatal error also exits 255 without the line, so the status alone
	// is not a verdict. An unreadable signature or allowed_signers file also prints the line, and a run treats it as a
	// refusal, which fails closed.
	opensshRefusal     = 255
	opensshRefusalLine = "Could not verify signature."
	principal          = "tilism"
)

// MaxSignatures is the most signatures [OpenSSHVerifier.VerifyAll] takes in one list. It is the limit of the bundle
// envelope, so a quorum is at most 15.
const MaxSignatures = 16

func atSignature(i, n int, err error) error {
	if n == 1 {
		return err
	}
	return fmt.Errorf("signature %d: %w", i+1, err)
}

// namespaceForm is what a namespace may look like when it goes into an allowed_signers file, where a quote, a comma, a
// space, a newline or a glob character would change what the line says.
var namespaceForm = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// checkNamespace is the 1 rule for a namespace a caller names, so a signature is never made in a namespace that the
// verifier would refuse to write into an allowed_signers file.
func checkNamespace(namespace string) error {
	if !namespaceForm.MatchString(namespace) {
		return fmt.Errorf("%w: %q is not 1 or more of A-Z, a-z, 0-9, '.', '_' and '-'", ErrNamespace, clip(namespace))
	}
	return nil
}

// OpenSSHVerifier checks an SSHSIG signature with this package and with a second check, `ssh-keygen -Y verify` or the
// iPhone app's own, and accepts it only when both accept. The zero OpenSSHVerifier has no second check, so every check
// with it is [ErrCannotVerify].
type OpenSSHVerifier struct {
	second secondCheck
}

// secondCheck is the second check of 1 signature: nil for Good, an error that wraps [ErrOpenSSHRefused] for Refused,
// and one that wraps [ErrCannotVerify] for NoVerdict. The caller has checked the namespace against namespaceForm, and
// the check neither changes nor keeps msg and armored.
type secondCheck interface {
	check(ctx context.Context, pk ssh.PublicKey, namespace string, msg, armored []byte) error
	String() string
}

func newVerifier(ctx context.Context, second secondCheck) (*OpenSSHVerifier, error) {
	v := &OpenSSHVerifier{second: second}
	if err := v.probe(ctx); err != nil {
		return nil, err
	}
	return v, nil
}

// secondOf is v's second check, and [ErrCannotVerify] for a verifier that no constructor made.
func (v *OpenSSHVerifier) secondOf() (secondCheck, error) {
	if v == nil || v.second == nil {
		return nil, fmt.Errorf("%w: this verifier has no second check, and NewOpenSSHVerifier makes one that has", ErrCannotVerify)
	}
	return v.second, nil
}

type keygen struct {
	path    string
	scratch string
	timeout time.Duration
	// trustedAbove is a directory at and above which the ancestor check of the scratch directory does not look. Only
	// the tests set it; every verifier [NewOpenSSHVerifier] returns checks up to the root.
	trustedAbove string
}

func (*keygen) String() string { return "ssh-keygen" }

// NewOpenSSHVerifier returns a verifier that runs the ssh-keygen at path with its working files under scratch, which
// only the current user may enter and whose ancestors no one else may write. It returns [ErrOpenSSHMissing] when there
// is no executable at path, [ErrOpenSSHUnsupported] when the binary fails the probe, and [ErrCannotVerify] when the
// probe could not run.
func NewOpenSSHVerifier(ctx context.Context, path, scratch string) (*OpenSSHVerifier, error) {
	return newOpenSSHVerifier(ctx, path, scratch, "")
}

func newOpenSSHVerifier(ctx context.Context, path, scratch, trustedAbove string) (*OpenSSHVerifier, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%w: %q is not an absolute path", ErrOpenSSHMissing, clip(path))
	}
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return nil, fmt.Errorf("%w: %q is not an executable file", ErrOpenSSHMissing, clip(path))
	}
	k := &keygen{path: path, scratch: scratch, timeout: verifyTimeout, trustedAbove: trustedAbove}
	root, err := k.openScratch()
	if err != nil {
		return nil, err
	}
	_ = root.Close()
	return newVerifier(ctx, k)
}

// checkAncestors refuses a scratch path that someone else could redirect: one not in clean form, or with any ancestor
// that is a symlink, is not owned by root or the current user, or is writable by its group or others.
func (k *keygen) checkAncestors() error {
	bad := func(dir, why string) error {
		return fmt.Errorf("%w: %q, an ancestor of the scratch directory, %s", ErrCannotVerify, clip(dir), why)
	}
	if filepath.Clean(k.scratch) != k.scratch {
		return fmt.Errorf("%w: scratch directory %q is not in clean form", ErrCannotVerify, clip(k.scratch))
	}
	for dir := filepath.Dir(k.scratch); ; dir = filepath.Dir(dir) {
		if k.trustedAbove != "" && dir == k.trustedAbove {
			return nil
		}
		st, err := os.Lstat(dir)
		if err != nil || !st.IsDir() {
			return bad(dir, "is not a directory (a symlink to one does not count)")
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		switch {
		case !ok:
			return bad(dir, "cannot be inspected")
		case sys.Uid != 0 && int64(sys.Uid) != int64(os.Geteuid()):
			return bad(dir, "is owned by neither root nor the current user")
		case st.Mode().Perm()&0o022 != 0:
			return bad(dir, "can be written by its group or by others")
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

// openScratch checks the directory it opened, and not the name it was given, so a path swapped after the check changes
// nothing for the files this process writes. Every later file operation goes through the returned root, which does not
// follow a link out of the directory.
func (k *keygen) openScratch() (*os.Root, error) {
	dir := k.scratch
	bad := func(why string) error {
		return fmt.Errorf("%w: scratch directory %q %s", ErrCannotVerify, clip(dir), why)
	}
	if !filepath.IsAbs(dir) {
		return nil, bad("is not an absolute path")
	}
	if lst, err := os.Lstat(dir); err != nil || !lst.IsDir() {
		return nil, bad("is not a directory (a symlink to one does not count)")
	}
	if err := k.checkAncestors(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, bad("cannot be opened")
	}
	st, err := root.Stat(".")
	if err != nil || st == nil || !st.IsDir() {
		_ = root.Close()
		return nil, bad("cannot be inspected")
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	switch {
	case !ok:
		err = bad("cannot be inspected")
	case int64(sys.Uid) != int64(os.Geteuid()):
		err = bad("is not owned by the current user")
	case st.Mode().Perm()&0o077 != 0:
		err = bad("has group or other permission bits, and must be 0700")
	default:
		return root, nil
	}
	_ = root.Close()
	return nil, err
}

// Verify is [OpenSSHVerifier.VerifyAll] for 1 signature that must be by one of keys, and returns a [Verified] when Go
// and ssh-keygen both accept. A signature by a key outside keys is [ErrUntrustedKey] (and [ErrQuorum]).
func (v *OpenSSHVerifier) Verify(ctx context.Context, keys []ssh.PublicKey, namespace string, msg, armored []byte) (Verified, error) {
	return v.VerifyAll(ctx, keys, namespace, msg, [][]byte{armored}, 1)
}

// VerifyAll checks armored SSHSIG signatures over one message in namespace and returns a [Verified] with every distinct
// trusted key that both this package and ssh-keygen accept, at least need of them. A signature by a key not in keys is
// ignored, and any other fault refuses the whole list. Too few signers wraps [ErrQuorum], and also [ErrUntrustedKey] if
// any signature was ignored, so a caller can defer the list.
func (v *OpenSSHVerifier) VerifyAll(ctx context.Context, keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) (Verified, error) {
	second, err := v.secondOf()
	if err != nil {
		return Verified{}, err
	}
	msg = bytes.Clone(msg)
	passed, err := checkAll(keys, namespace, msg, armored, need)
	if err != nil {
		return Verified{}, err
	}
	signers := make([]ssh.PublicKey, 0, len(passed))
	for _, l := range passed {
		if err := second.check(ctx, l.key, namespace, msg, l.armored); err != nil {
			return Verified{}, atSignature(l.index, len(armored), err)
		}
		signers = append(signers, l.key)
	}
	return newVerified(msg, namespace, signers), nil
}

// said is what ssh-keygen wrote to w, quoted so that a control character in it cannot reach a terminal or a log.
func said(w *capped.Writer) string { return strconv.Quote(string(bytes.TrimSpace(w.Bytes()))) }

// check asks ssh-keygen whether armored is a signature by pk over msg in namespace; the caller has checked the
// namespace against namespaceForm. It returns nil for an acceptance, an error wrapping [ErrOpenSSHRefused] for a
// refusal (exit status 255 and the refusal line on its standard output), and one wrapping [ErrCannotVerify] for
// anything else, including a 255 without that line.
func (k *keygen) check(ctx context.Context, pk ssh.PublicKey, namespace string, msg, armored []byte) error {
	root, err := k.openScratch()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	// A name nobody can predict, made with Mkdir so that an existing name or link is an error and never followed.
	name := "verify-" + rand.Text()
	if err := root.Mkdir(name, 0o700); err != nil {
		return fmt.Errorf("%w: scratch directory: %w", ErrCannotVerify, err)
	}
	// What the directory holds is public (a key, a signature), so a failed removal is not worth failing a verdict.
	defer func() { _ = root.RemoveAll(name) }()

	line := principal + " namespaces=\"" + namespace + "\" " + string(ssh.MarshalAuthorizedKey(pk))
	for file, content := range map[string][]byte{"allowed_signers": []byte(line), "msg.sig": armored} {
		if err := writeNew(root, name+"/"+file, content); err != nil {
			return fmt.Errorf("%w: scratch file: %w", ErrCannotVerify, err)
		}
	}
	dir := filepath.Join(k.scratch, name)

	ctx, cancel := context.WithTimeout(ctx, k.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, k.path, "-Y", "verify", "-f", filepath.Join(dir, "allowed_signers"), "-I", principal, "-n", namespace, "-s", filepath.Join(dir, "msg.sig")) //nolint:gosec // G204: the path is the caller's, the namespace matches namespaceForm, and the rest are files this call wrote
	// ssh-keygen needs nothing from the environment, and a root service's environment holds more than it should hand on.
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(msg)
	stdout, stderr := capped.New(outputCap), capped.New(outputCap)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = waitDelay
	err = cmd.Run()
	if err == nil {
		return nil
	}
	var exit *exec.ExitError
	// A run whose context ended says nothing about the signature. The kill that ends it leaves no exit status of 255, so
	// the context check backs up the status check.
	if ctx.Err() == nil && errors.As(err, &exit) && exit.ExitCode() == opensshRefusal && bytes.Contains(stdout.Bytes(), []byte(opensshRefusalLine)) {
		return fmt.Errorf("%w: exit status %d, ssh-keygen said %s", ErrOpenSSHRefused, opensshRefusal, said(stderr))
	}
	return fmt.Errorf("%w: %w: ssh-keygen said %s", ErrCannotVerify, err, said(stderr))
}

// writeNew creates the file at rel under root and writes content to it. The file must not exist, and a link in the way
// is an error, so nothing lands outside the directory the call just made.
func writeNew(root *os.Root, rel string, content []byte) error {
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
