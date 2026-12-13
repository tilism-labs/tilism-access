// Package signertest is a reference implementation of the exec signer protocol with a fixed key, for tests that need a helper process. It is not for production use, and the key is
// public. A subcommand it does not know gets exit status 2 and `unknown command`.
package signertest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/signer/verifycode"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

const (
	// FaultEnv names how the helper misbehaves. Empty means it follows the protocol.
	FaultEnv = "TLMACCESS_SIGNERTEST_FAULT"
	// LogEnv is a file that gets one line per call, the arguments after the prefix.
	LogEnv = "TLMACCESS_SIGNERTEST_LOG"
	// HeartbeatEnv is a file that the grandchild of the hang faults appends a byte to every 20 ms, and
	// HeartbeatEnv+".pid" holds its process ID, so that a test can tell whether it is still alive.
	HeartbeatEnv = "TLMACCESS_SIGNERTEST_HEARTBEAT"
	// StorageEnv is the storage that `pub` declares after the key. Empty means it declares none, as a helper that
	// predates the declaration does.
	StorageEnv = "TLMACCESS_SIGNERTEST_STORAGE"
	// SealPubEnv is what `seal-pub` answers, verbatim. Empty means the helper holds no seal key and answers `unknown command`.
	SealPubEnv = "TLMACCESS_SIGNERTEST_SEAL_PUB"
	// StateEnv is a directory where the helper keeps its record of an approved publish and the log of its approvals. Empty
	// means it keeps no record and never skips an approval.
	StateEnv = "TLMACCESS_SIGNERTEST_STATE"
	// roleEnv is set on the grandchild only.
	roleEnv = "TLMACCESS_SIGNERTEST_ROLE"
)

const (
	// FaultFail makes `sign`, `seal-pub` and the batch subcommands exit with status 1 and a long stderr that starts with a
	// control character.
	FaultFail    = "fail"
	FaultGarbage = "garbage"
	// FaultTwoLines makes `sign` print a correct signature wrapped over 2 lines, as the base64 tool does.
	FaultTwoLines = "two-lines"
	// FaultHuge makes `sign` print a correct signature followed by more than 64 KiB of spaces.
	FaultHuge = "huge"
	// FaultOtherKey makes `sign` sign with a key other than the one `pub` answers.
	FaultOtherKey = "other-key"
	// FaultOtherPub makes `pub` answer a key other than the one `sign` signs with.
	FaultOtherPub = "other-pub"
	// FaultHang makes `sign` start a grandchild that holds standard output open, and then never answer.
	FaultHang = "hang"
	// FaultOwnerDenied makes `sign` answer `denied by the owner` with exit status 3, as a helper does when the owner
	// declines its prompt on purpose.
	FaultOwnerDenied = "owner-denied"
	// FaultOwnerDeniedStatus1 is [FaultOwnerDenied] with exit status 1, which tlmaccess takes as the same answer.
	FaultOwnerDeniedStatus1 = "owner-denied-status-1"
	// FaultDeniedNotFirst makes `sign` fail with a reason that holds `denied by the owner` after other words, so that
	// its stderr does not start with the answer.
	FaultDeniedNotFirst = "denied-not-first"
	// FaultTerminalOnly makes `read-token` answer `unknown command`, as a helper does whose only user interface is a
	// terminal, or that has no prompt of a fresh user approval.
	FaultTerminalOnly = "terminal-only"
	// FaultEmptyToken makes `read-token` exit 0 with nothing on standard output, a helper at fault and no token.
	FaultEmptyToken = "empty-token"
	// FaultSignOnly makes the batch subcommands, `sign-record` and `follow` answer `unknown command`, as a helper that
	// implements only `pub` and `sign` does.
	FaultSignOnly = "sign-only"
)

// Pub is the standard base64 of the fixed key's uncompressed P-256 point: what `pub` answers, and what a config pins.
func Pub() string { return pubOf(fixedKey) }

// PublicKey is the fixed key as an SSH public key, which is what an admin key of this helper is in a policy.
func PublicKey() ssh.PublicKey { return publicKeyOf(fixedKey) }

// PrivateKey is the fixed key itself, for a test whose device signs with that key from a key file in place of the helper.
func PrivateKey() *ecdsa.PrivateKey { return fixedKey }

// OtherPublicKey is the key that [ServeOther] holds, as an SSH public key.
func OtherPublicKey() ssh.PublicKey { return publicKeyOf(otherKey) }

// OtherPrivateKey is the key that [ServeOther] holds, for a test that signs as the device whose key the app holds as that key.
func OtherPrivateKey() *ecdsa.PrivateKey { return otherKey }

func publicKeyOf(k *ecdsa.PrivateKey) ssh.PublicKey {
	pk, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		panic("signertest: " + err.Error())
	}
	return pk
}

// ServeOther is [ServeKey] of the other fixed key, [OtherPublicKey], for a test whose app holds a second key beside the
// fixed one.
func ServeOther(args []string, in io.Reader, out, errw io.Writer) int {
	return ServeKey(otherKey)(args, in, out, errw)
}

// ServeKey is a helper of k, for a test whose app holds a key beside the fixed one. It answers `pub` and `sign` as [Serve]
// does, with no fault, and nothing else, because none of those keys signs a batch.
func ServeKey(k *ecdsa.PrivateKey) func(args []string, in io.Reader, out, errw io.Writer) int {
	return func(args []string, in io.Reader, out, errw io.Writer) int {
		switch {
		case len(args) > 0 && args[0] == "pub":
			_, _ = fmt.Fprintln(out, pubOf(k))
			return 0
		case len(args) > 0 && args[0] == "sign":
			return sign(k, args[1:], "", in, out, errw)
		}
		_, _ = fmt.Fprintf(errw, "unknown command %q\n", args)
		return 2
	}
}

// Key is a P-256 key made from label, the same key for the same label, for a test that needs more keys than the fixed 2.
// It is public, as the fixed keys are.
func Key(label string) *ecdsa.PrivateKey { return keyFrom(label) }

// Check is the host program's check of a signature as a test stands it in, for a signer.VerifyCallback: [sshsig.Judge]'s
// verdict as its [verifycode] code.
func Check(armored, message []byte, namespace, keyLine string) int {
	v, _ := sshsig.Judge(armored, message, namespace, keyLine)
	return verifycode.Of(v)
}

// Signing returns the signing subcommands that the helper logged to logPath (see [LogEnv]), in the order it was asked:
// `sign`, `sign-first-publish` and so on, with the calls to `pub` left out. A log that was never written has none.
func Signing(logPath string) ([]string, error) {
	b, err := os.ReadFile(logPath) //nolint:gosec // G304: the log of the caller's own helper
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("signertest: %w", err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if name, _, _ := strings.Cut(line, " "); strings.HasPrefix(name, "sign") {
			out = append(out, name)
		}
	}
	return out, nil
}

// Approvals returns the subcommands that the helper would have prompted the owner for, in the order it was asked, from
// stateDir: each `sign`, and each batch except a `sign-publish` that an approved publish covered.
func Approvals(stateDir string) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, approvalsFile)) //nolint:gosec // G304: the state directory of the caller's own helper
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("signertest: %w", err)
	}
	return strings.Fields(string(b)), nil
}

// AgeApproval moves the time of the approved publish in stateDir back by d, as if the approval had come d earlier, so
// that a test can pass the 120-second bound without waiting for it. It fails when the directory holds no record.
func AgeApproval(stateDir string, d time.Duration) error {
	s := state(stateDir)
	r, err := readRecord(s.recordPath())
	if err != nil {
		return fmt.Errorf("signertest: %w", err)
	}
	r.at = r.at.Add(-d)
	if err := s.writeRecord(r); err != nil {
		return fmt.Errorf("signertest: %w", err)
	}
	return nil
}

var fixedKey, otherKey = keyFrom("tilism-signertest fixed key"), keyFrom("tilism-signertest other key")

func keyFrom(label string) *ecdsa.PrivateKey {
	h := sha256.Sum256([]byte(label))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), h[:])
	if err != nil {
		panic("signertest: " + err.Error())
	}
	return k
}

func pubOf(k *ecdsa.PrivateKey) string {
	b, err := k.PublicKey.Bytes()
	if err != nil {
		panic("signertest: " + err.Error())
	}
	return base64.StdEncoding.EncodeToString(b)
}

// Serve runs 1 helper invocation. args is what follows the command prefix: a subcommand, then an optional --presence
// and an optional --message-stdin. It returns the process exit status.
func Serve(args []string, in io.Reader, out, errw io.Writer) int {
	if os.Getenv(roleEnv) == "hold" {
		hold()
		return 0
	}
	if len(args) == 0 {
		_, _ = fmt.Fprintln(errw, "usage: pub|sign [--presence] [--message-stdin]")
		return 2
	}
	if lp := os.Getenv(LogEnv); lp != "" {
		if f, err := os.OpenFile(lp, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil { //nolint:gosec // G304: the path is the test's own environment
			_, _ = fmt.Fprintln(f, strings.Join(args, " "))
			_ = f.Close()
		}
	}
	fault := os.Getenv(FaultEnv)
	switch args[0] {
	case "pub":
		k := fixedKey
		if fault == FaultOtherPub {
			k = otherKey
		}
		line := pubOf(k)
		if storage := os.Getenv(StorageEnv); storage != "" {
			line += " " + storage
		}
		_, _ = fmt.Fprintln(out, line)
		return 0
	case "sign":
		return sign(fixedKey, args[1:], fault, in, out, errw)
	case "sign-first-publish", "sign-publish", "sign-host-certs", recoveryCmd:
		if fault != FaultNoBatch && fault != FaultSignOnly {
			return batch(args[0], fault, in, out, errw)
		}
	case recordCmd:
		if fault != FaultNoRecord && fault != FaultSignOnly {
			return batch(args[0], fault, in, out, errw)
		}
	case sealPubCmd:
		return sealPub(fault, out, errw)
	case openSealCmd:
		return openSeal(fault, in, out, errw)
	case readTokenCmd:
		return readToken(fault, out, errw)
	case readJoinConfirmCmd:
		return readJoinConfirm(fault, in, out, errw)
	case followCmd:
		if fault != FaultSignOnly {
			return follow(fault, in, out, errw)
		}
	}
	_, _ = fmt.Fprintf(errw, "unknown command %s\n", args[0])
	return 2
}

const sealPubCmd = "seal-pub"

// sealPub is `seal-pub`: the line of [SealPubEnv] as it is, which it checks nothing of, `unknown command` when that is empty,
// and [FaultFail]'s failure.
func sealPub(fault string, out, errw io.Writer) int {
	key := os.Getenv(SealPubEnv)
	switch {
	case fault == FaultFail:
		return failAfterPrompt(errw)
	case key == "":
		return answer(errw, "unknown command "+sealPubCmd, 2)
	}
	_, _ = fmt.Fprintln(out, key)
	return 0
}

func sign(k *ecdsa.PrivateKey, flags []string, fault string, in io.Reader, out, errw io.Writer) int {
	data, err := io.ReadAll(in)
	if err != nil {
		_, _ = fmt.Fprintln(errw, "reading stdin:", err)
		return 1
	}
	if slices.Contains(flags, "--message-stdin") {
		preimage, msg, err := splitFramed(data)
		if err == nil {
			err = checkMessage(preimage, msg)
		}
		if err != nil {
			_, _ = fmt.Fprintln(errw, "refusing to sign:", err)
			return 1
		}
		if err := stateFromEnv().checkJoin(preimage, msg); err != nil {
			return answer(errw, JoinRefused+": "+err.Error(), 1)
		}
		data = preimage
	} else if bytes.HasPrefix(data, []byte("SSHSIG")) {
		_, _ = fmt.Fprintln(errw, "refusing to sign an SSHSIG preimage without its message: use --message-stdin")
		return 1
	}
	stateFromEnv().logApproval("sign")
	switch fault {
	case FaultFail:
		return failAfterPrompt(errw)
	case FaultOwnerDenied:
		return answer(errw, "denied by the owner", 3)
	case FaultOwnerDeniedStatus1:
		return answer(errw, "denied by the owner", 1)
	case FaultDeniedNotFirst:
		return answer(errw, "the prompt closed, and was not denied by the owner", 1)
	case FaultGarbage:
		_, _ = fmt.Fprintln(out, "this is not a signature")
		return 0
	case FaultOtherKey:
		k = otherKey
	case FaultHang:
		if err := startHolder(); err != nil {
			_, _ = fmt.Fprintln(errw, "starting the grandchild:", err)
			return 1
		}
		time.Sleep(time.Hour)
		return 1
	}
	line, err := signLine(k, data)
	if err != nil {
		_, _ = fmt.Fprintln(errw, err)
		return 1
	}
	switch fault {
	case FaultHuge:
		line += strings.Repeat(" ", 64<<10)
	case FaultTwoLines:
		line = line[:len(line)/2] + "\n" + line[len(line)/2:]
	}
	_, _ = fmt.Fprintln(out, line)
	return 0
}

func answer(errw io.Writer, text string, status int) int {
	_, _ = fmt.Fprintln(errw, text)
	return status
}

func failAfterPrompt(errw io.Writer) int {
	_, _ = fmt.Fprintf(errw, "\x1b[31mrefused\x1b[0m\n%s\n", strings.Repeat("x", 8<<10))
	return 1
}

func signLine(k *ecdsa.PrivateKey, data []byte) (string, error) {
	h := sha256.Sum256(data)
	der, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// splitFramed undoes the framing of `sign --message-stdin`: the preimage's length as 4 bytes big-endian, the preimage,
// then the message to the end of input.
func splitFramed(in []byte) (preimage, msg []byte, err error) {
	if len(in) < 4 {
		return nil, nil, errors.New("short --message-stdin framing")
	}
	n := int64(binary.BigEndian.Uint32(in))
	if n > int64(len(in)-4) {
		return nil, nil, errors.New("the preimage is longer than the input")
	}
	return in[4 : 4+n], in[4+n:], nil
}

// checkMessage is what a helper does with the message of `--message-stdin`: the preimage must be an SSHSIG preimage
// whose hash algorithm is sha512 and whose hash is that of the message.
func checkMessage(preimage, msg []byte) error {
	ns, ok := sshsig.PreimageNamespace(preimage)
	if !ok {
		return errors.New("not an SSHSIG preimage")
	}
	if !bytes.Equal(preimage, sshsig.Preimage(ns, msg)) {
		return errors.New("the message does not match the preimage")
	}
	return nil
}

func startHolder() error {
	cmd := exec.CommandContext(context.Background(), os.Args[0], os.Args[1:]...) //nolint:gosec // G204: this is the process's own command line
	cmd.Env = append(os.Environ(), roleEnv+"=hold")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, os.Stdout, os.Stderr
	return cmd.Start()
}

// hold is the grandchild: it leaves a heartbeat for as long as it lives, and stops by itself after 20 seconds, so a
// test that fails to kill it does not leave it behind.
func hold() {
	path := os.Getenv(HeartbeatEnv)
	if path == "" {
		return
	}
	if err := os.WriteFile(path+".pid", []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil { //nolint:gosec // G703: the path is the test's own environment
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G304: the path is the test's own environment
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if _, err := f.Write([]byte{'.'}); err != nil {
			return
		}
	}
}
