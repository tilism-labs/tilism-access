package sshsig

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func realKeygen(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatalf("ssh-keygen is not installed, and the verifier tests need it: %v", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// scratchDir returns a fresh directory that a verifier accepts as scratch space, which t.TempDir does not give: its
// directories take the umask.
func scratchDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory needs its execute bit, and 0700 is the mode a verifier requires
		t.Fatal(err)
	}
	return dir
}

// testVerifier stops the ancestor check at the temporary directory, because the build image's /tmp is sticky and
// world-writable and no other directory writable for the tests has ancestors that pass.
func testVerifier(ctx context.Context, path, scratch string) (*OpenSSHVerifier, error) {
	return newOpenSSHVerifier(ctx, path, scratch, filepath.Clean(os.TempDir()))
}

func newVerifierFor(t *testing.T, path string) *OpenSSHVerifier {
	t.Helper()
	v, err := testVerifier(t.Context(), path, scratchDir(t))
	if err != nil {
		t.Fatalf("NewOpenSSHVerifier(%s): %v", path, err)
	}
	return v
}

func newTestVerifier(t *testing.T) *OpenSSHVerifier { return newVerifierFor(t, realKeygen(t)) }

func script(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ssh-keygen")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { //nolint:gosec // G306: a test script has to be executable
		t.Fatal(err)
	}
	return path
}

func standInKeygen(t *testing.T, body string) string {
	t.Helper()
	return script(t, "in=$(cat)\n"+body+"\nprintf %s \"$in\" | exec "+realKeygen(t)+" \"$@\"")
}

var verdicts = append(slices.Clone(refusals), ErrOpenSSHRefused, ErrSignatureCount, ErrDuplicateSigner, ErrQuorum)

func TestNewOpenSSHVerifierRefusesABinaryThatCannotVerify(t *testing.T) {
	keygen := realKeygen(t)
	notExecutable := filepath.Join(t.TempDir(), "ssh-keygen")
	if err := os.WriteFile(notExecutable, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinked, groupWritable := filepath.Join(t.TempDir(), "link"), t.TempDir()
	if err := os.Symlink(scratchDir(t), symlinked); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(groupWritable, 0o770); err != nil { //nolint:gosec // G302: the mode is what the row refuses
		t.Fatal(err)
	}
	private := func(parent, name string) string {
		dir := filepath.Join(parent, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	groupParent := t.TempDir()
	underGroupWritable := private(groupParent, "scratch")
	if err := os.Chmod(groupParent, 0o770); err != nil { //nolint:gosec // G302: the mode is what the row refuses
		t.Fatal(err)
	}
	groupGrandparent := t.TempDir()
	underGroupWritableGrandparent := private(private(groupGrandparent, "parent"), "scratch")
	if err := os.Chmod(groupGrandparent, 0o770); err != nil { //nolint:gosec // G302: the mode is what the row refuses
		t.Fatal(err)
	}
	realParent := scratchDir(t)
	private(realParent, "scratch")
	parentLink := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(realParent, parentLink); err != nil {
		t.Fatal(err)
	}
	dotdotBase := scratchDir(t)
	private(dotdotBase, "scratch")
	private(dotdotBase, "sub")
	underTmp, err := os.MkdirTemp("/tmp", "sshsig-ancestor-") //nolint:usetesting // the row needs a directory under /tmp itself, and t.TempDir follows TMPDIR
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(underTmp) })
	relative := script(t, "exit 0")
	t.Chdir(filepath.Dir(relative))
	canceled, cancel := context.WithCancel(t.Context())
	cancel()

	for _, row := range []struct {
		name    string
		path    string
		scratch string // empty means a fresh directory
		ctx     context.Context
		want    error
		public  bool
	}{
		{name: "control: the real ssh-keygen", path: keygen},
		{name: "no file at the path", path: filepath.Join(t.TempDir(), "absent"), want: ErrOpenSSHMissing},
		{name: "a directory at the path", path: t.TempDir(), want: ErrOpenSSHMissing},
		{name: "a file that is not executable", path: notExecutable, want: ErrOpenSSHMissing},
		{name: "a relative path to an executable that exists", path: "./ssh-keygen", want: ErrOpenSSHMissing},
		{name: "a scratch directory that does not exist", path: keygen, scratch: filepath.Join(t.TempDir(), "absent"), want: ErrCannotVerify},
		{name: "a scratch directory that is a file", path: keygen, scratch: notExecutable, want: ErrCannotVerify},
		{name: "a relative scratch directory", path: keygen, scratch: ".", want: ErrCannotVerify},
		{name: "a symlink to a scratch directory", path: keygen, scratch: symlinked, want: ErrCannotVerify},
		{name: "a scratch directory that the group can write", path: keygen, scratch: groupWritable, want: ErrCannotVerify},
		{name: "a scratch directory under a parent that the group can write", path: keygen, scratch: underGroupWritable, want: ErrCannotVerify},
		{name: "a scratch directory under a grandparent that the group can write", path: keygen, scratch: underGroupWritableGrandparent, want: ErrCannotVerify},
		{name: "a scratch directory under a symlinked parent", path: keygen, scratch: filepath.Join(parentLink, "scratch"), want: ErrCannotVerify},
		{name: "a scratch path that is not in clean form", path: keygen, scratch: filepath.Join(dotdotBase, "sub", "..", "scratch") + "/", want: ErrCannotVerify},
		{name: "a scratch directory under /tmp, which anyone can write", path: keygen, scratch: underTmp, public: true, want: ErrCannotVerify},
		{name: "a cancelled context", path: keygen, ctx: canceled, want: ErrCannotVerify},
		{name: "an ssh-keygen that accepts every signature", path: script(t, "exit 0"), want: ErrOpenSSHUnsupported},
		{name: "an ssh-keygen that refuses every signature, as one without FIDO keys does", path: script(t, "echo 'Could not verify signature.'; exit 255"), want: ErrOpenSSHUnsupported},
		{name: "an ssh-keygen that has no -Y, so exits with a usage error", path: script(t, "exit 1"), want: ErrOpenSSHUnsupported},
		{name: "an ssh-keygen that accepts the probe and then cannot be run",
			path: script(t, `if [ "$(cat)" = "tilism ssh-keygen probe" ]; then rm -- "$0"; exit 0; fi; exit 1`), want: ErrOpenSSHUnsupported},
	} {
		t.Run(row.name, func(t *testing.T) {
			ctx, scratch := row.ctx, row.scratch
			if ctx == nil {
				ctx = t.Context()
			}
			if scratch == "" {
				scratch = scratchDir(t)
			}
			build := testVerifier
			if row.public {
				build = NewOpenSSHVerifier
			}
			v, err := build(ctx, row.path, scratch)
			if !errors.Is(err, row.want) || (row.want == nil) != (v != nil) {
				t.Errorf("NewOpenSSHVerifier: got %v, want %v", err, row.want)
			}
			if !errors.Is(row.want, ErrOpenSSHUnsupported) && errors.Is(err, ErrOpenSSHUnsupported) {
				t.Errorf("NewOpenSSHVerifier: %v is not a verdict on the binary", err)
			}
		})
	}
}

func TestProbeVectorIsAFIDOSignatureThatGoAccepts(t *testing.T) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(probeKey))
	if err != nil {
		t.Fatal(err)
	}
	if key.Type() != ssh.KeyAlgoSKED25519 {
		t.Errorf("probe key is %s, want %s", key.Type(), ssh.KeyAlgoSKED25519)
	}
	if _, err := Verify([]ssh.PublicKey{key}, probeNamespace, []byte(probeMessage), []byte(probeSignature)); err != nil {
		t.Errorf("Verify refuses the probe signature: %v", err)
	}
	blob, err := parseBlob(rawBlob(t, []byte(probeSignature)))
	if err != nil {
		t.Fatal(err)
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(blob.sig, &sig); err != nil || len(sig.Rest) != skFieldsLen || sig.Rest[0]&userPresence == 0 {
		t.Errorf("probe signature does not carry the user-presence flag (%v)", err)
	}
}

func TestVerifyReturnsCannotVerifyAndNoVerdictWhenSSHKeygenDoesNotRun(t *testing.T) {
	signer, msg := ed25519Signer(t), []byte("cannot run")
	sig := mustSign(t, signer, msg)
	keys := []ssh.PublicKey{signer.PublicKey()}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()

	for _, row := range []struct {
		name   string
		damage func(k *keygen)
		ctx    context.Context
		text   string
	}{
		{name: "the binary is gone", damage: func(k *keygen) { k.path = filepath.Join(t.TempDir(), "absent") }},
		{name: "the scratch directory is gone", damage: func(k *keygen) { k.scratch = filepath.Join(t.TempDir(), "absent") }},
		{name: "ssh-keygen exits with a usage error and not a refusal", damage: func(k *keygen) { k.path = script(t, "exit 1") }},
		{name: "ssh-keygen runs past the timeout", damage: func(k *keygen) {
			k.path, k.timeout = script(t, "exec /bin/sleep 30"), 200*time.Millisecond
		}},
		{name: "ssh-keygen exits 255 on a fatal error, without the line that marks a refusal", text: "no such uid",
			damage: func(k *keygen) { k.path = script(t, "echo 'no such uid' >&2; exit 255") }},
		{name: "ssh-keygen leaves a child that holds its output open past the timeout", damage: func(k *keygen) {
			k.path, k.timeout = script(t, "/bin/sleep 15 &\nexec /bin/sleep 15"), 200*time.Millisecond
		}},
		{name: "the caller's context is cancelled", ctx: canceled, damage: func(*keygen) {}},
	} {
		t.Run(row.name, func(t *testing.T) {
			v := newTestVerifier(t)
			k, ok := v.second.(*keygen)
			if !ok {
				t.Fatalf("the second check of NewOpenSSHVerifier is %T, not ssh-keygen", v.second)
			}
			row.damage(k)
			ctx := row.ctx
			if ctx == nil {
				ctx = t.Context()
			}
			start := time.Now()
			got, err := v.Verify(ctx, keys, testNamespace, msg, sig)
			if !errors.Is(err, ErrCannotVerify) || got.ok {
				t.Errorf("Verify: got verified %v and error %v, want nothing verified and ErrCannotVerify", got.ok, err)
			}
			if !strings.Contains(fmt.Sprint(err), row.text) {
				t.Errorf("Verify: %v does not carry %q", err, row.text)
			}
			for _, verdict := range verdicts {
				if errors.Is(err, verdict) {
					t.Errorf("Verify returned %v, which is a verdict on the signature", verdict)
				}
			}
			if time.Since(start) > 10*time.Second {
				t.Errorf("Verify took %v, so the timeout did not bound it", time.Since(start))
			}
		})
	}
}

func TestVerifyKeepsInputsOutOfTheShellAndLeavesNoFiles(t *testing.T) {
	base := t.TempDir()
	scratch := filepath.Join(base, "a b'\"$(touch pwned);`touch pwned`")
	if err := os.Mkdir(scratch, 0o700); err != nil {
		t.Fatal(err)
	}
	v, err := testVerifier(t.Context(), realKeygen(t), scratch)
	if err != nil {
		t.Fatal(err)
	}
	signer, msg := ed25519Signer(t), []byte("quoting")
	if _, err := v.Verify(t.Context(), []ssh.PublicKey{signer.PublicKey()}, testNamespace, msg, mustSign(t, signer, msg)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	for _, dir := range []string{base, scratch, "."} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.Name() == "pwned" || (dir == scratch) {
				t.Errorf("%s holds %s after the call", dir, e.Name())
			}
		}
	}
}

func TestVerifyKeepsOnlyTheFirstOutputCapBytesAndNeverRefusesForMore(t *testing.T) {
	const flood = `i=0; while [ $i -lt 300 ]; do printf 0123456789; i=$((i+1)); done`
	signer, msg := ed25519Signer(t), []byte("chatty")
	keys, sig := []ssh.PublicKey{signer.PublicKey()}, mustSign(t, signer, msg)

	v := newVerifierFor(t, standInKeygen(t, `if [ "$in" = chatty ]; then `+flood+"; "+flood+" >&2; fi"))
	if _, err := v.Verify(t.Context(), keys, testNamespace, msg, sig); err != nil {
		t.Errorf("a run that accepts and says more than the cap: %v", err)
	}

	v = newVerifierFor(t, standInKeygen(t, `if [ "$in" = chatty ]; then echo 'Could not verify signature.'; `+flood+" >&2; echo TAIL >&2; exit 255; fi"))
	_, err := v.Verify(t.Context(), keys, testNamespace, msg, sig)
	if !errors.Is(err, ErrOpenSSHRefused) || !strings.Contains(err.Error(), "0123456789") || strings.Contains(err.Error(), "TAIL") {
		t.Errorf("a refusal that says more than the cap: %v", err)
	}
}

func TestVerifyGivesSSHKeygenNoEnvironment(t *testing.T) {
	t.Setenv("TLMACCESS_CANARY", "present")
	seen := filepath.Join(t.TempDir(), "env")
	v := newVerifierFor(t, standInKeygen(t, "export -p > "+seen))
	signer, msg := ed25519Signer(t), []byte("environment")
	if _, err := v.Verify(t.Context(), []ssh.PublicKey{signer.PublicKey()}, testNamespace, msg, mustSign(t, signer, msg)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	got, err := os.ReadFile(seen) //nolint:gosec // G304: a path inside t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "TLMACCESS_CANARY") {
		t.Errorf("ssh-keygen received the caller's environment:\n%s", got)
	}
}
