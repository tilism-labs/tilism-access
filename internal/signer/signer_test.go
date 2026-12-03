package signer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const helperEnv = "TILISM_SIGNERTEST_HELPER"

// TestMain makes the test binary the helper process: Config.Cmd names the binary and "--", and what follows is the
// helper's own arguments.
func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) == "1" {
		args := os.Args[1:]
		if i := slices.Index(args, "--"); i >= 0 {
			args = args[i+1:]
		}
		os.Exit(signertest.Serve(args, os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

func helperConfig(t *testing.T, fault string) (Config, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "calls")
	t.Setenv(helperEnv, "1")
	// The race detector makes every process wait 1 s before it exits, which the helper would pay on each call.
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	t.Setenv(signertest.FaultEnv, fault)
	t.Setenv(signertest.LogEnv, logPath)
	return Config{Kind: KindExec, Cmd: []string{os.Args[0], "--"}, Pub: signertest.Pub()}, logPath
}

func calls(t *testing.T, logPath string) []string {
	t.Helper()
	b, err := os.ReadFile(logPath) //nolint:gosec // G304: the path is a file in the test's own directory
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func TestConformanceTableAgainstSignertest(t *testing.T) {
	msg := []byte("the policy bytes")
	preimage := sshsig.Preimage("test-ns", msg)
	plain := func(s ssh.Signer) error { _, err := s.Sign(nil, []byte("certificate bytes")); return err }
	rows := []struct {
		name      string
		fault     string
		loadErr   error
		op        func(s ssh.Signer) error
		wantErr   error
		wantText  string
		notErr    error
		noSignRun bool
	}{
		{name: "a correct helper's signatures verify under the pinned key", op: func(s ssh.Signer) error {
			data := []byte("certificate bytes")
			sig, err := s.Sign(nil, data)
			if err != nil {
				return err
			}
			if err := s.PublicKey().Verify(data, sig); err != nil {
				return err
			}
			armored, err := sshsig.Sign(s, "test-ns", msg)
			if err != nil {
				return err
			}
			_, err = sshsig.Verify([]ssh.PublicKey{s.PublicKey()}, "test-ns", msg, armored)
			return err
		}},
		{name: "a helper that exits non-zero gives an error that shows its stderr, and is no owner's denial", fault: signertest.FaultFail, op: plain, wantErr: ErrHelper, wantText: "refused", notErr: ErrOwnerDenied},
		{name: "a helper whose owner declined, with status 3, is the owner's denial and a helper failure", fault: signertest.FaultOwnerDenied, op: plain, wantErr: ErrOwnerDenied, wantText: "denied by the owner"},
		{name: "a helper whose owner declined, with status 1, is the owner's denial as well", fault: signertest.FaultOwnerDeniedStatus1, op: plain, wantErr: ErrOwnerDenied},
		{name: "a helper whose owner declined is also a helper failure for a caller that does not read the answer", fault: signertest.FaultOwnerDenied, op: plain, wantErr: ErrHelper},
		{name: "an answer that does not start the stderr is no owner's denial", fault: signertest.FaultDeniedNotFirst, op: plain, wantErr: ErrHelper, notErr: ErrOwnerDenied},
		{name: "the answer to the signing of an SSHSIG is any other failure", fault: signertest.FaultOwnerDenied, op: func(s ssh.Signer) error { _, err := sshsig.Sign(s, "test-ns", msg); return err }, wantErr: ErrHelper, notErr: ErrOwnerDenied},
		{name: "a helper that writes garbage signs nothing", fault: signertest.FaultGarbage, op: plain, wantErr: ErrHelperOutput},
		{name: "a helper that wraps its answer over 2 lines signs nothing", fault: signertest.FaultTwoLines, op: plain, wantErr: ErrHelperOutput},
		{name: "a helper that writes more than 64 KiB signs nothing", fault: signertest.FaultHuge, op: plain, wantErr: ErrHelperOutput},
		{name: "a helper that signs with another key is refused when the SSHSIG is assembled", fault: signertest.FaultOtherKey, op: func(s ssh.Signer) error { _, err := sshsig.Sign(s, "test-ns", msg); return err }, wantErr: sshsig.ErrBadSignature},
		{name: "a helper that answers pub with another key does not load", fault: signertest.FaultOtherPub, loadErr: ErrPinMismatch},
		{name: "a plain sign of an SSHSIG preimage never reaches the helper", op: func(s ssh.Signer) error { _, err := s.Sign(nil, preimage); return err }, wantErr: ErrPlainSSHSIG, noSignRun: true},
		{name: "a message that does not match the preimage is refused by the helper", op: func(s ssh.Signer) error {
			ms, ok := s.(sshsig.MessageSigner)
			if !ok {
				return errors.New("an exec signer is not a MessageSigner")
			}
			_, err := ms.SignMessage(preimage, []byte("other bytes"))
			return err
		}, wantErr: ErrHelper, wantText: "does not match"},
	}
	for _, via := range []string{"command", "callback"} {
		for _, r := range rows {
			t.Run(via+"/"+r.name, func(t *testing.T) {
				cfg, logPath := helperConfig(t, r.fault)
				ctx := t.Context()
				if via == "callback" {
					cfg, ctx = callbackConfig(), WithCallbacks(ctx, serveCallback, nil)
				}
				s, err := Load(ctx, cfg)
				if !errors.Is(err, r.loadErr) {
					t.Fatalf("Load: got %v, want %v", err, r.loadErr)
				}
				if r.loadErr != nil {
					return
				}
				err = r.op(s)
				if !errors.Is(err, r.wantErr) {
					t.Fatalf("got %v, want %v", err, r.wantErr)
				}
				if r.notErr != nil && errors.Is(err, r.notErr) {
					t.Errorf("got %v, which is %v", err, r.notErr)
				}
				if err != nil && !strings.Contains(err.Error(), r.wantText) {
					t.Errorf("error %q lacks %q", err, r.wantText)
				}
				if r.noSignRun && slices.ContainsFunc(calls(t, logPath), func(c string) bool { return strings.HasPrefix(c, "sign") }) {
					t.Errorf("the helper was asked to sign: %q", calls(t, logPath))
				}
			})
		}
	}
}

// The helper's stderr is not trusted: a terminal escape must not reach the user, and 8 KiB of it must not fill an error.
func TestHelperStderrIsEscapedAndCutInTheError(t *testing.T) {
	cfg, _ := helperConfig(t, signertest.FaultFail)
	s, err := Load(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Sign(nil, []byte("certificate bytes"))
	if err == nil {
		t.Fatal("a failing helper signed")
	}
	if strings.Contains(err.Error(), "\x1b") {
		t.Errorf("the error holds a raw escape: %q", err)
	}
	if n := len(err.Error()); n > 4<<10+512 {
		t.Errorf("the error is %d bytes long", n)
	}
}

// Presence is the helper's to enforce, so tilism has to pass it on every call, the message-bearing one included.
func TestPresenceFlagReachesEveryHelperCall(t *testing.T) {
	cfg, logPath := helperConfig(t, "")
	cfg.Presence = true
	s, err := Load(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sshsig.Sign(s, "test-ns", []byte("m")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(nil, []byte("certificate bytes")); err != nil {
		t.Fatal(err)
	}
	want := []string{"pub --presence", "sign --presence --message-stdin", "sign --presence"}
	if got := calls(t, logPath); !slices.Equal(got, want) {
		t.Errorf("helper calls %q, want %q", got, want)
	}
}

func TestLoadKinds(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "id")
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	exec, _ := helperConfig(t, "")
	legacy := exec
	legacy.Kind = KindExecLegacy
	badPin := exec
	badPin.Pub = "AAAA"
	noCmd := Config{Kind: KindExec}
	missing := Config{Kind: KindExec, Cmd: []string{filepath.Join(t.TempDir(), "no-such-helper")}}
	rows := []struct {
		name    string
		cfg     Config
		wantErr error
		wantMsg string
	}{
		{name: "the exec kind loads", cfg: exec},
		{name: "the legacy se kind loads as exec", cfg: legacy},
		{name: "a software key file loads", cfg: Config{Kind: KindFile, Path: keyFile}},
		{name: "a helper that is not there is an error", cfg: missing, wantErr: ErrHelper},
		{name: "an exec config without a command is an error", cfg: noCmd, wantMsg: "no command"},
		{name: "a malformed pin is an error", cfg: badPin, wantMsg: "pinned key is malformed"},
		{name: "an unknown kind is an error", cfg: Config{Kind: "nonsense"}, wantMsg: "unknown kind"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			s, err := Load(t.Context(), r.cfg)
			switch {
			case r.wantErr == nil && r.wantMsg == "":
				if err != nil {
					t.Fatal(err)
				}
				if s.PublicKey() == nil {
					t.Fatal("no public key")
				}
			case r.wantErr != nil:
				if !errors.Is(err, r.wantErr) {
					t.Fatalf("got %v, want %v", err, r.wantErr)
				}
			case err == nil || !strings.Contains(err.Error(), r.wantMsg):
				t.Fatalf("got %v, want %q", err, r.wantMsg)
			}
		})
	}
}

func TestAskingTellsTheOwnerWhatTheSignerWaitsFor(t *testing.T) {
	rows := []struct {
		name string
		c    Config
		want string
	}{
		{"an sk key", Config{Kind: KindSK}, "Signing your login. Touch your key."},
		{"a helper that asks for each signature", Config{Kind: KindExec, Presence: true}, "Signing your login. Approve it when your signer asks."},
		{"a helper that asks nothing", Config{Kind: KindExec}, "Signing your login."},
		{"a key file, whose passphrase was asked when it opened", Config{Kind: KindFile}, "Signing your login."},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.c.Asking("your login"); got != tc.want {
				t.Errorf("Asking = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStorageOfAKey(t *testing.T) {
	rows := []struct {
		name     string
		kind     string
		declares string
		unpinned bool
		want     string
		wantErr  error
		wantText string
	}{
		{name: "a key file is software", kind: KindFile, want: StorageSoftware},
		{name: "an sk key is sk", kind: KindSK, want: StorageSK},
		{name: "a helper that declares nothing is software", want: StorageSoftware},
		{name: "a helper declares se", declares: "se", want: StorageSE},
		{name: "a helper declares sk", declares: "sk", want: StorageSK},
		{name: "a legacy se config takes the declaration too", kind: KindExecLegacy, declares: "se", want: StorageSE},
		{name: "a helper cannot declare recovery, which is the owner's choice", declares: "recovery", wantErr: ErrHelperOutput, wantText: `"recovery"`},
		{name: "a declaration that has more after it is refused", declares: "se extra", wantErr: ErrHelperOutput},
		{name: "an exec config without a pinned key is refused", declares: "se", unpinned: true, wantErr: ErrUnpinned},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			cfg := Config{Kind: r.kind}
			if r.kind != KindFile && r.kind != KindSK {
				cfg, _ = helperConfig(t, "")
				t.Setenv(signertest.StorageEnv, r.declares)
				if r.kind != "" {
					cfg.Kind = r.kind
				}
				if r.unpinned {
					cfg.Pub = ""
				}
			}
			got, err := Storage(t.Context(), cfg)
			if !errors.Is(err, r.wantErr) || got != r.want {
				t.Fatalf("Storage = %q, %v; want %q, %v", got, err, r.want, r.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), r.wantText) {
				t.Errorf("error %q lacks %q", err, r.wantText)
			}
		})
	}
}

// A key that an unpinned config takes from the helper is what init saves, and Load then accepts only that key.
func TestPinOfTheLoadedKeyIsTheHelpersAnswer(t *testing.T) {
	cfg, _ := helperConfig(t, "")
	cfg.Pub = ""
	s, err := Load(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := Pin(s.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if pin != signertest.Pub() {
		t.Errorf("Pin = %q, want %q", pin, signertest.Pub())
	}
}

// A signer stops when its command's context does. The helper is killed, and a grandchild that holds the output open
// cannot keep the call waiting for more than the 2 s of waitDelay.
func TestHelperThatHangsIsKilledAndTheCallReturnsWhenTheContextEnds(t *testing.T) {
	cfg, _ := helperConfig(t, signertest.FaultHang)
	beat := filepath.Join(t.TempDir(), "heartbeat")
	t.Setenv(signertest.HeartbeatEnv, beat)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s, err := Load(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := s.Sign(nil, []byte("certificate bytes")); done <- err }()
	waitFor(t, "the grandchild's heartbeat", func() bool { return size(beat) > 0 })
	// The grandchild outlives the helper by design here, so it is stopped by hand once the call has returned.
	defer func() {
		if pid, err := strconv.Atoi(readFile(t, beat+".pid")); err == nil {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("got %v, want the context's error", err)
		}
	case <-time.After(3500 * time.Millisecond):
		t.Fatal("Sign did not return after its context ended")
	}
}

func size(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Size()
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: the path is a file in the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}
