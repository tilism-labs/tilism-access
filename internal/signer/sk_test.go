package signer

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type fakeAgent struct{ key *sshsigtest.SK }

func (a fakeAgent) List() ([]*agent.Key, error) {
	return []*agent.Key{{Format: a.key.PublicKey().Type(), Blob: a.key.PublicKey().Marshal()}}, nil
}

func (a fakeAgent) Sign(pk ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	if string(pk.Marshal()) != string(a.key.PublicKey().Marshal()) {
		return nil, errors.New("no such key")
	}
	return a.key.Sign(nil, data)
}

func (fakeAgent) Add(agent.AddedKey) error       { return errors.New("read-only") }
func (fakeAgent) Remove(ssh.PublicKey) error     { return errors.New("read-only") }
func (fakeAgent) RemoveAll() error               { return errors.New("read-only") }
func (fakeAgent) Lock([]byte) error              { return errors.New("read-only") }
func (fakeAgent) Unlock([]byte) error            { return errors.New("read-only") }
func (fakeAgent) Signers() ([]ssh.Signer, error) { return nil, errors.New("read-only") }

func skFixture(t *testing.T, agentKey, handleKey *sshsigtest.SK, addScript string) (cfg Config, markPath string) {
	t.Helper()
	// A unix socket path is limited to about 100 bytes, which t.TempDir() overruns with a long test name.
	dir, err := os.MkdirTemp("", "sk") //nolint:usetesting // the socket path has to stay under the sun_path limit, which t.TempDir() with a long test name does not
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	upstream := filepath.Join(dir, "up.sock")
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", upstream)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _ = agent.ServeAgent(fakeAgent{agentKey}, c); _ = c.Close() }()
		}
	}()
	markPath = filepath.Join(dir, "add-started")
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	scripts := map[string]string{
		"ssh-agent": "#!/bin/sh\nenv > \"$0.env\"\nln -s \"" + upstream + "\" \"$3\" && exec sleep 300\n",
		"ssh-add":   "#!/bin/sh\nenv > \"$0.env\"\n: > \"" + markPath + "\"\n" + addScript + "\n",
	}
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil { //nolint:gosec // G306: a script that the test runs
			t.Fatal(err)
		}
	}
	handle := filepath.Join(dir, "handle")
	if err := os.WriteFile(handle+".pub", ssh.MarshalAuthorizedKey(handleKey.PublicKey()), 0o600); err != nil {
		t.Fatal(err)
	}
	return Config{Kind: KindSK, Path: handle, BinDir: bin}, markPath
}

func TestSKSignsSSHSIGsThroughThePrivateAgent(t *testing.T) {
	for _, typ := range []string{ssh.KeyAlgoSKECDSA256, ssh.KeyAlgoSKED25519} {
		t.Run(typ, func(t *testing.T) {
			key, err := sshsigtest.NewSK(typ, 0x01)
			if err != nil {
				t.Fatal(err)
			}
			cfg, _ := skFixture(t, key, key, "exit 0")
			s, err := Load(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			armored, err := sshsig.Sign(s, "test-ns", []byte("msg"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sshsig.Verify([]ssh.PublicKey{key.PublicKey()}, "test-ns", []byte("msg"), armored); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The agent signs with whatever it holds, so the key that signs has to be the one the handle names.
func TestSKRefusesAnAgentThatDoesNotHoldTheKey(t *testing.T) {
	held, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, 0x01)
	if err != nil {
		t.Fatal(err)
	}
	named, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, 0x01)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := skFixture(t, held, named, "exit 0")
	s, err := Load(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(nil, []byte("certificate bytes")); err == nil || !strings.Contains(err.Error(), "did not offer") {
		t.Fatalf("got %v", err)
	}
}

func recordedEnv(t *testing.T, cfg Config, script string) map[string]string {
	t.Helper()
	env := map[string]string{}
	for line := range strings.SplitSeq(readFile(t, filepath.Join(cfg.BinDir, script+".env")), "\n") {
		if name, value, ok := strings.Cut(line, "="); ok {
			env[name] = value
		}
	}
	return env
}

func signThroughFixture(t *testing.T, provider string) Config {
	t.Helper()
	key, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, 0x01)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := skFixture(t, key, key, "exit 0")
	cfg.Provider = provider
	s, err := Load(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(nil, []byte("certificate bytes")); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// The config records the provider, so the one in the caller's environment must not reach ssh-add, which would load that
// library in its place. A provider in the config does reach it.
func TestSSHAddGetsTheConfigsProviderAndNeverTheEnvironments(t *testing.T) {
	for _, c := range []struct{ name, provider, want string }{
		{"the environment's provider is dropped", "", ""},
		{"the config's provider wins over the environment's", "/no/such/lib.so", "/no/such/lib.so"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("SSH_SK_PROVIDER", "/environment/lib.so")
			cfg := signThroughFixture(t, c.provider)
			if got := recordedEnv(t, cfg, "ssh-add")["SSH_SK_PROVIDER"]; got != c.want {
				t.Errorf("ssh-add saw SSH_SK_PROVIDER %q, want %q", got, c.want)
			}
		})
	}
}

// Both children that a signature starts get their environment from [OpenSSHEnv]. ssh-agent runs SSH_SK_HELPER in place of
// its own helper, so a variable that names another program must reach neither.
func TestBothOpenSSHChildrenGetOnlyTheAllowedEnvironment(t *testing.T) {
	t.Setenv("HOME", "/home/test")
	t.Setenv("SSH_SK_HELPER", "/environment/helper")
	t.Setenv("LD_LIBRARY_PATH", "/environment/lib")
	cfg := signThroughFixture(t, "")
	for _, child := range []string{"ssh-agent", "ssh-add"} {
		env := recordedEnv(t, cfg, child)
		for _, denied := range []string{"SSH_SK_HELPER", "LD_LIBRARY_PATH"} {
			if v, ok := env[denied]; ok {
				t.Errorf("%s saw %s=%q", child, denied, v)
			}
		}
		if env["HOME"] != "/home/test" {
			t.Errorf("%s saw HOME=%q, want the caller's", child, env["HOME"])
		}
	}
}

func TestOpenSSHEnvAllowsOnlyNamedVariables(t *testing.T) {
	for _, c := range []struct {
		name    string
		environ []string
		extra   []string
		want    []string
	}{
		{"an allowed name passes", []string{"HOME=/h", "PATH=/bin", "SSH_ASKPASS=/a"}, nil, []string{"HOME=/h", "PATH=/bin", "SSH_ASKPASS=/a"}},
		{"the LC_ family passes", []string{"LC_ALL=C", "LANG=C"}, nil, []string{"LC_ALL=C", "LANG=C"}},
		{"the helper of the sk client is denied", []string{"SSH_SK_HELPER=/evil"}, nil, nil},
		{"the provider of the environment is denied", []string{"SSH_SK_PROVIDER=/evil.so"}, nil, nil},
		{"a loader variable is denied", []string{"LD_PRELOAD=/evil.so", "DYLD_INSERT_LIBRARIES=/evil.dylib"}, nil, nil},
		{"a name that only starts like an allowed one is denied", []string{"HOMEDIR=/h", "LCX=1"}, nil, nil},
		{"an entry without a name is denied", []string{"=PATH", "HOME"}, nil, nil},
		{"the extras follow, and win over a kept variable", []string{"HOME=/h"}, []string{"HOME=/x", "SSH_AUTH_SOCK=/s"}, []string{"HOME=/h", "HOME=/x", "SSH_AUTH_SOCK=/s"}},
	} {
		if got := OpenSSHEnv(c.environ, c.extra...); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestSSHAddFailureQuotesItsStderr(t *testing.T) {
	key, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, 0x01)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := skFixture(t, key, key, "echo 'no FIDO device found' >&2; exit 1")
	s, err := Load(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(nil, []byte("certificate bytes")); !errors.Is(err, ErrHelper) || !strings.Contains(err.Error(), "no FIDO device found") {
		t.Fatalf("got %v", err)
	}
}

func TestAgentFailureAfterTheContextEndsReportsTheContext(t *testing.T) {
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for _, c := range []struct {
		name         string
		ctx          context.Context
		wantCanceled bool
	}{
		{"an ended context is the reason", ended, true},
		{"a live context leaves the failure as it is", t.Context(), false},
	} {
		if err := (&skSigner{ctx: c.ctx}).agentErr(io.EOF); errors.Is(err, context.Canceled) != c.wantCanceled {
			t.Errorf("%s: got %v", c.name, err)
		}
	}
}

func TestSKStopsWaitingForTheKeyWhenTheContextEnds(t *testing.T) {
	key, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, 0x01)
	if err != nil {
		t.Fatal(err)
	}
	cfg, started := skFixture(t, key, key, "exec sleep 300")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s, err := Load(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := s.Sign(nil, []byte("certificate bytes")); done <- err }()
	waitFor(t, "ssh-add to start", func() bool { return fileExists(started) })
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("got %v, want the context's error", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Sign did not return after its context ended")
	}
}

func fileExists(path string) bool { _, err := os.Stat(path); return err == nil }

func TestAskpassEnvNeverLeavesSSHAddWaitingOnAPrompt(t *testing.T) {
	env := func(kv ...string) func(string) string {
		return func(k string) string {
			for i := 0; i+1 < len(kv); i += 2 {
				if kv[i] == k {
					return kv[i+1]
				}
			}
			return ""
		}
	}
	for _, c := range []struct {
		name string
		tty  bool
		env  func(string) string
		want []string
	}{
		{"a terminal asks there", true, env(), nil},
		{"no terminal and no askpass fails at once", false, env(), []string{"SSH_ASKPASS_REQUIRE=never"}},
		{"no terminal and an askpass program uses it", false, env("SSH_ASKPASS", "/usr/bin/askpass"), []string{"SSH_ASKPASS_REQUIRE=force"}},
		{"an explicit choice is left alone", false, env("SSH_ASKPASS_REQUIRE", "prefer"), nil},
	} {
		if got := askpassEnv(c.tty, c.env); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// ssh-agent matches its provider allowlist against the resolved library, so a provider behind a link is passed resolved.
func TestProviderThroughASymlinkIsResolved(t *testing.T) {
	dir := t.TempDir()
	realLib, link := filepath.Join(dir, "real.so"), filepath.Join(dir, "link.so")
	if err := os.WriteFile(realLib, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realLib, link); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(realLib)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, provider, want string }{
		{"a link is resolved", link, want},
		{"a path that does not resolve is left as it is", "/no/such/lib.so", "/no/such/lib.so"},
		{"no provider stays empty", "", ""},
	} {
		if got := (&skSigner{cfg: Config{Provider: c.provider}}).provider(); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
