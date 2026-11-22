package signer

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// serveCallback is a [Callback] that answers as signertest's helper does, in this process, so a row of the conformance
// table runs the same under either transport.
func serveCallback(argv []string, stdin []byte) (stdout, stderr []byte, status int, err error) {
	var out, errOut bytes.Buffer
	status = signertest.Serve(argv, bytes.NewReader(stdin), &out, &errOut)
	return out.Bytes(), errOut.Bytes(), status, nil
}

func callbackConfig() Config { return Config{Kind: KindExec, Pub: signertest.Pub()} }

func TestACallbackRefusesAConfigThatWouldStartAProgram(t *testing.T) {
	rows := []struct {
		name string
		cfg  Config
	}{
		{"a key file", Config{Kind: KindFile, Path: "/no/such/key"}},
		{"an sk key", Config{Kind: KindSK, Path: "/no/such/handle"}},
		{"an exec helper program, with the options of a key", Config{Kind: KindExec, Cmd: []string{"/no/such/helper", "--key", "admin"}, Pub: signertest.Pub()}},
		{"a legacy exec helper command", Config{Kind: KindExecLegacy, Cmd: []string{"/no/such/helper"}, Pub: signertest.Pub()}},
		{"a kind that this version does not know", Config{Kind: "later", Pub: signertest.Pub()}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			var called int
			ctx := WithCallbacks(t.Context(), func([]string, []byte) ([]byte, []byte, int, error) {
				called++
				return nil, nil, 0, nil
			}, nil)
			if _, err := Load(ctx, r.cfg); !errors.Is(err, ErrCallbackOnly) {
				t.Errorf("Load: got %v, want ErrCallbackOnly", err)
			}
			if _, err := Storage(ctx, r.cfg); !errors.Is(err, ErrCallbackOnly) {
				t.Errorf("Storage: got %v, want ErrCallbackOnly", err)
			}
			if called != 0 {
				t.Errorf("the callback was called %d times for a config that is refused", called)
			}
		})
	}
}

// A passphrase is asked nowhere in a call into the app: the terminal is the process's own, and the askpass program
// would start with its environment.
func TestAPassphraseIsNeverAskedInACallIntoTheApp(t *testing.T) {
	ctx := WithCallbacks(t.Context(), serveCallback, nil)
	getenv := func(name string) string {
		if name == "SSH_ASKPASS" {
			return "/no/such/program"
		}
		return ""
	}
	for _, interactive := range []bool{false, true} {
		if _, err := ReadPassphrase(ctx, "Passphrase: ", interactive, getenv); !errors.Is(err, ErrNoPassphrase) {
			t.Errorf("ReadPassphrase(interactive %v): got %v, want ErrNoPassphrase", interactive, err)
		}
	}
}

func TestACallbackIsAskedWhatAHelperCommandIsAsked(t *testing.T) {
	type asked struct {
		argv  []string
		stdin []byte
	}
	var got []asked
	ctx := WithCallbacks(t.Context(), func(argv []string, stdin []byte) ([]byte, []byte, int, error) {
		got = append(got, asked{argv, stdin})
		return serveCallback(argv, stdin)
	}, nil)
	cfg := callbackConfig()
	cfg.Presence = true
	s, err := Load(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	armored, err := sshsig.Sign(s, "test-ns", []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sshsig.Verify([]ssh.PublicKey{signertest.PublicKey()}, "test-ns", []byte("m"), armored); err != nil {
		t.Errorf("the signature does not verify under the pinned key: %v", err)
	}
	want := []asked{
		{[]string{"pub", "--presence"}, nil},
		{[]string{"sign", "--presence", "--message-stdin"}, frameMessage(sshsig.Preimage("test-ns", []byte("m")), []byte("m"))},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the callback was called with %q, want %q", got, want)
	}

	broken := WithCallbacks(t.Context(), func([]string, []byte) ([]byte, []byte, int, error) {
		return nil, nil, 0, errors.New("no signer is registered")
	}, nil)
	if _, err := Load(broken, callbackConfig()); !errors.Is(err, ErrHelper) {
		t.Errorf("a callback that could not be called: Load got %v, want ErrHelper", err)
	}
}

// A command of options alone, which is how the app names a key by its role, is the callback's: it leads the argv that the
// callback gets.
func TestACallbackGetsTheOptionsOfTheConfigFirst(t *testing.T) {
	var got [][]string
	options := []string{"--key", "admin"}
	ctx := WithCallbacks(t.Context(), func(argv []string, stdin []byte) ([]byte, []byte, int, error) {
		got = append(got, argv)
		return serveCallback(argv[min(len(options), len(argv)):], stdin)
	}, nil)
	cfg := callbackConfig()
	cfg.Cmd = options
	_, err := Load(ctx, cfg)
	if want := [][]string{{"--key", "admin", "pub"}}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Load: %v, and the callback was called with %q, want %q", err, got, want)
	}
}

func TestANilCallbackFailsClosed(t *testing.T) {
	ctx := WithCallbacks(t.Context(), nil, nil)
	if !InProcess(ctx) {
		t.Fatal("a nil callback made a context that is not InProcess, which would let helpers, askpass and store programs run")
	}
	if _, err := Load(ctx, callbackConfig()); !errors.Is(err, ErrNoCallback) {
		t.Errorf("Load under a nil callback: got %v, want ErrNoCallback", err)
	}
}

// A context that ends while the callback runs does not stop it, because nothing can cancel a call into the host program,
// so the signer returns only after the callback has returned, and then fails.
func TestACallbackThatOutlastsTheContextIsWaitedFor(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var returned bool
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cb := func(argv []string, stdin []byte) ([]byte, []byte, int, error) {
		if argv[0] != "sign" {
			return serveCallback(argv, stdin)
		}
		close(started)
		<-release
		returned = true
		return serveCallback(argv, stdin)
	}
	s, err := Load(WithCallbacks(ctx, cb, nil), callbackConfig())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.Sign(nil, []byte("certificate bytes"))
		done <- err
	}()
	<-started
	cancel()
	select {
	case err := <-done:
		t.Fatalf("Sign returned %v while the callback was still running", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-done; !errors.Is(err, ErrHelper) || !errors.Is(err, context.Canceled) {
		t.Errorf("Sign after the context ended: got %v, want a helper failure that is context.Canceled", err)
	}
	if !returned {
		t.Error("Sign returned before the callback did")
	}
}
