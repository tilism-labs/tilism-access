package signer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

// waitDelay is how long a call waits for a killed helper's output to end. A grandchild that keeps the pipe open would
// otherwise hold the call until it exits.
const waitDelay = 2 * time.Second

// ErrCallbackOnly is a key whose signer config names a key file, an sk key, or a helper command under a call with a
// [Callback]. Each of those starts a program that reads the process's own environment, which such a call must never read.
var ErrCallbackOnly = errors.New("signer: this call signs only through the host program's callback, and the key's signer config names something else")

// transport is how an exec signer reaches its helper, a command or a callback. run returns nil only for exit status 0,
// and a non-zero status, a helper that did not start and a failed call are all errors that the signer reads alike.
type transport interface {
	run(ctx context.Context, argv []string, stdin []byte, stdout, stderr io.Writer) error
}

// transportFor is the transport of the helper that c describes: the callback of ctx when it has one, and otherwise c's
// command prefix.
func transportFor(ctx context.Context, c Config) (transport, error) {
	if cb, ok := callbacksOf(ctx); ok {
		return callbackTransport{call: cb.sign, options: slices.Clone(c.Cmd)}, nil
	}
	if len(c.Cmd) == 0 {
		return nil, errors.New("signer: exec signer has no command")
	}
	return execTransport{prefix: slices.Clone(c.Cmd)}, nil
}

// execTransport runs the helper as `prefix... argv...` in tlmaccess's process group, so that the helper can prompt on
// /dev/tty and Ctrl-C reaches it. When ctx ends the helper is killed, and the call stops waiting for its output after
// waitDelay.
type execTransport struct{ prefix []string }

func (t execTransport) run(ctx context.Context, argv []string, stdin []byte, stdout, stderr io.Writer) error {
	cmd := exec.CommandContext(ctx, t.prefix[0], append(slices.Clone(t.prefix[1:]), argv...)...) //nolint:gosec // G204: the prefix is the owner's own configuration, and no shell reads it
	cmd.WaitDelay = waitDelay
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	return cmd.Run()
}

// Callback is a helper that the host program provides in place of a command. It gets the helper's argv and stdin and
// returns its standard output, standard error and exit status, and a non-nil error ends the signing like a helper that
// did not start.
type Callback func(argv []string, stdin []byte) (stdout, stderr []byte, status int, err error)

type callbackKey struct{}

// callbacks are what the host program gives a call in place of the programs it cannot start: its signer, and its own
// check of a signature, which stands in for ssh-keygen.
type callbacks struct {
	sign   Callback
	verify VerifyCallback
}

// WithCallbacks returns a context that makes every exec signer loaded with it call sign in place of a helper command,
// and whose [CallbackCheck] is verify. [Load] refuses a key file, an sk key and a helper program with [ErrCallbackOnly]
// before anything is signed. A nil sign still makes an [InProcess] context whose every signature fails with
// [ErrNoCallback], and a nil verify never gives a verdict.
func WithCallbacks(ctx context.Context, sign Callback, verify VerifyCallback) context.Context {
	if sign == nil {
		sign = func([]string, []byte) ([]byte, []byte, int, error) { return nil, nil, 0, ErrNoCallback }
	}
	return context.WithValue(ctx, callbackKey{}, callbacks{sign: sign, verify: verify})
}

// ErrNoCallback is every signature under a context that [WithCallbacks] made with a nil signer.
var ErrNoCallback = errors.New("signer: the host program gave no signing callback")

// InProcess reports whether ctx is one that [WithCallbacks] made. Nothing under such a ctx may start a program that
// reads the process's environment or ask on its terminal: a passphrase prompt, SSH_ASKPASS, ssh-keygen, or a store's
// helper.
func InProcess(ctx context.Context) bool {
	_, ok := callbacksOf(ctx)
	return ok
}

func callbacksOf(ctx context.Context) (callbacks, bool) {
	cb, ok := ctx.Value(callbackKey{}).(callbacks)
	return cb, ok
}

// CheckCallbackConfig is nil for any config under a ctx with no [Callback], and under one with a callback only for an exec config whose command names no
// program: no command, or only options whose first token starts with "-". Every other is [ErrCallbackOnly]. [Load] and [Storage] call it before they read the
// kind, so that nothing is run or asked, and a caller that reads a file that c names before it loads c calls it first.
func CheckCallbackConfig(ctx context.Context, c Config) error {
	if !InProcess(ctx) {
		return nil
	}
	switch {
	case c.Kind == KindFile:
		return fmt.Errorf("%w: a key file, which asks for a passphrase on the terminal or from SSH_ASKPASS", ErrCallbackOnly)
	case c.Kind == KindSK:
		return fmt.Errorf("%w: an sk key, which runs ssh-add and ssh-agent", ErrCallbackOnly)
	case c.Kind != KindExec && c.Kind != KindExecLegacy:
		return fmt.Errorf("%w: a signer of kind %q", ErrCallbackOnly, c.Kind)
	case len(c.Cmd) > 0 && !strings.HasPrefix(c.Cmd[0], "-"):
		return fmt.Errorf("%w: a helper program", ErrCallbackOnly)
	}
	return nil
}

// callbackTransport runs the helper as a call to a [Callback], which nothing can cancel, so run waits for the callback
// to return even when ctx ends. Whoever holds a buffer that it gave the callback may therefore free it as soon as the
// signer returns. options are the config's command, held to options alone by [CheckCallbackConfig], and they lead the
// argv that the callback gets.
type callbackTransport struct {
	call    Callback
	options []string
}

func (t callbackTransport) run(_ context.Context, argv []string, stdin []byte, stdout, stderr io.Writer) error {
	out, errOut, status, err := t.call(slices.Concat(t.options, argv), slices.Clone(stdin))
	if err != nil {
		return fmt.Errorf("the signing callback: %w", err)
	}
	_, _ = stdout.Write(out)
	_, _ = stderr.Write(errOut)
	if status != 0 {
		return exitStatus(status)
	}
	return nil
}

type exitStatus int

func (e exitStatus) Error() string { return "exit status " + strconv.Itoa(int(e)) }
