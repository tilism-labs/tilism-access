package signer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/tilism-labs/tilism-access/internal/signer/internal/seam"
	"github.com/tilism-labs/tilism-access/internal/tty"
)

const (
	// passphraseCap is how much of an askpass program's answer is read. A passphrase is a few dozen bytes, so more than
	// this is a program that is not an askpass.
	passphraseCap = 1 << 10
	// askpassTimeout is generous because the program may be a dialog that a person fills in, and it keeps a program
	// that never answers from holding a command for good.
	askpassTimeout = 2 * time.Minute
)

// ErrNoPassphrase is a key file that is encrypted when nothing can ask for its passphrase: neither stdin nor the controlling
// terminal is one, and SSH_ASKPASS names no program.
var ErrNoPassphrase = errors.New("signer: the key file is encrypted, and there is no terminal and no SSH_ASKPASS program to ask for its passphrase")

// ErrPassphraseAnswer is a passphrase answer that cannot be one: empty, longer than passphraseCap, or from an askpass
// program that failed. Its message never holds the answer.
var ErrPassphraseAnswer = errors.New("signer: the passphrase answer is empty, too long, or from an askpass program that failed")

// loadFile reads the key file of c. A key file that asks for a passphrase gets it from ask, which is called once, and the
// passphrase bytes are zeroed once the key is parsed.
func loadFile(ctx context.Context, c Config, ask func(ctx context.Context, prompt string) ([]byte, error)) (ssh.Signer, error) {
	raw, err := os.ReadFile(c.Path)
	if err != nil {
		return nil, fmt.Errorf("signer: %w", err)
	}
	s, err := ssh.ParsePrivateKey(raw)
	if !errors.As(err, new(*ssh.PassphraseMissingError)) {
		if err != nil {
			return nil, fmt.Errorf("signer: %s: %w", c.Path, err)
		}
		return s, nil
	}
	pass, err := ask(ctx, "Enter passphrase for "+c.Path+": ")
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	if s, err = seam.ParseWithPassphrase(raw, pass); err != nil {
		return nil, fmt.Errorf("signer: %s: %w", c.Path, err)
	}
	return s, nil
}

// askPassphrase asks for a key file's passphrase on the terminal, which is stdin or else the controlling terminal as OpenSSH
// asks, or the SSH_ASKPASS program when there is none.
func askPassphrase(ctx context.Context, prompt string) ([]byte, error) {
	return ReadPassphrase(ctx, prompt, tty.IsTerminal(os.Stdin) || tty.Controlling(), os.Getenv)
}

type passphraseFrom int

const (
	fromNowhere passphraseFrom = iota
	fromTerminal
	fromAskpass
)

// passphraseSource decides where a key file's passphrase is asked: a stdin that is a terminal, or else the SSH_ASKPASS
// program unless SSH_ASKPASS_REQUIRE=never. [askpassEnv] decides the terminal and an explicit SSH_ASKPASS_REQUIRE itself,
// because ssh-add reads those, and asks here only whether there is a program.
func passphraseSource(interactive bool, getenv func(string) string) passphraseFrom {
	switch {
	case interactive:
		return fromTerminal
	case getenv("SSH_ASKPASS_REQUIRE") == "never" || getenv("SSH_ASKPASS") == "":
		return fromNowhere
	}
	return fromAskpass
}

// CanAskPassphrase is whether [ReadPassphrase] has anywhere to ask, so that a caller can refuse before it starts work that
// it could not finish. It is [passphraseSource]'s answer and no other rule.
func CanAskPassphrase(interactive bool, getenv func(string) string) bool {
	return passphraseSource(interactive, getenv) != fromNowhere
}

// ReadPassphrase takes the passphrase from where [passphraseSource] says, and fails at once with [ErrNoPassphrase] when
// there is nowhere, so that a command nobody can answer never waits. A ctx that is [InProcess] has nowhere, because the
// askpass program would inherit its environment. The caller zeroes what it returns.
func ReadPassphrase(ctx context.Context, prompt string, interactive bool, getenv func(string) string) ([]byte, error) {
	if InProcess(ctx) {
		return nil, ErrNoPassphrase
	}
	switch passphraseSource(interactive, getenv) {
	case fromTerminal:
		return PromptPassphrase(prompt)
	case fromAskpass:
		return runAskpass(ctx, getenv("SSH_ASKPASS"), prompt, askpassTimeout)
	case fromNowhere:
	}
	return nil, ErrNoPassphrase
}

// PromptPassphrase writes prompt and reads a line with no echo, from a stdin that is a terminal or else the controlling
// terminal, as OpenSSH does. The caller zeroes the bytes, and an empty answer is returned as it is, because what it means
// depends on the caller.
func PromptPassphrase(prompt string) ([]byte, error) {
	return promptPassphrase(prompt, os.Stdin, os.Stderr, tty.Open)
}

func promptPassphrase(prompt string, stdin *os.File, stderr io.Writer, open func() (*os.File, error)) ([]byte, error) {
	in, out := stdin, stderr
	if !tty.IsTerminal(stdin) {
		terminal, err := open()
		if err != nil {
			return nil, fmt.Errorf("signer: no terminal to ask the passphrase on: %w", err)
		}
		defer func() { _ = terminal.Close() }()
		in, out = terminal, terminal
	}
	if _, err := fmt.Fprint(out, prompt); err != nil {
		return nil, fmt.Errorf("signer: %w", err)
	}
	pass, err := term.ReadPassword(int(in.Fd()))
	_, _ = fmt.Fprintln(out)
	if err != nil {
		return nil, fmt.Errorf("signer: reading the passphrase: %w", err)
	}
	return pass, nil
}

// runAskpass runs program with the prompt as its only argument and returns the first line it wrote, killing it when timeout has passed. Its stderr is
// dropped, because an error that quotes it could hold the passphrase.
func runAskpass(ctx context.Context, program, prompt string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, prompt) //nolint:gosec // G204: the program is the owner's own SSH_ASKPASS, as ssh runs it
	cmd.WaitDelay = waitDelay
	cmd.Env = OpenSSHEnv(os.Environ())
	out := &capture{limit: passphraseCap}
	cmd.Stdout = out
	runErr := cmd.Run()
	pass, _, _ := bytes.Cut(out.b, []byte("\n"))
	switch {
	case runErr != nil:
		clear(out.b)
		return nil, fmt.Errorf("%w: askpass: %w", ErrPassphraseAnswer, runErr)
	case out.over || len(pass) == 0:
		clear(out.b)
		return nil, ErrPassphraseAnswer
	}
	// The caller zeroes pass, which is the start of the buffer, so what follows its line is zeroed here.
	clear(out.b[len(pass):])
	return pass, nil
}
