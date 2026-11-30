package machine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

// Setup runs 1 mode's setup while the mode lock is held. It writes its own progress to the mode file, started first and
// done last.
type Setup func(ctx context.Context, in SetupInput) error

// ErrSetupWaiting is what a setup returns when it stopped on purpose, with its mode still started, because it needs
// something that the person has to fetch first. The setup has already said what to run next, so the caller prints
// nothing more and exits 3.
var ErrSetupWaiting = errors.New("setup is waiting for something the person has to fetch")

type SetupInput struct {
	// Lock is held by the caller, which releases it when the setup returns. A setup that changes owner state takes
	// Lock.LockOwner, and one that runs commands that take the mode lock themselves may release it first.
	Lock  *localstate.ModeLock
	Paths localstate.Paths
	Args  []string // the words after init as typed, which hold no token, only --token and --token-file FILE; none for mode add
	// Token reads the token that --token or --token-file named, and is nil when init was given none or the token belongs to
	// another mode. It reads each time it is called, so a setup that has no use for a token never asks for one.
	Token func() (string, error)
	// TokenStdin is set when Token reads standard input, which a setup that asks its questions there must refuse before
	// it calls Token, because the token has drained the stream. It is false when Token is nil.
	TokenStdin bool
	// Owner holds the flags of an app's key, which init accepts only for an owner setup that is given no token, and Confirmed
	// holds the flags of the account that the app confirmed, accepted only with a token. All are the zero value for every
	// other run.
	Owner     OwnerKey
	Confirmed ConfirmedAccount
	JSON      bool
	// Recover is `init --recover`, which [Machine.Recover] runs in place of the owner setup, and RecoverKey is the file of the
	// backup key that --key named. Confirmed then names the account to recover, and no token is given.
	Recover    bool
	RecoverKey string
	// RecoverApp is set, with Recover, for the app's form of `init --recover` ([Machine.RecoverApp]), and nil for every other
	// run. The parser has held its flags to the flags' own rules, which need no file.
	RecoverApp *RecoverAppFlags
	// DeviceJoin is set for the device-token form (`init --device-token-file`), which runs in place of the owner setup, and
	// nil for every other run.
	DeviceJoin *DeviceJoinFlags
}

// The bounds of --wait-s, in seconds, and its value when it is not given. A call into the app lasts at most 300 seconds, so
// 270 leaves it the time to print its document.
const (
	MinWaitS     = 1
	DefaultWaitS = 60
	MaxWaitS     = 270
)

// DeviceJoinFlags are the 2 flags that only the device-token form of init takes: File, the unopened path that
// --device-token-file names, and WaitS, from 1 to [MaxWaitS] and [DefaultWaitS] when it was not given.
type DeviceJoinFlags struct {
	File  string
	WaitS int
}

// RecoverAppFlags are the flags that only the app's form of `init --recover` takes, which answer its waits.
type RecoverAppFlags struct {
	Lost         []string
	ConfirmDrops string
}

// Machine is what the mode commands work on. A command copies the Machine that New returns and fills in its own fields.
type Machine struct {
	Getenv         func(string) string
	Terminal       bool
	StdoutTerminal bool

	// Setups holds the setup of each built mode; a mode with none is refused before anything is written.
	Setups     map[Mode]Setup
	Recover    Setup
	RecoverApp Setup
	DeviceJoin Setup

	State, AgentDir string
	In              io.Reader
	Out             io.Writer
	// IsAgentToken says whether text is an agent's join token, which routes `tilism init --token` with no mode named to the
	// agent setup. The program sets it because the join token's decoder imports this package.
	IsAgentToken func(text string) bool
	// ReadSecret writes its prompt and reads 1 line from the person with no echo.
	ReadSecret func(prompt string) ([]byte, error)
}

func New(getenv func(string) string) Machine {
	return Machine{Getenv: getenv, Setups: map[Mode]Setup{}}
}

func (m Machine) paths() (localstate.Paths, error) {
	return localstate.Resolve(m.Getenv, m.State, m.AgentDir)
}

// Stored returns the stored modes, which are none when the mode file can't be used. Help calls it and ignores the
// error, because a mode file must never break a command.
func (m Machine) Stored() (Stored, error) {
	p, err := m.paths()
	if err != nil {
		return nil, err
	}
	return Read(p.Mode)
}

func (m Machine) say(format string, a ...any) { _, _ = fmt.Fprintf(m.Out, format, a...) }

func (m Machine) Show() error {
	stored, err := m.Stored()
	if err != nil {
		return err
	}
	m.showModes(stored)
	return nil
}

func (m Machine) showModes(stored Stored) {
	var names []string
	for _, mode := range Modes() {
		if _, ok := stored[mode]; ok {
			names = append(names, string(mode))
		}
	}
	if len(names) == 0 {
		m.say("This machine has no modes yet. Run tilism init to set it up.\n")
		return
	}
	m.say("This machine: %s\n", strings.Join(names, ", "))
}

// changing runs fn with the mode lock held and the stored modes read under it. It returns localstate.ErrBusy when
// another command holds the lock, and the reader's refusal when the mode file can't be used, because a command that
// writes must not replace a file it could not read.
func (m Machine) changing(fn func(l *localstate.ModeLock, p localstate.Paths, stored Stored) error) error {
	p, err := m.paths()
	if err != nil {
		return err
	}
	l, err := localstate.LockMode(p)
	if err != nil {
		return err
	}
	defer func() { _ = l.Release() }()
	stored, err := Read(p.Mode)
	if err != nil {
		return err
	}
	return fn(l, p, stored)
}

// ErrOwnerDone is the refusal of the flags of an app's key on a machine whose owner mode is done, because a done owner makes no
// key again. It is a usage error, which exits 2.
var ErrOwnerDone = Usage("this machine is already set up as owner, so its key flags were not used. Use another state directory" +
	" (tilism --state DIR) to set it up again")

// Add runs the setup of each of modes that isn't done, in the order owner, server, agent, and stops at the first that
// fails: `tilism mode add MODE`.
func (m Machine) Add(ctx context.Context, modes ...Mode) error {
	return m.add(ctx, nil, modes, initFlags{})
}

// add never reruns a done mode, so a second `init owner` cannot make a second admin key, but the device-token form's setup
// and the app's form of --recover run over a done owner, because each owns what a done owner is. A token for a done mode is
// refused before any setup runs. A mode with no setup built is refused before the lock is taken, which creates the config
// directory.
func (m Machine) add(ctx context.Context, args []string, modes []Mode, fl initFlags) error {
	asked := slices.DeleteFunc([]Mode{Owner, Server, Agent}, func(mode Mode) bool { return !slices.Contains(modes, mode) })
	for _, mode := range asked {
		if m.setupOf(mode, fl) == nil {
			return fmt.Errorf("%s setup is not built yet", mode)
		}
	}
	forToken := tokenMode(asked, fl.tok)
	stopsAtDone := fl.device == nil && !fl.appRecover()
	return m.changing(func(l *localstate.ModeLock, p localstate.Paths, stored Stored) error {
		if stored[forToken] == Done {
			return usageError(fmt.Sprintf("this machine is already set up as %s, so its token was not used. Use another state directory"+
				" (tilism --state DIR) to set it up again from a token", forToken))
		}
		// The key flags ask for a document with --json, and the line that a done mode prints is not one.
		if stopsAtDone && fl.key.set() > 0 && stored[Owner] == Done {
			return ErrOwnerDone
		}
		for _, mode := range asked {
			input := SetupInput{Lock: l, Paths: p, Args: args, Owner: fl.key, Confirmed: fl.confirm, JSON: fl.json, Recover: fl.recover, RecoverKey: fl.recoverKey, RecoverApp: fl.app, DeviceJoin: fl.device}
			if mode == forToken {
				input.Token, input.TokenStdin = m.tokenReader(fl.tok, mode), fl.tok.stdin()
			}
			if stopsAtDone && stored[mode] == Done {
				m.say("This machine is already set up as %s.\n", mode)
			} else if err := m.setupOf(mode, fl)(ctx, input); err != nil {
				return err
			}
		}
		return nil
	})
}

// setupOf gives `--recover` the setup [Machine.Recover], or [Machine.RecoverApp] for the app's form, so that it never
// reaches the key step of the owner setup that makes a new account's keys. The device-token form's is
// [Machine.DeviceJoin] for the same reason.
func (m Machine) setupOf(mode Mode, fl initFlags) Setup {
	switch {
	case fl.device != nil:
		return m.DeviceJoin
	case fl.appRecover():
		return m.RecoverApp
	case fl.recover:
		return m.Recover
	}
	return m.Setups[mode]
}

// Remove drops a mode from the mode file and deletes nothing else, and says what it left behind.
func (m Machine) Remove(mode Mode) error {
	return m.changing(func(_ *localstate.ModeLock, p localstate.Paths, stored Stored) error {
		if _, ok := stored[mode]; !ok {
			m.say("%s is not one of this machine's modes.\n", mode)
			return nil
		}
		delete(stored, mode)
		if err := Write(p.Mode, stored); err != nil {
			return err
		}
		m.say("Removed %s from this machine's modes. %s\n", mode, wordsOf(p)[mode].left)
		return nil
	})
}
