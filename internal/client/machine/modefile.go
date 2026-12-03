// Package machine is the modes a machine was set up as, stored in its mode file, and the commands that read and change
// them. The mode only shapes help and status and never grants anything.
package machine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

type Mode string

const (
	Owner  Mode = "owner"
	Agent  Mode = "agent"
	Server Mode = "server"
)

// Modes lists every mode in the order status prints its sections, owner first. It is a function so that no caller
// can change the list.
func Modes() []Mode { return []Mode{Owner, Agent, Server} }

// State is how far a mode's setup got. The credentials say whether it is complete, never the state alone.
type State string

const (
	Started             State = "started"
	NotJoined           State = "not_joined"
	WaitingForEnrolment State = "waiting_for_enrolment"
	Done                State = "done"
)

func states() []State { return []State{Started, NotJoined, WaitingForEnrolment, Done} }

type Stored map[Mode]State

// Refusals of the mode file reader. Each means the file counts as no stored mode.
var (
	ErrUnreadable = errors.New("the mode file can't be read")
	ErrNewer      = errors.New("the mode file was written by a newer Tilism Access")
	ErrInvalid    = errors.New("the mode file is not canonical JSON of the modes")
)

const version = 1

type modeFile struct {
	Modes   canon.Entries[string] `bundle:"modes,max=3"`
	Version int64                 `bundle:"version"`
}

var limits = canon.Limits{MaxBytes: 1 << 10, MaxDepth: 2, MaxKey: 16, MaxString: 32, MaxEntries: 3, MaxValues: 16, MaxHeld: 1 << 16}

// Read returns the stored modes. A file that is not there is no modes. A file that can't be used returns ErrUnreadable,
// ErrNewer or ErrInvalid, and the caller treats it as no stored mode and says so.
func Read(path string) (Stored, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the mode file, a fixed name in the CLI's own directory
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Stored{}, nil
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	// A newer tilism may add fields, modes or longer values, which the strict decode below refuses, so the version is
	// read first and leniently.
	var head struct {
		Version int64 `json:"version"`
	}
	if err := json.Unmarshal(raw, &head); err == nil && head.Version > version {
		return nil, fmt.Errorf("%w: version %d", ErrNewer, head.Version)
	}
	var f modeFile
	if _, err := canon.Decode(raw, limits, &f); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if f.Version != version {
		return nil, fmt.Errorf("%w: version %d", ErrInvalid, f.Version)
	}
	stored := Stored{}
	for e := range f.Modes.All() {
		if !slices.Contains(Modes(), Mode(e.Name)) || !slices.Contains(states(), State(e.Value)) {
			return nil, fmt.Errorf("%w: %s", ErrInvalid, canon.Quote([]byte(e.Name+" "+e.Value)))
		}
		stored[Mode(e.Name)] = State(e.Value)
	}
	return stored, nil
}

// SetState records how far mode's setup got, keeping the other modes as they are. The caller holds the mode lock. It
// refuses a mode file that can't be read, as [Read] does, because writing would replace a file it could not read.
func SetState(path string, mode Mode, state State) error {
	stored, err := Read(path)
	if err != nil {
		return err
	}
	stored[mode] = state
	return Write(path, stored)
}

// Write replaces the mode file with stored, atomically. The caller holds the mode lock.
func Write(path string, stored Stored) error {
	var pairs []canon.Entry[string]
	for m, s := range stored {
		pairs = append(pairs, canon.Entry[string]{Name: string(m), Value: string(s)})
	}
	entries, err := canon.NewEntries(pairs...)
	if err != nil {
		return fmt.Errorf("machine: %w", err)
	}
	raw, err := canon.Encode(modeFile{Modes: entries, Version: version})
	if err != nil {
		return fmt.Errorf("machine: %w", err)
	}
	return localstate.WriteFile(path, raw)
}
