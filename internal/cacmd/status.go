package cacmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// Status is the status file, which says which policy head the CA holds: its version and its routine_ca, "" for a head that
// names none. Apply writes the cap routine-ca only while RoutineCA is the server's own CA key, so a CA that holds no head
// writes no file and gets no cap.
type Status struct {
	RoutineCA string `json:"routine_ca,omitempty"`
	Version   uint64 `json:"version"`
	V         int    `json:"v"`
}

const statusVersion = 1

// statusStore is the follower's store, which writes the status file at path after each save and at each start through
// [writeHeld]. A path of "" writes no file.
type statusStore struct {
	*followerstore.Store
	path string
	log  *slog.Logger
}

// Save implements [policydoc.Store]. A status file that is not written is logged and never fails the save, which is
// already made: the follower would otherwise hold the head below the record's and refuse its next save.
func (s statusStore) Save(ctx context.Context, held uint64, next policydoc.Saved) error {
	if err := s.Store.Save(ctx, held, next); err != nil {
		return err
	}
	s.write(next)
	return nil
}

func (s statusStore) writeHeld(ctx context.Context) error {
	saved, ok, err := s.Load(ctx)
	if err != nil || !ok {
		return err
	}
	s.write(saved)
	return nil
}

func (s statusStore) write(saved policydoc.Saved) {
	if s.path == "" || saved.Version == 0 {
		return
	}
	// The record holds only a head that the follower verified, so its bytes are decoded and not verified again.
	draft, err := policydoc.ParseDraft(saved.Signed.Doc)
	if err == nil {
		err = writeStatus(s.path, Status{RoutineCA: draft.DraftDoc().RoutineCA, Version: saved.Version, V: statusVersion})
	}
	if err == nil {
		return
	}
	// A file left from an earlier head could name this CA after the held head moved routine_ca away, so it is removed.
	if rmErr := os.Remove(s.path); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
		err = errors.Join(err, rmErr)
	}
	s.log.Warn("the status file was not written and the last one is removed, so apply reads no cap routine-ca", slog.String("error", err.Error()))
}

// writeStatus replaces the file at path with st, world-readable, through a temp file and a rename, so that apply never reads
// a torn file. The unit's UMask would leave a new file 0600, which only root could read.
func writeStatus(path string, st Status) (err error) {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".status-*")
	if err != nil {
		return fmt.Errorf("status file: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(fmt.Errorf("status file: %w", err), os.Remove(f.Name()))
		}
	}()
	_, err = f.Write(append(raw, '\n'))
	if err == nil {
		err = f.Chmod(0o644)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
