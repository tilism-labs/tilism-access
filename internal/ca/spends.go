package ca

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// ErrSpends is a spend store that cannot be opened or written. A spend file that cannot be read does not fail the
// store: its ID counts as spent for unknown bytes, because a lost spend could give the ID a second certificate.
var ErrSpends = errors.New("ca: the spend store cannot be used")

const (
	// retention outlasts the 300 seconds that check 5 allows behind the clock as a margin for a wrong clock: a spend
	// pruned too early by a fast clock would let a retry through check 4 once NTP steps the clock back. 720 seconds keeps
	// a spend through a clock that was fast by up to 420 seconds at start.
	retention = 720

	// maxSpendFile bounds the read of 1 spend, which holds a certificate of at most [ownerv1.MaxCert] bytes, under 6 KiB
	// as base64 JSON.
	maxSpendFile = 16 << 10
)

// SpendDir is the [Spends] of the files in 1 directory, 1 file per ID. It holds every spend in memory and is the
// directory's only writer, so it is not safe for concurrent use, and the [Judge] calls it under its lock.
type SpendDir struct {
	dir   string
	spent map[string]Spend
	log   *slog.Logger
}

type spendFile struct {
	ID     string `json:"id"`
	Digest []byte `json:"digest"`
	TS     uint64 `json:"ts"`
	Issued int64  `json:"issued"`
	Cert   []byte `json:"cert"`
}

// OpenSpends reads and prunes the spends in dir, failing only when it cannot make or read the directory itself. A
// hex-named entry it cannot read counts as spent for unknown bytes, so every ask under its ID is refused Invalid. Other
// names are skipped, and a temporary file that a crash left is removed.
func OpenSpends(ctx context.Context, dir string, now time.Time, log *slog.Logger) (*SpendDir, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil { //nolint:gosec // G703: the CA's own spend directory, which its caller names from its config
		return nil, fmt.Errorf("%w: %w", ErrSpends, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSpends, err)
	}
	s := &SpendDir{dir: dir, spent: map[string]Spend{}, log: log}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := e.Name()
		switch {
		case localstate.IsTemp(name):
			if err := os.Remove(filepath.Join(dir, name)); err != nil { //nolint:gosec // G703: a temporary file that ReadDir listed in the spend directory
				log.Warn("a temporary spend file that a crash left cannot be removed", slog.String("name", name), slog.String("error", err.Error()))
			}
		case !names.ValidHex16(name):
			log.Warn("the spend directory holds an entry that is no spend ID, which the CA skips", slog.String("name", name))
		default:
			sp, err := readSpend(filepath.Join(dir, name), e)
			if err != nil {
				log.Error("a spend file cannot be read, so its ID counts as spent for unknown bytes and is refused", slog.String("name", name), slog.String("error", err.Error()))
				sp = Spend{ID: name, Issued: now.Unix()}
			}
			s.spent[name] = sp
		}
	}
	if err := s.Prune(ctx, now); err != nil {
		return nil, err
	}
	return s, nil
}

// readSpend reads the entry e at path, which must be a regular file that holds the spend of the ID that its name is.
func readSpend(path string, e fs.DirEntry) (Spend, error) {
	if !e.Type().IsRegular() {
		return Spend{}, errors.New("the entry is not a regular file")
	}
	raw, err := localstate.ReadFile(path, maxSpendFile)
	if err != nil {
		return Spend{}, err
	}
	var f spendFile
	if err := localstate.DecodeJSON(raw, &f); err != nil {
		return Spend{}, err
	}
	if f.ID != e.Name() {
		return Spend{}, errors.New("the file holds the spend of another ID")
	}
	return f.check()
}

// check is the 1 rule of what a spend may be, for a spend that is read and one that is about to be written.
func (f spendFile) check() (Spend, error) {
	switch {
	case !names.ValidHex16(f.ID):
		return Spend{}, errors.New("the ID is not 32 lower-case hex digits")
	case len(f.Digest) != sha256.Size:
		return Spend{}, fmt.Errorf("the digest is not %d bytes", sha256.Size)
	case f.TS > canon.MaxSafeInt || f.Issued < 0 || f.Issued > canon.MaxSafeInt:
		return Spend{}, errors.New("the ts or the issue time is not a safe integer")
	case len(f.Cert) == 0 || len(f.Cert) > ownerv1.MaxCert:
		return Spend{}, fmt.Errorf("the certificate is not 1 to %d bytes", ownerv1.MaxCert)
	}
	if _, err := parseCert(f.Cert); err != nil {
		return Spend{}, err
	}
	return Spend{ID: f.ID, Digest: [sha256.Size]byte(f.Digest), TS: f.TS, Issued: f.Issued, Cert: f.Cert}, nil
}

func (s *SpendDir) Spent(id string) (Spend, bool) {
	sp, ok := s.spent[id]
	return sp, ok
}

// Spend writes sp to the file of its ID through [localstate.WriteFile] and only then holds sp in memory. A failure is an
// [ErrSpends], and leaves at most a file that no certificate left the CA for, which a later spend of the ID replaces.
func (s *SpendDir) Spend(ctx context.Context, sp Spend) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := s.spent[sp.ID]; ok {
		return fmt.Errorf("%w: %s is spent already", ErrSpends, sp.ID)
	}
	f := spendFile{ID: sp.ID, Digest: sp.Digest[:], TS: sp.TS, Issued: sp.Issued, Cert: sp.Cert}
	if _, err := f.check(); err != nil {
		return fmt.Errorf("%w: %w", ErrSpends, err)
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSpends, err)
	}
	if err := localstate.WriteFile(filepath.Join(s.dir, sp.ID), raw); err != nil {
		return fmt.Errorf("%w: %w", ErrSpends, err)
	}
	s.spent[sp.ID] = sp
	return nil
}

// Prune removes the spends whose ts and issue time are both more than [retention] seconds behind now, and a time ahead
// of the clock keeps its spend. The directory is not synced, since a removal that a crash undoes only keeps a spend
// longer, and the only error is that of a cancelled ctx.
func (s *SpendDir) Prune(ctx context.Context, now time.Time) error {
	for id, sp := range s.spent {
		if err := ctx.Err(); err != nil {
			return err
		}
		if keep(sp, now) {
			continue
		}
		if err := os.Remove(filepath.Join(s.dir, id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.log.Warn("a pruned spend cannot be removed", slog.String("name", id), slog.String("error", err.Error()))
		}
		delete(s.spent, id)
	}
	return nil
}

func keep(sp Spend, now time.Time) bool {
	at := now.Unix()
	return at-int64(sp.TS) <= retention || at-sp.Issued <= retention //nolint:gosec // check holds both times to safe integers
}
