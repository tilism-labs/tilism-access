//go:build unix

// Package signedjournal is the record of the requests that the host signed a delegate certificate for, which keeps 1 request
// ID from getting 2 certificates, across restarts too.
package signedjournal

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

const (
	// MaxEntries is the most entries of the journal. It is the outbox's cap, so that every journaled certificate fits
	// approvals.json.
	MaxEntries = spool.MaxApprovals
	// Retention is how long an entry stays past its ts: the stored window's 15 minutes and 1 minute of margin.
	Retention = 16 * time.Minute

	idLen = 32
	// maxTSLen is the digits of canon.MaxSafeInt, the largest ts.
	maxTSLen  = 16
	maxCert64 = (spool.MaxCert + 2) / 3 * 4
	// fileCap is the largest legal file: the frame, and per entry its frame, a base64 certificate of [spool.MaxCert] bytes,
	// its id and its ts. It counts a comma after the last entry, which the file never has.
	fileCap = len(`{"entries":[],"v":1}`) + MaxEntries*(len(`{"cert":"","id":"","ts":},`)+maxCert64+idLen+maxTSLen)
)

var (
	ErrHeld = errors.New("signedjournal: the request id has a certificate already")
	ErrFull = errors.New("signedjournal: the journal holds as many requests as it may")
)

type Entry struct {
	Cert []byte
	ID   string
	TS   uint64
}

// Journal is the entries in ascending order of ID, with no ID twice. Its methods return a new Journal and leave the
// receiver as it was.
type Journal struct {
	Entries []Entry
}

func (j Journal) Has(id string) bool {
	_, found := j.find(id)
	return found
}

func (j Journal) find(id string) (int, bool) {
	return slices.BinarySearchFunc(j.Entries, id, func(e Entry, id string) int { return strings.Compare(e.ID, id) })
}

// Add returns the journal with e. It refuses a held ID with [ErrHeld] and a full journal with [ErrFull], rather than
// drop an entry early, since a dropped entry could be signed for again.
func (j Journal) Add(e Entry) (Journal, error) {
	i, found := j.find(e.ID)
	switch {
	case found:
		return j, ErrHeld
	case len(j.Entries) >= MaxEntries:
		return j, ErrFull
	}
	return Journal{slices.Insert(slices.Clone(j.Entries), i, e)}, nil
}

// Compact is the journal without the entries whose ts is more than [Retention] behind mark, and whether it dropped any. mark
// is the host's time mark, which never falls, and not the clock, since a clock set forward and then back would drop an ID
// that the stored window accepts again.
func (j Journal) Compact(mark uint64) (Journal, bool) {
	kept := slices.DeleteFunc(slices.Clone(j.Entries), func(e Entry) bool { return e.TS+uint64(Retention/time.Second) < mark })
	return Journal{kept}, len(kept) < len(j.Entries)
}

func (j Journal) Approvals() spool.Approvals {
	var a spool.Approvals
	for _, e := range j.Entries {
		a.Entries = append(a.Entries, spool.Approval{Cert: e.Cert, ID: e.ID})
	}
	return a
}

// wireJournal is delegate-signed.json as canon reads it. canon has no byte type, so a certificate is its base64 here, in
// the 1 spelling that approvals.json has.
type wireJournal struct {
	Entries []wireEntry `bundle:"entries,max=256"`
	V       uint64      `bundle:"v"`
}

type wireEntry struct {
	Cert string `bundle:"cert"`
	ID   string `bundle:"id"`
	TS   uint64 `bundle:"ts"`
}

var limits = canon.Limits{
	MaxBytes: fileCap, MaxDepth: 3, MaxKey: 16, MaxString: maxCert64, MaxEntries: MaxEntries,
	MaxValues: 3 + 4*MaxEntries, MaxHeld: 2 * fileCap,
}

// validate holds the file to what the signer writes. canon has already held the entry count to [MaxEntries] and each ts
// to at most 2^53-1.
func (w wireJournal) validate() error {
	if w.V != 1 {
		return errors.New("v is not 1")
	}
	for i, e := range w.Entries {
		switch {
		case len(e.ID) != idLen || strings.Trim(e.ID, "0123456789abcdef") != "":
			return fmt.Errorf("entry %d: id is not %d lower-case hex digits", i, idLen)
		case i > 0 && e.ID <= w.Entries[i-1].ID:
			return fmt.Errorf("entry %d: id is not above the one before it", i)
		case e.TS == 0:
			return fmt.Errorf("entry %d: ts is 0", i)
		}
	}
	return nil
}

// Encode is the bytes of delegate-signed.json for j, and an error for a j that [Decode] would refuse, so that the host cannot
// write a file that its next run then calls damage.
func Encode(j Journal) ([]byte, error) {
	w := wireJournal{V: 1}
	for _, e := range j.Entries {
		w.Entries = append(w.Entries, wireEntry{Cert: base64.StdEncoding.EncodeToString(e.Cert), ID: e.ID, TS: e.TS})
	}
	b, err := canon.Encode(&w)
	if err != nil {
		return nil, fmt.Errorf("signedjournal: %w", err)
	}
	if _, err := Decode(b); err != nil {
		return nil, err
	}
	return b, nil
}

// Decode is the 1 reader of delegate-signed.json, and it refuses anything but the canonical form, including more than
// [MaxEntries] entries and a certificate over [spool.MaxCert] bytes.
func Decode(b []byte) (Journal, error) {
	w, err := canon.DecodeChecked(b, limits, wireJournal.validate)
	if err != nil {
		return Journal{}, fmt.Errorf("signedjournal: %w", err)
	}
	var j Journal
	for i, e := range w.Entries {
		cert, err := wire.Unbase64(e.Cert)
		if err == nil && (len(cert) == 0 || len(cert) > spool.MaxCert) {
			err = fmt.Errorf("a certificate of %d bytes, not 1 to %d", len(cert), spool.MaxCert)
		}
		if err != nil {
			return Journal{}, fmt.Errorf("signedjournal: entry %d: %w", i, err)
		}
		j.Entries = append(j.Entries, Entry{Cert: cert, ID: e.ID, TS: e.TS})
	}
	return j, nil
}
