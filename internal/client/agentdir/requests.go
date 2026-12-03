package agentdir

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

const (
	keptVersion = 1
	maxKeptFile = 8 << 10
	// MaxKept is how many requests of the last [KeptLife] this directory keeps. It bounds the directory that a loop of
	// `request` could otherwise fill.
	MaxKept = 32
	// KeptLife is the 900 seconds that a reader accepts a stored request for, plus the 30 seconds of skew that it allows
	// ([agentdoc.CheckStoredWindow]). An older request is refused by every reader, so keeping it only holds 1 of the [MaxKept]
	// slots.
	KeptLife = 15*time.Minute + 30*time.Second
	// maxKeptEntries bounds how many names of the requests directory are read, so that a directory that something filled
	// costs a bounded listing.
	maxKeptEntries = 4 * MaxKept
)

var ErrTooManyKept = fmt.Errorf("agentdir: this machine already keeps %d requests from the last %s, the most it holds. Ask again when the oldest is that old", MaxKept, KeptLife)

// KeptRequest is a request that the agent has signed and keeps until the coordination service has it. The agent sends the
// same bytes again until it has an answer, so a request is signed once.
type KeptRequest struct {
	// Payload is the request document, canonical JSON that [agentdoc.DecodeRequest] reads.
	Payload []byte
	// Sig is the armored SSHSIG signature of Payload by the agent key, in [agentdoc.NamespaceRequest].
	Sig []byte
}

// keptRecord is requests/ID.json. Its field set is closed and its fields are in the order of their JSON names, which is
// canonical form.
type keptRecord struct {
	Payload []byte `json:"payload"`
	Sig     string `json:"sig"`
	Version int    `json:"version"`
}

// KeepRequest keeps the request with the ID id in requests/ID.json of dir. It removes records older than [KeptLife],
// refuses with [ErrTooManyKept] when [MaxKept] are left, and only then calls sign, so that a full directory costs no
// signature and no passphrase. The caller holds the agent lock.
func KeepRequest(dir, id string, now time.Time, sign func() (KeptRequest, error)) error {
	path, err := localstate.RequestFile(dir, id)
	if err != nil {
		return fmt.Errorf("agentdir: %w", err)
	}
	left, err := pruneKept(filepath.Dir(path), now)
	if err != nil {
		return err
	}
	if left >= MaxKept {
		return ErrTooManyKept
	}
	k, err := sign()
	if err != nil {
		return err
	}
	req, err := agentdoc.DecodeRequest(k.Payload)
	switch {
	case err != nil:
		return fmt.Errorf("agentdir: the request to keep is not valid: %w", err)
	case req.ID != id:
		return fmt.Errorf("agentdir: the request to keep as %s holds the ID %s", id, req.ID)
	}
	raw, err := json.Marshal(keptRecord{Payload: k.Payload, Sig: string(k.Sig), Version: keptVersion})
	if err != nil {
		return fmt.Errorf("agentdir: %w", err)
	}
	return localstate.WriteFile(path, append(raw, '\n'))
}

// DropRequest removes the kept request with the ID id, for a request that the service refused, and frees the slot that
// [KeepRequest] counts. A request that is not kept is no error; the caller holds the agent lock.
func DropRequest(dir, id string) error {
	path, err := localstate.RequestFile(dir, id)
	if err != nil {
		return fmt.Errorf("agentdir: %w", err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("agentdir: %w", err)
	}
	return nil
}

// LoadRequest reads the kept request with the ID id. A request that is not kept matches [fs.ErrNotExist], and a record that
// can't be believed, or holds the document of another ID, is an error, so that it is never sent.
func LoadRequest(dir, id string) (KeptRequest, error) {
	path, err := localstate.RequestFile(dir, id)
	if err != nil {
		return KeptRequest{}, fmt.Errorf("agentdir: %w", err)
	}
	k, _, err := readKept(path, id)
	return k, err
}

// readKeptRecord is the 1 reader of the file's frame for the kept requests and the kept asks, and what the document is, is the
// caller's to decide.
func readKeptRecord(path string) (keptRecord, error) {
	raw, err := localstate.ReadFile(path, maxKeptFile)
	if err != nil {
		return keptRecord{}, fmt.Errorf("agentdir: %w", err)
	}
	var rec keptRecord
	if err := localstate.DecodeJSON(raw, &rec); err != nil {
		return keptRecord{}, fmt.Errorf("agentdir: %s is not a record this Tilism Access reads: %w", path, err)
	}
	if rec.Version != keptVersion {
		return keptRecord{}, fmt.Errorf("agentdir: %s has version %d, and this Tilism Access reads version %d. Upgrade Tilism Access if the file is newer", path, rec.Version, keptVersion)
	}
	return rec, nil
}

func readKept(path, id string) (KeptRequest, agentdoc.Request, error) {
	rec, err := readKeptRecord(path)
	if err != nil {
		return KeptRequest{}, agentdoc.Request{}, err
	}
	req, err := agentdoc.DecodeRequest(rec.Payload)
	if err != nil {
		return KeptRequest{}, agentdoc.Request{}, fmt.Errorf("agentdir: %s holds a request that is not valid: %w", path, err)
	}
	if req.ID != id {
		return KeptRequest{}, agentdoc.Request{}, fmt.Errorf("agentdir: %s holds the request with ID %s", path, req.ID)
	}
	return KeptRequest{Payload: rec.Payload, Sig: []byte(rec.Sig)}, req, nil
}

// pruneKept removes the records in reqDir whose ts is more than [KeptLife] before now, and returns how many are left. Names
// that are not a request's file name are left alone and counted against [maxKeptEntries] only.
func pruneKept(reqDir string, now time.Time) (int, error) {
	f, err := os.Open(reqDir) //nolint:gosec // G304: the requests directory of the agent directory, whose parent is private
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("agentdir: %w", err)
	}
	entries, err := f.ReadDir(maxKeptEntries + 1)
	if errors.Is(err, io.EOF) { // ReadDir with a count answers an empty directory with EOF
		err = nil
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return 0, fmt.Errorf("agentdir: %w", err)
	}
	if len(entries) > maxKeptEntries {
		return 0, fmt.Errorf("agentdir: %s holds more than %d entries, which no run of Tilism Access leaves. Remove the ones that are not requests", reqDir, maxKeptEntries)
	}
	left := 0
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !names.ValidHex16(id) {
			continue
		}
		path := filepath.Join(reqDir, e.Name())
		_, req, err := readKept(path, id)
		if err != nil {
			return 0, err
		}
		if now.Sub(time.Unix(int64(req.TS), 0)) <= KeptLife { //nolint:gosec // G115: the decoder holds a number to 2^53-1, so it fits an int64
			left++
			continue
		}
		if err := os.Remove(path); err != nil {
			return 0, fmt.Errorf("agentdir: %w", err)
		}
	}
	return left, nil
}
