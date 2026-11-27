package join

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	// recordSuffix ends the name of an invite's record, `<invite_id>.record`, which no invite_id or count file has.
	recordSuffix = ".record"
	// maxRecordReason is how many bytes of the refusal a record keeps, quoted, so that a refusal that quotes the service can't
	// make a record of any size.
	maxRecordReason = 1024
)

// Record keeps why, a refusal that says that the coordination service served what no device of the owner made, in the record of the invite id in dir, Go-quoted and clipped so that a control character that the service sent
// never reaches a terminal. Only the first refusal is kept, so the returned path may hold an earlier refusal and not why.
func Record(dir, id string, now time.Time, why error) (string, error) {
	if err := ownerv1.CheckID(id); err != nil {
		return "", fmt.Errorf("join: the invite's record: %w", err)
	}
	name := id + recordSuffix
	path := filepath.Join(dir, name)
	line := now.UTC().Format(time.RFC3339) + " " + canon.QuoteUpTo([]byte(why.Error()), maxRecordReason) + "\n"
	if err := localstate.CreateNew(path, filepath.Join(dir, localstate.TempName(name)), []byte(line)); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("join: the invite's record: %w", err)
	}
	return path, nil
}

// Record is [Record] in the pin store, beside the pin and the count of the invite id. The record stays, as the pin does.
func (p *Pins) Record(id string, now time.Time, why error) (string, error) {
	return Record(p.dir, id, now, why)
}
