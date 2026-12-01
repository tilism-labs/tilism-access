package cmdtab

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

// removalVersion is the `v` of `key revoke --json`. A change to a key, a type or a meaning of it is the next version.
const removalVersion = 1

const (
	waitLostDevice = "lost-device"
	waitDrops      = "drops"
	waitHeadMoved  = "head-moved"
)

// stopOther is the id of every end that no [removalStop] names. The other ids come with the error of the engine's step that
// ends at them, so the engine is the only place that names them.
const stopOther = "other"

var emptyList = json.RawMessage("[]")

// removalDoc is the document that `key revoke --json` prints. Every key is always present, every list is `[]` and never
// null, and it holds public facts and hashes only.
type removalDoc struct {
	V              int                   `json:"v"`
	Candidates     json.Marshaler        `json:"candidates"`
	ChainReached   *uint64               `json:"chain_reached"`
	Drops          json.Marshaler        `json:"drops"`
	PostedTo       []string              `json:"posted_to"`
	Refused        []string              `json:"refused"`
	RevouchRefused []string              `json:"revouch_refused"`
	Restore        []publish.RestoreItem `json:"restore"`
	Threshold      *uint64               `json:"threshold"`
	Stop           *string               `json:"stop"`
	Started        bool                  `json:"started"`
	WaitingFor     []string              `json:"waiting_for"`
}

// writeRemovalDoc writes doc as the schema's version 1 document. The lists that the schema never prints as null are made empty
// here, so that no step of the removal has to remember it.
func writeRemovalDoc(w io.Writer, doc removalDoc) error {
	doc.V = removalVersion
	if doc.Candidates == nil {
		doc.Candidates = emptyList
	}
	doc.PostedTo, doc.Refused, doc.RevouchRefused = nonNil(doc.PostedTo), nonNil(doc.Refused), nonNil(doc.RevouchRefused)
	doc.Restore, doc.WaitingFor = nonNil(doc.Restore), nonNil(doc.WaitingFor)
	return jsondoc.Write(w, doc)
}

// removalStop is an end that exits 1 with the document of the stop: the id of the stop, and the error whose text is the
// `tilism:` line that stays on stderr beside the document. An error that is no removalStop is the stop `other`.
type removalStop struct {
	ID  string
	Err error
}

func (s *removalStop) Error() string { return s.Err.Error() }
func (s *removalStop) Unwrap() error { return s.Err }

func stopOf(err error) string {
	var s *removalStop
	if errors.As(err, &s) {
		return s.ID
	}
	return stopOther
}

// endsWithoutDocument reports whether err is an end that exits 75 or 77 and prints nothing on stdout: another tilism
// command's lock, and this device's read key when it is locked.
func endsWithoutDocument(err error) bool {
	return errors.Is(err, localstate.ErrBusy) || errors.Is(err, keys.ErrReadKeyLocked)
}

// endRemoval prints doc and returns the exit for err: exit 0 for a nil err, or exit 3 when doc waits for something, and exit 1
// with its `stop` for any other error. An end that prints no document is returned as it is. A document that can't be printed is
// added to the error and does not replace it.
func endRemoval(out io.Writer, doc removalDoc, err error) error {
	if endsWithoutDocument(err) {
		return err
	}
	if err != nil {
		id := stopOf(err)
		doc.Stop = &id
	}
	if werr := writeRemovalDoc(out, doc); werr != nil {
		if err == nil {
			return werr
		}
		return fmt.Errorf("%w, and the document of the stop could not be printed: %w", err, werr)
	}
	if err == nil && len(doc.WaitingFor) > 0 {
		return &ExitError{Code: ExitLook}
	}
	return err
}
