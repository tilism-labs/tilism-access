package keys

import (
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/names"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

// A removal's drops are a recovery's drops with 2 more kinds of file: the host key documents that the drops re-vouch
// ([HostKeyEntry]) and the request's entries ([RequestEntry]), which keep the signatures that the coordination service served.
// Their files are named apart from the records' ([requestPrefix]), so the yes's signature of a record never replaces the served
// ones.

// WaitingHostKey is a host key document that a removal's drops re-vouch, as [State.SaveWaitingDrops] takes it: its server and
// its canonical bytes, unsigned.
type WaitingHostKey struct {
	Server string
	Doc    []byte
}

type RecordedHostKey struct {
	Server string `json:"server"`
	Hash   string `json:"hash"`
}

func indexHostKeys(docs []WaitingHostKey) []RecordedHostKey {
	out := make([]RecordedHostKey, len(docs))
	for i, d := range docs {
		out[i] = RecordedHostKey{Server: d.Server, Hash: hashOf(d.Doc)}
	}
	return out
}

func indexEntries(entries []*commonv1.Entry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = hashOf(e.GetObject())
	}
	return out
}

func storeRemovalFiles(dir string, w WaitingDrops) error {
	for _, d := range w.HostKeys {
		if err := storeEntry(dir, HostKeyEntry, &commonv1.Entry{Object: d.Doc}); err != nil {
			return err
		}
	}
	for _, e := range w.Entries {
		if err := storeEntry(dir, RequestEntry, e); err != nil {
			return err
		}
	}
	return nil
}

// StoreFacts writes facts, a structured drops object, as a file of the record of dir and returns the hash that names it. It
// is [ErrFactsEmpty] or [ErrFactsTooLarge] with nothing written.
func StoreFacts(dir string, facts []byte) (string, error) {
	if err := factsFit(facts); err != nil {
		return "", err
	}
	if err := storeEntry(dir, FactsEntry, &commonv1.Entry{Object: facts}); err != nil {
		return "", err
	}
	return hashOf(facts), nil
}

func factsFit(facts []byte) error {
	switch {
	case len(facts) == 0:
		return ErrFactsEmpty
	case len(facts) > MaxFactsBytes:
		return fmt.Errorf("%w: it is %d bytes, past %d", ErrFactsTooLarge, len(facts), MaxFactsBytes)
	}
	return nil
}

func signHostKeys(dir string, docs []RecordedHostKey, sigs [][]byte) error {
	for i, d := range docs {
		if err := signFile(dir, HostKeyEntry, d.Hash, sigs[i]); err != nil {
			return err
		}
	}
	return nil
}

func (d *RecordedDrops) hostKeyHashes() []string {
	out := make([]string, len(d.HostKeys))
	for i, h := range d.HostKeys {
		out[i] = h.Hash
	}
	return out
}

// RecordHeld reports whether the record holds signed drops or a recovery publish, which no writer of waiting drops records
// over ([ErrRecordHeld]). A caller that builds drops asks it before it changes s, so that a refusal leaves s as it was.
func (s State) RecordHeld() bool { return s.Recovery.holdsPublish() && s.waitingDrops() == nil }

func (d *RecordedDrops) validateRemovalFiles() error {
	servers := make([]string, len(d.HostKeys))
	for i, h := range d.HostKeys {
		if !names.ValidPreviousHash(h.Hash) {
			return fmt.Errorf("the drops' host key document of %q is not named by a hash", h.Server)
		}
		servers[i] = h.Server
	}
	if err := checkNamed("a server of a host key document of the drops", servers, names.ValidHost); err != nil {
		return err
	}
	for _, id := range d.Entries {
		if !names.ValidPreviousHash(id) {
			return fmt.Errorf("the drops' entry ID %q is not a hash", id)
		}
	}
	return nil
}
