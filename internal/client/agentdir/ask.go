package agentdir

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

// KeptAsk is an ask that the agent signed for the routine alias ROLE.HOST and keeps until the CA has answered it. The agent
// sends the same bytes again while the ask is in its window, so that a lost answer costs no second certificate.
type KeptAsk struct {
	// Payload is the ask document, canonical JSON that [agentdoc.DecodeAsk] reads.
	Payload []byte
	// Sig is the armored SSHSIG signature of Payload by the agent key, in [agentdoc.NamespaceAsk].
	Sig []byte
}

// KeepAsk keeps k as the ask of alias in routine/ALIAS-ask.json of dir, in place of the one that was there. A document that
// [agentdoc.DecodeAsk] refuses is never written. The caller holds the directory's ensure lock.
func KeepAsk(dir, alias string, k KeptAsk) error {
	path, err := localstate.RoutineAskFile(dir, alias)
	if err != nil {
		return fmt.Errorf("agentdir: %w", err)
	}
	if _, err := agentdoc.DecodeAsk(k.Payload); err != nil {
		return fmt.Errorf("agentdir: the ask to keep is not valid: %w", err)
	}
	raw, err := json.Marshal(keptRecord{Payload: k.Payload, Sig: string(k.Sig), Version: keptVersion})
	if err != nil {
		return fmt.Errorf("agentdir: %w", err)
	}
	return localstate.WriteFile(path, append(raw, '\n'))
}

// LoadAsk reads the ask kept for alias, with its decoded document. An ask that is not kept matches [fs.ErrNotExist], and a
// record that can't be believed is an error, so that it is never sent.
func LoadAsk(dir, alias string) (KeptAsk, agentdoc.Ask, error) {
	path, err := localstate.RoutineAskFile(dir, alias)
	if err != nil {
		return KeptAsk{}, agentdoc.Ask{}, fmt.Errorf("agentdir: %w", err)
	}
	rec, err := readKeptRecord(path)
	if err != nil {
		return KeptAsk{}, agentdoc.Ask{}, err
	}
	ask, err := agentdoc.DecodeAsk(rec.Payload)
	if err != nil {
		return KeptAsk{}, agentdoc.Ask{}, fmt.Errorf("agentdir: %s holds an ask that is not valid: %w", path, err)
	}
	return KeptAsk{Payload: rec.Payload, Sig: []byte(rec.Sig)}, ask, nil
}

// DropAsk removes the ask kept for alias. An ask that is not kept is no error.
func DropAsk(dir, alias string) error {
	path, err := localstate.RoutineAskFile(dir, alias)
	if err != nil {
		return fmt.Errorf("agentdir: %w", err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("agentdir: %w", err)
	}
	return nil
}
