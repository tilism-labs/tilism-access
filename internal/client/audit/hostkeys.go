package audit

import (
	"fmt"
	"maps"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

// HostKeys is the owner's record of each host's key document, which a run reads a host's document against: a document that is not
// newer than the one kept is refused, and a newer one that verified is kept.
type HostKeys interface {
	Kept(host string) *hosts.KeptKeyDoc
	// Dropped is the admin keys that this device's chain held and the head dropped, which tell a document that one of them
	// signed from one that no admin key signed.
	Dropped() []ssh.PublicKey
	// Keep records the documents that a run read in place of the ones that Kept gave it, each by [publish.KeepInRecord]. A
	// host that hosts.json holds no record of keeps none.
	Keep(docs map[string]*hosts.KeptKeyDoc) error
}

// OwnerHostKeys is the [HostKeys] of an owner device. Build it under the owner lock ([keys.Admin.LockedState]), so that the
// file read is the file that [OwnerHostKeys.Keep] writes over.
type OwnerHostKeys struct {
	paths localstate.Paths
	state *keys.State
	store hosts.Hosts
}

// NewOwnerHostKeys reads hosts.json. The state is the owner state that [OwnerPolicy] follows, so the dropped keys are those of
// the chain as the run reads it.
func NewOwnerHostKeys(paths localstate.Paths, s *keys.State) (*OwnerHostKeys, error) {
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return nil, fmt.Errorf("audit: the host records could not be read: %w", err)
	}
	return &OwnerHostKeys{paths: paths, state: s, store: store}, nil
}

func (o *OwnerHostKeys) Kept(host string) *hosts.KeptKeyDoc { return o.store[host].KeyDoc }

func (o *OwnerHostKeys) Dropped() []ssh.PublicKey { return o.state.DroppedAdminKeys() }

func (o *OwnerHostKeys) Keep(docs map[string]*hosts.KeptKeyDoc) error {
	changed := false
	for _, host := range slices.Sorted(maps.Keys(docs)) {
		doc := docs[host]
		if doc == nil {
			continue
		}
		if next, took := publish.KeepInRecord(o.store, host, o.store[host], doc); took {
			o.store[host], changed = next, true
		}
	}
	if !changed {
		return nil
	}
	if err := hosts.Save(o.paths.Owner, o.store); err != nil {
		return fmt.Errorf("audit: the host key documents that the run verified could not be recorded: %w", err)
	}
	return nil
}
