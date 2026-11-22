package keys

import (
	"errors"
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

// GrantsFloor is the newest grants document of 1 server that this device has accepted. Policy, the version of the policy
// that it ties to, stops a document of a high version that ties to an old policy from passing for a newer one.
type GrantsFloor struct {
	Version    uint64 `json:"version"`
	Hash       string `json:"hash"`
	Policy     uint64 `json:"policy,omitempty"`
	RunVersion uint64 `json:"run_version,omitempty"`
	RunHash    string `json:"run_hash,omitempty"`
}

// ErrGrantsRollback is a grants document that the coordination service serves for a server that is older than the newest
// one this device accepted, differs at the same version, ties to an older policy, hides a recorded delegated run, or is
// missing.
var ErrGrantsRollback = errors.New("the coordination service serves an older grants document than it accepted")

// CheckGrantsFloor holds the grants document that the service serves for server to the floor that this device recorded,
// including any delegated run the floor recorded. A newer document passes only if it ties to a policy no older than the
// floor's. The error wraps [ErrGrantsRollback], except for a floor whose run fields contradict each other, which is a damaged
// state file.
func (s *State) CheckGrantsFloor(server string, held *GrantsFloor, run []string) error {
	floor, ok := s.Grants[server]
	switch {
	case !ok:
		return nil
	case held == nil:
		return fmt.Errorf("%w: it holds none for server %s, and this device recorded version %d", ErrGrantsRollback, server, floor.Version)
	case held.Version < floor.Version:
		return fmt.Errorf("%w: version %d for server %s, and this device recorded version %d", ErrGrantsRollback, held.Version, server, floor.Version)
	case held.Version == floor.Version && held.Hash != floor.Hash:
		return fmt.Errorf("%w: another document than the one that this device recorded as version %d for server %s", ErrGrantsRollback, floor.Version, server)
	case held.Policy < floor.Policy:
		return fmt.Errorf("%w: a document for server %s that ties to policy version %d, and this device recorded one that ties to version %d", ErrGrantsRollback, server, held.Policy, floor.Policy)
	}
	return floor.checkRun(server, held.Version, run)
}

func (f GrantsFloor) checkRun(server string, heldVersion uint64, run []string) error {
	if f.RunVersion == 0 && f.RunHash == "" {
		return nil
	}
	if f.RunHash == "" || f.RunVersion <= f.Version {
		return fmt.Errorf("the floor of server %s in %s records a delegated run that is incomplete or not above its document: its top is version %d, and its document is version %d", server, localstate.StateFile, f.RunVersion, f.Version)
	}
	top := heldVersion + uint64(len(run))
	switch {
	case top < f.RunVersion:
		return fmt.Errorf("%w: a shorter delegated run for server %s, which ends at version %d, and this device recorded one that ends at version %d", ErrGrantsRollback, server, top, f.RunVersion)
	case heldVersion == f.Version && !runPassesThrough(run, f.RunHash, f.RunVersion-f.Version):
		return fmt.Errorf("%w: another delegated run for server %s than the one that this device recorded at version %d", ErrGrantsRollback, server, f.RunVersion)
	case heldVersion != f.Version && top == f.RunVersion && len(run) > 0:
		return fmt.Errorf("%w: another delegated run for server %s, which ends at version %d on a document that this device did not record", ErrGrantsRollback, server, f.RunVersion)
	}
	return nil
}

func runPassesThrough(run []string, hash string, n uint64) bool {
	i := slices.Index(run, hash)
	return i >= 0 && uint64(i) == n-1
}

// AcceptedGrants records held, with the delegated run above it, as the floor of server's chain, and reports whether the floor
// rose. A floor only rises, and only for a chain that passes the run rule of [State.CheckGrantsFloor], so a refused chain
// can't clear a recorded run. The caller holds the owner lock and saves.
func (s *State) AcceptedGrants(server string, held GrantsFloor, run []string) (rose bool) {
	top := held.Version + uint64(len(run))
	if floor, ok := s.Grants[server]; ok {
		longer := held.Version == floor.Version && held.Hash == floor.Hash && top > max(floor.Version, floor.RunVersion)
		if (held.Version <= floor.Version && !longer) || floor.checkRun(server, held.Version, run) != nil {
			return false
		}
	}
	held.RunVersion, held.RunHash = 0, ""
	if len(run) > 0 {
		held.RunVersion, held.RunHash = top, run[len(run)-1]
	}
	if s.Grants == nil {
		s.Grants = map[string]GrantsFloor{}
	}
	s.Grants[server] = held
	return true
}
