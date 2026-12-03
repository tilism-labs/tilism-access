package sshconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// HopsFile is the name of the owner's hop list in the owner state directory. The owner writes it by hand.
const HopsFile = "hops.json"

const hopsVersion = 1

const maxHopsFile = 64 << 10

// maxChain is the most hops that a connection may cross in all, counting the hops that the hops have of their own.
const maxChain = 2

// ErrHops is a hop list that this tilism can't use: unreadable, over its cap, of another version, or breaking the rules
// of [LoadHops].
var ErrHops = errors.New("sshconfig: the hop list can't be used")

// Hops maps a managed host to the managed hosts that its connection crosses, nearest first.
type Hops map[string][]string

type hopsFile struct {
	Hops    Hops `json:"hops"`
	Version int  `json:"version"`
}

// LoadHops reads the hop list in the owner state directory state. A missing file means no hops, and the result is never nil.
// Anything that is not a version 1 file of host names, each with 1 or 2 hops, is [ErrHops], and a file over 64 KiB is
// [ErrHops] that wraps [localstate.ErrTooLarge].
func LoadHops(state string) (Hops, error) {
	path := filepath.Join(state, HopsFile)
	raw, err := localstate.ReadFile(path, maxHopsFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Hops{}, nil
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrHops, err)
	}
	var f hopsFile
	if err := localstate.DecodeJSON(raw, &f); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrHops, HopsFile, err)
	}
	if f.Version != hopsVersion {
		return nil, fmt.Errorf("%w: %s is version %d, and this Tilism Access reads version %d", ErrHops, HopsFile, f.Version, hopsVersion)
	}
	for host, list := range f.Hops {
		if !names.ValidLowerHost(host) {
			return nil, fmt.Errorf("%w: %s lists hops for %s, which is not a host name in lower case", ErrHops, HopsFile, canon.Quote([]byte(host)))
		}
		if len(list) < 1 || len(list) > maxChain {
			return nil, fmt.Errorf("%w: %s lists %d hops for %s, and a host has 1 or %d", ErrHops, HopsFile, len(list), canon.Quote([]byte(host)), maxChain)
		}
		for _, hop := range list {
			if !names.ValidLowerHost(hop) {
				return nil, fmt.Errorf("%w: %s lists the hop %s for %s, which is not a host name in lower case", ErrHops, HopsFile, canon.Quote([]byte(hop)), canon.Quote([]byte(host)))
			}
		}
	}
	if f.Hops == nil {
		f.Hops = Hops{}
	}
	return f.Hops, nil
}

type chains struct {
	hops    Hops
	blocked map[string]string
}

// fault is why the hops of host can't be used, or "" when they can. A hop must be a host of the policy that has a block, the
// chain must not loop or name a host twice, and all hops crossed must total at most [maxChain].
func (c chains) fault(host string) string {
	_, why := c.walk(host, nil, maxChain)
	return why
}

// walk is how many hops the chain of host takes, counting the hops of its hops, and the first thing wrong with it. left is how
// many more hops it may take, so a loop or a long chain is cut off after at most [maxChain] steps and not by the length of the
// file.
func (c chains) walk(host string, path []string, left int) (used int, why string) {
	path = append(slices.Clip(path), host)
	crossed := slices.Clip(path)
	for _, hop := range c.hops[host] {
		blocked, inPolicy := c.blocked[hop]
		switch {
		case slices.Contains(crossed, hop):
			return 0, fmt.Sprintf("the hop %s loops back to a host on its chain", canon.Quote([]byte(hop)))
		case !inPolicy:
			return 0, fmt.Sprintf("the hop %s is not a host of the policy", canon.Quote([]byte(hop)))
		case blocked != "":
			return 0, fmt.Sprintf("the hop %s has no block: %s", canon.Quote([]byte(hop)), blocked)
		case left-used == 0:
			return 0, fmt.Sprintf("the chain is longer than %d hops", maxChain)
		}
		crossed = append(crossed, hop)
		beyond, why := c.walk(hop, path, left-used-1)
		if why != "" {
			return 0, why
		}
		used += 1 + beyond
	}
	return used, ""
}
