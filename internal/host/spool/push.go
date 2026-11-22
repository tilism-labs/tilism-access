//go:build unix

package spool

import (
	"errors"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

// ResultOfPush is p as what 1 drain of an inbox that held it would have found: the items, and each refused line counted
// by its reason, as drain counts a file that fails the envelope rules.
func ResultOfPush(p wire.Push) Result {
	r := Result{Items: p.Items, Refused: map[Reason]int{}}
	for _, l := range p.Lines {
		if errors.Is(l.Why, wire.ErrSyncProof) {
			r.Refused[RefusedKind]++
		} else {
			r.Refused[RefusedEnvelope]++
		}
	}
	return r
}
