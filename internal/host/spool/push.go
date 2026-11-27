//go:build unix

package spool

import (
	"errors"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

// ResultOfPush is p as what 1 drain of an inbox that held it would have found: the items, and each refused line counted
// by its reason. A line of a kind that a push does not carry is a kind refusal.
func ResultOfPush(p wire.Push) Result {
	r := Result{Items: p.Items, Refused: map[Reason]int{}}
	for _, l := range p.Lines {
		if errors.Is(l.Why, wire.ErrSyncProof) || errors.Is(l.Why, wire.ErrInboxKind) {
			r.Refused[RefusedKind]++
		} else {
			r.Refused[RefusedEnvelope]++
		}
	}
	return r
}
