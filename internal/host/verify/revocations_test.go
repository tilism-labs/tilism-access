package verify

import (
	"errors"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestARenderWithNoLiveGenerationTakesTheEmptySetOnlyBeforeAnyDocumentApplied(t *testing.T) {
	x := newFixture(t)
	g, p := x.agentHost()
	quarantined := x.held(bundle.NamespaceRevokeAgent, x.record(bundle.KindRevokeAgent, "agent", "tenant", bundle.Target{Key: x.f.line}), x.rk1)
	quarantined.Load = func() ([]byte, error) { return nil, errors.New("the file is damaged") }
	for _, tc := range []struct {
		name    string
		applied *bundle.Parsed
		fault   bool
	}{
		{"a host that has applied no document", nil, false},
		{"a host that has applied a document", &p, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &fakeState{applied: tc.applied, records: []bundle.Stored{quarantined}}
			rev, err := Revocations(t.Context(), st, noGeneration{}, g, now)
			var fault *DoubleFault
			if errors.As(err, &fault) != tc.fault || !tc.fault && err != nil || len(rev.Quarantined()) != 1 {
				t.Errorf("Revocations = %v, quarantining %v; want a double fault %v and the record quarantined", err, rev.Quarantined(), tc.fault)
			}
		})
	}
}

type noGeneration struct{}

func (noGeneration) LiveRevoked() bundle.RevokedSet {
	return func(yield func(bundle.Thing, error) bool) { yield(bundle.Thing{}, generation.ErrNoneLive) }
}
