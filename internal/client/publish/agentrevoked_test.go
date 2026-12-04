package publish

import (
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func revokedNameWorld(t *testing.T) *inviteWorld {
	t.Helper()
	w := newInviteWorld(t)
	ca := keyLineOf(t)
	w.phonePublishes(t, func(d *policydoc.Doc) {
		d.Hosts = entries(t, policydoc.Entry[policydoc.Host]{Name: botServer})
		d.RoutineCA = ca
	})
	now := w.clock.Now().Unix()
	rev := bundle.Revocation{Tenant: tenant, Role: "agent", Scope: "tenant", TS: uint64(now), Add: bundle.NewList( //nolint:gosec // G115: the clock is after 1970
		bundle.Target{Key: keyLineOf(t)},
		bundle.Target{CA: ca, ID: inviteAgent, NotAfter: now + policydoc.UnprovenCertEnd},
	)}
	w.co.mu.Lock()
	w.co.listed = append(w.co.listed, signedRecord(t, bundle.KindRevokeAgent, bundle.NamespaceRevokeAgent, rev, w.read))
	w.co.mu.Unlock()
	return w
}

func TestAgentAddRefusesANameThatARoutineIDEntryRevokesWhileTheEntryIsInForce(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(w *inviteWorld)
		want    string
		kept    bool
	}{
		{name: "an ID entry in force", prepare: func(*inviteWorld) {}, want: inviteAgent + " was revoked, and a revoked agent's name can't be used again while its revocation lasts, because its certificates would be refused. Add the agent under another name", kept: true},
		{name: "a list that can't be read", prepare: func(w *inviteWorld) { w.co.listFails.Store(true) }, want: "could not be listed"},
		{name: "an ID entry that has ended", prepare: func(w *inviteWorld) {
			w.clock.advance((policydoc.UnprovenCertEnd + 8*24*3600) * time.Second)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := revokedNameWorld(t)
			tc.prepare(w)
			signed := w.signatures(t)
			run, err := w.invite(t, "")
			_, creates, _ := w.inv.snapshot()
			if tc.kept && !keptHolds(t, w.paths.Owner, w.co.listed[len(w.co.listed)-1]) {
				t.Error("the record that the run's pass listed is not in the kept set")
			}
			if tc.want == "" {
				if err != nil || len(creates) != 1 {
					t.Fatalf("InviteAgent = %v with %d CreateInvite calls, want the invite made\n%s", err, len(creates), w.out)
				}
				_ = run.Close()
				return
			}
			if run != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("InviteAgent = %v, %v, want no run and an error that says %q", run, err, tc.want)
			}
			if got := w.signatures(t) - signed; got != 0 || len(creates) != 0 {
				t.Errorf("the run recorded %d signatures and sent %d CreateInvite calls, want neither", got, len(creates))
			}
		})
	}
}
