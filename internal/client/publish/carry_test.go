package publish

import (
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestEveryPolicyAfterAHeadCarriesWhatThisVersionNeverWrites(t *testing.T) {
	t.Parallel()
	const console = "https://console.example.test"
	tests := []struct {
		name  string
		write func(t *testing.T, carry func(*policydoc.Doc)) policydoc.Doc
	}{
		{"tilism publish of a changed file", func(t *testing.T, carry func(*policydoc.Doc)) policydoc.Doc {
			w := publishedWorld(t)
			w.phonePublishes(t, carry)
			if _, err := w.publishFile(t, changedFile); err != nil {
				t.Fatalf("publish: %v", err)
			}
			return w.lastPolicy(t)
		}},
		{"a routine CA move", func(t *testing.T, carry func(*policydoc.Doc)) policydoc.Doc {
			w := publishedWorld(t)
			w.phonePublishes(t, carry)
			if err := w.moveCA(t, caMove(t)); err != nil {
				t.Fatalf("the move: %v", err)
			}
			return w.lastPolicy(t)
		}},
		{"a recovery's publish without the lost device's key", func(t *testing.T, carry func(*policydoc.Doc)) policydoc.Doc {
			r := newRecovery(t, carry)
			if err := r.recoverAll(t); err != nil {
				t.Fatalf("Recover: %v", err)
			}
			return r.old.lastPolicy(t)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			revoked := []string{keyLineOf(t) + " old-web1", keyLineOf(t)}
			next := tc.write(t, func(d *policydoc.Doc) {
				d.RevokedHostKeys, d.Services.ConsoleURL = policydoc.NewList(revoked...), console
			})
			var got []string
			for _, k := range next.RevokedHostKeys.All() {
				got = append(got, k)
			}
			if !slices.Equal(got, revoked) {
				t.Errorf("the policy after the head revokes %q, want the head's %q", got, revoked)
			}
			if next.Services.ConsoleURL != console {
				t.Errorf("the policy after the head has the console URL %q, want the head's %q", next.Services.ConsoleURL, console)
			}
		})
	}
}
