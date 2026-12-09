package publish

import (
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func listsDeploy(r *hostreport.AppliedReport) {
	r.Caps = bundle.NewList(hostreport.CapServerAccounts)
	r.ServerAccounts = bundle.NewList("deploy", "ubuntu")
}

func keeperGrantOnWeb1(t *testing.T) (edit func(*policydoc.Doc), serve func(w *world)) {
	t.Helper()
	narrowing, sync := keyLineOf(t), p384LineOf(t)
	edit = func(d *policydoc.Doc) {
		d.Hosts = entries(t, policydoc.Entry[policydoc.Host]{Name: botServer})
		d.Roles = entries(t, policydoc.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy"}})
		d.Agents = entries(t, policydoc.Entry[policydoc.Agent]{Name: "keeper", Value: policydoc.Agent{Key: newKeyLine(t)}})
		d.Grants = policydoc.NewList(policydoc.Grant{Who: "keeper", As: "deploy", On: botServer})
		d.RoutineCA, d.NarrowingKey, d.SyncKeys = keyLineOf(t), narrowing, policydoc.NewList(sync)
	}
	serve = func(w *world) {
		w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
		w.co.reports = map[string]func(*hostreport.AppliedReport){botServer: listsDeploy}
	}
	return edit, serve
}

func TestAnApprovalThatAddsNoGrantWarnsOfAGrantOnAServersOwnAccountAndIsNotRefused(t *testing.T) {
	t.Parallel()
	const warning = `Warning: the grant {who: keeper, as: deploy, on: web1} gives the account "deploy", which is the server's own account on web1`
	tests := []struct {
		name string
		run  func(t *testing.T) (said string, err error)
	}{
		{"the removal of a lost device's keys", func(t *testing.T) (string, error) {
			edit, serve := keeperGrantOnWeb1(t)
			w := newKeyWorld(t, false)
			w.nextPolicy(t, edit, true)
			w.serveKeyLists(t, true, false)
			serve(w.world)
			err := w.removal(t, func(m *Removal) error {
				_, err := m.Build(t.Context(), "phone", w.phoneLine, false)
				return err
			})
			return w.out.String(), err
		}},
		{"the recovery's drops of a lost device's keys", func(t *testing.T) (string, error) {
			edit, serve := keeperGrantOnWeb1(t)
			r := newRecovery(t)
			r.old.nextPolicy(t, edit, true)
			r.old.phonePublishes(t, withoutTheMac)
			serve(r.old)
			a := appRecoveryOf(t, r)
			a.dropsWait(t)
			return a.out.String(), nil
		}},
		{"the recovery's publish of a new device", func(t *testing.T) (string, error) {
			edit, serve := keeperGrantOnWeb1(t)
			a, _ := publishRecovery(t, edit)
			serve(a.old)
			err := a.run(t)
			if calls := a.recoveryCalls(t); calls != 1 {
				t.Errorf("the helper was sent sign-recovery-publish %d times after the run ended with %v, want 1", calls, err)
			}
			return a.out.String(), err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			signertest.NeedVerifier(t)
			said, err := tc.run(t)
			if err != nil && strings.Contains(err.Error(), "server's own account") {
				t.Errorf("the approval was refused: %v", err)
			}
			if strings.Count(said, warning) != 1 {
				t.Errorf("the approval printed %q, want the warning %q once", said, warning)
			}
		})
	}
}
