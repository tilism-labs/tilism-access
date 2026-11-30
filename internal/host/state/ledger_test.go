package state

import (
	"reflect"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

func TestTheLedgerRecordsAStepBeforeItRunsAndDropsOnlyAMembershipWhoseRemovalRan(t *testing.T) {
	web := rootgroups.Pair{Account: "web", Group: "www"}
	old := rootgroups.Pair{Account: "web", Group: "old"}
	create := accounts.Step{Kind: accounts.CreateAccount, Account: "web"}
	add := accounts.Step{Kind: accounts.AddToGroup, Account: "web", Group: "www"}
	remove := accounts.Step{Kind: accounts.RemoveFromGroup, Account: "web", Group: "www"}
	removeOld := accounts.Step{Kind: accounts.RemoveFromGroup, Account: "web", Group: "old"}
	other := accounts.Step{Kind: accounts.CreateAccount, Account: "api"}
	for _, row := range []struct {
		name   string
		start  accounts.Record
		steps  []accounts.Step
		onDisk []accounts.Record
		done   bool
		ran    []accounts.Step
		want   accounts.Record
	}{
		{"a creation and a membership before their steps run", accounts.Record{}, []accounts.Step{create, add},
			[]accounts.Record{{Created: []string{"web"}}, {Created: []string{"web"}, Ours: []rootgroups.Pair{web}}}, false, nil,
			accounts.Record{Created: []string{"web"}, Ours: []rootgroups.Pair{web}}},
		{"a removal that failed", accounts.Record{Ours: []rootgroups.Pair{web}}, []accounts.Step{remove},
			[]accounts.Record{{Ours: []rootgroups.Pair{web}}}, true, nil, accounts.Record{Ours: []rootgroups.Pair{web}}},
		{"a removal that ran", accounts.Record{Ours: []rootgroups.Pair{web}}, []accounts.Step{remove},
			[]accounts.Record{{Ours: []rootgroups.Pair{web}}}, true, []accounts.Step{remove}, accounts.Record{}},
		{"a removal that failed and one after it that ran", accounts.Record{Ours: []rootgroups.Pair{web, old}}, []accounts.Step{remove, removeOld},
			[]accounts.Record{{Ours: []rootgroups.Pair{web, old}}, {Ours: []rootgroups.Pair{web, old}}}, true, []accounts.Step{removeOld},
			accounts.Record{Ours: []rootgroups.Pair{web}}},
		{"a creation that failed, which stays since the tool may have made the account first", accounts.Record{Ours: []rootgroups.Pair{web}}, []accounts.Step{remove, other},
			[]accounts.Record{{Ours: []rootgroups.Pair{web}}, {Created: []string{"api"}, Ours: []rootgroups.Pair{web}}}, true, []accounts.Step{remove}, accounts.Record{Created: []string{"api"}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			e := newEnv(t)
			ctx := t.Context()
			e.must(e.store.SetAccounts(ctx, row.start))
			l, err := e.store.Ledger(ctx)
			e.must(err)
			for i, s := range row.steps {
				e.must(l.Before(s))
				if got, err := e.open().Accounts(ctx); err != nil || !reflect.DeepEqual(got, row.onDisk[i]) {
					t.Errorf("on disk after Before(%v) = %+v, %v; want %+v", s, got, err, row.onDisk[i])
				}
			}
			if row.done {
				e.must(l.Done(row.ran))
			}
			if got, err := e.open().Accounts(ctx); err != nil || !reflect.DeepEqual(got, row.want) {
				t.Errorf("on disk at the end = %+v, %v; want %+v", got, err, row.want)
			}
		})
	}
}
