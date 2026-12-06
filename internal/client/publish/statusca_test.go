package publish

import (
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestRoutineCAOfNamesTheHolderOfTheHeadsRoutineCA(t *testing.T) {
	t.Parallel()
	ca, relay := keyLineOf(t), keyLineOf(t)
	withHosts := func(d policydoc.Doc) policydoc.Doc {
		d.Hosts = entries(t, policydoc.Entry[policydoc.Host]{Name: "web1"})
		return d
	}
	owned := func(host string) policydoc.Doc {
		return withHosts(policydoc.Doc{RoutineCA: ca, RoutineCAOperator: names.OperatorCustomer, CAHost: policydoc.CAHost{Name: host, RelayKey: relay}})
	}
	for _, tc := range []struct {
		name string
		head policydoc.Doc
		want RoutineCA
	}{
		{"no routine CA", withHosts(policydoc.Doc{}), RoutineCA{Operator: CAOperatorNone}},
		{"the vendor's hosted CA", withHosts(policydoc.Doc{RoutineCA: ca, CAHost: policydoc.CAHost{Name: names.HostedCAHost, RelayKey: relay}}), RoutineCA{Operator: CAOperatorVendor}},
		{"the owner's CA on a server of the head", owned("web1"), RoutineCA{Operator: CAOperatorServer, Server: "web1"}},
		{"the owner's CA on a host that the head lacks", owned("ca9"), RoutineCA{Operator: CAOperatorUnknown}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := routineCAOf(tc.head); got != tc.want {
				t.Errorf("routineCAOf = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestStatusCAReadyIsWhatCAHostDoesWithTheSameReport(t *testing.T) {
	t.Parallel()
	tpm := func(t *testing.T, a *addWorld) { a.reportCA(caKeysOf(t, hostreport.CustodyTPM)) }
	tests := []struct {
		name   string
		world  func(t *testing.T) *addWorld
		report func(t *testing.T, a *addWorld)
		ready  bool
	}{
		{name: "a key in the TPM that the head does not hold", world: addedWorld, report: tpm, ready: true},
		{name: "a key in a file, which only --no-tpm takes", world: addedWorld, report: func(t *testing.T, a *addWorld) { a.reportCA(caKeysOf(t, hostreport.CustodyFile)) }},
		{name: "a server that never reported", world: addedWorld, report: func(_ *testing.T, a *addWorld) {
			a.co.mu.Lock()
			defer a.co.mu.Unlock()
			a.co.reports = map[string]func(*hostreport.AppliedReport){"web1": nil}
		}},
		{name: "a pin that nothing but an answer vouched for", report: tpm, world: func(t *testing.T) *addWorld {
			a := addedWorld(t)
			store := a.hostStore(t)
			record := store["web1"]
			record.Pin, record.HostCert = hosts.PinFirstUse, ""
			store["web1"] = record
			a.saveStore(t, store)
			return a
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := tc.world(t)
			tc.report(t, a)
			ready := func() bool {
				st, err := a.publisher().Status(t.Context(), StatusAsk{Hosts: []string{"web1"}})
				if err != nil || len(st.Servers) != 1 {
					t.Fatalf("Status = %d servers, %v", len(st.Servers), err)
				}
				return st.Servers[0].CAReady
			}
			if got := ready(); got != tc.ready {
				t.Fatalf("ca_ready = %v, want %v", got, tc.ready)
			}
			err := a.hostCA(t, HostCAArgs{Server: "web1"})
			if took := err == nil; took != tc.ready {
				t.Fatalf("ca host took the key = %v (%v), but ca_ready was %v", took, err, tc.ready)
			}
			if tc.ready && ready() {
				t.Errorf("web1 is still ca_ready after ca host made it the routine CA, which %q", strings.TrimSpace(a.out.String()))
			}
		})
	}
}
