package audit

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/audit/audittest"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator/agenttest"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive/archivetest"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func TestAPolicyOfTheMostHostsCostsTwoCallsForEachHost(t *testing.T) {
	hosts := 16
	if !testing.Short() {
		hosts = MaxHosts
	}
	names := make([]string, hosts)
	keyDocs := make(map[string]*commonv1.Signed, hosts)
	reports := make(map[string]*commonv1.Signed, hosts)
	for i := range names {
		names[i] = fmt.Sprintf("h%04d", i)
		keyDocs[names[i]] = keyDocOf(t, names[i])
		reports[names[i]] = appliedSpec{age: hour, proof: true}.sign(t, names[i])
	}
	w := &world{t: t, key: audittest.NewKey(t, 1)}
	w.log = newLog(t, 1, recent(3)...)
	state := w.heldFrom(w.log.Head(3))
	state.Held.Floor, state.Start = 1, ago(30*day)
	owner := t.TempDir()
	mustSave(t, owner, state)
	store, loaded, err := Open(owner)
	if err != nil {
		t.Fatal(err)
	}
	fake, service := audittest.Start(t, []string{w.key.Line()}, func(_ int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
		return w.honest(req), nil
	})
	fake.ServeHosts(audittest.Hosts{
		Key:    func(host string) (*commonv1.Signed, error) { return keyDocs[host], nil },
		Report: func(host string) (*commonv1.Signed, error) { return reports[host], nil },
	})
	env := Env{
		Service: service, Tenant: audittest.Tenant, Read: audittest.Read, Verifier: agenttest.NewVerifier(t),
		Policy: fakePolicy{floor: 1, newest: 1}, Archive: newArchive(t, archivetest.Version{Hosts: names}), HostKeys: &fakeHostKeys{},
		Now: func() time.Time { return time.UnixMicro(int64(testAt)) }, Store: store,
	}
	got, res, err := Run(t.Context(), env, loaded)
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]int{}
	for _, p := range fake.Procedures() {
		calls[p]++
	}
	hostCalls := calls["GetHostKey"] + calls["GetHostReport"] + calls["ListLoginReports"]
	t.Logf("a run over %d hosts made %d calls: %v", hosts, len(fake.Procedures()), calls)
	if calls["GetHostKey"] != hosts || calls["GetHostReport"] != hosts || calls["ListLoginReports"] != 0 || hostCalls != 2*hosts {
		t.Errorf("the run made %d calls for %d hosts (%v), want 1 key document and 1 report for each host and no call for login reports", hostCalls, hosts, calls)
	}
	if len(res.Hosts) != hosts || len(got.Hosts) != hosts || slices.ContainsFunc(res.Hosts, func(h HostResult) bool { return h.Verdict.Standing != Covered }) {
		t.Errorf("%d results and %d entries; want every one of %d hosts covered", len(res.Hosts), len(got.Hosts), hosts)
	}
}
