//go:build unix

package cmd

import (
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/apply"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/hostanswer"
)

func TestRollbackAnswersDecode(t *testing.T) {
	for _, c := range []struct {
		name string
		rep  apply.Report
		code int
		line string
		want hostanswer.RolledBack
	}{
		{"a rollback that landed", apply.Report{RolledBack: true}, exitOK, `{"rolled_back":true,"v":1}`, hostanswer.RolledBack{RolledBack: true, V: 1}},
		{"a rollback whose reload is pending", apply.Report{RollBackPending: true}, exitFail, `{"pending":true,"rolled_back":false,"v":1}`,
			hostanswer.RolledBack{Pending: true, V: 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			r.pipe = &fakePipeline{r: r, rep: c.rep}
			code := r.run("", "rollback")
			got, err := hostanswer.DecodeRolledBack(r.out.Bytes())
			if code != c.code || r.out.String() != c.line+"\n" || err != nil || got != c.want {
				t.Errorf("rollback exited %d printing %q (%s), which decodes to %+v, %v; want %d, %q and %+v", code, r.out.String(), r.errOut.String(), got, err, c.code, c.line, c.want)
			}
		})
	}

	r := newRig(t).enrolled(testTenant)
	b, err := canon.Encode(&spool.Status{Running: true, Started: testNow.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	r.write(r.path(spool.StatusName), string(b))
	r.root = false
	if code := r.run("", "status"); code != exitOK {
		t.Fatalf("status without root exited %d (%s)", code, r.errOut.String())
	}
	want := hostanswer.Liveness{Running: true, Started: testNow.Unix(), V: 1, Version: "v-test"}
	if got, derr := hostanswer.DecodeLiveness(r.out.Bytes()); derr != nil || got != want {
		t.Errorf("status without root printed %q, which decodes to %+v, %v; want %+v", r.out.String(), got, derr, want)
	}
}

func TestOneShotWaitIsAboveTheRunTimeout(t *testing.T) {
	if hostanswer.OneShotWait <= RunTimeout {
		t.Errorf("OneShotWait is %v, which is not above RunTimeout %v", hostanswer.OneShotWait, RunTimeout)
	}
}
