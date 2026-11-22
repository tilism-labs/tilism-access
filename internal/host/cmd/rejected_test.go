//go:build unix

package cmd

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/apply"
	"github.com/tilism-labs/tilism-access/internal/host/report"
)

func TestAReportWhileRolledBackNamesTheNewestKeptRejection(t *testing.T) {
	kept, ran := "sha256:"+strings.Repeat("ab", 32), "sha256:"+strings.Repeat("cd", 32)
	mark := func(version string) string {
		return `{"rejected_hash":"` + kept + `","rejected_version":` + version + `}`
	}
	type named struct {
		hash    string
		version uint64
	}
	for _, c := range []struct {
		name   string
		rolled bool
		mark   string
		rep    apply.Report
		want   named
		first  string
	}{
		{"the run named nothing, as the timer's does", true, mark("2"), apply.Report{}, named{kept, 2}, ""},
		{"the run named a versioned document", true, mark("2"), apply.Report{Rejected: &report.Rejected{Hash: ran, Version: 3, Why: errors.New("no")}}, named{ran, 3}, ""},
		{"a kept version that the applied document has reached", true, mark("1"), apply.Report{}, named{}, ""},
		{"a host that is not rolled back", false, mark("2"), apply.Report{}, named{}, ""},
		{"the run named a document with no version", true, mark("2"), apply.Report{Rejected: &report.Rejected{Hash: ran, Why: errors.New("no")}}, named{kept, 2}, ran},
		{"a mark.json that an earlier build wrote", true, `{"time":1899996400}`, apply.Report{}, named{}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).withApplied(func(in *report.Applied) { in.RolledBack = c.rolled })
			r.write(r.path("state", "mark.json"), c.mark)
			before, err := r.applied()
			must(t, err)
			r.pipe, r.now = &fakePipeline{r: r, rep: c.rep}, time.Unix(int64(before.TS), 0).Add(reportEvery*time.Second) //nolint:gosec // G115: a test's ts
			if code := r.run("", "run"); code != 0 {
				t.Fatalf("run exited %d: %s", code, r.errOut.String())
			}
			after, err := r.applied()
			must(t, err)
			if got := (named{after.Rejected.Hash, after.Rejected.Version}); got != c.want || after.RolledBack != c.rolled {
				t.Errorf("rejected %+v, rolled_back %v; want %+v, %v", got, after.RolledBack, c.want, c.rolled)
			}
			if c.first != "" {
				if after.Refused.Len() == 0 || !strings.Contains(after.Refused.At(0).Text, c.first) {
					t.Errorf("refused %v; want its first notice to name %s", after.Refused, c.first)
				}
			}
		})
	}
}

func TestARunHandsThePipelineTheLastAppliedReport(t *testing.T) {
	r := newRig(t).withApplied(func(in *report.Applied) { in.RolledBack = true })
	want, err := r.applied()
	must(t, err)
	f := &fakePipeline{r: r}
	r.pipe = f
	if code := r.run("", "run"); code != 0 {
		t.Fatalf("run exited %d: %s", code, r.errOut.String())
	}
	if f.seen == nil || f.seen.Hash != want.Hash || !f.seen.RolledBack {
		t.Errorf("the pipeline was given %+v; want the report of %s that says rolled_back", f.seen, want.Hash)
	}
}
