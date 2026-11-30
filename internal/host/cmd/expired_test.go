//go:build unix

package cmd

import (
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/apply"
)

func TestTheAppliedReportSaysExpiredWhenTheRunDoesForItsDocument(t *testing.T) {
	for _, tc := range []struct {
		name    string
		expired bool
		other   bool
		want    bool
	}{
		{"a live generation that was rendered before the expiry", false, false, false},
		{"a live generation that was rendered at or after the expiry", true, false, true},
		{"an expired live generation of another document", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t).withApplied()
			before, err := r.applied()
			must(t, err)
			rep := apply.Report{Expired: tc.expired, LiveDocument: before.Hash}
			if tc.other {
				rep.LiveDocument = "sha256:other"
			}
			r.pipe, r.now = &fakePipeline{r: r, rep: rep}, time.Unix(int64(before.TS), 0).Add(reportEvery*time.Second) //nolint:gosec // G115: a test's ts
			if code := r.run("", "run"); code != 0 {
				t.Fatalf("run exited %d: %s", code, r.errOut.String())
			}
			after, err := r.applied()
			must(t, err)
			if after.Expired != tc.want {
				t.Errorf("the report's expired is %v; want %v", after.Expired, tc.want)
			}
		})
	}
}
