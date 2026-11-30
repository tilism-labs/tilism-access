package apply

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func expiredRig(t *testing.T, later time.Duration) *rig {
	t.Helper()
	r := newRig(t)
	r.enrol()
	_, _, err := r.apply(Options{}, r.docs().first)
	must(t, err)
	r.clock = time.Unix(nowUnix+86400, 0).Add(later)
	r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{CA: line(r.admin.PublicKey()), Serial: 5})}, r.admin)
	return r
}

func TestARunReportsExpiredWhenTheLiveGenerationWasRenderedAtOrAfterTheExpiry(t *testing.T) {
	for _, tc := range []struct {
		name  string
		later time.Duration
		want  bool
	}{
		{"a render before the expiry", -time.Second, false},
		{"a render at the expiry", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := expiredRig(t, tc.later)
			for _, run := range []string{"the run that renders the record", "a later run that renders nothing"} {
				_, rep, err := r.runWith(Trigger{}, Options{})
				must(t, err)
				if applied := r.held().applied; rep.Expired != tc.want || rep.LiveDocument != applied {
					t.Errorf("%s: Expired = %v, LiveDocument = %q; want %v and the applied document %q", run, rep.Expired, rep.LiveDocument, tc.want, applied)
				}
			}
		})
	}
}

func TestAnUnreadableManifestLeavesExpiredUnset(t *testing.T) {
	r := expiredRig(t, 0)
	_, rep, err := r.runWith(Trigger{}, Options{})
	must(t, err)
	if !rep.Expired {
		t.Fatal("the run before the damage reports Expired = false; want true, so that the row can show it unset")
	}
	file := filepath.Join(r.storeDir, "current", "manifest.json")
	must(t, os.Chmod(file, 0o644))                    //nolint:gosec // G302: so that the damage can overwrite it
	must(t, os.WriteFile(file, []byte("x\n"), 0o644)) //nolint:gosec // G306: damage
	p := r.pipeline()
	p.liveExpired()
	if p.report.Expired || p.report.LiveDocument != "" {
		t.Errorf("Expired = %v, LiveDocument = %q after a manifest that cannot be decoded; want both unset", p.report.Expired, p.report.LiveDocument)
	}
}
