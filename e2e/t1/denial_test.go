package t1

import (
	"bytes"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

// requireDenialInForce requires the cap network-denied and no notice of a `network-denial-` kind in the newest applied
// report. A notice means that the unit's sandbox did not hold, which is never a reason to loosen this check.
func (h *host) requireDenialInForce() {
	h.t.Helper()
	res := h.apply(nil, "status")
	if res.Exit != 0 {
		h.fatalf("status exited %d:\nstdout %s\nstderr %s", res.Exit, res.Stdout, res.Stderr)
	}
	sealed, err := wire.ParseSealed(bytes.TrimSpace(res.Stdout))
	if err != nil {
		h.fatalf("status printed no sealed report (%v):\n%s", err, res.Stdout)
	}
	last, err := report.Last(sealed)
	if err != nil {
		h.fatal(err)
	}
	var notices []string
	for _, f := range last.Refused.All() {
		if strings.HasPrefix(f.Kind, "network-denial-") {
			notices = append(notices, f.Kind+": "+f.Text)
		}
	}
	if !canon.ListHas(last.Caps, "network-denied") || len(notices) != 0 {
		h.fatalf("the applied report has the caps %v and the denial notices %q; want the cap network-denied and no notice", last.Caps, notices)
	}
}
