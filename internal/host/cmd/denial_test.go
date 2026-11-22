//go:build unix

package cmd

import (
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/netdenial"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/hostanswer"
)

func TestTheAppliedReportSaysWhenKernelDenialIsNotInForce(t *testing.T) {
	const capName = "network-denied"
	errMFILE := errors.New("socket(AF_INET): too many open files")
	for _, c := range []struct {
		name     string
		answer   netdenial.State
		err      error
		systemd  bool
		wantKind string
		wantText string
		danger   bool
	}{
		{"the kernel refused the socket", netdenial.Denied, nil, true, "", "", false},
		{"a socket was made on systemd", netdenial.Open, nil, true, "network-denial-off",
			"kernel network denial is not in force for tlmaccess-apply on " + testServer + "; code guards only", true},
		{"a socket was made where nothing can deny it", netdenial.Open, nil, false, "network-denial-residual",
			"kernel network denial is not in force for tlmaccess-apply on " + testServer + "; code guards only", false},
		{"the probe could not tell", netdenial.Unknown, errMFILE, false, "network-denial-unknown",
			"tlmaccess-apply on " + testServer + " could not tell whether kernel network denial is in force (" + errMFILE.Error() + "); code guards only", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.systemd, r.probe = c.systemd, func() (netdenial.State, error) { return c.answer, c.err }
			r.enrolled(testTenant)
			got, err := r.applied()
			must(t, err)
			hasCap, notices := false, 1
			for _, name := range got.Caps.All() {
				hasCap = hasCap || name == capName
			}
			if c.wantKind == "" {
				notices = 0
			}
			if hasCap != (notices == 0) || got.Refused.Len() != notices {
				t.Fatalf("caps %v and refused %v; want the cap %s without a notice, or a notice (%q) without the cap", got.Caps, got.Refused, capName, c.wantKind)
			}
			if c.wantKind != "" {
				if n := got.Refused.At(0); n.Kind != c.wantKind || n.Text != c.wantText {
					t.Errorf("notice %q %q; want %q %q", n.Kind, n.Text, c.wantKind, c.wantText)
				}
			}
			if told := strings.Contains(r.errOut.String(), hostanswer.DangerNote); told != c.danger {
				t.Errorf("standard error %q; want a danger line: %v", r.errOut.String(), c.danger)
			}
		})
	}
}

func TestAnOpenSocketOnAHostWhoseInitCannotBeToldIsAFault(t *testing.T) {
	r := newRig(t)
	r.probe, r.systemdErr = func() (netdenial.State, error) { return netdenial.Open, nil }, errors.New("no init")
	if got, err := probeDenial(r.env("")); got != report.DenialOff || err != nil {
		t.Errorf("probeDenial = %v, %v; want DenialOff", got, err)
	}
}
