package apply

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestAfterARevertARetireBelowTheFloorLeavesAnAdminRevocationInForce(t *testing.T) {
	for _, site := range []string{"the revert's render", "a later render", "sessions.Enforce"} {
		t.Run(site, func(t *testing.T) {
			r := newRig(t)
			second := signer(t, "second admin")
			r.admins = []ssh.Signer{r.admin, second}
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			confirmed, err := os.ReadFile(filepath.Join(r.stateDir, "applied.json"))
			must(t, err)
			raised := r.doc(2, hash(d.first), func(g *bundle.Grants) { g.AdminThreshold = 2 }, "ops", "dev", "qa")
			_, _, err = r.apply(Options{}, raised)
			must(t, err)
			must(t, os.WriteFile(filepath.Join(r.stateDir, state.ConfirmedName), confirmed, 0o600)) //nolint:gosec // G703: the rig's own state directory
			p := r.pipeline()
			rec, err := p.guard.Arm(t.Context(), p.boot(), time.Hour, hash(d.first), hash(raised))
			must(t, err)
			cert := &ssh.Certificate{Key: signer(t, "ops").PublicKey(), Serial: 5, CertType: ssh.UserCert, ValidPrincipals: []string{"ops@" + server},
				ValidBefore: ssh.CertTimeInfinity}
			must(t, cert.SignCert(rand.Reader, r.admin))
			id := r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{CA: line(r.admin.PublicKey()), Serial: 5})}, r.admin, second)
			r.keep(bundle.Revocation{TS: 2, Retire: bundle.NewList(id)}, r.admin)
			r.login = cert
			_, rep, err := r.runWith(Trigger{RevertID: rec.ID}, Options{})
			must(t, err)
			if h := r.held(); h.applied != hash(d.first) {
				t.Fatalf("the watchdog's run left %s applied, want the first document", h.applied)
			}
			var inForce bool
			switch site {
			case "the revert's render":
				inForce = r.listed(cert)
			case "a later render":
				_, _, err := r.apply(Options{}, d.narrower)
				must(t, err)
				inForce = r.held().applied == hash(d.narrower) && r.listed(cert)
			case "sessions.Enforce":
				inForce = rep.Ended == 1
			}
			if !inForce {
				t.Error("a retire that 1 admin key signed lifted the revocation of a certificate of an admin CA under a floor of 2")
			}
		})
	}
}

func TestARetiredTargetIsDroppedOnlyOnceNoArmedChangeCanRevertItsRetire(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hold  func(t *testing.T, r *rig, p *Pipeline, first verify.Signed)
		drops bool
	}{
		{"a run that renders every kept record with no change armed", nil, true},
		{"a change armed", func(t *testing.T, r *rig, p *Pipeline, first verify.Signed) {
			must(t, r.store().Rendered(t.Context()))
			_, err := p.guard.Arm(t.Context(), p.boot(), time.Hour, hash(first), hash(first))
			must(t, err)
		}, false},
		{"a kept record that no live generation renders", func(*testing.T, *rig, *Pipeline, verify.Signed) {}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			target := r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(signer(t, "retired").PublicKey())})}, r.admin)
			r.keep(bundle.Revocation{TS: 2, Retire: bundle.NewList(target)}, r.admin)
			if tc.hold == nil {
				_, _, err = r.walk(newInbox(t))
				must(t, err)
			} else {
				p := r.pipeline()
				tc.hold(t, r, p, d.first)
				p.dropRetired(t.Context())
			}
			if _, err := os.Stat(r.store().RecordPath(target)); errors.Is(err, fs.ErrNotExist) != tc.drops {
				t.Errorf("the retired target's file is %v; want it dropped %v", err, tc.drops)
			}
		})
	}
}

func TestARevertToADocumentThatTrustsACAWritesItsSerialsFromTheSet(t *testing.T) {
	r := newRig(t)
	r.enrol()
	ca, rotated := signer(t, "routine CA"), signer(t, "rotated routine CA")
	first := r.doc(1, "", func(g *bundle.Grants) { g.RoutineCA = line(ca.PublicKey()) }, "ops")
	_, _, err := r.apply(Options{}, first)
	must(t, err)
	confirmed, err := os.ReadFile(filepath.Join(r.stateDir, "applied.json"))
	must(t, err)
	cert := &ssh.Certificate{Key: signer(t, "ops").PublicKey(), Serial: 5, CertType: ssh.UserCert, ValidPrincipals: []string{"ops@" + server},
		ValidBefore: ssh.CertTimeInfinity}
	must(t, cert.SignCert(rand.Reader, ca))
	id := r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{CA: line(ca.PublicKey()), Serial: 5, NotAfter: nowUnix + 3600})}, r.admin)
	next := r.doc(2, hash(first), func(g *bundle.Grants) { g.RoutineCA = line(rotated.PublicKey()) }, "ops")
	_, _, err = r.apply(Options{}, next)
	must(t, err)
	r.login = cert
	if h := r.held(); h.applied != hash(next) || r.listed(cert) {
		t.Fatalf("applied %s and the certificate listed %v; want the rotated document applied and no section for the CA that it dropped", h.applied, r.listed(cert))
	}
	must(t, os.WriteFile(filepath.Join(r.stateDir, state.ConfirmedName), confirmed, 0o600)) //nolint:gosec // G703: the rig's own state directory
	p := r.pipeline()
	rec, err := p.guard.Arm(t.Context(), p.boot(), time.Hour, hash(first), hash(next))
	must(t, err)
	must(t, os.WriteFile(r.store().RecordPath(id), []byte("{"), 0o600))
	_, _, err = r.runWith(Trigger{RevertID: rec.ID}, Options{})
	must(t, err)
	if h := r.held(); h.applied != hash(first) || !r.listed(cert) {
		t.Errorf("the revert left %s applied and the certificate listed %v; want the first document applied and its CA's serial revoked from the set", h.applied, r.listed(cert))
	}
}
