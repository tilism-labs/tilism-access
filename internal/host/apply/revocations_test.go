package apply

import (
	"crypto/rand"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestAfterARevertAClearBelowTheFloorLeavesAnAdminRevocationInForce(t *testing.T) {
	for _, site := range []string{"the revert's render", "a later render", "sessions.Enforce"} {
		t.Run(site, func(t *testing.T) {
			r := newRig(t)
			second := signer(t, "second admin")
			r.admins = []ssh.Signer{r.admin, second}
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			raised := r.doc(2, hash(d.first), func(g *bundle.Grants) { g.AdminThreshold = 2 }, "ops", "dev", "qa")
			_, _, err = r.apply(Options{ConfirmWithin: time.Hour}, raised)
			must(t, err)
			cert := &ssh.Certificate{Key: signer(t, "ops").PublicKey(), Serial: 5, CertType: ssh.UserCert, ValidPrincipals: []string{"ops@" + server},
				ValidBefore: ssh.CertTimeInfinity}
			must(t, cert.SignCert(rand.Reader, r.admin))
			id := r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{CA: line(r.admin.PublicKey()), Serial: 5})}, r.admin, second)
			r.keep(bundle.Revocation{TS: 2, Clear: bundle.NewList(bundle.Ref{Record: id})}, r.admin)
			rec, _, err := r.pipeline().guard.Read(t.Context())
			must(t, err)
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
				t.Error("a clear that 1 admin key signed lifted the revocation of a certificate of an admin CA under a floor of 2")
			}
		})
	}
}
