package integrationsshd

import (
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/internal/citier"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func krlSerials() []uint64 {
	var s []uint64
	for n := uint64(101); n < 200; n += 2 {
		s = append(s, n)
	}
	for n := uint64(1000); n < 1100; n++ {
		s = append(s, n)
	}
	return append(s, 5000, 900_000)
}

func TestIntegrationSshdTheRevocationListLoadsInEveryVersionsSshd(t *testing.T) {
	citier.Require(t)
	eachEnrollingRow(t, func(t *testing.T, r *rig) {
		principal := r.principal("rt")
		revoked, err := fixture.NewKey()
		if err != nil {
			t.Fatal(err)
		}
		r.land(fixture.RoutineCA(r.routine.PublicKey()), fixture.RoutinePrincipals(fixture.Account, principal))
		targets := []bundle.Target{fixture.RevokeKey(revoked.PublicKey()), fixture.RevokeID(r.routine.PublicKey(), "integration-sshd-revoked")}
		for _, s := range krlSerials() {
			targets = append(targets, fixture.RevokeSerial(r.routine.PublicKey(), s))
		}
		r.revoke(targets...)
		serial := func(name string, n uint64, exit int) loginCase {
			return loginCase{name: name, ca: r.routine, principal: principal, exit: exit, opts: []fixture.CertOption{fixture.Serial(n)}}
		}
		r.requireLogins(
			loginCase{name: "other", ca: r.routine, principal: principal, exit: exitLogin, opts: []fixture.CertOption{fixture.KeyID("integration-sshd-other")}},
			serial("keptinbitmap", 150, exitLogin),
			serial("bitmap", 151, exitRefused),
			serial("range", 1050, exitRefused),
			serial("list", 900_000, exitRefused),
			loginCase{name: "revokedid", ca: r.routine, principal: principal, exit: exitRefused, opts: []fixture.CertOption{fixture.KeyID("integration-sshd-revoked")}},
			loginCase{name: "revokedbyhash", ca: r.routine, principal: principal, exit: exitRefused, opts: []fixture.CertOption{fixture.Subject(revoked)}},
		)
	})
}

func TestIntegrationSshdADroppedPrincipalIsRefusedAfterANarrowedDocument(t *testing.T) {
	citier.Require(t)
	eachEnrollingRow(t, func(t *testing.T, r *rig) {
		deploy, ci := r.principal("deploy"), r.principal("ci")
		ca := fixture.RoutineCA(r.routine.PublicKey())
		v1 := r.land(ca, fixture.RoutinePrincipals(fixture.Account, deploy, ci))
		r.requireLogins(loginCase{name: "cibefore", ca: r.routine, principal: ci, exit: exitLogin})
		// Version 2 keeps version 1's end, because a new end changes every line's expiry-time and reads as a widening.
		r.land(fixture.Follows(v1, 2), ca, fixture.RoutinePrincipals(fixture.Account, deploy))
		r.requireLogins(
			loginCase{name: "deploy", ca: r.routine, principal: deploy, exit: exitLogin},
			loginCase{name: "ci", ca: r.routine, principal: ci, exit: exitRefused},
		)
	})
}

// The root account takes certificates from an admin or delegate key only. A second document that gives it a routine principal
// or a routine bounded line is refused at Parse, and a vendor-held routine CA is left out of its line at render.
func TestIntegrationSshdTheRootAccountTakesNoRoutineLine(t *testing.T) {
	citier.Require(t)
	eachEnrollingRow(t, func(t *testing.T, r *rig) {
		const root = "sshdroot"
		principal := r.principal(root)
		v1 := []fixture.Edit{fixture.RoutineCA(r.routine.PublicKey()), fixture.RootAccount(root), fixture.AdminPrincipals(root, principal)}
		first := r.land(v1...)
		asRoot := []sessionOpt{asAccount(root)}
		r.requireLogins(loginCase{name: "root", ca: r.admin, principal: principal, exit: exitLogin, session: asRoot})

		follow := fixture.Follows(first, 2)
		r.refuse(slices.Concat(v1, []fixture.Edit{follow, fixture.RoutinePrincipals(root, principal)})...)
		r.refuse(slices.Concat(v1, []fixture.Edit{follow, fixture.BoundedLines(root, bundle.Line{CA: "routine", Principal: principal})})...)
		r.requireLogins(loginCase{name: "routine", ca: r.routine, principal: principal, exit: exitRefused, session: asRoot})
	})
}
