package integrationsshd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/e2e/drive"
	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/citier"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

func (r *rig) requireRecordCopy(record fixture.Document) {
	r.t.Helper()
	const copyPath = drive.SpoolDir + "/outbox/records/1.json"
	group := strings.TrimSpace(string(r.must(lab.Cmd{Argv: []string{"id", "-gn", drive.SyncAccount}})))
	got := strings.TrimSpace(string(r.must(lab.Cmd{Argv: []string{"stat", "-c", "%U:%G %a", copyPath}})))
	if want := "root:" + group + " 640"; got != want {
		r.fatalf("%s is %q; want %q", copyPath, got, want)
	}
	e, err := wire.Parse(r.must(lab.Cmd{Argv: []string{"cat", copyPath}}))
	if err != nil || e.Kind != wire.KindRevocation || !bytes.Equal(e.Object, record.Raw) {
		r.fatalf("%s holds %q as a %s (%v); want the pushed record's bytes in a revocation envelope", copyPath, e.Object, e.Kind, err)
	}
}

func TestIntegrationSshdAPushLandsADocumentAndARecordWithTheCoordinatorDown(t *testing.T) {
	citier.Require(t)
	eachEnrollingRow(t, func(t *testing.T, r *rig) {
		principal := r.principal("rt")
		first, err := fixture.Grants(r.server, r.admin, r.now, fixture.RoutineCA(r.routine.PublicKey()), fixture.RoutinePrincipals(fixture.Account, principal))
		if err != nil {
			t.Fatal(err)
		}
		if got := r.push(0, first); got.Applied != first.Hash || got.Grants.Accepted != 1 || got.Unread != 0 {
			r.fatalf("the answer to the first document is %+v; want it applied as %s and accepted", got, first.Hash)
		}
		r.applied = first.Hash
		r.requireApplied(first.Hash)
		r.requireLogins(loginCase{name: "first", ca: r.routine, principal: principal, exit: exitLogin, opts: []fixture.CertOption{fixture.Serial(7)}})

		record, err := fixture.Revocation(r.server, r.admin, r.now, fixture.RevokeSerial(r.routine.PublicKey(), 8))
		if err != nil {
			t.Fatal(err)
		}
		if got := r.push(0, record); got.Records.Accepted != 1 || got.Applied != first.Hash {
			r.fatalf("the answer to the record is %+v; want it accepted beside the applied %s", got, first.Hash)
		}
		r.requireRecordCopy(record)
		r.requireApplied(first.Hash)
		r.requireLogins(
			loginCase{name: "serial7", ca: r.routine, principal: principal, exit: exitLogin, opts: []fixture.CertOption{fixture.Serial(7)}},
			loginCase{name: "serial8", ca: r.routine, principal: principal, exit: exitRefused, opts: []fixture.CertOption{fixture.Serial(8)}},
		)

		stranger, err := fixture.Grants(r.server, signer(t), r.now, fixture.Follows(first, 2))
		if err != nil {
			t.Fatal(err)
		}
		if got := r.push(1, stranger); got.Applied != first.Hash || got.Grants.Accepted != 0 {
			r.fatalf("the answer to a document that the anchor's keys did not sign is %+v; want %s still applied and nothing accepted", got, first.Hash)
		}
		r.requireApplied(first.Hash)
	})
}
