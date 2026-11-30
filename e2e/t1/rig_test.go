package t1

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/e2e/drive"
	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/host/spool/pushanswer"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/testvectors"
)

type rig struct {
	*host
	admin   ssh.Signer
	routine ssh.Signer
	now     time.Time
	applied string
}

// eachEnrollingRow runs body on a rig of every row whose host enrols and applies a document, as parallel subtests of the
// test that calls it, which calls citier.Require first.
func eachEnrollingRow(t *testing.T, body func(t *testing.T, r *rig)) {
	t.Helper()
	eachRowWhere(t, enrolls, body)
}

func enrolls(tr traits) bool { return tr.refusedID == "" && !tr.belowFloor }

func eachRowWhere(t *testing.T, keep func(traits) bool, body func(t *testing.T, r *rig)) {
	t.Helper()
	t.Parallel()
	for _, row := range rowsToRun(t) {
		if !keep(rowTraits[row.Service]) {
			continue
		}
		t.Run(row.Service, func(t *testing.T) {
			t.Parallel()
			body(t, newRig(t, row))
		})
	}
}

func newRig(t *testing.T, row testvectors.Version) *rig {
	t.Helper()
	h := startHost(t, row)
	r := &rig{host: h, admin: signer(t), routine: signer(t)}
	anchor, err := fixture.Anchor(h.server, r.admin.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	h.resolveOwnName()
	h.putSyncKey()
	h.enrol(anchor)
	r.now = time.Now()
	return r
}

// resolveOwnName makes the container's hostname resolve, which Docker's /etc/hosts does not do with no network. Otherwise
// `sudo -l` writes "unable to resolve host", and apply counts every account as reaching root.
func (h *host) resolveOwnName() {
	h.t.Helper()
	h.must(lab.Cmd{Argv: []string{"sh", "-c", `echo "127.0.0.1 $(hostname)" >> /etc/hosts`}})
}

func (r *rig) land(edits ...fixture.Edit) fixture.Document {
	r.t.Helper()
	doc, err := fixture.Grants(r.server, r.admin, r.now, edits...)
	if err != nil {
		r.t.Fatal(err)
	}
	r.send(doc)
	r.requireApplied(doc.Hash)
	r.applied = doc.Hash
	return doc
}

func (r *rig) refuse(edits ...fixture.Edit) {
	r.t.Helper()
	doc, err := fixture.Unvalidated(r.server, r.admin, r.now, edits...)
	if err != nil {
		r.t.Fatal(err)
	}
	r.send(doc)
	r.requireApplied(r.applied)
	notices := r.rejections()
	if !slices.ContainsFunc(notices, func(text string) bool { return strings.Contains(text, doc.Hash) }) {
		r.fatalf("the report's notices of refused documents are %q, and none names %s", notices, doc.Hash)
	}
}

func (r *rig) revoke(targets ...bundle.Target) {
	r.t.Helper()
	rec, err := fixture.Revocation(r.server, r.admin, r.now, targets...)
	if err != nil {
		r.t.Fatal(err)
	}
	r.send(rec)
	r.requireApplied(r.applied)
}

const pushBuild = "owner-tool-build"

func (r *rig) push(want int, docs ...fixture.Document) pushanswer.Answer {
	r.t.Helper()
	lines := make([][]byte, len(docs))
	for i, d := range docs {
		entry, err := fixture.InboxEntry(pushBuild, d)
		if err != nil {
			r.fatal(err)
		}
		lines[i] = entry
	}
	var res lab.Result
	r.step(func(ctx context.Context, d drive.Host) (err error) {
		res, err = d.Receive(ctx, lines...)
		return err
	})
	if res.Exit != want {
		r.fatalf("receive exited %d, want %d:\nstdout %s\nstderr %s", res.Exit, want, res.Stdout, res.Stderr)
	}
	got, err := drive.Answer(res)
	if err != nil {
		r.fatal(err)
	}
	return got
}

func (h *host) rejections() []string {
	h.t.Helper()
	res := h.apply(nil, "status")
	if res.Exit != 0 {
		h.fatalf("status exited %d:\nstdout %s\nstderr %s", res.Exit, res.Stdout, res.Stderr)
	}
	sealed, err := wire.ParseSealed(bytes.TrimSpace(res.Stdout))
	if err != nil {
		h.fatalf("status printed no sealed report: %v\n%s", err, res.Stdout)
	}
	rep, err := hostreport.DecodeApplied(sealed.Payload)
	if err != nil {
		h.fatalf("the applied report does not decode: %v", err)
	}
	var texts []string
	for _, n := range rep.Refused.All() {
		if n.Kind == "rejected" {
			texts = append(texts, n.Text)
		}
	}
	return texts
}

func (r *rig) principal(account string) string { return fixture.Principal(account, r.server) }

func (r *rig) cert(ca ssh.Signer, principal string, opts ...fixture.CertOption) fixture.Login {
	r.t.Helper()
	l, err := fixture.Certificate(ca, principal, r.now, opts...)
	if err != nil {
		r.t.Fatal(err)
	}
	return l
}

type loginCase struct {
	name      string
	ca        ssh.Signer
	principal string
	opts      []fixture.CertOption
	session   []sessionOpt
	exit      int
	// reaches is set on a case that is refused for its session alone: the certificate logs in with no session options too,
	// so a refusal means the rule and not a certificate sshd would turn away anyway.
	reaches bool
}

func (r *rig) requireLogins(cases ...loginCase) {
	r.t.Helper()
	for _, c := range cases {
		l := r.cert(c.ca, c.principal, c.opts...)
		if c.reaches {
			r.requireLogin(c.name+"-plain", l, 0)
		}
		r.requireLogin(c.name, l, c.exit, c.session...)
	}
}
