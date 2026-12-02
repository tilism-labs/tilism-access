//go:build unix

package cmd

import (
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const appliedMark = 1_899_996_400

func (r *rig) withApplied(edits ...func(*report.Applied)) *rig {
	t := r.t
	t.Helper()
	g, signed, doc, store := r.firstDoc()
	must(t, store.RecordApplied(t.Context(), signed, doc, bundle.Step{}))
	set, err := bundle.DigestOf(g, nil, time.Unix(appliedMark, 0))
	must(t, err)
	l, err := r.env("").Layout()
	must(t, err)
	sp, err := spool.Open(r.paths.Base, l)
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	fetcher, err := sp.FetcherKey()
	must(t, err)
	key, err := loadReportKey(r.paths.Etc)
	must(t, err)
	unlock, err := sp.LockReports(t.Context())
	must(t, err)
	defer unlock()
	in := report.Applied{Host: testServer, Build: "v-test@0123abcd", Hash: doc.Hash(), Version: 1, Records: set, Mark: appliedMark, FetcherKey: fetcher,
		Denial: report.DenialInForce}
	for _, edit := range edits {
		edit(&in)
	}
	must(t, report.Publisher{Out: sp, Seal: seal(key)}.Applied(in, testNow.Add(-time.Hour)))
	return r
}

func (r *rig) withStaged() *rig {
	_, signed, doc, store := r.firstDoc()
	must(r.t, store.Stage(r.t.Context(), verify.Applying{Signed: signed, Doc: doc, Generation: "apply-test"}))
	return r
}

func (r *rig) firstDoc() (bundle.Grants, verify.Signed, bundle.Parsed, *state.Store) {
	t := r.t
	t.Helper()
	r.verifier = realVerifier(t)
	r.enrolled(testTenant)
	g := bundle.Grants{Tenant: testTenant, Server: testServer, Version: 1, Expires: 2_000_000_000,
		AdminKeys: bundle.NewList(keyLine(pubKey(t, "admin"))), AdminThreshold: 1}
	if r.grants != nil {
		r.grants(&g)
	}
	_, raw, err := bundle.NewGrantsDraft(g)
	must(t, err)
	sig, err := sshsig.Sign(signer(t, "admin"), bundle.NamespaceGrants, raw)
	must(t, err)
	signed := verify.Signed{Raw: raw, Sigs: [][]byte{sig}}
	store, err := state.Open(r.paths.State(), r.fake, r.verifier)
	if err != nil {
		t.Fatal(err)
	}
	return g, signed, r.parsedBy("admin", signed), store
}

func (r *rig) parsedBy(key string, s verify.Signed) bundle.Parsed {
	t := r.t
	t.Helper()
	v, err := r.verifier.VerifyAll(t.Context(), []ssh.PublicKey{pubKey(t, key)}, bundle.NamespaceGrants, s.Raw, s.Sigs, 1)
	must(t, err)
	doc, err := bundle.Parse(v)
	must(t, err)
	return doc
}

func realVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	scratch := sshsigtest.ScratchDir(t)
	keygen, err := exec.LookPath("ssh-keygen")
	must(t, err)
	keygen, err = filepath.Abs(keygen)
	must(t, err)
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, scratch)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func anchorFiles(t *testing.T, stdin string) [2]string {
	t.Helper()
	a, err := hostanchor.Decode([]byte(stdin))
	must(t, err)
	en, err := verify.EncodeEnrolment(state.EnrolmentOf(a))
	must(t, err)
	cfg, err := syncConfigOf(a).Encode()
	must(t, err)
	return [2]string{string(en), string(cfg)}
}

func otherCoordinator(t *testing.T) func(*hostanchor.Anchor) {
	coord, err := svc.New("https://coordinator2.example.com", testPin, "", "")
	must(t, err)
	return func(a *hostanchor.Anchor) { a.Coordinator = coord }
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
