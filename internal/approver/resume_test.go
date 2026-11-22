package approver

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/approvaljournal"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestResumeUploadsOnlyWhatTheHeadStillAllowsAfterARestart(t *testing.T) {
	errDown, errUnlisted := errors.New("the coordinator is down"), errors.New("the listing holds no such request")
	for _, row := range []struct {
		name      string
		next      func(*policydoc.Doc)
		signedAt  time.Time
		raw       []byte
		lookup    func(string, agentdoc.Request) (agentdoc.Request, error)
		uploadErr error
		uploads   int
		want      error
	}{
		{name: "a certificate that the head still allows", signedAt: epoch, uploads: 1},
		{name: "a delegation that the owner has narrowed since", next: ops(func(d *policydoc.Delegation) { d.Scope.Accounts = policydoc.NewList("logs") }), signedAt: epoch, want: policydoc.ErrScope},
		{name: "bytes that are no key", signedAt: epoch, raw: []byte("not a certificate"), want: approvaljournal.ErrNotCertificate},
		{name: "a public key that is no certificate", signedAt: epoch, raw: signerN(1).PublicKey().Marshal(), want: approvaljournal.ErrNotCertificate},
		{name: "a request that has left its window", signedAt: epoch.Add(-910 * time.Second)},
		{name: "an upload that fails", signedAt: epoch, uploadErr: errDown, uploads: 1, want: errDown},
		{name: "an upload that the coordinator answers for good", signedAt: epoch, uploadErr: errLost, uploads: 1},
		{name: "a listing that holds no such request", signedAt: epoch, want: errUnlisted, lookup: func(string, agentdoc.Request) (agentdoc.Request, error) { return agentdoc.Request{}, errUnlisted }},
		{name: "a listing that gives another ID", signedAt: epoch, want: approvaljournal.ErrOtherRequest, lookup: func(_ string, r agentdoc.Request) (agentdoc.Request, error) { r.ID = idN(1); return r, nil }},
		// The check refuses this request for its host, and that must not touch the line of the request that was signed.
		{name: "a listing that gives the same ID with another host", signedAt: epoch, want: approvaljournal.ErrOtherRequest, lookup: func(_ string, r agentdoc.Request) (agentdoc.Request, error) { r.Host = "s2"; return r, nil }},
	} {
		t.Run(row.name, func(t *testing.T) {
			edits := []func(*policydoc.Doc){unchanged}
			if row.next != nil {
				edits = append(edits, row.next)
			}
			all := chain(t, edits...)
			c := &coordinator{docs: all[:1]}
			dir := seed(t, anchorOf(all))
			key := signerN(3).PublicKey()

			first := openState(t, dir, c, epoch)
			pass, err := first.Begin(t.Context(), key, epoch)
			if err != nil {
				t.Fatal(err)
			}
			req := request(t, row.signedAt, 1800)
			cert := row.raw
			if cert == nil {
				cert = certFor(t, pass.Head.Doc(), req, epoch)
			}
			if err := first.Journal.Sign(req, cert); err != nil {
				t.Fatal(err)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}

			c.docs = all
			at := epoch.Add(30 * time.Second)
			s := openState(t, dir, c, at)
			if pass, err = s.Begin(t.Context(), key, at); err != nil {
				t.Fatal(err)
			}
			var sent [][]byte
			err = s.Resume(t.Context(), pass, tenant, at,
				func(id string) (agentdoc.Request, error) {
					if row.lookup != nil {
						return row.lookup(id, req)
					}
					return req, nil
				},
				func(_ context.Context, _ string, c []byte) error {
					sent = append(sent, c)
					return row.uploadErr
				})
			if !errors.Is(err, row.want) {
				t.Errorf("Resume = %v; want %v", err, row.want)
			}
			if len(sent) != row.uploads || (len(sent) > 0 && !bytes.Equal(sent[0], cert)) {
				t.Errorf("Resume uploaded %d certificates; want %d, of the journaled bytes", len(sent), row.uploads)
			}
			if !s.Journal.Signed(reqID) {
				t.Error("Resume removed the signed line")
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if !openState(t, dir, c, at).Journal.Signed(reqID) {
				t.Error("after a restart the journal holds no signed line")
			}
		})
	}
}
