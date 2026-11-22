package approver

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/pkg/approval"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func ops(edit func(*policydoc.Delegation)) func(*policydoc.Doc) {
	return func(d *policydoc.Doc) {
		del, _ := d.Delegations.Get("ops")
		edit(&del)
		d.Delegations = entries(policydoc.Entry[policydoc.Delegation]{Name: "ops", Value: del})
	}
}

func narrowing(d *policydoc.Doc) { d.NarrowingKey = keyLine(7) }

func TestOpenRefusesASecondApproverOnTheDirectoryAndADirectoryWithNoAnchor(t *testing.T) {
	docs := chain(t, unchanged)
	c := &coordinator{docs: docs}
	dir := t.TempDir()
	if _, err := Open(t.Context(), dir, newVerifier(t), c.fetch, epoch); !errors.Is(err, policydoc.ErrInvalid) {
		t.Errorf("Open of a directory with no anchor error = %v; want ErrInvalid", err)
	}
	seedIn(t, dir, anchorOf(docs))
	first := openState(t, dir, c, epoch)
	if _, err := Open(t.Context(), dir, newVerifier(t), c.fetch, epoch); !errors.Is(err, ErrLocked) {
		t.Errorf("a second Open error = %v; want ErrLocked", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	openState(t, dir, c, epoch)
}

func TestBeginEndsThePass(t *testing.T) {
	delegateKey, otherKey := signerN(3).PublicKey(), signerN(5).PublicKey()
	good := chain(t, unchanged)
	for _, row := range []struct {
		name  string
		serve []policydoc.Signed
		at    time.Time
		key   ssh.PublicKey
		want  error
	}{
		{"a coordinator that lost the held version", []policydoc.Signed{}, epoch, delegateKey, policydoc.ErrChain},
		{"a coordinator that serves another document as the held version", chain(t, narrowing), epoch, delegateKey, policydoc.ErrChain},
		{"a head that has expired", nil, epoch.Add(7300 * time.Second), delegateKey, policydoc.ErrExpired},
		{"a key that no delegation lists", nil, epoch, otherKey, approval.ErrUntrustedKey},
		{"a delegation that has expired", chain(t, unchanged, ops(func(d *policydoc.Delegation) { d.Expires = epoch.Unix() + 100 })), epoch.Add(200 * time.Second), delegateKey, policydoc.ErrExpired},
		{"a delegation that lost the cert kind", chain(t, unchanged, ops(func(d *policydoc.Delegation) { d.Scope.Kinds = policydoc.NewList("policy") })), epoch, delegateKey, policydoc.ErrScope},
	} {
		t.Run(row.name, func(t *testing.T) {
			c := &coordinator{docs: good}
			s := openState(t, seed(t, anchorOf(good)), c, epoch)
			if _, err := s.Begin(t.Context(), delegateKey, epoch); err != nil {
				t.Fatalf("the first Begin = %v; want a pass", err)
			}
			if row.serve != nil {
				c.docs = row.serve
			}
			if p, err := s.Begin(t.Context(), row.key, row.at); !errors.Is(err, row.want) || p.Delegation != "" {
				t.Errorf("Begin = %q, %v; want no pass and %v", p.Delegation, err, row.want)
			}
		})
	}
}

func TestBeginFollowsANewAnchorThatTheOwnerWritesWithoutARestart(t *testing.T) {
	docs := chain(t, unchanged, unchanged)
	c := &coordinator{docs: docs[:1]}
	dir := seed(t, anchorOf(docs))
	key := signerN(3).PublicKey()
	s := openState(t, dir, c, epoch)
	if _, err := s.Begin(t.Context(), key, epoch); err != nil {
		t.Fatal(err)
	}
	anchor := policydoc.Anchor{Keys: []string{keyLine(6)}, Threshold: 1, Version: 2, Hash: policydoc.Hash(docs[1].Doc)}
	if err := followerstore.New(filepath.Join(dir, headName)).WriteAnchor(t.Context(), anchor); err != nil {
		t.Fatal(err)
	}
	c.docs = docs
	p, err := s.Begin(t.Context(), key, epoch)
	if err != nil {
		t.Fatalf("Begin after the owner's new anchor = %v; want a pass", err)
	}
	if v := p.Head.Doc().Version; v != 2 {
		t.Errorf("the pass is on version %d; want 2", v)
	}
}

func TestJournalStaysSmallAcrossManyApprovals(t *testing.T) {
	const approvals, step = 20, 5 * time.Minute
	docs := chain(t, unchanged)
	c := &coordinator{docs: docs}
	dir := seed(t, anchorOf(docs))
	key := signerN(3).PublicKey()
	s := openState(t, dir, c, epoch)
	cert := bytes.Repeat([]byte{'c'}, ownerv1.MaxCert)
	journalSize := func() int64 {
		info, err := os.Stat(filepath.Join(dir, journalName))
		if err != nil {
			t.Fatal(err)
		}
		return info.Size()
	}
	var at time.Time
	var perApproval int64
	for i := range approvals {
		at = epoch.Add(time.Duration(i) * step)
		if _, err := s.Begin(t.Context(), key, at); err != nil {
			t.Fatal(err)
		}
		if err := s.Journal.Sign(reqN(i, at), cert); err != nil {
			t.Fatal(err)
		}
		if err := s.Journal.Post(t.Context(), idN(i), func(context.Context, string, []byte) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			perApproval = journalSize()
		}
	}
	const kept = 4
	if size := journalSize(); size > kept*perApproval {
		t.Errorf("the journal is %d bytes after %d approvals; want at most %d, the last %d approvals", size, approvals, kept*perApproval, kept)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if !openState(t, dir, c, at).Journal.Signed(idN(approvals - 1)) {
		t.Error("the last approval is missing from the journal after a restart")
	}
}
