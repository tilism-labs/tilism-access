package audit

import (
	"context"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive/archivetest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var testAnchorHash = policydoc.Hash([]byte("an anchor"))

type fakePolicy struct {
	floor, newest uint64
	anchorVersion uint64
	anchorHash    string
}

func (p fakePolicy) Floor() uint64                          { return p.floor }
func (p fakePolicy) Follow(context.Context) (uint64, error) { return p.newest, nil }

func (p fakePolicy) Anchor(context.Context) (uint64, string, error) {
	if p.anchorVersion == 0 {
		return 1, testAnchorHash, nil
	}
	return p.anchorVersion, p.anchorHash, nil
}

type fakeArchive struct {
	docs   []policydoc.Doc
	pruned uint64
}

func (a *fakeArchive) Versions(_ context.Context, from uint64) ([]policydoc.Doc, error) {
	var out []policydoc.Doc
	for _, d := range a.docs {
		if d.Version >= from {
			out = append(out, d)
		}
	}
	return out, nil
}

func (a *fakeArchive) Prune(below uint64) error {
	a.pruned = below
	return nil
}

type fakeHostKeys struct {
	kept    map[string]*hosts.KeptKeyDoc
	dropped []ssh.PublicKey
	saved   map[string]*hosts.KeptKeyDoc
}

func (f *fakeHostKeys) Kept(host string) *hosts.KeptKeyDoc { return f.kept[host] }
func (f *fakeHostKeys) Dropped() []ssh.PublicKey           { return f.dropped }

func (f *fakeHostKeys) Keep(docs map[string]*hosts.KeptKeyDoc) error {
	f.saved = docs
	return nil
}

const agentSeed = 1

func newArchive(t testing.TB, specs ...archivetest.Version) *fakeArchive {
	t.Helper()
	a := &fakeArchive{}
	for _, raw := range archivetest.Chain(t, specs...) {
		draft, err := policydoc.ParseDraft(raw)
		if err != nil {
			t.Fatal(err)
		}
		a.docs = append(a.docs, draft.DraftDoc())
	}
	return a
}

func defaultArchive(t testing.TB) *fakeArchive {
	t.Helper()
	specs := make([]archivetest.Version, 9)
	for i := range specs {
		specs[i] = archivetest.Version{Agents: map[string]byte{"agent-m": agentSeed}}
	}
	return newArchive(t, specs...)
}
